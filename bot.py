import asyncio
import hashlib
import html
import json
import logging
import os
import re
import secrets
import sys
import time
from datetime import UTC, datetime, timedelta
from datetime import time as day_time
from zoneinfo import ZoneInfo

import httpx
import yaml
from psycopg.types.json import Jsonb
from telegram import (
    BotCommand,
    BotCommandScopeChat,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Update,
)
from telegram.constants import ParseMode
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    filters,
)

import collectors as col
import db
import onboard
import report
from llm import ask as llm_ask


def log_handlers():
    """INFO to stdout, warnings and errors to stderr: Railway marks every stderr line as an error."""
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    out = logging.StreamHandler(sys.stdout)
    out.addFilter(lambda r: r.levelno < logging.WARNING)
    err = logging.StreamHandler(sys.stderr)
    err.setLevel(logging.WARNING)
    for h in (out, err):
        h.setFormatter(fmt)
    return [out, err]


logging.basicConfig(level=logging.INFO, handlers=log_handlers())
# httpx logs every request URL at INFO, and Telegram API URLs contain the bot token.
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("telco-watch")

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
# Permanent admins; others can be made admin with /promote (users.role).
ADMINS = {int(x) for x in os.environ.get("ADMIN_USER_IDS", "").split(",") if x}
MIN_CVSS = float(os.environ.get("MIN_CVSS", "7.0"))  # default /severity of a new user
LEVELS = {"critical": 9.0, "high": 7.0, "medium": 4.0, "low": 0.0}
PARIS = ZoneInfo("Europe/Paris")  # dates are shown in CET, or CEST in summer
DATE_ONLY = re.compile(r"\d{4}-\d{2}-\d{2}")
PRIVATE = filters.ChatType.PRIVATE  # the bot only works in one-to-one chats
PENDING = {}  # /addvendor proposals waiting for an admin's approval
LAST_ASK = {}  # user id -> time of last /ask
NVD_RETRY = 30  # seconds before NVD is asked again after a server error or timeout
WARN_AFTER = 3  # failed cycles in a row before admins hear about a source
WEEKLY_AT = day_time(17, 0, tzinfo=PARIS)  # the weekly report: Fridays at 17:00
FRIDAY = 5  # job queue days: 0 is Sunday
WEEKLY_TOP = 10  # alerts per vendor in the weekly report


def http():
    return col.client()  # public https only, redirects included


# ---------- scoring, formatting, storage ----------
def level(it):
    """The score the severity matrix uses: CVSS, else the vendor rating's lowest score."""
    if it["cvss"] is not None:
        return it["cvss"]
    return LEVELS.get(it.get("rating"))


def score_text(it):
    if it["cvss"] is not None:
        return f" · CVSS {it['cvss']}"
    return " · vendor rating" if it.get("rating") else ""


def severity(it):
    if it["kev"]:
        return "🔴 CRITICAL · ⚠️ KEV"
    s = level(it)
    if s is None:
        return "🔵 ADVISORY"
    return (
        "🔴 CRITICAL"
        if s >= 9
        else "🟠 HIGH"
        if s >= 7
        else "🟡 MEDIUM"
        if s >= 4
        else "⚪ LOW"
    )


def wants(user, it):
    """Does this user want this alert, given their /severity and /mute settings?"""
    if it["vendor"] in user["muted"]:
        return False
    s = level(it)
    return it["kev"] or s is None or s >= user["min_cvss"]


def level_name(min_cvss):
    return next(name for name, score in LEVELS.items() if min_cvss >= score)


def when(value):
    """dd-mm-yyyy HH:MM in Paris time (CET or CEST); a date given without a time stays a date."""
    if isinstance(value, str):
        raw = value.strip()
        if DATE_ONLY.fullmatch(raw):  # e.g. CISA KEV: no time, so none is made up
            return datetime.fromisoformat(raw).strftime("%d-%m-%Y")
        value = col.parse_date(raw)
        if value is None:
            return raw  # unreadable: shown as the source gave it
    local = value.astimezone(PARIS)
    return f"{local:%d-%m-%Y %H:%M} {local:%Z}"


def fmt(it):
    e = html.escape
    score = score_text(it)
    return (
        f"<b>{severity(it)}{score}</b>\n"
        f"<b>Vendor:</b> {e(it['vendor'])}\n"
        f"<b>Title:</b> {e(it['title'] or '')}\n"
        f"<b>CVE:</b> {e(', '.join(it['cves']) or '—')}\n"
        f"<b>Published:</b> {e(when(it['published'] or ''))}\n"
        f"{e(it['url'] or '')}"
    )


def update_line(it):
    """An old advisory collected only now because its source changed it: one line, not an alert."""
    e = html.escape
    score = score_text(it)
    cves = f" · {', '.join(it['cves'])}" if it["cves"] else ""
    published = f" · published {when(it['published'])}" if it["published"] else ""
    changed = when(it["updated_at"] or datetime.now(UTC))
    kev = " · now actively exploited (CISA KEV)" if it["kev"] else ""
    return (
        f"🔄 <b>Update</b> · {severity(it)}{score}{kev} · {e(it['vendor'] + cves)} · "
        f"{e(col.short_title(it['title'], 120))}{e(published)} · last updated {changed}\n"
        f"{e(it['url'] or '')}"
    )


def store(it):
    """Insert an item, with its parsed dates; True only if it was not already in the database."""
    key = hashlib.sha256(f"{it['vendor']}|{it['id']}".encode()).hexdigest()
    it["published_at"] = col.parse_date(it["published"]) or datetime.now(UTC)
    it["updated_at"] = col.parse_date(it.get("updated"))
    row = db.q(
        "INSERT INTO items (key, vendor, title, url, cves, cvss, kev, published, rating, "
        "published_at, updated_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (key) DO NOTHING RETURNING key",
        (
            key,
            it["vendor"],
            it["title"],
            it["url"],
            it["cves"],
            it["cvss"],
            it["kev"],
            it["published"],
            it.get("rating"),
            it["published_at"],
            it["updated_at"],
        ),
        one=True,
    )
    if row is None:
        return False
    # All its CVEs came earlier from another source (vendor advisory, NVD, KEV).
    known = (
        db.q(
            "SELECT DISTINCT unnest(cves) AS cve FROM items "
            "WHERE key <> %s AND cves && %s",
            (key, it["cves"]),
        )
        if it["cves"]
        else []
    )
    it["repeat"] = bool(it["cves"]) and set(it["cves"]) <= {r["cve"] for r in known}
    return True


def backfill_dates():
    """Items stored before published_at existed get it from their published text."""
    for r in db.q(
        "SELECT key, published, seen_at FROM items WHERE published_at IS NULL"
    ):
        db.q(
            "UPDATE items SET published_at = %s WHERE key = %s",
            (published_at(r), r["key"]),
        )


def backfill_ratings():
    """Items stored before vendor ratings were read get one from their stored title.

    Runs at every start, so stored items also benefit when the patterns improve; items
    with neither a score nor a rating in their title are only read, never rewritten.
    """
    for r in db.q("SELECT key, title FROM items WHERE cvss IS NULL AND rating IS NULL"):
        cvss, rating = col.vendor_score(r["title"] or "")
        if cvss is not None or rating:
            db.q(
                "UPDATE items SET cvss = %s, rating = %s WHERE key = %s",
                (cvss, rating, r["key"]),
            )


# ---------- users ----------
def get_user(uid):
    return db.q("SELECT * FROM users WHERE chat_id = %s", (uid,), one=True)


def active_users():
    return db.q("SELECT * FROM users WHERE status = 'active' ORDER BY chat_id")


def save_user(uid, name, status):
    db.q(
        "INSERT INTO users (chat_id, name, status, min_cvss) VALUES (%s, %s, %s, %s) "
        "ON CONFLICT (chat_id) DO UPDATE SET name = EXCLUDED.name, status = EXCLUDED.status",
        (uid, name, status, MIN_CVSS),
    )


def decide_user(uid, status, admin_id):
    """Approve or reject a pending request; None if it was already decided."""
    return db.q(
        "UPDATE users SET status = %s, approved_by = %s "
        "WHERE chat_id = %s AND status = 'pending' RETURNING chat_id, name",
        (status, admin_id, uid),
        one=True,
    )


def set_user_status(uid, status, admin_id):
    """A removed user also loses the admin role."""
    return db.q(
        "UPDATE users SET status = %s, approved_by = %s, "
        "role = CASE WHEN %s = 'active' THEN role ELSE 'user' END "
        "WHERE chat_id = %s RETURNING name",
        (status, admin_id, status, uid),
        one=True,
    )


def set_role(uid, role):
    """/promote and /demote; None unless the user is active."""
    return db.q(
        "UPDATE users SET role = %s WHERE chat_id = %s AND status = 'active' RETURNING name",
        (role, uid),
        one=True,
    )


def promoted_admins():
    return db.q("SELECT chat_id FROM users WHERE role = 'admin' AND status = 'active'")


def is_admin(uid, user=None):
    """Permanent admins (ADMIN_USER_IDS) and active users promoted with /promote."""
    if uid in ADMINS:
        return True
    user = user or get_user(uid)
    return bool(user) and user["status"] == "active" and user.get("role") == "admin"


def admin_ids():
    return ADMINS | {r["chat_id"] for r in promoted_admins()}


def set_weekly(uid, on):
    db.q("UPDATE users SET weekly = %s WHERE chat_id = %s", (on, uid))


def set_min_cvss(uid, score):
    db.q("UPDATE users SET min_cvss = %s WHERE chat_id = %s", (score, uid))


def set_muted(uid, vendor, muted):
    db.q(
        "UPDATE users SET muted = array_remove(muted, %s::text) "
        + ("|| ARRAY[%s::text] " if muted else "")
        + "WHERE chat_id = %s",
        (vendor, vendor, uid) if muted else (vendor, uid),
    )


def find_vendor(name):
    return db.q("SELECT name FROM vendors WHERE name ILIKE %s", (name,), one=True)


async def send(bot, chat_id, text, **kw):
    """Send to one user; a user who blocked the bot must not stop the others."""
    try:
        await bot.send_message(chat_id, text, **kw)
        return True
    except TelegramError as ex:
        log.warning("could not send to %s: %s", chat_id, ex)
        return False


# ---------- the hourly cycle ----------
async def cycle(context: ContextTypes.DEFAULT_TYPE):
    started = datetime.now(UTC)
    last = db.get_state("last_run")
    first_run = last is None  # store the backlog, send nothing
    since = datetime.fromisoformat(last) if last else started - timedelta(hours=24)
    # NVD is asked for changes since its last success, so an outage loses nothing
    # (NVD accepts at most 120 days). The other sources return their whole list.
    nvd_since = max(
        datetime.fromisoformat(db.get_state("nvd_since") or since.isoformat()),
        started - timedelta(days=119),
    )
    vendors = db.q(
        "SELECT name, nvd_keyword, nvd_cpe, added_at FROM vendors WHERE enabled"
    )
    # Added since the last cycle (seed.yaml at start-up): their existing advisories,
    # e.g. years of KEV entries, are stored silently, as on a first run.
    fresh = {v["name"] for v in vendors if v["added_at"] > since}
    sources = db.q(
        "SELECT s.* FROM sources s JOIN vendors v ON v.name = s.vendor WHERE s.enabled AND v.enabled"
    )
    new, failed = [], []
    async with http() as client:
        jobs = [
            ("CISA KEV", lambda: col.fetch_kev(client, vendors)),
            (
                "NVD",
                lambda: retry_once(lambda: col.fetch_nvd(client, vendors, nvd_since)),
            ),
        ]
        jobs += [
            (
                f"{s['vendor']} ({s['type']})",
                lambda s=s: col.FETCHERS[s["type"]](client, s),
            )
            for s in sources
        ]
        for name, job in jobs:
            try:
                items = await job()
            except Exception as ex:  # noqa: BLE001 - one failing source never blocks the others
                log.warning("source %s failed: %s", name, str(ex) or type(ex).__name__)
                failed.append(name)
                continue
            new += [it for it in items if store(it) and it["vendor"] not in fresh]
    db.set_state("last_run", started.isoformat())
    db.set_state("nvd_since", (nvd_since if "NVD" in failed else started).isoformat())
    warn, back = count_failures([name for name, _ in jobs], failed)
    db.set_state(
        "last_status",
        f"{when(started)} · {len(new)} new · failed: {', '.join(failed) or 'none'}",
    )
    if first_run:
        log.info("first run: backlog stored, nothing sent")
        return
    users = active_users()
    # Published well before the previous cycle: not a new advisory, an old one the
    # source has just changed (NVD re-analysis), so it gets a one-line update.
    old = since - timedelta(days=1)
    for it in new:
        repeat = it.get("repeat") or it["published_at"] < old
        text = update_line(it) if repeat else fmt(it)
        sent = False
        for user in users:
            if wants(user, it):
                sent |= await send(
                    context.bot,
                    user["chat_id"],
                    text,
                    parse_mode=ParseMode.HTML,
                    disable_web_page_preview=True,
                )
        if sent:
            await asyncio.sleep(1.1)  # Telegram: about 1 message/s per chat
    notices = []
    if warn:
        notices.append(
            f"⚠️ Failing for {WARN_AFTER} cycles in a row: {', '.join(warn)}. "
            "What they missed is collected once they work again."
        )
    if back:
        notices.append("✅ Working again: " + ", ".join(back))
    for user in users:
        if is_admin(user["chat_id"], user):
            for text in notices:
                await send(context.bot, user["chat_id"], text)


async def retry_once(job):
    """NVD often answers 503 or times out for a moment (e.g. around midnight UTC)."""
    try:
        return await job()
    except httpx.HTTPStatusError as ex:
        if ex.response.status_code < 500:
            raise
    except httpx.TransportError:
        pass
    await asyncio.sleep(NVD_RETRY)
    return await job()


def count_failures(names, failed):
    """Count each source's failed cycles in a row; return those to warn about, and those back."""
    before = json.loads(db.get_state("failures") or "{}")
    db.set_state("failures", json.dumps({n: before.get(n, 0) + 1 for n in failed}))
    warn = [n for n in failed if before.get(n, 0) + 1 == WARN_AFTER]
    back = [n for n in names if n not in failed and before.get(n, 0) >= WARN_AFTER]
    return warn, back


# ---------- the weekly report ----------
def critical(it):
    return it["kev"] or (level(it) or 0) >= LEVELS["critical"]


WEEKLY_HEADLINES = 5  # top alerts of the week, all vendors


def weekly_items(rows):
    """High and above among rows; a CVE reported by several sources once per vendor."""
    kept = {}
    for r in rows:
        if not r["kev"] and (level(r) or 0) < LEVELS["high"]:
            continue
        key = (r["vendor"], tuple(sorted(r["cves"])) or r["key"])
        best = kept.get(key)
        if best is None or (r["kev"], level(r) or 0) > (best["kev"], level(best) or 0):
            kept[key] = dict(r)
        if best is not None:  # keep the KEV flag and the best score of both
            kept[key]["kev"] = r["kev"] or best["kev"]
            scores = [x for x in (r["cvss"], best["cvss"]) if x is not None]
            kept[key]["cvss"] = max(scores) if scores else None
    return list(kept.values())


def cve_figures(rows, start, end):
    """Distinct CVEs published in [start, end): all, critical (KEV included), KEV."""
    cves, crit, kev = set(), set(), set()
    for r in rows:
        if start <= r["published_at"] < end:
            cves.update(r["cves"])
            if critical(r):
                crit.update(r["cves"])
            if r["kev"]:
                kev.update(r["cves"])
    return len(cves), len(crit), len(kev)


def month_start(dt):
    """Midnight on the 1st of dt's month, in Paris time."""
    local = dt.astimezone(PARIS)
    return local.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def report_periods(until):
    """This week, last week, month to date and the same days of last month."""
    week = until - timedelta(days=7)
    mtd = month_start(until)
    prev_month = month_start(mtd - timedelta(days=1))
    same_days = min(prev_month + (until - mtd), mtd)
    return {
        "week": (week, until),
        "last week": (week - timedelta(days=7), week),
        "month": (mtd, until),
        "last month": (prev_month, same_days),
    }


def report_alert(r):
    return {
        "critical": critical(r),
        "kev": r["kev"],
        "score": score_text(r).removeprefix(" · "),
        "cves": ", ".join(r["cves"]),
        "title": col.short_title(r["title"], 200),
        "published": when(r["published"] or r["published_at"]),
        "url": r["url"],
    }


def alert_rank(r):
    return (
        not critical(r),
        not r["kev"],
        -(level(r) or 0),
        -r["published_at"].timestamp(),
    )


def weekly_report(since, until):
    """The week's report as (file name, PDF bytes), or None when nothing was published."""
    periods = report_periods(until)
    start = min(p[0] for p in periods.values())
    rows = db.q("SELECT * FROM items WHERE published_at >= %s", (start,))
    week = [r for r in rows if since <= r["published_at"] < until]
    if not week:
        return None
    figures = [
        (name, *(cve_figures(rows, *periods[p])[i] for p in periods))
        for i, name in enumerate(("CVEs", "Critical CVEs", "KEV CVEs"))
    ]
    alerts = sorted(weekly_items(week), key=alert_rank)
    by_vendor = {}
    for it in alerts:
        by_vendor.setdefault(it["vendor"], []).append(it)
    summary = []
    for vendor, items in by_vendor.items():
        crit = sum(critical(r) for r in items)
        summary.append((vendor, crit, sum(r["kev"] for r in items), len(items) - crit))
    summary.sort(key=lambda s: (-s[1], -s[2], -s[3], s[0]))
    data = report.pdf(
        {
            "title": "Telco Vendor Watch weekly report",
            "period": f"{when(since)} - {when(until)}",
            "generated": when(datetime.now(UTC)),
            "figures": figures,
            "summary": summary,
            "top": [(r["vendor"], report_alert(r)) for r in alerts[:WEEKLY_HEADLINES]],
            "sections": [
                (v, [report_alert(r) for r in by_vendor[v][:WEEKLY_TOP]])
                for v, *_ in summary
            ],
        }
    )
    return f"telco-watch-weekly-{until.astimezone(PARIS):%Y-%m-%d}.pdf", data


async def send_report(bot, chat_id, doc, since):
    if doc is None:
        return await send(
            bot,
            chat_id,
            f"No advisory published since {when(since)}: no weekly report.",
        )
    name, data = doc
    try:
        await bot.send_document(
            chat_id,
            document=data,
            filename=name,
            caption="Weekly report: the most critical alerts by vendor.",
        )
        return True
    except TelegramError as ex:
        log.warning("could not send to %s: %s", chat_id, ex)
        return False


async def weekly(context: ContextTypes.DEFAULT_TYPE):
    until = datetime.now(UTC)
    since = until - timedelta(days=7)
    doc = weekly_report(since, until)
    users = [u for u in active_users() if u.get("weekly", True)]
    for user in users:
        await send_report(context.bot, user["chat_id"], doc, since)
    log.info("weekly report sent to %d users", len(users))


# ---------- commands ----------
def admin_only(fn):
    async def wrapper(u: Update, c: ContextTypes.DEFAULT_TYPE):
        if not is_admin(u.effective_user.id):
            return await u.effective_message.reply_text("Admins only.")
        return await fn(u, c)

    return wrapper


def permanent_admin_only(fn):
    async def wrapper(u: Update, c: ContextTypes.DEFAULT_TYPE):
        if u.effective_user.id not in ADMINS:
            return await u.effective_message.reply_text(
                "Only the permanent admins (ADMIN_USER_IDS) can do this."
            )
        return await fn(u, c)

    return wrapper


def members_only(fn):
    async def wrapper(u: Update, c: ContextTypes.DEFAULT_TYPE):
        user = get_user(u.effective_user.id)
        if not user or user["status"] != "active":
            return await u.effective_message.reply_text(
                "You don't have access yet: send /start to request it."
            )
        return await fn(u, c)

    return wrapper


HELP = (
    "Telco Vendor Watch sends you vendor security advisories as they are published.\n\n"
    "/status: last collection cycle\n"
    "/latest [vendor] [n]: last advisories\n"
    "/latest all [days]: high and above from all vendors, published in the last days (default 7)\n"
    "/vendors: monitored vendors\n"
    "/ask <question>: ask about the stored alerts\n"
    "/severity <critical|high|medium|low>: minimum severity of your alerts\n"
    "/mute <vendor> · /unmute <vendor>: stop or resume a vendor's alerts\n"
    "/weekly: this week's PDF report now · /weekly on|off: get it every Friday or not"
)
ADMIN_HELP = (
    "\n\nAdmin: /checknow /addvendor /removevendor\n"
    "/users · /adduser <id> · /removeuser <id>: manage who can use the bot"
)
OWNER_HELP = "\n/promote <id> · /demote <id>: give or take back the admin role"


def help_text(uid):
    if uid in ADMINS:
        return HELP + ADMIN_HELP + OWNER_HELP
    return HELP + (ADMIN_HELP if is_admin(uid) else "")


async def start(u: Update, c: ContextTypes.DEFAULT_TYPE):
    """Shows help to members; registers anyone else and asks the admins to approve them."""
    uid, name = u.effective_user.id, u.effective_user.full_name
    user = get_user(uid)
    if uid in ADMINS and (not user or user["status"] != "active"):
        save_user(uid, name, "active")  # admins never need approval
        user = {"status": "active"}
    if user and user["status"] == "active":
        return await u.message.reply_text(help_text(uid))
    if user and user["status"] == "blocked":
        return None  # no answer to removed users
    if user:
        return await u.message.reply_text(
            "Your access request is waiting for an admin."
        )
    save_user(uid, name, "pending")
    kb = InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("Approve", callback_data=f"uok:{uid}"),
                InlineKeyboardButton("Reject", callback_data=f"uno:{uid}"),
            ]
        ]
    )
    for admin in admin_ids():
        await send(
            c.bot, admin, f"Access request from {name} (id {uid}).", reply_markup=kb
        )
    await u.message.reply_text(
        "Your access request was sent to the admins; you'll get a message once it's approved."
    )


async def on_error(update: object, c: ContextTypes.DEFAULT_TYPE):
    """Log a failed command and tell the user, instead of leaving them without a reply."""
    log.error("update failed", exc_info=c.error)
    if isinstance(update, Update) and update.effective_message:
        await update.effective_message.reply_text(
            "Something went wrong; try again in a moment."
        )


@members_only
async def status(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await u.message.reply_text(db.get_state("last_status") or "No cycle yet.")


@members_only
async def latest(u: Update, c: ContextTypes.DEFAULT_TYPE):
    args = c.args or []
    if args and args[0].lower() == "all":
        days = int(args[1]) if len(args) > 1 and args[1].isdigit() else 7
        return await latest_all(u, max(1, min(days, 90)))
    n = int(args[-1]) if args and args[-1].isdigit() else 5
    vendor = args[0] if args and not args[0].isdigit() else None
    sql = "SELECT * FROM items" + (" WHERE vendor ILIKE %s" if vendor else "")
    params = ([f"%{vendor}%"] if vendor else []) + [min(n, 20)]
    rows = db.q(sql + " ORDER BY published_at DESC NULLS LAST LIMIT %s", params)
    if not rows:
        return await u.message.reply_text("Nothing stored yet.")
    for it in rows:
        await u.message.reply_text(
            fmt(it), parse_mode=ParseMode.HTML, disable_web_page_preview=True
        )


def published_at(it):
    """The vendor's publication time; falls back to collection time when the source has none."""
    return col.parse_date(it["published"]) or it["seen_at"]


def brief(it):
    score = score_text(it)
    cves = f" · {', '.join(it['cves'])}" if it["cves"] else ""
    title = col.short_title(it["title"], 120)
    return f"{severity(it)}{score} · {it['vendor']}{cves}\n{title}\n{it['url'] or ''}"


def chunks(blocks, limit=4000):
    """Join blocks into as few messages as possible under Telegram's size limit."""
    out, cur = [], ""
    for b in blocks:
        if cur and len(cur) + len(b) + 2 > limit:
            out.append(cur)
            cur = ""
        cur = f"{cur}\n\n{b}" if cur else b
    return out + [cur] if cur else out


async def latest_all(u: Update, days, cap=40):
    """/latest all [days]: high and above from every vendor, by publication date."""
    rows = db.q(
        "SELECT * FROM items WHERE (kev OR cvss >= %s "
        "OR (cvss IS NULL AND (rating IS NULL OR rating IN ('critical', 'high')))) "
        "AND published_at >= now() - %s * interval '1 day'",
        (LEVELS["high"], days),
    )
    scored = [r for r in rows if r["kev"] or level(r) is not None]
    unscored = [r for r in rows if not r["kev"] and level(r) is None]
    scored.sort(
        key=lambda r: (not r["kev"], -(level(r) or 0), -r["published_at"].timestamp())
    )
    unscored.sort(key=lambda r: -r["published_at"].timestamp())
    if not scored and not unscored:
        return await u.message.reply_text(
            f"No high or critical alert in the last {days} days."
        )
    blocks = [f"High and above, all vendors, last {days} days: {len(scored)}"]
    blocks += [brief(r) for r in scored[:cap]]
    if len(scored) > cap:
        blocks.append(f"…and {len(scored) - cap} more: try a shorter period or /ask.")
    if unscored:
        blocks.append(f"Vendor advisories without a score or rating: {len(unscored)}")
        blocks += [brief(r) for r in unscored[: cap // 2]]
        if len(unscored) > cap // 2:
            blocks.append(f"…and {len(unscored) - cap // 2} more.")
    for text in chunks(blocks):
        await u.message.reply_text(text, disable_web_page_preview=True)


@members_only
async def vendors_cmd(u: Update, c: ContextTypes.DEFAULT_TYPE):
    rows = db.q(
        "SELECT v.name, v.enabled, count(s.id) AS n FROM vendors v "
        "LEFT JOIN sources s ON s.vendor = v.name AND s.enabled "
        "GROUP BY v.name, v.enabled ORDER BY v.name"
    )
    lines = [
        f"{'✅' if r['enabled'] else '⏸'} {r['name']}: {r['n']} own source(s) + KEV/NVD"
        for r in rows
    ]
    await u.message.reply_text("\n".join(lines) or "No vendors.")


@admin_only
async def checknow(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await u.message.reply_text("Running a cycle…")
    await cycle(c)
    await u.message.reply_text(db.get_state("last_status"))


@admin_only
async def addvendor(u: Update, c: ContextTypes.DEFAULT_TYPE):
    name = " ".join(c.args or []).strip()
    if not name or len(name) > 60:
        return await u.message.reply_text(
            "Usage: /addvendor <vendor, product or technology>, e.g. /addvendor PHP"
        )
    await u.message.reply_text(
        f"Searching the advisory sources of {name}… (about a minute)"
    )
    try:
        found = await onboard.discover(name)
    except Exception as ex:  # noqa: BLE001 - reported to the admin
        log.warning("discovery failed: %s", ex)
        return await u.message.reply_text(
            "Discovery failed; try again or check the logs."
        )
    match = (
        f"CPE {found['nvd_cpe']}"
        if found["nvd_cpe"]
        else f"keyword {found['nvd_keyword']}"
    )
    lines = [
        f"Vendor: {found['vendor']} (NVD {match}, KEV keyword {found['nvd_keyword']})"
    ]
    try:
        lines.append(f"NVD: {await onboard.count_cves(found)} CVEs in the last 30 days")
    except Exception as ex:  # noqa: BLE001 - the count is only informative
        log.warning("NVD count failed: %s", ex)
    working = []
    for src in found["sources"]:
        ok, msg, sample = await onboard.test_source(src)
        lines.append(f"{'✅' if ok else '❌'} {src['type']} {src['url']}: {msg}")
        lines += [f"    • {s['title'][:80]}" for s in sample]
        if ok:
            working.append(src)
    pid = secrets.token_hex(4)
    PENDING[pid] = {**found, "sources": working}
    lines.append(
        "\nApprove to add it with the ✅ sources."
        if working
        else "\nNo working source found. Approve to add it with KEV/NVD monitoring only."
    )
    kb = InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("Approve", callback_data=f"add:{pid}"),
                InlineKeyboardButton("Cancel", callback_data=f"cancel:{pid}"),
            ]
        ]
    )
    await u.message.reply_text(
        "\n".join(lines), reply_markup=kb, disable_web_page_preview=True
    )


async def on_button(u: Update, c: ContextTypes.DEFAULT_TYPE):
    qy = u.callback_query
    if not is_admin(qy.from_user.id):
        return await qy.answer("Admins only.", show_alert=True)
    await qy.answer()
    action, pid = qy.data.split(":", 1)
    if action in ("uok", "uno"):
        return await decide(c, qy, int(pid), approve=action == "uok")
    p = PENDING.pop(pid, None)
    if p is None:
        return await qy.edit_message_text(
            qy.message.text + "\n\nExpired: run /addvendor again."
        )
    if action == "cancel":
        return await qy.edit_message_text(qy.message.text + "\n\nCancelled.")
    db.q(
        "INSERT INTO vendors (name, nvd_keyword, nvd_cpe) VALUES (%s, %s, %s) "
        "ON CONFLICT (name) DO UPDATE SET enabled = TRUE, "
        "nvd_keyword = EXCLUDED.nvd_keyword, nvd_cpe = EXCLUDED.nvd_cpe",
        (p["vendor"], p["nvd_keyword"], p["nvd_cpe"]),
    )
    for s in p["sources"]:
        db.q(
            "INSERT INTO sources (vendor, type, url, config, added_by) VALUES (%s, %s, %s, %s, %s)",
            (p["vendor"], s["type"], s["url"], Jsonb(s["config"]), qy.from_user.id),
        )
    # Store the existing advisories silently, so the next cycle does not flood the chat.
    seeded = 0
    vendor_row = {"name": p["vendor"], "nvd_keyword": p["nvd_keyword"]}
    async with http() as client:
        jobs = [lambda: col.fetch_kev(client, [vendor_row])]
        jobs += [lambda s=s: col.FETCHERS[s["type"]](client, s) for s in p["sources"]]
        for job in jobs:
            try:
                seeded += sum(store(it) for it in await job())
            except Exception as ex:  # noqa: BLE001 - seeding is best-effort
                log.warning("seeding failed: %s", ex)
    await qy.edit_message_text(
        qy.message.text + f"\n\nAdded by {qy.from_user.first_name}: "
        f"{seeded} existing advisories stored silently; new ones "
        "are alerted from the next cycle."
    )


async def decide(c, qy, uid, approve):
    """Approve or Reject button on an access request."""
    row = decide_user(uid, "active" if approve else "blocked", qy.from_user.id)
    if row is None:
        return await qy.edit_message_text(qy.message.text + "\n\nAlready decided.")
    verdict = "Approved" if approve else "Rejected"
    await qy.edit_message_text(
        qy.message.text + f"\n\n{verdict} by {qy.from_user.first_name}."
    )
    if approve:
        await send(c.bot, uid, "Your access was approved.\n\n" + help_text(uid))
    return None


@admin_only
async def removevendor(u: Update, c: ContextTypes.DEFAULT_TYPE):
    name = " ".join(c.args or []).strip()
    row = db.q(
        "UPDATE vendors SET enabled = FALSE WHERE name ILIKE %s RETURNING name",
        (name,),
        one=True,
    )
    if row:
        db.q("UPDATE sources SET enabled = FALSE WHERE vendor = %s", (row["name"],))
    await u.message.reply_text(
        f"{row['name']} and its sources disabled; history kept. Re-add with /addvendor."
        if row
        else "Unknown vendor, see /vendors."
    )


@members_only
async def ask_cmd(u: Update, c: ContextTypes.DEFAULT_TYPE):
    q = " ".join(c.args or [])
    if not q:
        return await u.message.reply_text(
            "Usage: /ask most critical alerts in the past 2 days?"
        )
    uid = u.effective_user.id
    if time.time() - LAST_ASK.get(uid, 0) < 10:
        return await u.message.reply_text("One question every 10 s, please.")
    LAST_ASK[uid] = time.time()
    await u.message.chat.send_action("typing")
    try:
        answer = await llm_ask(q[:500])
    except Exception as ex:  # noqa: BLE001 - reported to the user
        log.warning("llm failed: %s", ex)
        answer = "The assistant is unavailable right now; try /latest."
    await u.message.reply_text(answer[:4000], disable_web_page_preview=True)


@members_only
async def severity_cmd(u: Update, c: ContextTypes.DEFAULT_TYPE):
    uid = u.effective_user.id
    level = (c.args or [""])[0].lower()
    if level not in LEVELS:
        current = level_name(get_user(uid)["min_cvss"])
        return await u.message.reply_text(
            f"Your alerts start at {current}. Usage: /severity <critical|high|medium|low>. "
            "Actively exploited (KEV) and unscored advisories are always sent."
        )
    set_min_cvss(uid, LEVELS[level])
    await u.message.reply_text(f"You'll now get {level} alerts and above.")


async def mute_toggle(u: Update, c: ContextTypes.DEFAULT_TYPE, muted):
    uid = u.effective_user.id
    name = " ".join(c.args or []).strip()
    if not name:
        current = ", ".join(get_user(uid)["muted"]) or "none"
        return await u.message.reply_text(
            f"Muted vendors: {current}. Usage: /mute <vendor> or /unmute <vendor>."
        )
    row = find_vendor(name)
    if not row:
        return await u.message.reply_text("Unknown vendor, see /vendors.")
    set_muted(uid, row["name"], muted)
    await u.message.reply_text(
        f"{row['name']} {'muted' if muted else 'unmuted'}: you'll "
        f"{'no longer' if muted else 'again'} get its alerts."
    )


@members_only
async def mute(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await mute_toggle(u, c, True)


@members_only
async def unmute(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await mute_toggle(u, c, False)


@members_only
async def weekly_cmd(u: Update, c: ContextTypes.DEFAULT_TYPE):
    arg = (c.args or [""])[0].lower()
    if arg in ("on", "off"):
        set_weekly(u.effective_user.id, arg == "on")
        return await u.message.reply_text(
            "You'll get the weekly report every Friday at 17:00."
            if arg == "on"
            else "Weekly report stopped; /weekly on to get it again."
        )
    until = datetime.now(UTC)
    since = until - timedelta(days=7)
    await send_report(c.bot, u.effective_user.id, weekly_report(since, until), since)


@admin_only
async def users_cmd(u: Update, c: ContextTypes.DEFAULT_TYPE):
    rows = db.q("SELECT chat_id, name, status, role FROM users ORDER BY status, name")
    lines = [
        f"{r['status']}: {r['name']} (id {r['chat_id']})"
        + (" · admin" if is_admin(r["chat_id"], r) else "")
        for r in rows
    ]
    await u.message.reply_text("\n".join(lines) or "No users yet.")


async def change_user(u: Update, c: ContextTypes.DEFAULT_TYPE, status):
    arg = (c.args or [""])[0]
    if not arg.isdigit():
        return await u.message.reply_text("Usage: give the user id shown by /users.")
    uid = int(arg)
    promoted = uid not in ADMINS and is_admin(uid)
    if status == "active" and not get_user(uid):
        save_user(uid, None, "active")  # added before they ever wrote to the bot
        row = {"name": f"id {uid}"}
    else:
        row = set_user_status(uid, status, u.effective_user.id)
    if not row:
        return await u.message.reply_text("Unknown user, see /users.")
    if status == "active":
        await send(c.bot, uid, "Your access was approved.\n\n" + help_text(uid))
    elif promoted:
        await set_chat_menu(c.bot, uid, None)  # removed: the admin role goes too
    await u.message.reply_text(
        f"{row['name'] or uid} {'can now use' if status == 'active' else 'can no longer use'} the bot."
    )


@admin_only
async def adduser(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await change_user(u, c, "active")


@admin_only
async def removeuser(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await change_user(u, c, "blocked")


async def change_role(u: Update, c: ContextTypes.DEFAULT_TYPE, admin):
    arg = (c.args or [""])[0]
    if not arg.isdigit():
        return await u.message.reply_text("Usage: give the user id shown by /users.")
    uid = int(arg)
    if uid in ADMINS:
        return await u.message.reply_text(
            f"{uid} is a permanent admin (ADMIN_USER_IDS); change that variable instead."
        )
    row = set_role(uid, "admin" if admin else "user")
    if not row:
        return await u.message.reply_text("Unknown or inactive user, see /users.")
    await set_chat_menu(c.bot, uid, ADMIN_MENU if admin else None)
    await send(
        c.bot,
        uid,
        "You are now an admin.\n\n" + help_text(uid)
        if admin
        else "You are no longer an admin.",
    )
    await u.message.reply_text(
        f"{row['name'] or uid} {'is now' if admin else 'is no longer'} an admin."
    )


@permanent_admin_only
async def promote(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await change_role(u, c, True)


@permanent_admin_only
async def demote(u: Update, c: ContextTypes.DEFAULT_TYPE):
    await change_role(u, c, False)


COMMANDS = {
    "start": start,
    "help": start,
    "status": status,
    "health": status,
    "latest": latest,
    "vendors": vendors_cmd,
    "checknow": checknow,
    "ask": ask_cmd,
    "addvendor": addvendor,
    "removevendor": removevendor,
    "severity": severity_cmd,
    "mute": mute,
    "unmute": unmute,
    "weekly": weekly_cmd,
    "users": users_cmd,
    "adduser": adduser,
    "removeuser": removeuser,
    "promote": promote,
    "demote": demote,
}

# The Telegram command menu, set by the bot itself at start-up (no BotFather step).
# /health is an alias of /status and stays out of the menu.
MENU = [
    ("start", "Register and show help"),
    ("help", "Show the commands"),
    ("status", "Last cycle and source health"),
    ("latest", "Last advisories: /latest [vendor] [n] or /latest all [days]"),
    ("vendors", "List monitored vendors"),
    ("ask", "Ask a question about the alerts"),
    ("severity", "Minimum severity of your alerts"),
    ("mute", "Stop alerts for a vendor"),
    ("unmute", "Resume alerts for a vendor"),
    ("weekly", "Weekly PDF report: /weekly now, or /weekly on|off"),
]
ADMIN_MENU = MENU + [
    ("checknow", "Run a collection cycle now"),
    ("addvendor", "Add a vendor, product or technology"),
    ("removevendor", "Stop monitoring a vendor"),
    ("users", "List users"),
    ("adduser", "Give a user access"),
    ("removeuser", "Remove a user's access"),
]
OWNER_MENU = ADMIN_MENU + [  # permanent admins only
    ("promote", "Make a user an admin"),
    ("demote", "Take back a user's admin role"),
]


async def set_chat_menu(bot, chat_id, menu):
    """One chat's own menu; None goes back to the user menu."""
    scope = BotCommandScopeChat(chat_id)
    try:
        if menu is None:
            await bot.delete_my_commands(scope=scope)
        else:
            await bot.set_my_commands([BotCommand(n, d) for n, d in menu], scope=scope)
    except TelegramError as ex:  # e.g. this admin never wrote to the bot
        log.warning("menu for %s not set: %s", chat_id, ex)


async def set_menu(app):
    """Everyone sees the user commands; each admin's chat also lists the admin ones."""
    await app.bot.set_my_commands([BotCommand(n, d) for n, d in MENU])
    for admin in sorted(admin_ids()):
        await set_chat_menu(
            app.bot, admin, OWNER_MENU if admin in ADMINS else ADMIN_MENU
        )


def release_notes():
    """The newest entry of release_notes.yaml: its version and notes (4 lines at most)."""
    with open("release_notes.yaml") as f:
        newest = yaml.safe_load(f)[0]
    lines = newest["notes"].strip().splitlines()[:4]
    return str(newest["version"]), "\n".join(lines)


async def announce_release(bot):
    """Sends the newest release notes once to every active user."""
    version, notes = release_notes()
    if db.get_state("announced_version") == version:
        return
    db.set_state("announced_version", version)  # first, so a restart never repeats it
    users = active_users()
    for user in users:
        await send(bot, user["chat_id"], notes)
    log.info("release %s announced to %d users", version, len(users))


async def on_start(app):
    await set_menu(app)
    await announce_release(app.bot)


def main():
    if added := db.init():
        log.info("vendors added from seed.yaml: %s", ", ".join(added))
    backfill_dates()
    backfill_ratings()
    app = Application.builder().token(TOKEN).post_init(on_start).build()
    for name, fn in COMMANDS.items():
        app.add_handler(CommandHandler(name, fn, filters=PRIVATE))
    app.add_handler(CallbackQueryHandler(on_button, pattern=r"^(add|cancel|uok|uno):"))
    app.add_error_handler(on_error)
    app.job_queue.run_repeating(cycle, interval=3600, first=10)  # hourly
    app.job_queue.run_daily(weekly, time=WEEKLY_AT, days=(FRIDAY,))
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
