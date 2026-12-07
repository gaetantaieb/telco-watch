"""The weekly PDF report (issue #31), built from plain data: no database, no LLM."""

from fpdf import FPDF, FontFace
from fpdf.enums import TableCellFillMode, XPos, YPos

# The built-in PDF fonts only cover Latin-1: common typographic signs are spelled out,
# anything else (e.g. a Chinese vendor title) becomes "?".
PLAIN = str.maketrans(
    {"…": "...", "—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"'}
)
NEXT = {"new_x": XPos.LMARGIN, "new_y": YPos.NEXT}
NAVY, INK, GREY, LINE = (17, 38, 71), (33, 37, 41), (108, 117, 125), (222, 226, 230)
PALE, BLUE, WHITE = (243, 245, 248), (20, 80, 180), (255, 255, 255)
RED, DARK_RED, ORANGE, GREEN = (192, 32, 38), (120, 0, 0), (214, 110, 0), (25, 135, 84)
BADGES = {"CRITICAL": RED, "KEV": DARK_RED, "HIGH": ORANGE}
TABLE = {
    "headings_style": FontFace(emphasis="BOLD", color=WHITE, fill_color=NAVY),
    "cell_fill_color": PALE,
    "cell_fill_mode": TableCellFillMode.ROWS,
    "borders_layout": "HORIZONTAL_LINES",
    "line_height": 6.5,
}


def latin(text):
    return (
        str(text or "").translate(PLAIN).encode("latin-1", "replace").decode("latin-1")
    )


def change(now, before):
    """'+29%', '-5%', '=' or 'new': how a figure moved against the previous period."""
    if before == 0:
        return "=" if now == 0 else "new"
    pct = round((now - before) * 100 / before)
    return "=" if pct == 0 else f"{pct:+d}%"


def trend(now, before):
    if now == before:
        return f"the same as last week ({before})"
    if before == 0:
        return "none last week"
    word = "up" if now > before else "down"
    return (
        f"{word} {abs(round((now - before) * 100 / before))}% on last week ({before})"
    )


def intro(data):
    """What happened this week, in plain sentences built from the figures."""
    f = {row[0]: row[1:] for row in data["figures"]}
    cves, crit, kev = f["CVEs"], f["Critical CVEs"], f["KEV CVEs"]
    text = (
        f"From {data['period'].replace(' - ', ' to ')}, the monitored vendors published "
        f"{cves[0]} CVEs, {trend(cves[0], cves[1])}. {crit[0]} were critical, "
        f"{trend(crit[0], crit[1])}, and {kev[0]} were added to CISA's catalogue of "
        "actively exploited vulnerabilities (KEV)."
    )
    ranked = [s for s in data["summary"] if s[1]]
    if ranked:
        lead = ", ".join(f"{v} ({n})" for v, n, *_ in ranked[:3])
        text += f" Most critical alerts: {lead}."
    text += (
        f" Month to date: {cves[2]} CVEs, {crit[2]} critical and {kev[2]} KEV, against "
        f"{cves[3]}, {crit[3]} and {kev[3]} over the same days last month."
    )
    return text


class Report(FPDF):
    def __init__(self, data):
        super().__init__()
        self.data = data
        self.set_auto_page_break(True, margin=18)
        self.set_title(latin(data["title"]))

    def header(self):
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*GREY)
        self.cell(
            0, 5, latin(f"{self.data['title']}  |  {self.data['period']}"), **NEXT
        )
        self.set_draw_color(*LINE)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(4)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*GREY)
        self.cell(
            0, 5, latin(f"Generated {self.data['generated']} by Telco Vendor Watch")
        )
        self.set_x(self.l_margin)
        self.cell(0, 5, f"Page {self.page_no()}/{{nb}}", align="R")

    def heading(self, text):
        if self.get_y() > self.h - 60:  # a heading never ends a page
            self.add_page()
        self.ln(3)
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(*NAVY)
        self.cell(0, 8, latin(text), **NEXT)
        self.set_draw_color(*NAVY)
        self.set_line_width(0.6)
        self.line(self.l_margin, self.get_y(), self.l_margin + 25, self.get_y())
        self.set_line_width(0.2)
        self.ln(3)

    def cover(self):
        self.set_fill_color(*NAVY)
        self.rect(0, 0, self.w, 30, style="F")
        self.set_xy(self.l_margin, 6)
        self.set_text_color(*WHITE)
        self.set_font("Helvetica", "B", 20)
        self.cell(0, 10, "Telco Vendor Watch", **NEXT)
        self.set_font("Helvetica", "", 11.5)
        self.cell(
            0, 7, latin(f"Weekly security report  |  {self.data['period']}"), **NEXT
        )
        self.set_y(35)

    def paragraph(self, text):
        self.set_font("Helvetica", "", 10.5)
        self.set_text_color(*INK)
        self.multi_cell(0, 5.5, latin(text), **NEXT)

    def tiles(self):
        """The three key figures: this week vs last week, month to date vs last month."""
        gap, top, height = 5, self.get_y(), 34
        width = (self.w - self.l_margin - self.r_margin - 2 * gap) / 3
        for i, (name, week, prev, mtd, prev_mtd) in enumerate(self.data["figures"]):
            x = self.l_margin + i * (width + gap)
            self.set_fill_color(*PALE)
            self.rect(x, top, width, height, style="F")
            self.set_fill_color(*(NAVY, RED, DARK_RED)[i])
            self.rect(x, top, 1.6, height, style="F")
            self.set_xy(x + 5, top + 3)
            self.set_font("Helvetica", "B", 8)
            self.set_text_color(*GREY)
            self.cell(width - 8, 5, latin(f"{name.upper()} THIS WEEK"))
            self.set_xy(x + 5, top + 8.5)
            self.set_font("Helvetica", "B", 22)
            self.set_text_color(*INK)
            self.cell(width - 8, 10, str(week))
            lines = (
                (f"vs {prev} last week", week, prev),
                (f"month: {mtd} vs {prev_mtd}", mtd, prev_mtd),
            )
            for j, (text, now, before) in enumerate(lines):
                self.set_xy(x + 5, top + 21 + j * 5.5)
                self.set_font("Helvetica", "", 8.5)
                self.set_text_color(*GREY)
                self.cell(width - 24, 5, latin(text))
                delta = change(now, before)
                # More CVEs is bad news: up in red, down in green.
                up = delta.startswith("+") or delta == "new"
                self.set_text_color(*(RED if up else GREEN if delta != "=" else GREY))
                self.set_font("Helvetica", "B", 8.5)
                self.cell(16, 5, delta, align="R")
        self.set_y(top + height + 5)

    def figures_table(self):
        self.set_fill_color(*PALE)  # badges and tiles leave theirs behind
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*INK)
        with self.table(
            col_widths=(30, 21, 21, 17, 26, 36, 17),
            text_align=("LEFT", "RIGHT", "RIGHT", "RIGHT", "RIGHT", "RIGHT", "RIGHT"),
            **TABLE,
        ) as t:
            t.row(
                [
                    "",
                    "This week",
                    "Last week",
                    "Change",
                    "Month to date",
                    "Same days last month",
                    "Change",
                ]
            )
            for name, week, prev, mtd, prev_mtd in self.data["figures"]:
                t.row(
                    [
                        name,
                        str(week),
                        str(prev),
                        change(week, prev),
                        str(mtd),
                        str(prev_mtd),
                        change(mtd, prev_mtd),
                    ]
                )
        self.ln(1.5)
        self.set_font("Helvetica", "", 7.5)
        self.set_text_color(*GREY)
        self.multi_cell(
            0,
            3.8,
            "CVEs: distinct CVE ids in the advisories published in the period. Critical: "
            "CVSS 9 or more, a critical vendor rating, or KEV. KEV: added to CISA's Known "
            "Exploited Vulnerabilities catalogue in the period. Month to date is compared "
            "with the same number of days at the start of last month.",
            **NEXT,
        )

    def vendor_table(self):
        self.set_fill_color(*PALE)
        self.set_font("Helvetica", "", 9.5)
        self.set_text_color(*INK)
        with self.table(
            col_widths=(80, 30, 30, 30),
            text_align=("LEFT", "RIGHT", "RIGHT", "RIGHT"),
            **TABLE,
        ) as t:
            t.row(["Vendor", "Critical", "of which KEV", "High"])
            for vendor, crit, kev, high in self.data["summary"]:
                t.row([latin(vendor), str(crit), str(kev), str(high)])

    def badge(self, text):
        self.set_font("Helvetica", "B", 7.5)
        self.set_fill_color(*BADGES[text])
        self.set_text_color(*WHITE)
        self.cell(self.get_string_width(text) + 4, 4.6, text, fill=True)
        self.cell(1.5, 4.6, "")

    def alert(self, a, vendor=None):
        if self.get_y() > self.h - 40:
            self.add_page()
        self.badge("CRITICAL" if a["critical"] else "HIGH")
        if a["kev"]:
            self.badge("KEV")
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(*INK)
        meta = "   ".join(x for x in (vendor, a["score"], a["cves"]) if x)
        self.multi_cell(0, 4.6, latin(meta), **NEXT)
        self.ln(0.8)
        self.set_font("Helvetica", "", 9.5)
        self.multi_cell(0, 4.8, latin(a["title"]), **NEXT)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*GREY)
        published = latin(f"Published {a['published']}    ")
        self.cell(self.get_string_width(published), 4.5, published)
        if a["url"]:
            self.set_text_color(*BLUE)
            self.cell(0, 4.5, "Open the advisory", link=a["url"], **NEXT)
        else:
            self.ln(4.5)
        self.ln(1)
        self.set_draw_color(*LINE)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(2)


def pdf(data):
    """data: title, period, generated; figures (name, week, last week, month to date,
    same days last month); summary (vendor, critical, kev, high); top [(vendor, alert)];
    sections [(vendor, alerts)]. An alert has critical, kev, score, cves, title, published
    and url. Returns the PDF as bytes."""
    doc = Report(data)
    doc.add_page()
    doc.cover()
    doc.heading("This week")
    doc.paragraph(intro(data))
    doc.ln(4)
    doc.tiles()
    doc.figures_table()
    if data["top"]:
        doc.heading("Top alerts of the week")
        for vendor, a in data["top"]:
            doc.alert(a, vendor)
    doc.heading("Critical and high alerts by vendor")
    if not data["summary"]:
        doc.paragraph("No critical or high alert was published this week.")
    else:
        doc.vendor_table()
    for vendor, alerts in data["sections"]:
        doc.heading(vendor)
        for a in alerts:
            doc.alert(a)
    return bytes(doc.output())
