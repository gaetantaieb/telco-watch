"""The weekly PDF report (issue #31), built from plain data: no database, no LLM."""

from fpdf import FPDF
from fpdf.enums import XPos, YPos

# The built-in PDF fonts only cover Latin-1: common typographic signs are spelled out,
# anything else (e.g. a Chinese vendor title) becomes "?".
PLAIN = str.maketrans(
    {"…": "...", "—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"'}
)
NEXT = {"new_x": XPos.LMARGIN, "new_y": YPos.NEXT}
RED, ORANGE, BLUE, GREY = (200, 30, 30), (220, 120, 0), (20, 80, 180), (90, 90, 90)


def latin(text):
    return (
        str(text or "").translate(PLAIN).encode("latin-1", "replace").decode("latin-1")
    )


def pdf(title, period, summary, sections):
    """summary: (vendor, critical, kev, high) rows. sections: (vendor, alerts) with each
    alert a dict of label, critical (bool), cves, title, published and url. Returns bytes."""
    doc = FPDF()
    doc.set_title(latin(title))
    doc.set_auto_page_break(True, margin=15)
    doc.add_page()
    doc.set_font("Helvetica", "B", 18)
    doc.cell(0, 10, latin(title), **NEXT)
    doc.set_font("Helvetica", "", 11)
    doc.set_text_color(*GREY)
    doc.cell(0, 7, latin(period), **NEXT)
    doc.set_text_color(0, 0, 0)
    doc.ln(4)
    doc.set_font("Helvetica", "B", 13)
    doc.cell(0, 8, "Summary by vendor", **NEXT)
    doc.set_font("Helvetica", "", 10)
    with doc.table(
        col_widths=(70, 30, 30, 30), text_align=("LEFT", "RIGHT", "RIGHT", "RIGHT")
    ) as t:
        t.row(["Vendor", "Critical", "of which KEV", "High"])
        for vendor, critical, kev, high in summary:
            t.row([latin(vendor), str(critical), str(kev), str(high)])
    doc.add_page()  # the vendors follow one another from page 2
    for vendor, alerts in sections:
        if doc.get_y() > doc.h - 50:  # a vendor heading never ends a page
            doc.add_page()
        doc.set_font("Helvetica", "B", 14)
        doc.cell(0, 9, latin(vendor), **NEXT)
        for a in alerts:
            doc.set_font("Helvetica", "B", 10)
            doc.set_text_color(*(RED if a["critical"] else ORANGE))
            head = a["label"] + (f" · {a['cves']}" if a["cves"] else "")
            doc.multi_cell(0, 5, latin(head), **NEXT)
            doc.set_text_color(0, 0, 0)
            doc.set_font("Helvetica", "", 10)
            doc.multi_cell(0, 5, latin(a["title"]), **NEXT)
            doc.set_text_color(*GREY)
            doc.cell(0, 5, latin(f"Published {a['published']}"), **NEXT)
            if a["url"]:
                doc.set_text_color(*BLUE)
                doc.multi_cell(0, 5, latin(a["url"]), link=a["url"], **NEXT)
            doc.set_text_color(0, 0, 0)
            doc.ln(3)
        doc.ln(4)
    return bytes(doc.output())
