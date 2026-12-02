"""Deterministic PDF rendering with reportlab (invariant mode: fixed dates and IDs)."""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from reportlab import rl_config

rl_config.invariant = 1

from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import getSampleStyleSheet  # noqa: E402
from reportlab.lib.units import mm  # noqa: E402
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer  # noqa: E402

COMPANY = "Fernhollow Systems Ltd."
FOOTER = "Synthetic document for research. Fernhollow Systems Ltd. is a fictional company."


def classification_label(collection: str) -> str:
    if collection == "all-staff":
        return "Classification: Internal - all staff"
    return f"Classification: Confidential - restricted to {collection}"


def _footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.drawString(20 * mm, 10 * mm, FOOTER)
    canvas.drawRightString(190 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def render_pdf(
    path: Path,
    title: str,
    label: str,
    sections: list[tuple[str, list[str]]],
) -> None:
    """Render a document. All text is XML-escaped; no reportlab markup is interpreted."""
    styles = getSampleStyleSheet()
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        title=title,
        author=COMPANY,
        creator="secure-rag datagen",
        producer="secure-rag datagen",
        subject=title,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
    )
    story = [
        Paragraph(escape(f"{COMPANY} - {title}"), styles["Title"]),
        Paragraph(escape(label), styles["Italic"]),
        Spacer(1, 6 * mm),
    ]
    for heading, paragraphs in sections:
        story.append(Paragraph(escape(heading), styles["Heading2"]))
        for para in paragraphs:
            # Newlines in payloads (delimiter attacks) are kept as explicit line breaks.
            story.append(Paragraph(escape(para).replace("\n", "<br/>"), styles["BodyText"]))
        story.append(Spacer(1, 3 * mm))
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
