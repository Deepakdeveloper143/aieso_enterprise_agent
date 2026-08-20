from __future__ import annotations

import csv
import html
import io
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional, Sequence

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Report rendering.
#
# Four text formats produced with the standard library — JSON, CSV, Markdown,
# HTML — plus PDF and XLSX when their libraries are present.
#
# reportlab and openpyxl are declared in requirements.txt but treated as
# **optional at runtime**. A hardened or air-gapped install may not have them,
# and a reporting module that failed to import without them would take the four
# working text formats down with it. Availability is probed once and reported
# honestly: a deployment that has them renders native documents, one that does
# not gets a refusal naming the package rather than a traceback.
#
# The text renderers stay the source of truth for content. The binary ones lay
# out the same `ReportDocument`, so a figure in the PDF cannot disagree with the
# same figure in the CSV.
# ----------------------------------------------------------------------


class ReportFormat(str, Enum):
    JSON = "json"
    CSV = "csv"
    MARKDOWN = "markdown"
    HTML = "html"
    PDF = "pdf"
    XLSX = "xlsx"


# The two that produce bytes rather than text. Kept as a set so callers can ask
# without matching on names.
BINARY_FORMATS: frozenset[str] = frozenset({"pdf", "xlsx"})


# Formats that would require a dependency AI-ESO does not ship, mapped to what
# each would need. Named so the refusal is actionable.
_UNSUPPORTED: dict[str, str] = {
    "docx": "python-docx",
}


class UnsupportedFormatError(ValueError):
    def __init__(self, requested: str) -> None:
        needed = _UNSUPPORTED.get(requested.lower())
        if needed:
            super().__init__(
                f"AI-ESO does not render {requested.upper()} natively — it would "
                f"require {needed}. Supported formats: "
                f"{', '.join(f.value for f in ReportFormat)}."
            )
        else:
            super().__init__(
                f"Unknown report format {requested!r}. Supported formats: "
                f"{', '.join(f.value for f in ReportFormat)}."
            )


@dataclass
class Section:
    """One titled part of a report."""

    title: str
    # Prose shown before the table. Carries the interpretation — a table of
    # numbers with no statement of what they mean is a data dump, and an
    # executive summary made of data dumps is not read.
    narrative: str = ""
    # Column headers, when this section has tabular content.
    columns: tuple[str, ...] = ()
    rows: list[tuple[Any, ...]] = field(default_factory=list)
    # Headline figures rendered as a row of tiles above the table.
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def is_empty(self) -> bool:
        return not (self.rows or self.metrics or self.narrative)


@dataclass
class ReportDocument:
    """A rendered-format-independent report."""

    title: str
    report_type: str
    organization: str
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    period_start: Optional[datetime] = None
    period_end: Optional[datetime] = None
    summary: str = ""
    sections: list[Section] = field(default_factory=list)
    # Set when the narrative came from a model rather than being computed.
    # Recorded so a reader can tell which parts of the document are arithmetic
    # and which are generated prose.
    ai_generated_summary: bool = False
    model_used: Optional[str] = None
    # Stated limitations. A report that quietly omits its own gaps invites
    # being read as complete.
    caveats: list[str] = field(default_factory=list)

    @property
    def period_label(self) -> str:
        if self.period_start and self.period_end:
            return (
                f"{self.period_start.date().isoformat()} to "
                f"{self.period_end.date().isoformat()}"
            )
        return "all time"

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "report_type": self.report_type,
            "organization": self.organization,
            "generated_at": self.generated_at.isoformat(),
            "period": {
                "start": self.period_start.isoformat() if self.period_start else None,
                "end": self.period_end.isoformat() if self.period_end else None,
                "label": self.period_label,
            },
            "summary": self.summary,
            "ai_generated_summary": self.ai_generated_summary,
            "model_used": self.model_used,
            "caveats": list(self.caveats),
            "sections": [
                {
                    "title": section.title,
                    "narrative": section.narrative,
                    "metrics": section.metrics,
                    "columns": list(section.columns),
                    "rows": [list(row) for row in section.rows],
                }
                for section in self.sections
            ],
        }


def render(document: ReportDocument, output_format: str | ReportFormat) -> str:
    """Render a report, raising a nameable error for formats needing a dependency."""
    if isinstance(output_format, str):
        try:
            resolved = ReportFormat(output_format.lower())
        except ValueError:
            raise UnsupportedFormatError(output_format)
    else:
        resolved = output_format

    if resolved.value in BINARY_FORMATS:
        # Returning decoded bytes as a str would corrupt the document, and
        # returning bytes from a function annotated `-> str` would break every
        # existing caller. Binary formats have their own entry point.
        #
        # A plain TypeError rather than UnsupportedFormatError: the format *is*
        # supported, the caller simply reached for the wrong function, and
        # reporting it as unsupported would send someone installing a package
        # they already have.
        raise TypeError(
            f"{resolved.value.upper()} is a binary format — call render_bytes() "
            f"instead of render()."
        )

    return {
        ReportFormat.JSON: render_json,
        ReportFormat.CSV: render_csv,
        ReportFormat.MARKDOWN: render_markdown,
        ReportFormat.HTML: render_html,
    }[resolved](document)


def render_bytes(
    document: "ReportDocument", output_format: str | ReportFormat
) -> bytes:
    """
    Render any format as bytes, text formats included.

    One entry point for anything that writes a file or an HTTP body, so a
    caller does not have to know which formats happen to be binary.
    """
    from app.agents.reporting import binary_renderers

    resolved_name = (
        output_format.value if isinstance(output_format, ReportFormat) else str(output_format).lower()
    )

    if resolved_name == "pdf":
        if not binary_renderers.PDF_AVAILABLE:
            raise UnsupportedFormatError("pdf")
        return binary_renderers.render_pdf(document)
    if resolved_name == "xlsx":
        if not binary_renderers.XLSX_AVAILABLE:
            raise UnsupportedFormatError("xlsx")
        return binary_renderers.render_xlsx(document)

    return render(document, resolved_name).encode("utf-8")


def render_json(document: ReportDocument) -> str:
    return json.dumps(document.to_dict(), indent=2, default=str)


def render_csv(document: ReportDocument) -> str:
    """
    Flatten every tabular section into one CSV.

    A report has several tables and CSV has no concept of one, so each row
    carries its section name in the first column. That keeps the file usable in
    a spreadsheet — filter by section — rather than producing several files a
    caller then has to keep together.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")

    writer.writerow(["section", "field", "value"])
    writer.writerow(["_meta", "title", document.title])
    writer.writerow(["_meta", "organization", document.organization])
    writer.writerow(["_meta", "period", document.period_label])
    writer.writerow(["_meta", "generated_at", document.generated_at.isoformat()])
    if document.ai_generated_summary:
        writer.writerow(["_meta", "summary_source", f"generated by {document.model_used}"])
    for caveat in document.caveats:
        writer.writerow(["_meta", "caveat", caveat])

    for section in document.sections:
        for key, value in section.metrics.items():
            writer.writerow([section.title, key, value])

    for section in document.sections:
        if not section.rows:
            continue
        writer.writerow([])
        writer.writerow([section.title])
        if section.columns:
            writer.writerow(list(section.columns))
        for row in section.rows:
            writer.writerow(["" if value is None else value for value in row])

    return buffer.getvalue()


def render_markdown(document: ReportDocument) -> str:
    lines: list[str] = [
        f"# {document.title}",
        "",
        f"**Organization:** {document.organization}  ",
        f"**Period:** {document.period_label}  ",
        f"**Generated:** {document.generated_at.isoformat()}",
        "",
    ]

    if document.summary:
        lines += ["## Summary", "", document.summary, ""]
        if document.ai_generated_summary:
            lines += [
                f"> This summary was generated by {document.model_used or 'a language model'} "
                f"from the figures below. The figures themselves are computed, not generated.",
                "",
            ]

    for section in document.sections:
        if section.is_empty:
            continue
        lines += [f"## {section.title}", ""]
        if section.narrative:
            lines += [section.narrative, ""]
        if section.metrics:
            for key, value in section.metrics.items():
                lines.append(f"- **{_humanize(key)}:** {value}")
            lines.append("")
        if section.rows and section.columns:
            lines.append("| " + " | ".join(section.columns) + " |")
            lines.append("| " + " | ".join("---" for _ in section.columns) + " |")
            for row in section.rows:
                cells = [_escape_markdown(value) for value in row]
                lines.append("| " + " | ".join(cells) + " |")
            lines.append("")

    if document.caveats:
        lines += ["## Scope and limitations", ""]
        lines += [f"- {caveat}" for caveat in document.caveats]
        lines.append("")

    return "\n".join(lines)


def render_html(document: ReportDocument) -> str:
    """
    A self-contained HTML report.

    Every value is HTML-escaped. Report content includes file paths, process
    command lines, and finding titles that originate on a scanned endpoint —
    which is attacker-influenced text. A finding titled with a `<script>` tag
    must render as characters, not execute in whoever opens the report.

    Styles are inline rather than linked so the file works when emailed or
    opened from disk, and prints to PDF from any browser — which is why native
    PDF rendering is not worth a dependency here.
    """
    parts: list[str] = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f"<title>{html.escape(document.title)}</title>",
        "<style>",
        "body{font:14px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;color:#1a1d21;"
        "max-width:60rem;margin:2rem auto;padding:0 1.5rem}",
        "h1{font-size:1.7rem;margin-bottom:.25rem}h2{font-size:1.2rem;margin-top:2rem;"
        "border-bottom:1px solid #e3e6ea;padding-bottom:.3rem}",
        ".meta{color:#5c6470;font-size:.9rem;margin-bottom:1.5rem}",
        ".tiles{display:flex;flex-wrap:wrap;gap:.75rem;margin:1rem 0}",
        ".tile{border:1px solid #e3e6ea;border-radius:6px;padding:.6rem .9rem;min-width:8rem}",
        ".tile .k{font-size:.75rem;color:#5c6470;text-transform:uppercase;"
        "letter-spacing:.04em}.tile .v{font-size:1.35rem;font-weight:600}",
        "table{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.9rem}",
        "th,td{border:1px solid #e3e6ea;padding:.45rem .6rem;text-align:left;"
        "vertical-align:top}th{background:#f6f7f9;font-weight:600}",
        ".note{background:#f6f7f9;border-left:3px solid #9aa4b2;padding:.6rem .9rem;"
        "margin:1rem 0;font-size:.9rem;color:#3d4550}",
        ".caveats{font-size:.88rem;color:#3d4550}",
        "@media print{body{max-width:none;margin:0}}",
        "</style></head><body>",
        f"<h1>{html.escape(document.title)}</h1>",
        '<div class="meta">',
        f"{html.escape(document.organization)} &middot; "
        f"{html.escape(document.period_label)} &middot; generated "
        f"{html.escape(document.generated_at.isoformat())}",
        "</div>",
    ]

    if document.summary:
        parts.append("<h2>Summary</h2>")
        for paragraph in document.summary.split("\n\n"):
            if paragraph.strip():
                parts.append(f"<p>{html.escape(paragraph.strip())}</p>")
        if document.ai_generated_summary:
            parts.append(
                '<div class="note">This summary was generated by '
                f"{html.escape(document.model_used or 'a language model')} from the "
                "figures below. The figures themselves are computed, not generated.</div>"
            )

    for section in document.sections:
        if section.is_empty:
            continue
        parts.append(f"<h2>{html.escape(section.title)}</h2>")
        if section.narrative:
            parts.append(f"<p>{html.escape(section.narrative)}</p>")

        if section.metrics:
            parts.append('<div class="tiles">')
            for key, value in section.metrics.items():
                parts.append(
                    '<div class="tile">'
                    f'<div class="k">{html.escape(_humanize(key))}</div>'
                    f'<div class="v">{html.escape(str(value))}</div></div>'
                )
            parts.append("</div>")

        if section.rows and section.columns:
            parts.append("<table><thead><tr>")
            parts += [f"<th>{html.escape(str(c))}</th>" for c in section.columns]
            parts.append("</tr></thead><tbody>")
            for row in section.rows:
                parts.append("<tr>")
                parts += [
                    f"<td>{html.escape('' if v is None else str(v))}</td>" for v in row
                ]
                parts.append("</tr>")
            parts.append("</tbody></table>")

    if document.caveats:
        parts.append('<h2>Scope and limitations</h2><ul class="caveats">')
        parts += [f"<li>{html.escape(caveat)}</li>" for caveat in document.caveats]
        parts.append("</ul>")

    parts.append("</body></html>")
    return "\n".join(parts)


def _humanize(key: str) -> str:
    return key.replace("_", " ").strip().capitalize()


def _escape_markdown(value: Any) -> str:
    """
    Escape a cell for a Markdown table.

    A pipe in a value — common in command lines and registry paths, which is
    exactly what these tables contain — would otherwise split the cell and
    silently shift every column after it.
    """
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def content_type_for(output_format: str | ReportFormat) -> str:
    resolved = (
        output_format.value if isinstance(output_format, ReportFormat) else output_format
    )
    return {
        "json": "application/json",
        "csv": "text/csv; charset=utf-8",
        "markdown": "text/markdown; charset=utf-8",
        "html": "text/html; charset=utf-8",
        "pdf": "application/pdf",
        "xlsx": (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        ),
    }.get(resolved, "text/plain; charset=utf-8")


def supported_formats() -> list[dict[str, Any]]:
    """
    What can be produced, and what cannot — with the reason.

    The unsupported list is published rather than hidden so a console can grey
    out PDF with an explanation instead of offering it and failing.
    """
    from app.agents.reporting import binary_renderers

    missing = binary_renderers.availability()

    entries: list[dict[str, Any]] = []
    for f in ReportFormat:
        # Probed rather than assumed. reportlab and openpyxl are optional at
        # runtime, so this answers what this deployment can actually produce —
        # offering PDF and failing is worse than greying it out.
        requirement = missing.get(f.value)
        entries.append(
            {
                "format": f.value,
                "content_type": content_type_for(f),
                "binary": f.value in BINARY_FORMATS,
                "supported": requirement is None,
                **({"reason": f"Requires {requirement}."} if requirement else {}),
            }
        )

    return entries + [
        {
            "format": name,
            "supported": False,
            "reason": f"Requires {requirement}.",
        }
        for name, requirement in sorted(_UNSUPPORTED.items())
    ]
