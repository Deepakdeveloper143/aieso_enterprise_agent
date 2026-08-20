"""
AI-ESO Reporting Agent.

Turns what the platform recorded into documents people outside the SOC read.

The load-bearing decision: **every figure is computed with a query; the model
only writes the prose around them.** A model asked to summarize a security
posture will produce plausible counts, and a plausible count in a report headed
for a board is worse than no report — it is wrong in a format that invites
being forwarded. So arithmetic is deterministic and auditable, narrative is
generated, and the document states which is which. A model failure degrades to
the computed sections rather than failing the report.

Four output formats, all standard-library: JSON, CSV, Markdown, HTML. PDF and
XLSX are deliberately absent — both need a substantial dependency on what is a
Windows endpoint agent, and neither adds information, since the HTML report
prints to PDF from any browser and CSV opens in Excel. `supported_formats()`
publishes the omission with its reason, so a console can explain rather than
offer a button that fails.

Every value is HTML-escaped on render. Report content includes file paths and
process command lines that originate on scanned endpoints — attacker-influenced
text — so a finding titled with a script tag must render as characters.
"""

from app.agents.reporting.agent import ReportingAgent
from app.agents.reporting.renderers import (
    ReportDocument,
    ReportFormat,
    Section,
    UnsupportedFormatError,
    content_type_for,
    render,
    render_csv,
    render_html,
    render_json,
    render_markdown,
    supported_formats,
)
from app.agents.reporting.service import REPORT_TYPES, ReportError, ReportingService

__all__ = [
    "ReportingAgent",
    "ReportDocument",
    "ReportFormat",
    "Section",
    "UnsupportedFormatError",
    "content_type_for",
    "render",
    "render_csv",
    "render_html",
    "render_json",
    "render_markdown",
    "supported_formats",
    "REPORT_TYPES",
    "ReportError",
    "ReportingService",
]
