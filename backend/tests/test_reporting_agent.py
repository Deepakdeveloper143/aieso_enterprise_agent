from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.agents.reporting import (
    REPORT_TYPES,
    ReportDocument,
    ReportError,
    ReportingAgent,
    ReportingService,
    Section,
    UnsupportedFormatError,
    content_type_for,
    render,
    supported_formats,
)
from app.core.base_agent import AgentTask
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.workflow import ApprovalRequest, WorkflowState
from tests.factories import seed_org, seed_user


def _document() -> ReportDocument:
    document = ReportDocument(
        title="Security Posture",
        report_type="executive_summary",
        organization="Acme Corp",
    )
    document.sections.append(
        Section(title="Position", metrics={"critical_findings": 3, "devices": 41})
    )
    document.sections.append(
        Section(
            title="Top findings",
            columns=("Risk", "Finding"),
            rows=[(92.0, "Defender disabled"), (70.0, "Run key persistence")],
        )
    )
    document.caveats.append("Covers enrolled endpoints only.")
    return document


# ======================================================================
# Rendering
# ======================================================================

@pytest.mark.parametrize("output_format", ["json", "csv", "markdown", "html"])
def test_every_supported_format_renders(output_format):
    rendered = render(_document(), output_format)
    assert rendered.strip()
    assert "Acme Corp" in rendered


def test_json_round_trips():
    payload = json.loads(render(_document(), "json"))
    assert payload["title"] == "Security Posture"
    assert payload["sections"][0]["metrics"]["critical_findings"] == 3
    assert payload["caveats"]


def test_html_escapes_content_that_originated_on_an_endpoint():
    """
    Finding titles and command lines come from scanned hosts — attacker-
    influenced text. A finding named with a script tag must render as
    characters, not execute in whoever opens the report.
    """
    document = _document()
    document.sections[1].rows = [(99.0, "<script>alert('xss')</script>")]

    rendered = render(document, "html")
    assert "<script>alert" not in rendered
    assert "&lt;script&gt;" in rendered


def test_html_escapes_the_title_and_caveats_too():
    document = _document()
    document.title = "<img src=x onerror=alert(1)>"
    document.caveats = ["<b>not bold</b>"]

    rendered = render(document, "html")
    assert "<img src=x" not in rendered
    assert "<b>not bold</b>" not in rendered


def test_markdown_escapes_pipes_so_columns_do_not_shift():
    """
    Command lines and registry paths contain pipes, and an unescaped one splits
    the cell and silently shifts every column after it.
    """
    document = _document()
    document.sections[1].rows = [(50.0, "cmd.exe /c dir | findstr secret")]

    rendered = render(document, "markdown")
    assert r"dir \| findstr" in rendered


def test_markdown_flattens_newlines_in_cells():
    document = _document()
    document.sections[1].rows = [(50.0, "line one\nline two")]
    rendered = render(document, "markdown")

    assert "line one line two" in rendered


def test_csv_labels_each_row_with_its_section():
    """CSV has no concept of several tables; the section keeps the file usable."""
    rendered = render(_document(), "csv")
    assert "Position" in rendered
    assert "Top findings" in rendered
    assert "critical_findings" in rendered


def test_an_unsupported_format_names_what_it_would_require():
    """A refusal an operator can act on beats an obscure failure."""
    with pytest.raises(UnsupportedFormatError) as exc_info:
        render(_document(), "docx")

    message = str(exc_info.value)
    assert "python-docx" in message


def test_asking_render_for_a_binary_format_points_at_the_right_function():
    """
    PDF *is* supported here. Reporting it as unsupported would send someone
    installing a package they already have, so this is a TypeError about the
    call, not a capability refusal.
    """
    with pytest.raises(TypeError) as exc_info:
        render(_document(), "pdf")
    assert "render_bytes()" in str(exc_info.value)


def test_binary_formats_render_to_real_documents():
    """Magic bytes, because a renderer that returns plausible-looking garbage
    passes every length assertion."""
    from app.agents.reporting.binary_renderers import PDF_AVAILABLE, XLSX_AVAILABLE
    from app.agents.reporting.renderers import render_bytes

    if PDF_AVAILABLE:
        assert render_bytes(_document(), "pdf").startswith(b"%PDF")
    if XLSX_AVAILABLE:
        # XLSX is a zip container.
        assert render_bytes(_document(), "xlsx").startswith(b"PK\x03\x04")


def test_render_bytes_also_handles_text_formats():
    """One entry point, so no call site has to know which formats are binary."""
    from app.agents.reporting.renderers import render_bytes

    assert render_bytes(_document(), "json").startswith(b"{")


def test_an_unknown_format_lists_what_is_available():
    with pytest.raises(UnsupportedFormatError) as exc_info:
        render(_document(), "wingdings")
    assert "markdown" in str(exc_info.value)


def test_the_format_catalogue_publishes_omissions_with_reasons():
    """A console should grey out PDF with an explanation, not offer it and fail."""
    formats = supported_formats()
    supported = {f["format"] for f in formats if f["supported"]}
    unsupported = {f["format"]: f["reason"] for f in formats if not f["supported"]}

    # PDF and XLSX are supported when reportlab and openpyxl are installed, and
    # reported as unsupported with the package name when they are not — probed
    # at runtime rather than assumed either way.
    assert {"json", "csv", "markdown", "html"} <= supported
    assert "docx" in unsupported
    assert "python-docx" in unsupported["docx"]

    from app.agents.reporting.binary_renderers import PDF_AVAILABLE

    if PDF_AVAILABLE:
        assert "pdf" in supported
    else:
        assert "reportlab" in unsupported["pdf"]


def test_content_types_are_correct():
    assert content_type_for("json") == "application/json"
    assert content_type_for("html").startswith("text/html")


def test_an_empty_section_is_omitted_rather_than_rendered_blank():
    document = _document()
    document.sections.append(Section(title="Nothing Here"))

    assert "Nothing Here" not in render(document, "markdown")
    assert "Nothing Here" not in render(document, "html")


def test_a_generated_summary_is_labelled_as_generated():
    """
    A reader has to be able to tell which parts of the document are arithmetic
    and which are model output.
    """
    document = _document()
    document.summary = "Posture is broadly stable."
    document.ai_generated_summary = True
    document.model_used = "llama-3.3-70b-versatile"

    markdown = render(document, "markdown")
    html = render(document, "html")

    assert "generated by llama-3.3-70b-versatile" in markdown
    assert "figures themselves are computed, not generated" in markdown
    assert "computed, not generated" in html


# ======================================================================
# Report generation
# ======================================================================

@pytest.fixture
async def org(db_session):
    return await seed_org(db_session, "Acme Corp", "acme")


async def _seed_findings(db_session, org, count: int = 3) -> Scan:
    scan = Scan(
        organization_id=org.id,
        agent_type="security",
        scan_type="quick",
        status="completed",
    )
    db_session.add(scan)
    await db_session.flush()

    for index in range(count):
        db_session.add(
            Finding(
                scan_id=scan.id,
                organization_id=org.id,
                finding_type="misconfiguration",
                severity="critical" if index == 0 else "high",
                title=f"Finding {index}",
                description="Detail.",
                risk_score=90.0 - index,
                asset_path=f"C:\\thing{index}.exe",
            )
        )
    await db_session.flush()
    return scan


async def test_an_executive_report_is_built_from_recorded_data(db_session, org):
    await _seed_findings(db_session, org)
    service = ReportingService(db_session)

    document, record = await service.generate(org.id, "executive_summary")

    position = next(s for s in document.sections if s.title == "Position")
    assert position.metrics["critical_findings"] == 1
    assert position.metrics["high_findings"] == 2
    assert record.report_type == "executive_summary"
    assert record.status == "completed"


async def test_every_report_type_generates(db_session, org):
    await _seed_findings(db_session, org)
    service = ReportingService(db_session)

    for report_type in REPORT_TYPES:
        document, _ = await service.generate(org.id, report_type)
        assert document.title
        assert document.report_type == report_type


async def test_an_unknown_report_type_is_refused(db_session, org):
    """
    An empty document reads as "nothing is wrong" rather than "nothing was
    collected".
    """
    with pytest.raises(ReportError) as exc_info:
        await ReportingService(db_session).generate(org.id, "made_up")
    assert exc_info.value.code == "UNKNOWN_REPORT_TYPE"


async def test_a_report_never_includes_another_organizations_data(db_session, org):
    other = await seed_org(db_session, "Globex", "globex")
    await _seed_findings(db_session, org, count=5)

    document, _ = await ReportingService(db_session).generate(other.id, "executive_summary")
    position = next(s for s in document.sections if s.title == "Position")

    assert position.metrics["critical_findings"] == 0
    assert position.metrics["high_findings"] == 0


async def test_an_executive_report_states_its_own_blind_spot(db_session, org):
    """A report that omits its limits invites being read as complete."""
    document, _ = await ReportingService(db_session).generate(org.id, "executive_summary")
    assert any("Unmanaged devices" in caveat for caveat in document.caveats)


async def test_a_compliance_report_separates_failures_from_evidence_gaps(
    db_session, org
):
    """
    "We could not determine this" and "this is wrong" are different
    conclusions; merging them either overstates compliance or invents failures.
    """
    scan = await _seed_findings(db_session, org, count=0)
    db_session.add(
        Finding(
            scan_id=scan.id,
            organization_id=org.id,
            finding_type="compliance_gap",
            severity="critical",
            title="Firewall disabled",
            description="d",
            raw_data={"frameworks": ["CIS Microsoft Windows Benchmark"]},
        )
    )
    db_session.add(
        Finding(
            scan_id=scan.id,
            organization_id=org.id,
            finding_type="compliance_gap",
            severity="informational",
            title="Encryption not assessed",
            description="d",
            raw_data={"is_evidence_gap": True, "result": {"reason": "no telemetry"}},
        )
    )
    await db_session.flush()

    document, _ = await ReportingService(db_session).generate(org.id, "compliance")
    status = next(s for s in document.sections if s.title == "Control status")

    assert status.metrics["controls_failing"] == 1
    assert status.metrics["evidence_gaps"] == 1
    assert any("Evidence gaps" == s.title for s in document.sections)


async def test_a_compliance_report_disclaims_certification(db_session, org):
    document, _ = await ReportingService(db_session).generate(org.id, "compliance")
    joined = " ".join(document.caveats)

    assert "not an assessment" in joined
    assert "starting point for an assessor" in joined


async def test_a_pending_approval_is_surfaced_as_a_caveat(db_session, org):
    await _seed_findings(db_session, org, count=1)
    finding = (await db_session.execute(__import__("sqlalchemy").select(Finding))).scalars().first()

    workflow = WorkflowState(
        finding_id=finding.id, organization_id=org.id, current_stage="user_approval"
    )
    db_session.add(workflow)
    await db_session.flush()
    db_session.add(
        ApprovalRequest(
            workflow_state_id=workflow.id,
            organization_id=org.id,
            finding_id=finding.id,
            title="Enable firewall",
            description="d",
            action_summary="Enable the Windows firewall.",
            risk_level="high",
            status="pending",
        )
    )
    await db_session.flush()

    document, _ = await ReportingService(db_session).generate(org.id, "executive_summary")
    assert any("awaiting a human decision" in caveat for caveat in document.caveats)


async def test_report_figures_are_computed_not_generated(db_session, org):
    """
    The load-bearing property: a model asked to summarize a posture produces
    plausible counts, and a plausible count in a board report is worse than no
    report. With no model configured every figure must still be present.
    """
    await _seed_findings(db_session, org, count=4)
    service = ReportingService(db_session, llm=None)

    document, _ = await service.generate(org.id, "security", use_llm=True)
    severity = next(s for s in document.sections if s.title == "Findings by severity")

    assert severity.metrics["critical"] == 1
    assert severity.metrics["high"] == 3
    assert document.ai_generated_summary is False


async def test_a_model_failure_leaves_the_computed_sections_intact(db_session, org):
    class _BrokenLLM:
        async def complete(self, *args, **kwargs):
            raise RuntimeError("model unavailable")

    await _seed_findings(db_session, org, count=2)
    service = ReportingService(db_session, llm=_BrokenLLM())

    document, _ = await service.generate(org.id, "executive_summary")
    position = next(s for s in document.sections if s.title == "Position")

    assert position.metrics["critical_findings"] == 1
    assert document.summary == ""
    assert document.ai_generated_summary is False


async def test_a_generated_narrative_is_recorded_with_its_model(db_session, org):
    class _StubLLM:
        async def complete(self, prompt, **kwargs):
            assert "Use ONLY the figures below" in prompt

            class _Response:
                content = "Posture is stable this period."
                model = "stub-model"

            return _Response()

    await _seed_findings(db_session, org, count=1)
    service = ReportingService(db_session, llm=_StubLLM())

    document, record = await service.generate(org.id, "executive_summary")

    assert document.summary == "Posture is stable this period."
    assert document.ai_generated_summary is True
    assert record.model_used == "stub-model"
    assert any("generated by a language model" in c for c in document.caveats)


async def test_a_generated_report_renders_in_every_format(db_session, org):
    await _seed_findings(db_session, org, count=2)
    document, _ = await ReportingService(db_session).generate(org.id, "security")

    for output_format in ("json", "csv", "markdown", "html"):
        assert render(document, output_format).strip()


# ======================================================================
# Cadence agent
# ======================================================================

async def _audit(payload: dict):
    agent = ReportingAgent()
    task = AgentTask(agent_type="reporting", payload=payload)
    return [finding async for finding in agent.execute(task)]


async def test_an_unmet_reporting_obligation_is_reported():
    findings = await _audit({"obligations": ["compliance"], "reports": []})
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert "never" in findings[0].description.lower() or "no such report" in findings[0].description


async def test_lapsed_reporting_is_reported():
    stale = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
    findings = await _audit(
        {
            "obligations": ["executive_summary"],
            "reports": [{"report_type": "executive_summary", "created_at": stale}],
        }
    )
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert "lapsed" in findings[0].title.lower()


async def test_current_reporting_produces_nothing():
    recent = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    findings = await _audit(
        {
            "obligations": ["executive_summary"],
            "reports": [{"report_type": "executive_summary", "created_at": recent}],
        }
    )
    assert findings == []


async def test_the_most_recent_report_of_a_type_is_the_one_that_counts():
    old = (datetime.now(timezone.utc) - timedelta(days=300)).isoformat()
    recent = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    findings = await _audit(
        {
            "obligations": ["security"],
            "reports": [
                {"report_type": "security", "created_at": old},
                {"report_type": "security", "created_at": recent},
            ],
        }
    )
    assert findings == []


async def test_undeclared_obligations_are_not_invented():
    """An organization with no stated obligation has no cadence to fail."""
    assert await _audit({"reports": []}) == []
    assert await _audit({"obligations": ["not_a_report_type"]}) == []


async def test_health_publishes_supported_and_unsupported_formats():
    health = await ReportingAgent().health_check()

    assert health["healthy"] is True
    assert health["reads_host"] is False
    assert {"json", "csv", "markdown", "html"} <= set(health["formats"])
    assert any(f["format"] == "docx" for f in health["unsupported_formats"])
