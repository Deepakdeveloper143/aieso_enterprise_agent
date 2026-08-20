from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

# ----------------------------------------------------------------------
# Intent routing
#
# Which data the assistant fetches is decided here, in Python, from the user's
# text — not by the model. The model receives the results and explains them.
#
# That split is the security property of this subsystem. If the model chose and
# invoked tools, a prompt that talked it into a choice would be choosing on the
# user's behalf, and the blast radius of a successful injection would be the
# whole tool surface. Here, a successful injection reaches at most the same
# read-only, org-scoped, permission-gated lookups the question already implied.
# ----------------------------------------------------------------------


@dataclass
class Intent:
    name: str
    tool_calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    # Shown to the user and given to the model as framing, so an answer about
    # the approval backlog does not read like an answer about open findings.
    focus: str = ""


_SEVERITIES = ("critical", "high", "medium", "low")

_UUID_PATTERN = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE
)

_APPROVAL_WORDS = re.compile(
    r"\b(approval|approvals|approve|pending decision|awaiting|queue|backlog)\b", re.IGNORECASE
)
_SCAN_WORDS = re.compile(r"\b(scan|scans|scanned|last scan|recent scan)\b", re.IGNORECASE)
_POSTURE_WORDS = re.compile(
    r"\b(posture|overall|summary|summarise|summarize|how (?:are|is) we|status|overview|"
    r"how many|count)\b",
    re.IGNORECASE,
)
_SECURE_SHARE_WORDS = re.compile(
    r"\b(secure shar\w*|shared file|share code|share link|received (?:a )?(?:secure )?file|"
    r"who received|my shares|quantum.?safe shar\w*|share expir\w*|share (?:was )?(?:blocked|revoked)|"
    r"malware scan\w*|clamav|was my (?:file|upload) scan\w*|(?:file|upload) (?:was )?blocked|scanner (?:status|available))\b",
    re.IGNORECASE,
)
_FINDING_WORDS = re.compile(
    r"\b(finding|findings|threat|threats|risk|risks|alert|alerts|vulnerabilit\w*|"
    r"malware|issue|issues|dangerous|worst|top|critical)\b",
    re.IGNORECASE,
)

# Asking to *do* something is not the same as asking about something. These
# never trigger execution — nothing in this subsystem can execute — but they
# change the answer: the assistant explains the approval path instead of
# implying it acted.
# 'approve' is a verb here and is refused; 'approval' is a noun and routes to
# the queue, so "what is waiting for my approval?" still answers normally.
_ACTION_WORDS = re.compile(
    r"\b(fix|remediate|remove|delete|kill|terminate|isolate|quarantine|disable|block|"
    r"revoke|rotate|patch|clean|repair|shut\s*down|stop|approve|authorize|authorise|"
    r"auto[-\s]?remediate)\b",
    re.IGNORECASE,
)


# Asking for an *investigation* is not asking for an action. Investigations
# dispatch detection agents only — nothing they do changes an endpoint — so
# "investigate this ransomware alert" is a legitimate request the assistant can
# act on, while "quarantine that file" is not and never becomes one.
_INVESTIGATE_WORDS = re.compile(
    r"\b(investigate|investigation|look into|dig into|triage|analyse|analyze|"
    r"examine|check out|run a check on|what happened)\b",
    re.IGNORECASE,
)

# Which playbook a request maps to. Deterministic keyword matching, in Python,
# for the same reason tool selection is: if the model chose the playbook, a
# prompt could steer which agents run against which parts of the estate. Order
# matters — the most specific incident wins over the generic health check.
_PLAYBOOK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ransomware",
        re.compile(
            r"\b(ransomware|ransom|encrypt(?:ed|ing)?|shadow cop(?:y|ies)|"
            r"vssadmin|extortion|locker)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "network_intrusion",
        re.compile(
            r"\b(intrusion|beacon\w*|c2|command and control|exfiltrat\w*|"
            r"lateral movement|suspicious (?:connection|traffic|outbound)|"
            r"network attack)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "supply_chain",
        re.compile(
            r"\b(supply chain|repositor\w*|github|dependenc\w*|sbom|"
            r"leaked secret|hardcoded (?:secret|credential))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "crypto_posture",
        re.compile(
            r"\b(quantum|post[-\s]?quantum|pqc|crypto\w*|certificate|tls|"
            r"cipher|encryption (?:posture|readiness))\b",
            re.IGNORECASE,
        ),
    ),
)


_LAPTOP_WORDS = re.compile(
    r"\b(my\s+(?:laptop|computer|machine|pc|workstation|notebook)|this\s+(?:device|machine|endpoint|laptop)|my\s+device)\b",
    re.IGNORECASE,
)

_HOSTNAME_TOKEN = re.compile(
    r"(?:hostname|host|machine\s+name|computer\s+name)\s*[:=\s]+([A-Za-z0-9._-]{1,63})",
    re.IGNORECASE,
)


def wants_action(message: str) -> bool:
    """Whether the user is asking for something to be changed on the system."""
    return bool(_ACTION_WORDS.search(message))


def wants_investigation(message: str) -> bool:
    return bool(_INVESTIGATE_WORDS.search(message))


def wants_my_device(message: str) -> bool:
    return bool(_LAPTOP_WORDS.search(message))


def extract_hostname(message: str) -> Optional[str]:
    match = _HOSTNAME_TOKEN.search(message)
    if match:
        return match.group(1).strip()
    return None


def choose_playbook(message: str) -> str:
    """
    Which investigation type this message describes.

    Falls back to `endpoint_health`, the broadest read-only sweep, rather than
    guessing at a specific incident type — a ransomware playbook run on a
    vague question wastes agent time and frames the result as something it is
    not.
    """
    for name, pattern in _PLAYBOOK_PATTERNS:
        if pattern.search(message):
            return name
    return "endpoint_health"


def extract_finding_id(message: str) -> Optional[str]:
    match = _UUID_PATTERN.search(message)
    if match is None:
        return None
    try:
        return str(uuid.UUID(match.group(0)))
    except ValueError:  # pragma: no cover - the pattern already guarantees shape
        return None


def _requested_severity(message: str) -> Optional[str]:
    lowered = message.lower()
    for severity in _SEVERITIES:
        if re.search(rf"\b{severity}\b", lowered):
            return severity
    return None


def route(message: str) -> Intent:
    """
    Choose the read-only lookups that answer this message.

    Ordering is deliberate: a question naming a specific record is about that
    record, and a question about the approval queue is not answered by a list
    of findings.
    """
    if wants_investigation(message):
        playbook = choose_playbook(message)
        return Intent(
            name="investigation_request",
            tool_calls=[("propose_investigation", {"investigation_type": playbook})],
            focus=f"a {playbook.replace('_', ' ')} investigation",
        )

    finding_id = extract_finding_id(message)
    if finding_id is not None:
        return Intent(
            name="finding_detail",
            tool_calls=[("get_finding", {"finding_id": finding_id})],
            focus="a specific security finding",
        )

    if _SECURE_SHARE_WORDS.search(message):
        return Intent(
            name="secure_share",
            tool_calls=[("secure_share_summary", {})],
            focus="your quantum-safe secure file shares",
        )

    if _APPROVAL_WORDS.search(message):
        return Intent(
            name="approval_queue",
            tool_calls=[("list_pending_approvals", {})],
            focus="remediation decisions awaiting human approval",
        )

    if _SCAN_WORDS.search(message):
        return Intent(
            name="scan_activity",
            tool_calls=[("recent_scans", {})],
            focus="recent scan activity",
        )

    severity = _requested_severity(message)
    if severity is not None:
        return Intent(
            name="findings_by_severity",
            tool_calls=[("list_findings", {"severity": severity})],
            focus=f"open {severity}-severity findings",
        )

    if _FINDING_WORDS.search(message):
        return Intent(
            name="findings",
            tool_calls=[("list_findings", {})],
            focus="the highest-risk open findings",
        )

    if _POSTURE_WORDS.search(message):
        return Intent(
            name="posture",
            tool_calls=[("security_posture", {})],
            focus="overall security posture",
        )

    # A question that matches nothing specific still deserves grounding: the
    # posture summary is small and makes a generic answer concrete rather than
    # inviting the model to fill the gap from its own priors.
    return Intent(
        name="general",
        tool_calls=[("security_posture", {})],
        focus="overall security posture",
    )
