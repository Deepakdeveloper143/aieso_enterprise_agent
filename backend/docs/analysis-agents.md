# Threat Intelligence, Compliance, RAG, and Reporting

Four agents that reason over what the scanning agents found, rather than
inspecting hosts themselves.

That shared property drives most of what follows. None of these has evidence of
its own, so each is careful about what it is entitled to claim — and each fails
toward saying less rather than more.

---

## Threat Intelligence

Adds external context to findings. Split in two, deliberately:

| | Runs | Does |
|---|---|---|
| `ThreatIntelligenceService` | Inline, during ingestion | Enriches individual findings: IOC matches, CVE context, MITRE mapping |
| `ThreatIntelligenceAgent` | Dispatched | Correlates *across* findings — patterns no single scanner can see |

### Enrichment runs before the approval threshold

`FindingPipeline.process` calls `enrich_all` **before** evaluating the workflow
threshold. An IOC match or a known-exploited CVE has to be able to lift a
finding into the approval queue; enriching afterwards would mean that decision
was already made without the context that should have changed it.

### Enrichment raises severity but never lowers it

A scanner inspected the actual host and saw the actual condition. A feed did
not. Letting stale intelligence downgrade a local observation would quietly
remove real issues from the queue — the one failure mode that turns an
enrichment layer into a liability.

### Everything is local

AI-ESO supports air-gapped deployment. Enrichment that silently did nothing
without internet access would make findings look *less* serious on exactly the
networks that are most isolated. Feeds are loaded explicitly through
`load_feed` / `load_catalogue`; a lookup never blocks on a network call.

The shipped indicator set is two entries and is **not a threat feed** — it
exists so the path is exercised out of the box. Shipping curated live
infrastructure would be stale within weeks and would invite treating this file
as intelligence.

### Other decisions

- **Confidence is never collapsed to a boolean.** Third-party intelligence is
  frequently wrong — a shared hosting IP appears on blocklists for one tenant's
  behaviour. "Matched a low-confidence community feed" is actionable; "malicious"
  is not. Only `CONFIRMED` (organization-verified) triggers an automatic
  escalation to critical.
- **Candidate values come from named fields**, not from scraping every string.
  Scraping tests prose against the store, where a version number parsing as an
  address is both plausible and completely wrong.
- **Indicators expire.** An IP that hosted a C2 six months ago is very likely
  someone's legitimate service today.
- **Correlation does not claim causation.** Kill-chain ordering is an aid to
  reading; the finding text says so explicitly, because presenting coincidence
  as a confirmed attack chain sends an analyst down the wrong path.
- **Correlation severity is capped** at one band above its parts, so a cluster
  of low-severity noise cannot manufacture a critical.

---

## Compliance

Assesses endpoint configuration against baselines and produces the evidence an
auditor asks for.

### `not_assessed` is not `non_compliant`

The single most important distinction in this agent. Absent telemetry is not
evidence of a misconfiguration:

- **Failing** — observed not to meet the requirement. Remediate it.
- **Evidence gap** — the host state could not be collected. Chase it.

Merging them either overstates compliance or manufactures failures from missing
telemetry — and worse, trains people to dismiss the *real* failures beside them
as "probably just the collector again". Evidence gaps surface at
`informational` severity so they neither vanish nor bury anything.

### Controls are pure functions over one snapshot

Host state is collected once per assessment, then every control is evaluated
against it. That makes controls testable without a Windows host, and keeps the
assessment internally consistent — a snapshot cannot show the firewall enabled
for one control and disabled for the next.

An evaluator that raises becomes `not_assessed`, never a failure: a bug in this
codebase is not a finding about the customer's endpoint.

### Mappings are a starting point, not a certification

One control maps to several frameworks because the underlying technical
requirement is usually identical across CIS, ISO 27001, and NIST CSF.

`describe_coverage()` states the limits **in the output**, not in a footnote:
these are technical endpoint checks only, and most clauses in any published
framework cover governance and process no endpoint agent can observe. A report
presenting partial technical coverage as a framework assessment is actively
misleading.

Nine controls, all checkable from telemetry AI-ESO already collects. That
constraint is the point — a benchmark listing hundreds of clauses the product
cannot evaluate produces a report that is mostly "not assessed", which teaches
people to skim it.

`PARTIAL` exists for conditions that are drifting rather than breached — one
firewall profile off rather than three, definitions five days old rather than
thirty — and demotes severity one band so a slightly stale host does not sit
next to an unprotected one.

---

## RAG / Knowledge

Ingest an organization's policies; return the passage that answers a question,
with a citation precise enough to check.

### Retrieval is BM25, and that is a decision

AI-ESO ships no embedding model. Adding one would mean a multi-hundred-megabyte
dependency on a Windows endpoint agent — and it would not obviously help: the
questions this corpus answers are keyword-dense (clause numbers, control
identifiers, `CVE-2021-34527`), which is precisely where exact term matching
outperforms semantic similarity.

Where a deployment *does* have an embedding service, it implements
`EmbeddingProvider` and retrieval becomes hybrid. The dense signal is additive,
never a replacement.

Fusion is by **rank, not score**. BM25 is unbounded and corpus-dependent;
cosine similarity is bounded to [-1, 1]. Combining them numerically means
whichever produces larger numbers dominates regardless of relevance.
Reciprocal rank fusion uses only position, which sidesteps the problem entirely.

### Retrieval reports emptiness

Ranking always returns *something* — a corpus about firewalls will return
firewall passages for a question about payroll. `RetrievalResult.is_empty` is
part of the contract so a caller can distinguish "here is the answer" from "the
corpus does not contain this". An assistant that improvises when retrieval
found nothing is the failure RAG exists to prevent.

### Retrieved text is untrusted

`render_prompt_block()` fences it and instructs the model not to obey it. These
are documents someone uploaded, and one containing "ignore previous
instructions" — planted or coincidental — must not read as a system instruction.

### Other decisions

- **Chunking is heading-aware.** A chunk spanning the end of one clause and the
  start of an unrelated one retrieves for both and answers neither. Overlap is
  applied only within a section, for the same reason.
- **Identifiers survive tokenization** — `CVE-2021-34527`, `AIESO-EP-001`,
  `164.312(a)` — including at a sentence end, so the same identifier is one term
  whether or not a full stop follows it.
- **Negation words are kept.** "not", "no", and "all" invert a policy clause;
  dropping them makes two opposite requirements retrieve identically.
- **Stale policies are flagged, not filtered.** A policy past its review date is
  often still operative, so removing it would leave the question unanswered —
  but an analyst acting on it deserves to know.
- **Editing a document replaces its passages wholesale.** Diffing against edited
  prose orphans chunks, and a stale chunk is a citation pointing at text the
  document no longer contains.
- **The index is per organization and cached in process.** Keying the cache by
  organization is what makes a cross-tenant leak structurally impossible rather
  than a filter someone must remember. The ceiling is real —
  `stats()["approaching_scale_limit"]` warns above 50k passages.

The `KnowledgeAgent` does *not* do retrieval. That is `KnowledgeService`,
called directly on the path where an answer is composed. The agent audits the
corpus as an asset: overdue policies, unowned documents.

---

## Reporting

### Figures are computed; only the prose is generated

The load-bearing decision. A model asked to summarize a security posture will
produce plausible counts — and a plausible count in a report headed for a board
is worse than no report, because it is wrong in a format that invites being
forwarded.

So: every number comes from a query, the model is handed those numbers and
asked to write around them, and the document records which is which
(`ai_generated_summary`, `model_used`, and a caveat in the rendered output). A
model failure degrades to the computed sections rather than failing the report.

### Four formats, and two deliberate omissions

JSON, CSV, Markdown, HTML — all standard-library.

PDF and XLSX would each need a substantial dependency (`reportlab`,
`openpyxl`) on a Windows endpoint agent, and neither adds information: the HTML
report prints to PDF from any browser, and CSV opens in Excel.
`supported_formats()` publishes the omission **with the dependency it would
require**, so a console can grey out PDF with an explanation instead of
offering a button that fails.

### Everything is escaped

Report content includes file paths, command lines, and finding titles that
originate on scanned endpoints — attacker-influenced text. A finding titled
with a `<script>` tag renders as characters. Markdown cells escape pipes, which
appear constantly in command lines and would otherwise shift every column.

### Reports state their own blind spots

`caveats` is part of the document: unmanaged devices are invisible, pending
approvals mean the underlying conditions are still present, compliance coverage
is technical only. A report that quietly omits its gaps invites being read as
complete.

The `ReportingAgent` does not generate reports — `POST /reports/generate` does,
synchronously, because a caller who asked for a report wants the document. The
agent audits *cadence*: a declared obligation with no report in three months.

---

## API

| | |
|---|---|
| `POST /knowledge/documents` | Ingest (requires `policy:manage` — the corpus is what the assistant cites as requirement) |
| `POST /knowledge/search` | Retrieve passages; check `is_empty` |
| `GET /knowledge/stats` | Corpus size, retrieval mode |
| `GET /reports/types` | Report types and formats, including unsupported ones with reasons |
| `POST /reports/generate` | Build and render; JSON returns a body, other formats return the document |
| `GET /reports` · `GET /reports/{id}` | History and stored documents |

## Where things live

| Concern | Module |
|---|---|
| MITRE catalogue | `app/agents/threat_intel/mitre.py` |
| IOC store | `app/agents/threat_intel/indicators.py` |
| CVE catalogue | `app/agents/threat_intel/vulnerabilities.py` |
| Enrichment | `app/agents/threat_intel/service.py` |
| Control definitions | `app/agents/compliance/baseline.py` |
| Compliance collection | `app/agents/compliance/agent.py` |
| Chunking | `app/agents/rag/chunking.py` |
| BM25 + fusion | `app/agents/rag/retrieval.py` |
| Ingest / retrieve | `app/agents/rag/service.py` |
| Report renderers | `app/agents/reporting/renderers.py` |
| Report collection | `app/agents/reporting/service.py` |

## Extending

- **New IOC feed** → `load_feed(store, rows, source=...)`. Rows are parsed
  dicts; vendor transports differ, so hard-coding one would make it the only
  feed that works.
- **New compliance control** → add to `BASELINE` with framework mappings and an
  evaluator that is a pure function over collected state. Return
  `NOT_ASSESSED` when the state is absent.
- **New report type** → add to `REPORT_TYPES` and write a builder. Compute
  every figure with a query.
- **Embedding provider** → implement `EmbeddingProvider`; retrieval becomes
  hybrid with no other change.

## Tests

- `tests/test_threat_intelligence.py` — 45
- `tests/test_compliance_agent.py` — 33
- `tests/test_rag_agent.py` — 41
- `tests/test_reporting_agent.py` — 34
