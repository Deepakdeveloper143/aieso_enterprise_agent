# CI pipeline, threat feeds, and report formats

Three pieces of plumbing that turn capabilities the platform already had into
ones an operator can actually reach.

---

## Threat feeds

`load_catalogue` already understood CISA KEV's field names. What was missing
was any way for an operator to get a feed *into* it — so the vulnerability
agent ran against a three-entry baseline and said so.

### Read from disk, never fetched

AI-ESO supports air-gapped deployment. A loader that reached the internet would
make the isolated case the degraded one, which is exactly backwards for the
networks that most need the coverage. Getting the file onto the host is a
problem the operator already solves for every other offline artefact.

Set `THREAT_FEED_DIRECTORY` and files are read at startup. `POST` to the
reload path re-reads them; there is no polling, because a feed file changes
when someone puts a new one there and polling spends I/O on the overwhelmingly
common case of nothing having changed.

### Formats are detected, not required

Feeds disagree about shape. CISA KEV wraps records in `vulnerabilities`, an NVD
extract uses `CVE_Items`, a hand-made export is often a bare list. The loader
looks for whichever is present — a loader that accepts one format is a loader
that works with one feed.

Files route by name: `kev`, `cve`, `vuln`, `nvd` → vulnerabilities; `ioc`,
`indicator`, `intel` → indicators.

### Skipped files are reported, not swallowed

**The failure this guards against:** a directory whose files are all silently
ignored looks identical to an empty one, and the operator believes their
coverage improved. So every skip carries a reason, and the reason says what to
rename the file to.

Loading is **additive**. A partial or truncated feed cannot reduce coverage the
platform already had — clearing first would mean a failed download silently
removed detection.

A KEV document marks every entry as known-exploited by inference, because a KEV
import that loses that flag has lost the only thing that made it worth loading.

---

## PDF and XLSX reports

`reportlab` and `openpyxl` are now installed, so both formats render natively.

### Both libraries stay optional at runtime

They are declared in `requirements.txt`, but a hardened or air-gapped install
may not have them — and a reporting module that failed to import without them
would take the four working text formats down with it. Availability is probed
once and `supported_formats()` reports what *this* deployment can actually
produce, so a console greys PDF out with a reason instead of offering it and
failing.

### The text renderers stay the source of truth

The binary renderers lay out the same `ReportDocument` and compute nothing of
their own, so a figure in the PDF cannot disagree with the same figure in the
CSV.

### Binary has its own entry point

`render()` returns `str` and raises `TypeError` for PDF and XLSX, pointing at
`render_bytes()`. Deliberately a `TypeError` rather than
`UnsupportedFormatError` — the format *is* supported, the caller reached for
the wrong function, and reporting it as unsupported would send someone
installing a package they already have.

`render_bytes()` handles every format including the text ones, so no call site
has to know which are binary. The console's `downloadReport` returns a `Blob`
for the same reason: reading a PDF as text corrupts it silently, and the file
downloads, opens, and is broken.

### Truncation is stated

A PDF table cuts at 40 rows and says so in the document. A silently truncated
table is read as the complete set, which is how someone concludes an estate has
40 findings when it has 400.

---

## CI pipeline

`.github/workflows/ci.yml`, gated in the order the specification lays out.
Separate jobs rather than steps, so a failure names the gate that failed
instead of "the build broke".

| Gate | Blocking | Note |
|---|---|---|
| Ruff — defect rules | **yes** | `E9,F82,F841,T20`, currently at zero |
| Ruff — full config | no | ~165 advisory findings |
| mypy | no | not yet clean; flipping it is a deliberate decision |
| Tests (Linux **and Windows**) | **yes** | including migration up/down/up |
| Security tests | **yes** | purify, rbac, mfa, vault, plugin, edge, auth |
| Bandit `-ll` | **yes** | clean at medium and above |
| pip-audit | **yes** | the gate the spec names by name |
| npm audit (high) | **yes** | |
| Frontend typecheck + build | **yes** | |
| Package | **yes** | only after every other gate passes |

### Why the lint gate is narrow

Ruff's defaults report ~2,100 findings on this codebase, of which **none were
bugs**: 1,082 were `Optional[X]` versus `X | None`, and the 14 "undefined name"
hits were SQLAlchemy forward references in string annotations that ruff cannot
resolve. A gate that fails 2,100 times on its first run is a gate people learn
to skip.

So the blocking subset covers rules that catch *defects* — syntax errors,
undefined names, bindings assigned and never used, stray `print()`. The wider
set runs advisory so the number is visible and can be driven down deliberately.

Black is deliberately absent: the tree is not black-formatted, and adding a
blocking formatter now produces one enormous diff that buries every real change
behind it.

### Windows is in the test matrix

The endpoint agents call Windows APIs. A Linux-only pass says nothing about the
code that reads the registry, and claiming otherwise is how a broken agent
ships.

### Code signing is absent, on purpose

It needs a certificate this repository does not hold. A step that pretends to
sign produces an unsigned binary that everything downstream treats as signed.

---

## What this pass actually fixed

- **`requirements.txt` had `eportlab`** — a typo for `reportlab`. No such
  package exists on PyPI, so `pip install -r requirements.txt` failed outright
  on a clean environment. **This was a blocker for any fresh install.**
- **Two dead assignments** in `security/scanners/persistence.py`, one of which
  performed a registry round-trip whose result was discarded.
- **One dead import** in `services/user_admin.py`.
- **Two bandit false positives** annotated: the network scanner's wildcard-bind
  constants are what it *detects*, not what it binds.

## Remaining

- **The CVE catalogue is still a three-entry baseline** until someone supplies
  a feed. The mechanism now exists; the data does not ship with it. **HIGH** for
  anyone expecting vulnerability coverage.
- **mypy is not clean.** Advisory in CI. **MEDIUM.**
- **No installer or updater.** `npm run build` produces the renderer bundle;
  packaging a signed Windows installer is not implemented. **MISSING.**
