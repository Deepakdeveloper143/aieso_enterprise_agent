# IAM and Vulnerability agents

Two endpoint agents added alongside the existing security, network, quantum,
and GitHub agents. Both are strictly read-only, both run inside the
`endpoint_health` investigation playbook, and both are deliberate about the
limits of what they can conclude.

---

## IAM — local identity posture

Answers the question the other agents do not: *who can act on this host, and
what would it take for someone else to become them.* The security agent finds
what is running; this finds the credentials that would let something run.

### Scope is local, and the health check says so

Domain identity lives in Active Directory and is governed there. Assessing it
from an endpoint would report a fraction of the picture as though it were the
whole one, so `health_check()` returns:

> `"scope": "local identity only; domain identity is not assessed"`

That line exists because "IAM agent: healthy" is exactly where an operator
would otherwise conclude their directory is covered.

### Built-ins are matched on SID, never on name

RID 500 (Administrator) and RID 501 (Guest) are matched on the SID suffix.
Renaming those accounts is precisely what an attacker does to make them look
ordinary, and a name-based check would miss the case it exists for.

### What is reported, and what is not

| Condition | Severity | Why |
|---|---|---|
| Enabled account with no password required | critical | No other endpoint control compensates. |
| Built-in Administrator enabled | high | Cannot be locked out; its use is unattributable. |
| Guest enabled | high | Unauthenticated access under an identity mapping to no person. |
| Enabled, no sign-in in 90 days | medium | A live credential nobody is watching. |
| Non-expiring password | low | Deliberate for service accounts; the risk is duration. |
| Crowded Administrators group | medium | Local admin turns a phished session into host control. |
| Weak local password policy | high/medium | No lockout means passwords can be guessed indefinitely. |

**Disabled accounts are skipped entirely.** They carry no standing risk, and
reporting them buries the enabled ones that do.

**A missing `LastLogon` counts as dormant**, not as recently active — a
never-used enabled account is at least as concerning as an old one.

**The dormant finding admits some are legitimate.** Service and break-glass
accounts look identical to abandoned ones from here, and the finding says so
rather than sending someone to disable a working account.

---

## Vulnerability — patch exposure

### What it establishes conclusively

- **End of support.** For software past its vendor date, every vulnerability
  from that date onwards is permanent. There is no patch to wait for, which
  makes this the one vulnerability finding that needs no CVE lookup to act on.
- **Update latency.** Whether the host is being patched at all.

### What it refuses to imply

AI-ESO ships a **3-entry** offline CVE catalogue and does not query NVD. A
"vulnerability agent" that returns nothing is read as "no vulnerabilities", and
on this deployment that reading is false — it means the inventory was never
compared against a complete source.

So `InventoryCoverageScanner` reports the coverage as a finding:

> *this deployment's local vulnerability catalogue holds N CVE(s) … an absence
> of vulnerability findings here means the inventory was not matched against a
> complete CVE source — not that this host has none.*

The same limit is repeated in `health_check()`. Both exist because a quiet
result from a security tool is the most dangerous kind of wrong answer.

### Ambiguity is reported as ambiguity

An empty `Get-HotFix` is **not** treated as "never patched". Windows 10 and 11
deliver cumulative updates that the interface does not always enumerate, so
this is reported as informational with `confidence_score` 0.5 and an explicit
instruction to confirm from Windows Update history. Calling it a critical
finding would be wrong often enough to train people to ignore it.

### The end-of-life table

A small table of **published vendor end-of-support dates** — facts, not
estimates — rather than a feed, so an air-gapped deployment reports the same
thing as a connected one. Matching is deliberately conservative: a missed match
reports nothing, while an over-eager pattern would tell someone to remove
software that is still supported.

---

## Both agents

- **Registered at startup** in `app/main.py`, and included in the
  `endpoint_health` playbook as `optional` tasks running concurrently with the
  host scan. On this hardware: host 37.5s, identity 3.1s, patching 8.1s, all in
  one level.
- **One failing scanner does not lose the others.** The account inventory is
  useful even when the policy read fails.
- **PowerShell single-row JSON is normalized.** `ConvertTo-Json` emits a bare
  object rather than a one-element array when a query returns one row — on a
  workstation with one account that is the *common* case, and a caller assuming
  a list silently sees nothing.
- **Every command is a pre-declared `PSCommand` constant.** No caller-supplied
  string ever reaches a shell.
- **Nothing here remediates.** Disabling an account or removing software is
  remediation and goes through approval like every other change.

## Tests

- `tests/test_iam_agent.py` — 20
- `tests/test_vulnerability_agent.py` — 13

Both drive a `FixtureWindowsAPI` that subclasses the real `WindowsAPI` with
only the PowerShell layer replaced, so timeouts, output caps, and JSON handling
stay under test. A mock would pass while the real parsing was broken.

## Remaining

- **The CVE catalogue is a 3-entry baseline.** Loading a real feed through the
  threat-intelligence subsystem is what turns the vulnerability agent from
  "end-of-life and patch latency" into actual vulnerability coverage. **HIGH**
  for anyone expecting the latter.
- **No Cloud Security agent.** It needs the AWS/Azure/GCP SDKs, which are not
  installed. Building one against no SDK would produce a module that reports
  nothing while appearing to cover cloud. **NOT STARTED, deliberately.**
