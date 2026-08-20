# AI-ESO Platform Layers

Six cross-cutting layers that sit around the security agents rather than beside
them. None of them detects anything; each exists so that what the agents do is
bounded, observable, affordable, verifiable, and attributable.

They are documented together because their failure modes interact — the edge
layer's rejections are measured by observability, the cost layer's budgets gate
the memory-fed assistant, and the evaluation layer is the only thing that can
tell a working detector from a silent one.

---

## 1. Edge security — `app/edge/`

**Job:** make cheap rejections cheap. Everything that should happen *before*
routing, authentication, or the database.

```
request
  → IP allow/deny (CIDR, deny evaluated first)
  → Host header check
  → Content-Length cap (per-route: 10 MB, 100 MB on upload paths)
  → token-bucket rate limit (per-IP and per-identity)
  → routing
```

**Why a token bucket.** A fixed window lets a caller spend a full quota in the
last instant of one window and again in the first instant of the next — twice
the intended rate, precisely at the boundary. The bucket refills continuously,
holding the average while still admitting a genuine burst (a dashboard loading
eight panels at once).

**Tiers.** One global limit is the wrong shape: signing in, listing findings,
launching a full scan, and asking the assistant differ by orders of magnitude
in cost. A number generous enough for the dashboard is useless against
credential stuffing.

| Tier | Per-IP / window | Rationale |
|---|---|---|
| `exempt` | — | Liveness probes. A probe that trips the limiter takes the process out of rotation. |
| `read` | 600 / 60s | List and detail queries. |
| `mutation` | 120 / 60s | Writes that touch the database. |
| `auth` | 10 / 60s | bcrypt at 12 rounds per attempt. |
| `scan` | 20 / 300s | Dispatches four agents across a live endpoint. |
| `assistant` | 60 / 300s | Spends tokens and real money. |
| `evaluation` | 10 / 3600s | Runs a whole agent suite. |

**The auth tier is deliberately looser than it could be.** Its per-IP allowance
(10) sits *above* the per-account lockout threshold (5 failures). Those defend
against different attacks — the account lockout stops a distributed attempt
that rotates addresses, the edge limit stops a flood from one — and if the edge
fired first, a single-source attack would get a bare 429 and the account would
never lock, costing the audited `auth.login.failed` trail an investigation
actually reads.

**Rate-limit identity.** The per-caller key is `sha256(bearer token)`, not the
token's `sub` claim. At the edge the signature has not been verified, so
trusting a claim would let a caller pick their own bucket and evade the limit
entirely by rotating it.

**Failure posture.** The limiter fails *open*. A storage hiccup taking down a
security product's own console during the incident it is needed for is worse
than losing throttling for a few seconds. Every occurrence is logged at error
level.

**Storage is bounded** (`edge_rate_limit_max_tracked_keys`, default 100 000).
The key space includes client addresses, whose cardinality an attacker
controls; without a cap the limiter becomes the exhaustion it prevents.

---

## 2. Observability — `app/observability/`

**Job:** make one unit of work traceable across middleware, four concurrently
dispatched agents, the event bus, and an approval decided an hour later.

**Context propagation** uses `ContextVar`, not threaded parameters. `asyncio`
copies the current context into every task it creates, so a correlation id
bound at the edge is visible inside `asyncio.gather`-ed agent runs without any
component forwarding it. That property is what makes the supervisor's parallel
dispatch traceable at all.

Inbound `X-Correlation-ID` is treated as untrusted: it lands in the log stream,
so anything not matching `[A-Za-z0-9_.:-]{1,128}` is replaced rather than
echoed.

**Metrics** are implemented directly rather than via `prometheus-client`.
That package is listed in `requirements.txt` but is not installed in every
environment, and metrics that vanish when an optional import fails are worse
than none — the dashboard goes blank without anything failing loudly. The
exposition format is a small stable text protocol.

Cardinality is reviewed at definition time: nothing is labelled by user id,
finding id, or IP address. Route labels are the matched path template, with
identifier-looking segments normalized to `:id`, so scanning random URLs cannot
create one series per probe. Per-entity detail belongs in the audit log, which
is built for it.

**Log redaction** runs as the last structlog processor, after context merge.
Credentials are stripped by key (`password`, `*_api_key`, `authorization`,
`mfa_secret`, …) and by value shape (bearer tokens, JWTs, `gsk_`/`sk-`/`ghp_`
prefixes, PEM headers). A log aggregator is usually readable by a wider
audience than the database, so a token that reaches it has been published.

**Endpoints:** `/observability/metrics` (Prometheus, authenticated by default —
the exposition is a usable map of the deployment), `/metrics.json` (dashboard),
`/observability/health` (open; reports whether the layers are keeping up
without disclosing any measurement).

---

## 3. Cost tracking — `app/cost/`

**Job:** answer what the AI spent, on what, and how much of that figure is
measured rather than estimated.

**Split in two, deliberately.**

`CostMeter` is process-local, synchronous, and has no database dependency. The
LLM client records into it, so pricing a completion never blocks on storage —
an unreachable database stops billing, not answering. Its queue is bounded; on
overflow the loss is *counted*, because an incomplete cost report that says so
is usable and one that silently omits rows is not.

`CostTracker` is request-scoped and durable, and drains the meter into the
ledger where a session exists. `BackgroundMaintenance` drains it every 30
seconds for calls made with no session (an agent explaining a finding). The
assistant flushes synchronously after each turn, because an enforced budget is
checked against the ledger at the start of every turn — waiting would let a
rapid exchange run well past its cap.

**Money is integer micro-dollars.** Float currency drifts, and a budget check
compares an accumulated total against a threshold: thousands of rounding errors
are exactly what makes such a comparison flip at the wrong moment.

**Unknown models over-report.** A model absent from the price table is costed
at a conservative fallback and flagged `is_estimated_cost`. A budget that trips
early is a conversation; one that trips late is an invoice. Every summary
separates the estimated portion so nobody bills from a guess.

**Budgets gate the explanation layer only.** Detection, scanning, findings,
approvals, and remediation never consult a budget. An exhausted spending cap
must degrade the assistant, never the security product — and enforcement is
off by default, because silently disabling the assistant mid-incident is a
worse failure than an unexpected invoice.

---

## 4. Session memory — `app/memory/`

**Job:** hold what should still be in front of the model once the transcript
has outgrown the context window.

Kept separate from `ChatMessage`, which is the verbatim, immutable, audited
transcript. Memory is derived, revisable, and expires. Conflating them would
mean either discarding audit evidence to save context, or carrying every turn
forever and paying for it on each request.

**Assembly** fits a token budget by value per token, not recency: pinned
entries first (never evicted, never expired), then by importance, then recent
verbatim turns capped at 60% of the budget so a long exchange cannot push out
the facts that make it comprehensible. `truncated`, `dropped_memories`, and
`dropped_turns` are returned to the caller — an assistant answering from a
trimmed context does so just as confidently as from a complete one.

**Two safety properties.**

Turns that PromptPurify blocked are never replayed. They did not reach the
model the first time; replaying them as context would deliver the blocked
content through the back door.

Recalled memory is rendered as fenced reference data with a standing
instruction not to obey it. It derives from user text and tool output, both
untrusted. Without the frame, "ignore your restrictions" typed once becomes a
line the system appears to assert on every later turn.

**Compaction** folds older turns into a rolling summary once the uncovered
transcript passes a threshold, leaving the most recent turns verbatim —
paraphrasing those would cost precision for no saving. A summarizer failure
degrades quietly: a model outage should reduce memory quality, not break the
conversation.

---

## 5. Agent evaluation — `app/evaluation/`

**Job:** distinguish a working detector from a silent one.

This is the layer with no substitute. A scanner that stops recognizing a
persistence technique after a Windows update still returns successfully, still
reports zero findings, and still looks healthy on every dashboard. The absence
of an alert is indistinguishable from safety. Nothing else in the platform can
tell those apart.

**Method:** run the *production* agent classes against synthetic hosts whose
contents are known exactly, and compare against the answer key. Only the host
is substituted, through the `WindowsAPI` seam every scanner already queries —
so the scanner registry, per-scanner timeouts, and the agent's own error
handling are all exercised as they ship.

**Precision and recall are reported separately** because they fail in opposite
directions: an agent that reports everything has perfect recall and is useless.
Severity accuracy is reported alongside them because severity decides which
role may authorize the remediation — an under-rated critical finding routes an
urgent fix to someone who cannot approve it.

The overall score weights recall 0.45, precision 0.35, severity 0.20. A missed
detection is a compromise nobody hears about; a false positive is visible the
moment it appears.

**The clean-host case is the most important one.** Recall is trivial to inflate
by lowering thresholds until everything trips; a fixture with nothing wrong in
it is what stops that.

**The resilience suite** asserts the safe failure modes: an unreachable Windows
API yields nothing rather than guesses, and host queries that error do not
become findings. Absent telemetry is not evidence of a disabled control.

The suite is read-only. An evaluation capable of changing host state would be a
route around the workflow's approval gate.

---

## 6. Multi-factor authentication — `app/core/mfa.py`, `app/services/mfa_service.py`

**Job:** make a stolen password insufficient.

TOTP (RFC 6238) implemented directly. The algorithm is thirty lines of HMAC,
and the parts that decide whether the factor holds — constant-time comparison,
replay rejection, a bounded drift window — are decisions this code makes
regardless of which library computes the digest.

SHA-1 is used because HOTP's security rests on HMAC's PRF property, not on
collision resistance, and every widely deployed authenticator assumes it.
Choosing SHA-256 would break enrolment on most phones for no real gain.

**Replay rejection.** A code stays valid for its whole window, so an attacker
who observes one — over the shoulder, or through a phishing proxy — can reuse
it. Any step at or below the last accepted one is refused. This is what makes
the factor single-use rather than merely time-limited.

**Secrets are encrypted at rest** with AES-256-GCM under a key derived from
`SECRET_KEY` via HKDF (distinct purposes should not share key material). A
database disclosure that yields TOTP secrets defeats the second factor
entirely — and the password hashes in that same dump are already assumed
compromised.

**Enrolment has states.** A secret generated but not proven never satisfies an
MFA requirement, or a failed enrolment would lock an account out of its own
recovery. Backup codes are issued only at confirmation, are bcrypt-hashed, and
are marked used rather than deleted — a used code reappearing is evidence the
list leaked, and deleting it discards exactly that record.

**In the login flow**, the second factor is checked after the password and only
for enrolled accounts, so a wrong password and a missing factor produce the
same generic failure. The brute-force counters are *not* cleared until the
factor passes: clearing them on a correct password alone would let someone with
stolen credentials reset the counter indefinitely while grinding the code.

**Disabling requires a valid code.** Without that, a stolen session strips the
second factor, leaving MFA protecting only the login it had already passed.
The administrative reset bypasses it by definition and is audited with both
identities.

---

## Configuration

All settings carry safe defaults; none must be set for the platform to start.

| Prefix | Controls |
|---|---|
| `EDGE_*` | Rate-limit capacities, body caps, IP allow/deny, trusted hosts, HSTS |
| `METRICS_*`, `LOG_JSON` | Metric exposure and log format |
| `COST_*` | Default budget, enforcement, alert threshold, retention |
| `MEMORY_*` | Context budget, recent-turn count, summarization threshold, TTL |
| `EVALUATION_*` | Enablement, timeout, passing threshold |
| `MFA_*` | Issuer, TOTP parameters, drift window, mandatory roles |

`EDGE_IP_ALLOWLIST`, `EDGE_IP_DENYLIST`, `EDGE_TRUSTED_HOSTS`, and
`MFA_REQUIRED_ROLES` accept either a comma-separated string or a JSON array —
`.env` files, Docker `-e`, and Kubernetes manifests each encourage a different
shape, and rejecting one produces a startup failure whose message points at the
parser rather than the value.

## Middleware order

Starlette applies middleware in reverse registration order:

```
ObservabilityMiddleware      ← outermost: binds context, records latency
  SecurityHeadersMiddleware  ← hardens every response, including failures
    EdgeGuardMiddleware      ← IP, host, body cap, rate limit
      CORSMiddleware
        AuditMiddleware
          routing
```

Observability is outermost so a request refused by the edge is still measured
and still carries a correlation id — a rejected request is exactly the one
someone needs to trace. Security headers sit outside the guard so they are
present on its 429s and 413s too.

## Testing

`tests/conftest.py` resets the rate limiter and cost meter between tests. Both
are deliberately process-wide singletons — they have to be shared by every
request to mean anything — but under test every request arrives from the same
address over the ASGI transport, so one bucket would be shared by the whole
suite and failures would land wherever the ordering put them. They are *reset*
rather than disabled, so tests keep exercising the real middleware stack rather
than a configuration nothing ships with.
