# Multi-agent investigation orchestration

The front half of the platform's lifecycle: several agents running against one
incident, producing correlated findings.

What happens to each finding *afterwards* — explain, recommend, approve,
execute, verify, roll back — is `app/core/workflow_engine.py`, which already
existed and is **not** duplicated here.

The split is not arbitrary. One investigation produces N findings, and each
finding has its own approval and remediation lifecycle that outlives the
investigation. Modelling both in one state machine would mean an investigation
could not finish until every remediation it uncovered had been approved, which
is not how an incident actually works.

```
alert ──▶ InvestigationEngine ──▶ plan (DAG)
                                    │
                          ┌─────────┴─────────┐
                       security             network      ← level 1, concurrent
                          └─────────┬─────────┘
                                 threat_intel            ← level 2
                                    │
                              aggregate + correlate
                                    │
                                 risk score
                                    │
                          FindingPipeline (existing)
                                    │
                          WorkflowEngine (existing) ──▶ approval ──▶ execution
```

---

## Routing is declared, never inferred

Which agents examine a ransomware alert is a security decision. It has to be
reviewable, reproducible, and identical on every run.

A model choosing it per-invocation would make an investigation unauditable and
would let prompt content steer which parts of the estate get touched. So
playbooks live in `plan.py` as plain data, and `GET /investigations/playbooks`
shows a caller exactly which agents a playbook will run **before** they start
it.

Note what is absent: no playbook dispatches every agent. Running the GitHub
agent during a ransomware investigation costs time and produces findings nobody
asked for, which is how a queue becomes noise.

## The DAG is validated at construction

`InvestigationPlan.__post_init__` refuses duplicate keys, dangling
dependencies, self-references, oversized plans, and cycles. `levels()` is
Kahn's algorithm; the remainder after it drains is exactly the set of nodes in
a cycle, which is what makes the error message name them.

A plan is therefore refused while someone is looking at it, rather than halfway
through an incident response.

### Required and optional dependencies

A task whose **required** dependency failed is *skipped with a reason*, not run
against missing input — running it anyway produces a confident answer from
nothing. An **optional** dependency may fail without blocking: threat
intelligence enrichment is useful when it works and is not a reason to abandon
a ransomware investigation when the feed is down.

A dependency cannot be both. The two answer opposite questions about what to do
when it fails, and `TaskSpec` refuses the combination.

## Failure is isolated, and reported

One agent raising does not abort the others in its level. An investigation that
abandons everything because a feed timed out is less useful than one that
reports what it did find.

But a degraded run must not read as a clean one. `Aggregation.complete` is the
single most important field in this layer:

- **false** when a *required* task did not succeed — part of the estate was
  never examined, so an absence of findings is not evidence of safety.
- **true** when only optional tasks failed — still recorded in `gaps`, because
  a degraded run should say so.

Without a plan, `aggregate()` counts every failure against completeness. That
is the safe direction to be wrong in: over-reporting a gap sends someone to
look, under-reporting one tells them a partial scan was clean.

### The agent contract had to change for this to be true

`BaseAgent.run()` swallowed every exception and returned whatever the agent had
yielded, which made *"the agent failed"* and *"the agent found nothing"*
identical to every caller. For a security tool that is the worst possible
ambiguity — a broken scan renders as a clean one.

`run(..., strict=True)` now propagates the failure. The default is unchanged,
so existing callers behave exactly as before; any caller that reports
completeness passes `strict=True`, and the orchestration engine does.

`/scans/run` now passes `strict=True` too, and answers **502** when an agent
fails: the request was fine, the thing it depended on was not. That is a
behaviour change for existing clients, and the right one — the previous
response was a 201 carrying zero findings, which is what a genuinely clean scan
also looks like.

## Concurrency is bounded twice

`InvestigationScheduler` caps agents in flight per investigation (4), and
`runner.py` caps concurrent investigations per process (8). One investigation
saturating every agent slot would starve every other request on the instance,
including the ones a responder is making by hand.

Retries apply only to investigation tasks, which are read-only. Remediation is
never scheduled through this path — it goes through approval and the execution
engine, where automatically retrying a privileged action would be exactly the
wrong behaviour.

## Correlation is the point

Two agents independently reporting the same asset, indicator, or ATT&CK
technique is the strongest signal this layer produces. Assets are case-folded,
because Windows paths are case-insensitive and two agents naming the same file
in different cases are naming one thing.

Single-agent groups are dropped. A finding corroborating itself is not
corroboration, and reporting it as such inflates confidence in exactly the
findings that have none.

### Risk saturates

One critical outranks any number of low findings — triage that sorts by volume
sends people to the wrong host. And repeats diminish: a host with ten of the
same misconfiguration is one misconfigured host, not ten times the problem.

## Recommendations come from findings, not from a model

`recommendations()` is deterministic and evidence-linked. The LLM explains
them; it never produces them. A recommendation invented by a model is one
nobody can trace to a finding, and this is the step that decides what a human
is asked to approve.

The deterministic summary is built **first** and is what gets stored when the
model is unavailable, over budget, or slow. A failure there degrades prose, not
accuracy — and `explanation_ai_generated` says which happened.

## Persistence, cancellation, recovery

Everything is persisted as it happens: the plan before any agent runs, each
task as it settles, every stage transition with its duration. Agents run for
minutes; an orchestration that lived only in memory would lose its record of
what had already been examined on every deploy.

**Cancellation** is safe at any point — every agent an investigation dispatches
is read-only, so there is no partially applied change to unwind.

It is also **durable**. The scheduler is an object in one process, so a cancel
request arriving at a different instance behind a load balancer can reach it no
other way: the request is written to `investigations.cancel_requested` and
committed *before* any local state is touched, and the owning instance picks it
up at its next task boundary. The instance that receives the request also
cancels its local scheduler immediately when it happens to hold one.

A run whose flag is already set does not start at all — dispatching agents for
work someone has already asked to stop is worse than doing nothing.

**Recovery**: a row in a running stage with no scheduler in this process is not
running anywhere. On startup, `recover_orphaned()` marks it failed with an
explicit reason. Left alone it would sit in `investigating` forever, which
reads on every dashboard as work in progress and is why nobody notices the
restart. It is *not* auto-resumed: re-dispatching agents against an endpoint
whose state has moved on would be worse than saying what happened.

---

## Where things live

| Concern | Module |
|---|---|
| State machine | `app/orchestration/stages.py` |
| Playbooks, DAG, validation | `app/orchestration/plan.py` |
| Bounded-concurrency executor | `app/orchestration/scheduler.py` |
| Aggregation, correlation, risk | `app/orchestration/correlation.py` |
| Engine, persistence, recovery | `app/orchestration/engine.py` |
| Background runs | `app/orchestration/runner.py` |
| REST | `app/api/v1/endpoints/investigations.py` |
| Tables | `app/models/investigation.py` |
| Console | `frontend/src/renderer/pages/Investigations/` |

## Extending

- **New playbook** → add a builder to `_PLAYBOOKS` in `plan.py`. Nothing else
  changes; validation, scheduling, correlation, and the console all read it.
- **New agent in a playbook** → add a `TaskSpec`. Decide deliberately whether
  it is `optional`: that single flag is what separates a degraded run from an
  incomplete one.
- **Custom scheduling** → `InvestigationScheduler` takes its runner as an
  argument, so it can be exercised without a Supervisor, a database, or a
  Windows host.

## Tests

- `tests/test_orchestration.py` — 39 (stages, DAG, scheduler, correlation)
- `tests/test_investigation_api.py` — 19, including the end-to-end ransomware
  loop and cancellation across instances
- `tests/test_assistant_investigations.py` — 14 (the assistant boundary)
- `tests/test_iam_agent.py` — 20 (the IAM agent in the endpoint-health plan)

## The assistant is an interface to this, not a second engine

`intent.route()` recognizes an investigation request and picks the playbook by
**keyword matching in Python**. The model does not choose it and cannot: by the
time the tool runs, the decision is already made. A prompt therefore cannot
steer which agents run against which parts of the estate.

`propose_investigation` is the one tool in the assistant's toolbox that writes,
and what it writes is a *plan*. No agent is dispatched, nothing is scanned, and
starting it stays an explicit act by a person. It needs `scan:run`, because
planning is the first half of asking the estate to be scanned and should carry
the same authority as the second half.

## Asset identity

Correlation resolves the same machine seen under different names. The security
agent reports a host by file path, the network agent by IP, threat
intelligence by hostname — `app/orchestration/asset_identity.py` links these
into one asset so an incident that is one host reads as one host, not three.

The constraint that makes it safe rather than dangerous: **unrelated assets
never merge.** A false merge sends a responder to contain the wrong machine,
which is worse than a missed link. So there are exactly two mechanisms, and no
guessing:

1. **Normalization within a kind** — lossless facts about an identifier.
   `HOST-001`, `host-001`, and `host-001.corp.local` are one hostname; every
   legal spelling of an IPv4 or IPv6 address collapses to one; MAC formats
   normalize. A FQDN and its leftmost label share a canonical name because the
   short name *is* the first label of the FQDN by definition.

2. **Co-occurrence union across kinds** — an IP and a hostname are declared the
   same asset only when a finding presented them *together*. That finding is
   the evidence. An IP is never auto-merged with a hostname it merely appeared
   near, and two different IPs never merge.

`correlate()` keeps its exact-match default so its direct callers are
unchanged; `aggregate()` — the path the engine uses — opts in with
`resolve_assets=True`, so the resolved view reaches every investigation's
`correlation_count` and the console's "Corroborated" figure with no other
change. Covered by `tests/test_asset_identity.py` (16).

## Remaining

- **Cross-domain short names.** Two FQDNs sharing a leftmost label under
  different domains (`host001.a.com`, `host001.b.com`) resolve together. In an
  endpoint fleet a repeated short hostname is overwhelmingly the same machine,
  and the resolver only ever *adds* an alias — it cannot split one asset in
  two — so the risk is a rare over-merge, not a wrong containment target.
  Splitting them needs a domain-aware identity store. **LOW.**
