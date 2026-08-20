# Incident Response agent

Reconstructs incidents from records the platform already holds. It detects
nothing new.

Every input is a finding, an approval, an audit entry, or an investigation that
some other component produced. What this adds is the shape an incident review
needs and that no single table holds: what happened first, what followed,
whether anyone acted, and how long it took.

---

## The questions it answers

These only exist *across* records, which is why the queue cannot show them.

**Which detections were one event?** Findings arriving within six hours of each
other are one story. The findings table shows them as unrelated rows sorted by
severity, so an incident with four detections reads as four separate problems.

**Was it contained, and how long did that take?** Dwell time is the most quoted
incident-response measure and cannot be read from any single table — it needs
the first finding and the first containment action, which live in different
places.

**Did it come back?** The same ATT&CK technique appearing in *separate*
incidents means the symptom was cleared and the way in was not. Each incident
was closed on its own terms, so nothing in the queue shows the pattern.

## Clustering is temporal, not causal

The agent says these things happened together. It does not claim one caused
another, because nothing available here establishes that — and a tool that
asserts causality from adjacency sends people down the wrong path with
confidence.

The six-hour window comes from how attacks actually unfold: the gap between
initial access and the noisy stage is usually minutes to hours. A window
measured in days would fold unrelated hygiene findings into an incident that
never happened.

Grouping is deliberately simple and explainable. A responder has to be able to
say *why* two things were grouped, and a similarity model they cannot inspect
makes the grouping itself the thing to argue about.

## What counts as containment

An approval **granted**, or a remediation task dispatched. Requesting a decision
is not making one — a pending approval leaves the incident uncontained, and the
dwell time keeps accruing.

The actions that qualify are listed explicitly rather than pattern-matched.
"Was this contained" is the question the timeline exists to answer, and a
near-miss match would answer it wrongly.

**The first containment sets dwell time, not the last.** Dwell ends when action
was first taken; a later cleanup being signed off does not extend it.

**An uncontained incident's dwell time is measured to now**, not to its last
finding. Reporting the span of the findings would make an unhandled incident
look finished.

## What it refuses to claim

The uncontained finding says so directly:

> If this was handled outside AI-ESO, the record here is incomplete rather than
> the response — worth correcting either way, because this is the trail an
> audit reads.

AI-ESO only sees what it recorded. Asserting nobody responded would be a claim
about the team rather than about the data.

The containment metric carries the same limit: *"treat this as a floor on speed
rather than a verdict on the team."* And it needs at least two contained
incidents before reporting a median — one data point invites a process change on
the strength of a single busy afternoon.

`health_check()` states the scope plainly, because "incident response agent:
healthy" is exactly where someone would assume the platform is *responding* to
incidents. It reconstructs and measures; responding is still a decision a person
makes through the approval queue.

## Thresholds

| Constant | Value | Why |
|---|---|---|
| `CLUSTER_WINDOW` | 6 hours | How fast an intrusion actually unfolds |
| `MIN_CLUSTER_RISK` | 40.0 | Below this it is a ticket, not an incident |
| `UNCONTAINED_HOURS` | 24 | Past this, "nobody looked" stops being a scheduling artefact |
| `RECURRENCE_THRESHOLD` | 2 distinct incidents | Counted per cluster, not per finding — five detections of one technique inside one incident is one event |

## Where things live

| Concern | Module |
|---|---|
| Clustering, timeline, dwell time | `app/agents/incident/timeline.py` |
| Findings and conclusions | `app/agents/incident/agent.py` |
| REST | `app/api/v1/endpoints/incidents.py` |

`GET /incidents` returns reconstructed incidents with their timelines.
`POST /incidents/review` runs the agent over them.

## Tests

`tests/test_incident_agent.py` — 19, covering both clustering against a real
database and the agent's restraint about what it concludes.

## Remaining

- **Clustering is per organization, not per device or per asset chain.** Two
  simultaneous unrelated incidents on different hosts merge into one. Splitting
  them needs the asset-identity map that the correlation layer also wants.
  **MEDIUM.**
