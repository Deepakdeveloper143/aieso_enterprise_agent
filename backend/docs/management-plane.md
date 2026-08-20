# Management Server and Live Monitoring

Centralized fleet management for enrolled Windows endpoints, and the real-time
stream that keeps a manager's console current.

Built on top of the existing `Device` model and the 14-stage approval workflow —
neither was replaced. What follows is what was added, and why it is shaped the
way it is.

---

## The three invariants

Everything else in this document is detail. These three are the reason the
feature is safe to ship, and weakening any of them changes what the product is.

### 1. The management plane queues; endpoints execute

A dispatch names an **operation from a fixed allowlist** (`app/management/operations.py`)
with parameters validated against that operation's schema. There is no field
anywhere in the API that becomes a command on a device.

The alternative — a queue carrying a shell string — would make the management
server a remote shell for every machine in the estate. Whoever compromised the
console would own the fleet, and no amount of authentication *on* the console
would change that. An allowlist bounds the blast radius to operations somebody
deliberately wrote down and reviewed.

The catalogue is published at `GET /management/operations`, so the boundary is
inspectable rather than implied.

### 2. Devices authenticate as themselves

Endpoints hold a **device credential** scoped to exactly one device. They never
carry a user's token.

`DeviceIdentity` deliberately carries no role and no permission set — there is
nothing on the object to widen. Device authentication lives in
`app/api/device_deps.py`, entirely separate from the human-facing
`app/api/deps.py`.

If endpoints authenticated with user tokens, compromising a single laptop would
yield a credential with that user's authority over the whole tenant.

### 3. Remote state changes obey the same approval gate as local ones

An operation whose `changes_state` is true cannot be dispatched without a
granted `ApprovalRequest` — and the approval is **re-checked when the endpoint
claims the task**, not only when it was queued.

That second check matters because an approval can be revoked, cancelled, or
expire in between. Without it, managing devices remotely would be a second,
thinner path around the human decision that the local workflow enforces.

---

## Shape

```
Manager console                          Endpoint agent
      │                                        │
      │  POST /management/tasks                │
      ▼                                        │
 ┌─────────────────┐                           │
 │ EndpointTask    │ ◄── approval gate         │
 │ queue (pull)    │                           │
 └────────┬────────┘                           │
          │        GET /endpoint/tasks         │
          └───────────────────────────────────►│ claim + token
                                               │
                                               │ executes LOCALLY
                                               │ under its own privilege checks
                                               │
          ┌────────────────────────────────────┤ POST .../report
          ▼                                    │
   MonitoringHub ──► WebSocket ──► console     │
                                               │
   POST /endpoint/heartbeat ◄──────────────────┘
```

The queue is **pull-based**. The server never opens a connection to a device, so
an endpoint behind NAT, asleep, or on a home network behaves identically to one
in the office — and there is no inbound port on any laptop for anyone to find.

---

## Two credentials, deliberately

| | Enrollment token | Device credential |
|---|---|---|
| Lifetime | Hours to days | A year, rotatable |
| Shared? | Yes — pasted into deployment scripts | No — one device |
| Grants | The right to *join* | The right to *act as this device* |
| Bounds | Expiry + use count + revocation | Expiry + revocation + rotation chain |

Both are stored as SHA-256 digests, never plaintext. SHA-256 rather than bcrypt
because these are 256-bit machine-generated values — there is nothing to guess,
and paying bcrypt on every heartbeat from every endpoint would be a real cost
for no security. (Human passwords still use bcrypt; the reasoning differs.)

If the two were the same thing, a leaked deployment script would hand an
attacker the standing identity of every machine it provisioned.

Every enrollment rejection returns **the same message**. The endpoint is
reachable by anything that can connect, and distinguishing "expired" from
"unknown" would confirm which guessed tokens once existed.

### Re-enrolment and fingerprints

A machine is recognized on re-enrolment by **hardware fingerprint**, derived
from several attributes so an ordinary change — a replaced disk, a new NIC —
does not by itself invalidate its identity. Matching updates the record in place.

Without that, a reimaged laptop becomes a duplicate: the fleet count drifts, the
old record goes permanently offline and alerts forever, and a licence seat is
consumed by a ghost.

The fingerprint is verified at **credential rotation**, not on every request.
Checking constantly would lock a legitimate endpoint out after a hardware change;
checking at rotation still makes a credential copied to another machine
detectable, because the clone must eventually rotate.

Re-enrolment revokes the previous credential — a machine that has just proven
possession of a valid enrollment token *is* the machine, and leaving the old
credential live would let a stolen one keep working after a reinstall.

---

## Heartbeats

`HeartbeatRequest` in `app/api/v1/endpoints/agent_gateway.py` is a **fixed
shape**: operational metrics and posture scores. No file contents, no process
lists, no user activity.

That model is where the surveillance line is drawn. An endpoint agent that
uploads a continuous record of what a person is doing is surveillance, and the
rule is simply: *if it is not a field there, it is not sent on a timer.*

Other decisions:

- **Three missed intervals before offline.** One missed beat is a dropped packet
  or a closing lid; alerting on that trains people to ignore the alert.
- **Future-dated beats are clamped, not rejected.** The beat is still evidence
  the device is alive, but trusting the timestamp would make it look permanently
  fresh and hide a later genuine outage.
- **Backfilled beats do not overwrite current state.** They describe the past;
  letting them win would make a reconnecting endpoint flip back to whatever it
  was reporting when it lost contact.
- **Going offline is swept for, not reported.** A machine that is switched off
  cannot say so. `BackgroundMaintenance._fleet_sweep_loop` looks for the absence.

---

## Endpoint events

Filtered **at source**. Streaming every process start from every laptop would
cost more than the signal is worth and would turn the management plane into a
log of everyone's workday.

Deduplicated **on arrival** by an endpoint-supplied key. A beaconing implant
emits the same event every thirty seconds; one row with a count and a time range
describes that better than a thousand identical rows — which would also bury
everything else in the live stream.

A recurrence that is *worse* than the original raises the stored severity; the
reverse does not lower it. The peak is what an analyst needs to see.

---

## Task lifecycle

```
queued → dispatched → running → completed
                              ↘ failed
   ↓            ↓
expired    cancelled
```

- **Claim tokens** make a duplicate report recognizable. An endpoint that
  finished and lost the response would otherwise re-run on reconnect — for a
  remediation, that means doing it twice. A repeat report on a terminal task is
  **accepted and ignored**, not rejected.
- **Uncollected tasks expire.** A laptop back from three weeks of leave must not
  be ambushed by a scan somebody queued and forgot. State-changing operations
  get much shorter TTLs (isolation: 1 hour) because an approval reflects a
  judgement about the endpoint at a moment in time.
- **Cancelling a running task does not interrupt the endpoint.** Stopping a
  remediation halfway is more dangerous than letting it finish and verify; the
  cancellation prevents a retry and records intent.
- **Devices that cannot take a task are skipped with a reason**, not failed. A
  fleet-wide scan should scan the rest and say what it left out.

Two independent authorization checks on dispatch: the **permission** ("may this
role do this kind of thing") and the **role rank** ("is this role senior enough
for this particular operation"). An analyst holds `scan:run` and may queue a
quick scan, but a fleet-wide deep scan is a capacity decision needing a manager.

---

## Live monitoring

The stream is a **view, not a message broker**.

Everything on it is already durably recorded — heartbeats, events, task
transitions, findings. The stream only makes it *timely*. A console that missed
frames re-reads `GET /monitoring/snapshot` rather than replaying a backlog of
events that have since been superseded.

That framing is what permits the two properties that matter under load:

- **Publishing never blocks on a slow reader.** A console that stops reading — a
  slept laptop, a throttled browser tab — must not stall the fan-out.
- **A subscriber that cannot keep up is dropped**, not buffered without bound.
  Reconnect-and-resnapshot is cheaper and more correct.

Subscribers are indexed **by organization**, so a fan-out only ever considers one
tenant's consoles. A bug in the per-subscriber filter can leak within an
organization; it cannot leak across one.

### The WebSocket

- The token arrives as a **query parameter**, because browsers cannot set headers
  on a WebSocket handshake. That is a real weakness — query strings reach access
  and proxy logs — so it is mitigated rather than ignored: the token is
  short-lived, verified exactly like an HTTP one, the account is re-read from
  the database, and **connections are capped at one hour**. Long-lived sockets
  otherwise outlive the authorization that opened them.
- **Inbound frames are drained and discarded.** This socket is an output channel.
  Treating a client frame as a command would create a second control path
  bypassing the HTTP API's permission checks and audit trail.
- **Idle pings** every 25s, because a socket carrying no traffic is
  indistinguishable from one whose TCP connection died silently.

### The event-bus bridge

`EventBusBridge` republishes internal agent events onto the stream. It forwards
**four named topics, never a wildcard** — most internal payloads were written
for other Python code, not for a customer-facing socket — and additionally
strips `raw_data`, `cmdline`, credentials and similar from what it does forward.

An event with **no `organization_id` is dropped, not broadcast.** Most internal
events are process-scoped and have no tenant; sending one to every console would
put one customer's operational detail on another's screen.

`stop()` exists and is called at shutdown because the event bus is a
process-wide singleton holding handler references indefinitely. A bridge left
subscribed across a restarted lifespan forwards every event twice — which reads
to an analyst as the alert genuinely firing again.

---

## Rate limiting

`RateLimitTier.ENDPOINT_AGENT` was added because device telemetry is not human
traffic: a thousand endpoints heartbeating once a minute through one NATed
office address is 1000 req/min from a single IP.

So the per-IP allowance is very high and the **per-credential allowance is the
meaningful limit** — scoped to one device, so a single misbehaving or
compromised agent is throttled without taking its whole site off the management
plane.

`/endpoint/enroll` and `/endpoint/credential/*` are classified as
`AUTHENTICATION` instead: enrolment is unauthenticated and mints an identity, so
it is throttled like a login.

---

## Where things live

| Concern | Module |
|---|---|
| Operation allowlist | `app/management/operations.py` |
| Enrollment, credentials, device auth | `app/management/enrollment.py` |
| Task queue | `app/management/task_queue.py` |
| Groups, heartbeats, events, fleet view | `app/management/fleet.py` |
| WebSocket fan-out | `app/monitoring/hub.py` |
| Event-bus bridge, publish helper | `app/monitoring/publisher.py` |
| Device authentication dependency | `app/api/device_deps.py` |
| Console API | `app/api/v1/endpoints/management.py` |
| Device API | `app/api/v1/endpoints/agent_gateway.py` |
| Stream + snapshot | `app/api/v1/endpoints/monitoring.py` |
| Tables | `app/models/management.py` |
| Sweeps and retention | `app/background.py` |

---

## Extending it

- **New remote capability** → add to the `operations.py` registry. A new entry is
  a new thing an administrator can cause to happen on every laptop in the
  company. Add deliberately, and set `changes_state` honestly.
- **New live topic** → add a constant in `app/monitoring/publisher.py` and
  publish through `publish_event`, which never raises into its caller.
- **Never** add a device-plane route that takes a device id as a parameter.
  Scope by `DeviceIdentity` — that is what makes "there is no filter to forget"
  true.

## Tests

- `tests/test_management_plane.py` — 69 tests: allowlist, enrollment, device
  auth, task queue, fleet.
- `tests/test_management_api.py` — 21 tests: the manager → endpoint → console
  round trip through the real ASGI stack, plane separation, error mapping.
- `tests/test_live_monitoring.py` — 22 tests: fan-out, tenant isolation,
  backpressure, bridge filtering and detachment.
