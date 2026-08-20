# AI-ESO — demo runbook

Verified working on 2026-08-13 against the live Supabase Session Pooler.

---

## Start

**1. Backend** — from `C:\Users\P Deepak\Downloads\enterprise_agent\backend`:

```bash
.venv\Scripts\python.exe -m uvicorn app.main:app --port 8001
```

Wait for `Application startup complete.` and `Agent registered` ×14.

> **Port 8001, not 8000.** Port 8000 is held by a zombie socket (owning PID
> reports as dead but still answers) left by an earlier run — reclaiming it
> needs a reboot. 8001 is also what the frontend proxy already targets, so
> nothing else has to change.

**2. Frontend** — from `C:\Users\P Deepak\Downloads\enterprise_agent`:

```bash
npm --prefix frontend run dev:renderer
```

**3. Open** — <http://localhost:5173>

## Sign in

| Email | Role | Shows |
|---|---|---|
| `admin@aieso.demo` | super_admin | Everything, including vault reveal |
| `manager@aieso.demo` | soc_manager | Can approve high-risk remediation |
| `analyst@aieso.demo` | analyst | Works the queue; **cannot** approve high risk |

Passwords were printed once when the accounts were seeded. Re-run
`seed_demo.py` to reset them and print new ones.

---

## What is real in this demo

Nothing below is fabricated. The findings came from an actual scan of this
Windows host.

- **37 findings ingested**, 2 deduplicated, 24 below the risk floor
- **8 approval requests** opened by the pipeline
- **1 incident** reconstructed, uncontained
- 57 tables, migration revision `e5a9c1f28b30`, in sync with head

---

## Suggested run of show

1. **Overview** — 37 open findings, 8 critical/high, 8 awaiting decision.
   *"Nothing executes until someone decides."*
2. **SOC** — the live queue, 14/14 agents healthy.
3. **Findings** — real Defender detections from this machine.
4. **Approvals** — open one. Evidence, risk, rollback plan, required
   permissions. Nothing has been applied to the endpoint.
5. **Investigations → New → endpoint_health** — show the plan *before*
   starting: 4 agents, `[[host, identity, patching], [compliance]]`. Point out
   the first three run concurrently.
6. **Agents** — 14 registered, health per agent.
7. **Vault** — secrets are metadata-only in the list. Reveal demands a purpose
   *and* a second factor even inside a valid session.
8. **Plugins** — *"verification establishes provenance, not behaviour."*
9. **Reports** — generate PDF and XLSX. Both open natively.

### RBAC in ten seconds

Sign in as `analyst@aieso.demo` and try to approve a high-risk item. Refused —
`MIN_ROLE_FOR_RISK` gates critical/high at soc_manager.

---

## Known limitations — say these before you are asked

**The Groq API key is rate-limited (HTTP 429).** The AI narration layer is
therefore degraded: the Security Assistant and report narratives fall back to
deterministic answers built from recorded data. This is by design — the LLM is
advisory, and the platform never blocks security work on it. Every figure shown
is computed from the database either way, and `explanation_ai_generated` /
`llm_used` say which happened. A fresh key or a reset quota restores narration
with no code change.

**No devices enrolled.** Fleet and device pages render but are empty — no
endpoint agent has enrolled against this server.

**Knowledge base is empty** (0 documents), so RAG search correctly returns
`is_empty: true` rather than answering from a weak hit.

**No notification channels configured**, so `covers_critical` is false and the
Alerts page says a critical alert would reach nobody. That is the honest state,
not a bug.

**Port 8000 is unusable** until a reboot — see above.

---

## If something breaks mid-demo

- **Frontend shows stale/failed calls** — the vite proxy targets `127.0.0.1:8001`.
  Confirm the backend is actually listening there; a backend that failed to bind
  exits quietly and the console keeps serving cached state.
- **`/api/v1/health`** returns `status: ok` with `database: ok` when healthy,
  `degraded` when not. **`/api/v1/health/ready`** returns 503 when a dependency
  is down.
- **Everything is additive.** No demo step deletes data or applies a change to
  the endpoint.
