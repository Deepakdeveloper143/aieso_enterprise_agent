# Notification, Secure Vault, and Plugin

Three subsystems that hold or move things the rest of the platform depends on:
alerts, credentials, and third-party code.

Each ships as a *service* used on the request path plus an *agent* that audits
the subsystem. The split is consistent across all three, and for the same
reason: sending an alert, reading a credential, and verifying a signature all
have to happen when they are needed, while the questions nobody asks — is
anything actually being delivered, is anything overdue for rotation, what did we
grant that plugin two years ago — have no natural moment and go unexamined.

---

## Secure Vault

### Envelope encryption, so rotation is affordable

Each secret gets its own data key, established with **ML-KEM** and used with
**AES-256-GCM**. That data key is wrapped by an organization key-encryption key
(KEK), whose own secret material is sealed by the configured `KeyProvider`.

The structure exists for one reason: rewrapping data keys takes seconds, where
re-encrypting every stored secret does not. A rotation that is expensive is a
rotation nobody performs.

Rotation is also **lazy and incremental**. Each secret records which key version
wrapped it, so a partial rewrap is a normal state rather than a broken one, and
a tenant with thousands of secrets does not need one enormous transaction.

### The root key's ceiling is stated, not implied

`DerivedKeyProvider` roots the vault in `SECRET_KEY` via HKDF. This means
**anyone who can read `SECRET_KEY` can open the vault** — a reasonable trade for
a self-contained or air-gapped install, and an unreasonable one for a deployment
under a regulatory obligation.

`KeyProvider` is the documented seam. An HSM or KMS implementation changes
nothing else in the vault.

A changed `SECRET_KEY` raises `VaultSealError` specifically, because the remedy
— restore the previous key — is not what a generic decryption failure suggests,
and the alternative reading ("the data is corrupt") sends someone to restore a
backup they do not need.

### Envelopes are bound to the row that holds them

The secret's name is bound in as AES-GCM associated data, and at decrypt time
the context comes from **the row's own identity**, never from inside the
envelope.

That direction matters. An attacker with database write access who copies a
high-value ciphertext into a low-privilege row would otherwise read it through
weaker access rules; because the row supplies a context the envelope was not
sealed against, decryption fails. Storing the context alongside the ciphertext
would move both together and prove nothing.

### Plaintext leaves through exactly one method

`read_secret` produces values. Listings, stats, health checks, metrics, and
`__repr__` carry metadata only — `SecretMetadata` structurally cannot hold a
plaintext, so there is no incidental path by which a secret reaches a log line
or a traceback.

### Access control, and every access logged

- No allowlist means **administrator or above**. The restrictive default is
  deliberate: the failure mode of a permissive one is silent and total.
- A **non-user caller** (a service, an agent) is admitted only when the secret
  names its role explicitly. Machine callers have no rank to compare, and
  defaulting them to allowed would make every internal component a universal
  reader.
- `VaultAccessLog` is separate from the general audit trail because it is the
  record an auditor asks for first, and reconstructing it by scanning the whole
  trail is both slow and easy to get subtly wrong.
- **Refusals are logged as prominently as successes.** A denied read is the more
  interesting event.
- Deleting a secret destroys the ciphertext but **keeps the row**, so the
  history of who read it while it existed survives.

### Recovery identifiers are lookup tokens, not keys

Only the digest is stored, and recovery additionally requires authentication and
authorization. A recovery id travels in tickets and URLs; making it sufficient
to open a document would mean anyone who ever saw one holds decryption authority
forever.

Recovered documents are integrity-checked after decryption. That is not
redundant with the AEAD tag: the tag proves the ciphertext was not altered, this
proves the bytes handed back are the bytes that went in.

---

## Notification

### Nothing sensitive leaves the trust boundary

An alert lands in inboxes, chat rooms, SMS gateways, and third-party webhook
endpoints — none under the customer's control, several indexed and searchable,
all outliving the incident.

So the payload is deliberately thin: **what happened, how bad, and a link back
into the console** where the evidence lives behind authentication.

`redact()` enforces this at the channel boundary rather than trusting each
caller, because the one caller who forgets is the one that mails a credential to
a distribution list. It catches bearer tokens, JWTs, provider API keys, AI-ESO's
own enrollment and device credentials, recovery ids, private key headers,
`key=value` credential pairs, and long hex runs. `Message.build` is the only
constructor, so unredacted text cannot reach a provider.

SMS is thinnest of all — severity and title only. It reaches a device that may
be unlocked on a desk and travels through carriers with no confidentiality
guarantee.

### Credentials live in the vault, not in channel config

`create_channel` **refuses credential-shaped configuration keys outright**.
Channel config is not encrypted; this is the moment to say no, rather than after
it is in every backup and every `SELECT *`.

A channel references a vault secret by name, and the sender reads it **per
delivery** under an audited access. A rotated credential then takes effect on the
next send rather than at the next restart, and a revoked one stops working
immediately — which is the whole point of revoking it.

### The alert is recorded before anything is sent

A failed delivery must not lose the fact that something happened. The console
reads the table rather than depending on email having worked.

### Repeats are folded, not resent

An alert firing five hundred times is one alert with a count and a 30-minute
suppression window. The failure this prevents is not noise for its own sake — it
is a channel muted on Tuesday and a real alert missed on Thursday.

A recurrence *worse* than the original raises severity; the reverse does not
lower it.

### Failure handling

- Retryable and permanent failures are distinguished. Retrying a bad address
  forever costs a channel its retry budget and never succeeds.
- A channel failing **10 consecutive deliveries is disabled**, because a dead
  webhook otherwise consumes the budget a working channel's transient failure
  needs — and keeps failing silently while everyone assumes alerts land.
- Delivery is recorded **per channel**, because an alert going to four channels
  can succeed on three, and a single status would have to pick one story.
- Retries are driven by a background sweep, not an in-process timer: a retry
  scheduled in fifteen minutes must survive a restart.

---

## Plugin

### What verification establishes — and what it does not

This is the most important thing in the subsystem, and the thing most often
assumed wrongly. It is stated in the code, on the consent screen, and in the
agent's health check.

Verifying a signature proves **provenance**: this manifest came from the holder
of this key and has not been altered since. It proves **nothing about
behaviour**.

In-process Python plugins hold the full authority of the process — the database
session, vault key material, the network. `import` is not a security boundary,
and no arrangement of decorators or capability objects makes it one: a plugin can
reach around any of them through module globals or a C extension.

So the honest position: **installing a plugin means trusting its author with the
declared permissions.** Declared permissions bound what the platform *hands* a
plugin; they are not a confinement guarantee against a hostile one. Claiming
otherwise would be the more comfortable thing to write and would mislead exactly
the person deciding whether to install something.

### Two independent gates, both required

1. **Valid signature** — the manifest came from that key and was not altered.
2. **Trusted key** — an operator explicitly accepted that fingerprint.

The second gate is the one that matters. Signature verification alone is a
common and comfortable mistake: it feels like security while admitting every
package that took the trouble to self-sign.

Signature is checked **first**, so a tampered package from an untrusted key is
reported as tampered rather than merely unknown.

### Permissions are closed and must be scoped

A plugin cannot invent a permission name that sounds narrow while meaning broad.
`read:vault_secret` and `network:egress` must **enumerate** the specific secrets
and hosts they need — an empty scope list is a request for all of them, phrased
so that it does not look like one, and is refused.

Publishers can carry a **permission ceiling**, so trust granted for a reporting
integration does not silently extend to vault access in that vendor's next
release.

The whole manifest is signed, so a permission cannot be added after review.

### Consent is structured for a decision

`describe_for_consent()` separates high-risk permissions from the rest and
explains what each actually allows. A consent screen listing ten permissions
equally is one nobody reads.

---

## Two real bugs found while building this

Both were caught by tests and are worth recording because they were subtle:

**Manifest name normalization broke signatures.** `parse` lowercased the plugin
name. Since `canonical_bytes()` is what the signature covers, a manifest
distributed as `Acme-Plugin` would be verified against `acme-plugin` — and a
perfectly valid signature would appear *forged*. The failure would have looked
like tampering. Nothing the signature covers may be rewritten on the way in;
non-canonical input is now refused instead.

**`timeout_seconds or 60` treated an explicit 0 as absent.** A manifest asking
for something impossible was accepted with a value nobody chose.

---

# The REST surfaces

Three routers expose the subsystems above. The design work in each is almost
entirely about *refusal* — every one of these endpoints hands out something
consequential, and the interesting question is never whether the happy path
works.

## Vault — `/api/v1/vault`

| Method | Path | Permission |
|---|---|---|
| GET | `/vault/secrets` | `secret:manage` |
| PUT | `/vault/secrets/{name}` | `secret:manage` |
| POST | `/vault/secrets/{name}/reveal` | **`secret:reveal`** |
| DELETE | `/vault/secrets/{name}` | `secret:manage` |
| GET | `/vault/access-log` | `secret:manage` |
| POST | `/vault/keys/rotate`, `/vault/keys/rewrap` | `secret:manage` |
| GET | `/vault/stats` | `secret:manage` |
| POST | `/vault/documents` | `secret:manage` |
| POST | `/vault/documents/recover` | `secret:manage` |

### Managing a credential and reading one are different permissions

`secret:manage` reaches administrators. `secret:reveal` reaches **nobody below
super administrator**.

An administrator routinely needs to store and rotate credentials without ever
needing to see a current value. Reading one back out is the single most
consequential read in the platform, and folding it into ordinary administration
would make every administrator's session a standing authority to exfiltrate
every credential the organization holds.

### Reveal is a POST, and that is not stylistic

A GET carrying a secret's name lands in access logs, proxy logs, browser
history, and referrer headers; it is cached by intermediaries and replayed by
anyone who presses reload. The response body of a POST goes nowhere but the
caller. The same reasoning puts the recovery identifier for
`/vault/documents/recover` in the request body rather than the path.

Three gates, all required:

1. **`secret:reveal`**, as above.
2. **A re-verified second factor** (`vault_require_mfa_for_reveal`, default on).
   A session token proves someone authenticated at some point in the last few
   hours; it does not prove the person holding it now is the account owner. A
   stolen token is the realistic path to a mass credential read, and possession
   of the enrolled device *at the moment of the read* is what makes the stolen
   token insufficient on its own.
3. **A stated purpose**, recorded permanently. It is the only thing that makes
   "this credential was read at 3am" answerable afterwards, and it cannot be
   reconstructed later.

MFA failures keep their own statuses — `MFA_REQUIRED` 401, `MFA_NOT_ENROLLED`
403, `MFA_LOCKED` 429 — because a console has to route the user to enrol, retry,
or wait, and a single 401 sends all three back to the login screen.

### The rate limit is set by blast radius, not by cost

`/vault` mutations run in their own `SECRET` tier: twenty per five minutes. The
requests are cheap to serve; what they are limited against is a compromised
administrator session walking the whole vault out of the building in under a
minute. Key rotation shares the tier because a rotation loop rewrites every
envelope the organization holds.

### Reading the access log needs `secret:manage`, not `secret:reveal`

The people responsible for noticing a suspicious read are not the people
permitted to perform one.

## Notification — `/api/v1/notifications`

The feed itself is readable at **`finding:read`**, and acknowledgement is open
to any authenticated user. Both are deliberate: an alert is something everyone
working the queue needs to see, and gating the notice behind channel
administration would mean the people responding to an incident cannot read the
notice that one occurred. Channel administration is `notification:manage`.

`POST /notifications/channels/{id}/test` sends a **real** message, dispatched at
`critical` so a channel configured for high-severity alerts does not silently
skip its own test and report success while proving nothing. The failures worth
catching — a rejected credential, a webhook that resolves but 404s, an SMTP
server that refuses STARTTLS — are exactly the ones a dry run cannot see, and
finding them during an incident is the outcome this exists to prevent. Testing a
*disabled* channel is a 409 rather than a skip, for the same reason.

Re-enabling a channel clears its consecutive-failure count. A channel disabled
after ten failures has been fixed by the time someone turns it back on, and
leaving the counter at ten would disable it again on the next transient error.

Deleting a channel leaves its delivery history, so "was anyone actually notified
during that incident" survives someone tidying up the channel list.

## Plugin — `/api/v1/plugins`

All at `plugin:manage`.

`POST /plugins/verify` is a dry run that returns the consent screen. **A refusal
is a normal answer with a 200 status**, not an error: "the signature is invalid"
and "the publisher is not trusted" call for completely different responses in a
console, and collapsing them into a 4xx would flatten the distinction the
operator needs. The status reflects whether the check ran; `verified` reflects
what it concluded.

`POST /plugins/install` refuses with **403** rather than 400 — the package is
well formed and the request understood; what failed is authorization to run this
code here.

### Consent must be echoed back

Where a manifest declares high-risk permissions, the installer has to name them
in `acknowledged_permissions`, and the list must match exactly. That echo is the
difference between an operator who read the consent screen and a script that
posted a package, and vault access granted by the second is precisely the
outcome this prevents.

`enable` defaults to **false**, so installing and activating stay separate
decisions.

### The fingerprint is checked against the key, not taken on trust

`POST /plugins/publishers` derives the fingerprint from the supplied public key
and refuses a mismatch. Accepting the caller's claim would defeat the entire
purpose of comparing fingerprints out of band. A publisher registered without a
ceiling gets an explicit `warning` in the response — an unrestricted publisher
is trusted for vault access and network egress on every package they ever sign,
which is rarely what an operator thinks they agreed to.

### Revocation disables what the key signed

`POST /plugins/publishers/{fingerprint}/revoke` withdraws trust **and disables
every plugin that fingerprint signed**, in one operation. Revoking a key while
its plugins keep running is the failure worth designing against: the operator
believes they have removed a compromised vendor, and the vendor's code is still
loaded.

Enabling a plugin re-checks the current trust table rather than believing the
`is_verified` flag written at install time. That flag records what was true
then; a plugin disabled because its publisher was revoked must not come back
with a click.

Revoked publishers stay in the listing with when and why. Removing them would
make "did we ever trust this vendor" unanswerable at exactly the moment someone
needs to ask.

### The agent finally has a caller

`POST /plugins/audit` assembles the registry into the payload `PluginAgent`
reasons over and dispatches it. Until this existed the agent had no data source
— an audit nobody runs.

It reports the granted permissions from the row rather than the manifest's
declaration, because those diverge once an upgrade asks for more than was
consented to, and what the plugin actually holds is the thing worth auditing.
Findings are returned, not persisted; acting on one goes through the scan and
approval flow like anything else.

### Two new tables

`plugin_publishers` (trust decisions, keyed on fingerprint) and
`plugin_packages` (each signed package stored verbatim). The manifest and
signature are kept as received so verification can be **repeated** later —
after a revocation, after an upgrade, during an investigation. Storing only the
result would mean the conclusion could never be rechecked, which is exactly what
an audit wants to do.

Both are organization-scoped. Trusting a vendor is a per-tenant judgement, and a
shared trust store would make one customer's decision binding on every other.

---

## Where things live

| Concern | Module |
|---|---|
| Key providers, recovery ids | `app/agents/vault/keys.py` |
| Secrets, documents, access log | `app/agents/vault/service.py` |
| Delivery channels, redaction | `app/agents/notification/channels.py` |
| Dispatch, dedupe, retries | `app/agents/notification/service.py` |
| Manifest and permissions | `app/agents/plugin/manifest.py` |
| Signature and trust | `app/agents/plugin/verification.py` |
| Plugin trust persistence | `app/agents/plugin/registry.py` |
| REST surfaces | `app/api/v1/endpoints/{vault,notifications,plugins}.py` |
| Tables | `app/models/vault.py`, `app/models/notification.py`, `app/models/plugin_registry.py` |

## Extending

- **HSM or KMS** → implement `KeyProvider`, call `set_key_provider` at startup.
  Nothing else changes.
- **New notification channel** → subclass `DeliveryChannel`. Take the credential
  as an argument; never hold a vault handle, so a channel cannot read a secret
  it was not given.
- **New plugin permission** → add to the `PluginPermission` enum and decide
  whether it belongs in `HIGH_RISK_PERMISSIONS`. If it needs a scope, enforce
  the scope in `parse` — an unscoped high-risk permission is an unbounded grant.

## Tests

- `tests/test_secure_vault.py` — 42
- `tests/test_notification_agent.py` — 40
- `tests/test_plugin_agent.py` — 50
- `tests/test_platform_service_api.py` — 42 (the REST surfaces)
