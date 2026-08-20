# Cloud Security agent

Read-only posture checks for AWS and Azure. Registered as `cloud_security`;
reachable through the `cloud_posture` investigation playbook.

## The one rule

**It never fabricates a cloud result.** A provider with no SDK or no
credentials produces a `NOT_CONFIGURED` finding that says exactly what to
configure — not an empty scan that a console renders as "cloud is clean".

Inventing "all buckets private" for an account nobody queried is the single
most dangerous thing a cloud security tool can do, because it manufactures
assurance about infrastructure that was never looked at. So readiness is a
precondition, checked with local network-free calls, and reported honestly.

## Verification status

| Path | Status |
|---|---|
| SDK / credential detection | **VERIFIED** (11 tests) |
| `NOT_CONFIGURED` behaviour | **VERIFIED** |
| No-fabrication guarantee | **VERIFIED** |
| AWS check *structure* (stubbed boto3) | **VERIFIED** |
| boto3 / Azure against a **live account** | **NOT VERIFIED** — no cloud credentials in this environment |

The cloud-API code is written to the documented boto3 / Azure SDK shapes and
exercised structurally by tests that stub the client. It has **not** run
against a real account here. This is stated in the agent's docstring, its
`health_check().scope`, and every relevant test — a reviewer is never left to
assume the live path was proven.

## Readiness (`detect.py`)

- **AWS** — `boto3` importable *and* `boto3.Session().get_credentials()`
  resolves (the standard chain: env vars, shared config, profile, instance
  role). The probe is local and makes no network call; whether the credentials
  actually work is discovered on the first real request and reported as a scan
  error, never a fabricated pass.
- **Azure** — the SDK importable *and* all four service-principal variables
  present: `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
  `AZURE_SUBSCRIPTION_ID`. A partial set is a misconfiguration, not a usable
  credential.

## Checks (read-only — list / get / describe only)

**AWS** — root account MFA; IAM access-key age (>90 days); S3 public-access
block and default encryption; security groups exposing sensitive ports
(SSH/RDP/DB/Redis/Mongo/ES) to `0.0.0.0/0`; multi-region CloudTrail presence.

**Azure** — storage-account public blob access and HTTPS-only enforcement;
Defender for Cloud pricing tier per resource type.

Each check is independently guarded: a role scoped to S3 but not IAM still gets
its S3 findings, and the denied IAM check becomes a **coverage-gap finding**,
never a silent pass.

## Optional dependencies

Declared commented-out in `requirements.txt`. The agent imports them lazily and
runs fine without them. To enable scanning:

```
pip install boto3 azure-identity azure-mgmt-storage azure-mgmt-security azure-mgmt-network
```

Then supply **read-only** credentials (AWS: any read-only policy; Azure: Reader
+ Security Reader). Nothing this agent does requires write access.

## Tests

`tests/test_cloud_agent.py` — 11: detection, `NOT_CONFIGURED`, provider
narrowing, health-check honesty, and the AWS checks via a stubbed boto3 session
(root MFA, key age, open admin port, unencrypted bucket, denied-check-becomes-
gap, clean-account-yields-nothing).

## Remaining

- **Live-credential verification.** The boto3/Azure paths need one run against
  a real read-only account to move from NOT VERIFIED to VERIFIED. **External
  requirement**, not code work.
- GCP is not implemented — no request for it and no SDK present.
