from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Optional

from app.agents.quantum import pqc
from app.agents.windows_api import WindowsAPI
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)

# A secret read this many times without ever being rotated is worth a look —
# not because volume is itself bad, but because a heavily used credential is
# the one whose compromise costs most and whose rotation is most often deferred.
_HIGH_USE_THRESHOLD = 500


class SecureVaultAgent(BaseAgent):
    """
    Audits the vault as an asset.

    Storing and retrieving secrets is `VaultService`, called directly on the
    request path — a caller who needs a credential needs it now, not after a
    dispatch round trip.

    What an agent contributes is the view across the whole vault that no single
    read can see: credentials past their rotation age, secrets still wrapped
    under a retired key, refused accesses that nobody looked at. Those are
    findings in the ordinary sense, and they are exactly what goes unnoticed
    because each individual read succeeds.

    The agent never decrypts anything. It reasons over metadata only, so a bug
    here cannot become a disclosure.

    Payload:
      payload["secrets"]        — secret metadata, as dicts (never values)
      payload["stats"]          — the output of `VaultService.stats`
      payload["denied_recent"]  — count of recent refused accesses
    """

    agent_type = "secure_vault"
    version = "1.0.0"
    capabilities = [
        "secret_storage",
        "envelope_encryption",
        "key_rotation",
        "document_protection",
        "access_auditing",
        "rotation_governance",
    ]

    def __init__(self, windows_api: Optional[WindowsAPI] = None) -> None:
        super().__init__()
        # Accepted for signature parity with the scanning agents; unused,
        # because this agent does not read the host.
        self._windows_api = windows_api

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        secrets = self._parse(task.payload.get("secrets"))
        stats = task.payload.get("stats") if isinstance(task.payload.get("stats"), dict) else {}

        overdue = [s for s in secrets if s.get("is_overdue_for_rotation")]
        if overdue:
            yield self._overdue_rotation(overdue, len(secrets))

        stale_key = int(stats.get("stale_key_versions") or 0)
        if stale_key:
            yield self._stale_key_wrapping(stale_key, stats)

        unrestricted = [
            s for s in secrets
            if s.get("is_active") and not (s.get("allowed_roles") or [])
        ]
        if unrestricted:
            yield self._unrestricted_secrets(unrestricted, len(secrets))

        denied = int(task.payload.get("denied_recent") or stats.get("denied_accesses") or 0)
        if denied:
            yield self._denied_accesses(denied)

        expired = [s for s in secrets if self._is_expired(s.get("expires_at"))]
        if expired:
            yield self._expired_secrets(expired)

        if stats and not stats.get("pqc_available", True):
            yield self._pqc_unavailable()

    # ------------------------------------------------------------------

    @staticmethod
    def _overdue_rotation(overdue: list[dict[str, Any]], total: int) -> AgentFinding:
        heavily_used = [
            s for s in overdue if int(s.get("access_count") or 0) >= _HIGH_USE_THRESHOLD
        ]
        # A widely used stale credential is worse than a dormant one: more
        # systems depend on it, so its compromise reaches further and its
        # rotation has been deferred by more people.
        severity = "high" if heavily_used else "medium"

        return AgentFinding(
            finding_type="compliance_gap",
            severity=severity,
            title=f"{len(overdue)} vault secret(s) are past their rotation age",
            description=(
                f"{len(overdue)} of {total} stored secrets have not been rotated "
                f"within their configured period:\n\n"
                + "\n".join(
                    f"  • {s.get('name')} — last rotated "
                    f"{(s.get('last_rotated_at') or 'never')[:10]}, "
                    f"read {s.get('access_count', 0)} time(s)"
                    for s in overdue[:20]
                )
                + (f"\n  … and {len(overdue) - 20} more" if len(overdue) > 20 else "")
                + "\n\nA credential's exposure grows with its age: every system it "
                "was ever configured into, every backup it appears in, and every "
                "person who has held it since remains a path to it."
                + (
                    f"\n\n{len(heavily_used)} of these are read heavily, so more "
                    f"depends on them and rotating will need coordination."
                    if heavily_used
                    else ""
                )
            ),
            raw_data={
                "overdue_count": len(overdue),
                "total_secrets": total,
                # Names and counts only. This agent never handles values.
                "secrets": [
                    {
                        "name": s.get("name"),
                        "last_rotated_at": s.get("last_rotated_at"),
                        "access_count": s.get("access_count"),
                    }
                    for s in overdue[:50]
                ],
            },
            asset_path="Vault\\rotation",
            confidence_score=1.0,
            tags=["vault", "rotation", "governance"],
        )

    @staticmethod
    def _stale_key_wrapping(count: int, stats: dict[str, Any]) -> AgentFinding:
        return AgentFinding(
            finding_type="quantum_risk",
            severity="medium",
            title=f"{count} secret(s) are still wrapped under a retired vault key",
            description=(
                f"A key rotation has taken place, but {count} secret(s) are still "
                f"wrapped under an older key version. The current primary is "
                f"v{stats.get('key_version')}.\n\n"
                "Those secrets remain readable, so nothing is broken — but the "
                "retired key cannot be destroyed until they are rewrapped, which "
                "means the rotation has not actually reduced exposure yet. That is "
                "the state a rotation is most often left in, because everything "
                "keeps working.\n\n"
                "Run the vault rewrap operation to complete it."
            ),
            raw_data={
                "stale_count": count,
                "primary_key_version": stats.get("key_version"),
                "algorithm": stats.get("key_algorithm"),
            },
            asset_path="Vault\\keys",
            confidence_score=1.0,
            tags=["vault", "key_rotation", "incomplete_rotation"],
        )

    @staticmethod
    def _unrestricted_secrets(
        unrestricted: list[dict[str, Any]], total: int
    ) -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="low",
            title=f"{len(unrestricted)} vault secret(s) have no role allowlist",
            description=(
                f"{len(unrestricted)} of {total} secrets rely on the vault's "
                f"default access rule rather than naming who may read them.\n\n"
                "The default is restrictive — administrator and above — so these "
                "are not exposed. But an allowlist states intent, and a secret "
                "whose intended readers were never written down tends to acquire "
                "more of them over time without anyone deciding to allow it.\n\n"
                + "\n".join(f"  • {s.get('name')}" for s in unrestricted[:20])
                + (
                    f"\n  … and {len(unrestricted) - 20} more"
                    if len(unrestricted) > 20
                    else ""
                )
            ),
            raw_data={
                "unrestricted_count": len(unrestricted),
                "total_secrets": total,
                "names": [s.get("name") for s in unrestricted[:50]],
            },
            asset_path="Vault\\access_control",
            confidence_score=1.0,
            tags=["vault", "access_control", "least_privilege"],
        )

    @staticmethod
    def _denied_accesses(count: int) -> AgentFinding:
        return AgentFinding(
            finding_type="identity_risk",
            # Not critical on its own: a denial is the control working. It is
            # reported because a pattern of them is what an intrusion looks
            # like from the vault's side, and nothing else surfaces it.
            severity="medium",
            title=f"{count} vault access attempt(s) were refused",
            description=(
                f"{count} attempt(s) to read a secret were denied.\n\n"
                "Each refusal means the control worked. A run of them means "
                "something is repeatedly asking for credentials it is not "
                "entitled to — a misconfigured integration, or an account being "
                "used by someone other than its owner.\n\n"
                "Review the vault access log, filtering on denied outcomes, and "
                "check which actor and purpose they came from."
            ),
            raw_data={"denied_count": count},
            asset_path="Vault\\access_log",
            confidence_score=0.85,
            tags=["vault", "access_denied", "investigate"],
        )

    @staticmethod
    def _expired_secrets(expired: list[dict[str, Any]]) -> AgentFinding:
        return AgentFinding(
            finding_type="misconfiguration",
            severity="medium",
            title=f"{len(expired)} vault secret(s) have passed their expiry",
            description=(
                f"{len(expired)} secret(s) are past the expiry date recorded for "
                f"them and will now be refused on read:\n\n"
                + "\n".join(f"  • {s.get('name')}" for s in expired[:20])
                + "\n\nAnything still configured to use them is failing, or about "
                "to. Rotate them or extend the expiry deliberately."
            ),
            raw_data={"expired": [s.get("name") for s in expired[:50]]},
            asset_path="Vault\\expiry",
            confidence_score=1.0,
            tags=["vault", "expired", "availability"],
        )

    @staticmethod
    def _pqc_unavailable() -> AgentFinding:
        return AgentFinding(
            finding_type="quantum_risk",
            severity="high",
            title="The vault cannot use post-quantum key wrapping",
            description=(
                "Post-quantum primitives are unavailable in this deployment, so "
                "the vault cannot create or rotate keys.\n\n"
                "Existing secrets remain readable if their keys were created "
                "while the primitives were present. New secrets cannot be stored.\n\n"
                f"Reason: {pqc.PQC_UNAVAILABLE_REASON or 'unknown'}\n\n"
                "Install the 'quantcrypt' package to restore ML-KEM support."
            ),
            raw_data=pqc.capability_report(),
            asset_path="Vault\\crypto",
            confidence_score=1.0,
            tags=["vault", "post_quantum", "degraded"],
        )

    # ------------------------------------------------------------------

    @staticmethod
    def _parse(raw: Any) -> list[dict[str, Any]]:
        if not isinstance(raw, (list, tuple)):
            return []
        return [item for item in raw if isinstance(item, dict)]

    @staticmethod
    def _is_expired(value: Any) -> bool:
        if not isinstance(value, str) or not value.strip():
            return False
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return False
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed < datetime.now(timezone.utc)

    async def health_check(self) -> dict[str, Any]:
        capability = pqc.capability_report()
        return {
            # Healthy without PQC: existing secrets stay readable and the agent
            # itself works. The degraded flag and the finding above carry the
            # real signal, and marking it unhealthy would take it out of the
            # registry rather than surfacing the problem where it is actionable.
            "healthy": True,
            "agent_type": self.agent_type,
            "version": self.version,
            "reads_host": False,
            "handles_plaintext": False,
            "pqc_available": capability["pqc_available"],
            "kem_algorithm": capability.get("kem_algorithm"),
            "degraded": not capability["pqc_available"],
            "degraded_reason": capability.get("pqc_unavailable_reason"),
            "metrics": self._metrics.to_dict(),
        }
