from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from app.agents.network.scanners.base import (
    BaseScanner,
    ScannerContext,
    classify_address,
    looks_like_dga,
)
from app.agents.network.windows_commands import PS_DNS_CACHE, PS_DNS_SERVERS
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Public resolvers. Not malicious, but a host configured to bypass internal
# DNS also bypasses whatever inspection and blocklisting runs there.
_PUBLIC_RESOLVERS: dict[str, str] = {
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    "4.2.2.1": "Level3", "4.2.2.2": "Level3",
}

# TLDs with negligible legitimate enterprise use and heavy abuse in phishing
# and malware distribution, largely because registration is free or near-free.
_HIGH_ABUSE_TLDS: frozenset[str] = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link",
    "work", "surf", "rest", "cyou", "buzz", "monster", "quest",
})

# Dynamic DNS providers, routinely used to give malware a stable name while
# rotating the underlying address.
_DYNAMIC_DNS_SUFFIXES: tuple[str, ...] = (
    "no-ip.org", "no-ip.com", "ddns.net", "hopto.org", "zapto.org",
    "serveo.net", "duckdns.org", "dynu.com", "sytes.net", "myftp.org",
    "servehttp.com", "serveftp.com", "redirectme.net", "ngrok.io",
    "ngrok-free.app", "trycloudflare.com", "loca.lt", "localtunnel.me",
)

_MAX_REPORTED = 25


class DNSScanner(BaseScanner):
    """
    Inspects the DNS client cache and resolver configuration for indicators of
    algorithmically generated domains, dynamic DNS use, high-abuse TLDs, and
    resolver settings that bypass enterprise inspection.
    """

    name = "dns"
    description = "DNS cache and resolver configuration analysis"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        async for finding in self._scan_cache(ctx):
            yield finding
        async for finding in self._scan_resolvers(ctx):
            yield finding

    async def _scan_cache(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        entries = await ctx.windows_api.run_powershell(PS_DNS_CACHE)
        if not entries:
            return

        dga: list[dict[str, Any]] = []
        dynamic: list[dict[str, Any]] = []
        abusive: list[dict[str, Any]] = []
        seen: set[str] = set()

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("Name") or entry.get("Entry") or "").strip().lower().rstrip(".")
            if not name or name in seen:
                continue
            seen.add(name)

            record = {"hostname": name, "data": str(entry.get("Data") or "")[:200]}

            if any(name == s or name.endswith("." + s) for s in _DYNAMIC_DNS_SUFFIXES):
                dynamic.append(record)
                continue

            tld = name.rsplit(".", 1)[-1] if "." in name else ""
            if tld in _HIGH_ABUSE_TLDS:
                abusive.append(record)
                continue

            is_dga, reason = looks_like_dga(name)
            if is_dga:
                dga.append({**record, "reason": reason})

        if dga:
            yield AgentFinding(
                finding_type="suspicious_dns",
                severity="medium",
                title=f"Algorithmically generated domain names in the DNS cache ({len(dga)})",
                description=(
                    f"{len(dga)} cached hostname(s) have the statistical profile of "
                    f"algorithmically generated domains:\n\n"
                    + "\n".join(f"  • {d['hostname']} — {d['reason']}" for d in dga[:15])
                    + (f"\n  … and {len(dga) - 15} more" if len(dga) > 15 else "")
                    + "\n\nMalware families use domain generation algorithms to produce a "
                    "large rotating set of rendezvous names, so that blocking any single "
                    "domain does not sever command and control.\n\n"
                    "This is a statistical heuristic. Content delivery networks and cloud "
                    "providers generate long random-looking hostnames legitimately; the "
                    "best-known of those are excluded, but others will appear here."
                ),
                raw_data={"count": len(dga), "domains": dga[:_MAX_REPORTED]},
                mitre_tactic="Command and Control",
                mitre_technique="T1568.002",
                asset_path=dga[0]["hostname"],
                confidence_score=0.5,
                tags=["dns", "dga", "heuristic", "network"],
            )

        if dynamic:
            yield AgentFinding(
                finding_type="suspicious_dns",
                severity="medium",
                title=f"Dynamic DNS and tunnelling hostnames resolved ({len(dynamic)})",
                description=(
                    f"The host resolved {len(dynamic)} name(s) belonging to dynamic DNS or "
                    f"tunnelling providers:\n\n"
                    + "\n".join(f"  • {d['hostname']}" for d in dynamic[:15])
                    + (f"\n  … and {len(dynamic) - 15} more" if len(dynamic) > 15 else "")
                    + "\n\nThese services give an operator a stable hostname while the "
                    "underlying address rotates, and tunnelling providers expose internal "
                    "services through an outbound connection that bypasses inbound firewall "
                    "policy. Both have legitimate uses in development work, so confirm "
                    "intent rather than assuming compromise."
                ),
                raw_data={"count": len(dynamic), "domains": dynamic[:_MAX_REPORTED]},
                mitre_tactic="Command and Control",
                mitre_technique="T1568",
                asset_path=dynamic[0]["hostname"],
                confidence_score=0.7,
                tags=["dns", "dynamic_dns", "tunnelling", "network"],
            )

        if abusive:
            yield AgentFinding(
                finding_type="suspicious_dns",
                severity="low",
                title=f"Resolved domains in high-abuse top-level domains ({len(abusive)})",
                description=(
                    f"{len(abusive)} resolved name(s) sit in top-level domains with high "
                    f"observed abuse rates:\n\n"
                    + "\n".join(f"  • {d['hostname']}" for d in abusive[:15])
                    + (f"\n  … and {len(abusive) - 15} more" if len(abusive) > 15 else "")
                    + "\n\nThese TLDs are disproportionately represented in phishing and "
                    "malware distribution, largely because registration is free or "
                    "near-free. This is weak evidence on its own and is most useful as "
                    "corroboration alongside another signal."
                ),
                raw_data={"count": len(abusive), "domains": abusive[:_MAX_REPORTED]},
                mitre_tactic="Command and Control",
                mitre_technique="T1071.004",
                asset_path=abusive[0]["hostname"],
                confidence_score=0.35,
                tags=["dns", "high_abuse_tld", "low_confidence", "network"],
            )

    async def _scan_resolvers(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        interfaces = await ctx.windows_api.run_powershell(PS_DNS_SERVERS)
        if not interfaces:
            return

        for interface in interfaces:
            if not isinstance(interface, dict):
                continue
            servers = [s.strip() for s in str(interface.get("Servers") or "").split(",") if s.strip()]
            if not servers:
                continue

            alias = interface.get("InterfaceAlias") or "unknown interface"
            public = [s for s in servers if s in _PUBLIC_RESOLVERS]
            external_unknown = [
                s for s in servers
                if s not in _PUBLIC_RESOLVERS and classify_address(s) == "public"
            ]

            if external_unknown:
                yield AgentFinding(
                    finding_type="misconfiguration",
                    severity="high",
                    title=f"Interface '{alias}' uses an unrecognized external DNS resolver",
                    description=(
                        f"The interface '{alias}' is configured to use "
                        f"{', '.join(external_unknown)} for name resolution.\n\n"
                        f"These are public addresses that do not correspond to a well-known "
                        f"resolver. An attacker-controlled resolver can silently redirect any "
                        f"hostname to infrastructure of their choosing, which subverts every "
                        f"protection that depends on resolving the right address.\n\n"
                        f"Verify this configuration was made deliberately."
                    ),
                    raw_data={
                        "interface": alias,
                        "servers": servers,
                        "unrecognized": external_unknown,
                    },
                    mitre_tactic="Command and Control",
                    mitre_technique="T1071.004",
                    asset_path=str(alias),
                    confidence_score=0.75,
                    tags=["dns", "resolver_hijack", "network"],
                )
            elif public:
                yield AgentFinding(
                    finding_type="policy_violation",
                    severity="low",
                    title=f"Interface '{alias}' bypasses internal DNS",
                    description=(
                        f"The interface '{alias}' resolves names using "
                        + ", ".join(f"{s} ({_PUBLIC_RESOLVERS[s]})" for s in public)
                        + ".\n\nThese are reputable public resolvers, so this is a policy "
                        "matter rather than a compromise. It does mean the endpoint bypasses "
                        "internal DNS, and with it any blocklisting, logging, or split-horizon "
                        "resolution that runs there — removing a detection surface for "
                        "command-and-control lookups."
                    ),
                    raw_data={"interface": alias, "servers": servers, "public_resolvers": public},
                    asset_path=str(alias),
                    confidence_score=1.0,
                    tags=["dns", "policy", "network"],
                )
