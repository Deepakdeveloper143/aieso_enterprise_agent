from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from app.agents.network.scanners.base import BaseScanner, ScannerContext, classify_address
from app.agents.network.windows_commands import (
    PS_IP_INTERFACES,
    PS_NET_ADAPTERS,
    PS_PROXY_SETTINGS,
    PS_SMB_SHARES,
)
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Adapter descriptions belonging to tunnelling and virtualization software.
# Present legitimately on many endpoints; reported so an unexpected tunnel on a
# managed host is visible.
_TUNNEL_ADAPTER_MARKERS: tuple[str, ...] = (
    "tap-windows", "tap adapter", "openvpn", "wireguard", "wintun",
    "nordlynx", "proton", "mullvad", "zerotier", "tailscale",
    "hamachi", "softether", "anyconnect", "forticlient", "pulse secure",
)

# Shares that exist by default on Windows and are not evidence of anything.
_DEFAULT_SHARES: frozenset[str] = frozenset({"admin$", "ipc$", "print$"})
_ADMIN_SHARE_SUFFIX = "$"


class InterfaceScanner(BaseScanner):
    """
    Reports host network configuration that changes the endpoint's role or
    exposure: IP forwarding, tunnel adapters, proxy hijacking, and file shares.
    """

    name = "interfaces"
    description = "Network adapter, routing, proxy, and share configuration"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        async for finding in self._scan_forwarding(ctx):
            yield finding
        async for finding in self._scan_adapters(ctx):
            yield finding
        async for finding in self._scan_proxy(ctx):
            yield finding
        async for finding in self._scan_shares(ctx):
            yield finding

    async def _scan_forwarding(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        interfaces = await ctx.windows_api.run_powershell(PS_IP_INTERFACES)
        if not interfaces:
            return

        for interface in interfaces:
            if not isinstance(interface, dict):
                continue
            forwarding = interface.get("Forwarding")
            # PowerShell reports this as "Enabled"/"Disabled" or 1/0.
            enabled = forwarding in (1, "1", "Enabled", True)
            if not enabled:
                continue

            alias = interface.get("InterfaceAlias") or "unknown"
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="high",
                title=f"IP forwarding is enabled on interface '{alias}'",
                description=(
                    f"The interface '{alias}' has IP forwarding enabled, so this host "
                    f"will route traffic between networks rather than only sending and "
                    f"receiving its own.\n\n"
                    f"On a workstation this is rarely intentional. Attackers enable "
                    f"forwarding to turn a compromised endpoint into a pivot, reaching "
                    f"network segments that should not be reachable from the attacker's "
                    f"position. Confirm this host is meant to act as a router or gateway."
                ),
                raw_data={
                    "interface": alias,
                    "interface_index": interface.get("InterfaceIndex"),
                    "forwarding": forwarding,
                    "connection_state": interface.get("ConnectionState"),
                },
                mitre_tactic="Lateral Movement",
                mitre_technique="T1090",
                asset_path=str(alias),
                confidence_score=0.85,
                tags=["pivot", "routing", "network"],
            )

    async def _scan_adapters(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        adapters = await ctx.windows_api.run_powershell(PS_NET_ADAPTERS)
        if not adapters:
            return

        active_tunnels: list[dict[str, Any]] = []
        for adapter in adapters:
            if not isinstance(adapter, dict):
                continue
            if str(adapter.get("Status") or "").lower() != "up":
                continue
            description = str(adapter.get("InterfaceDescription") or "").lower()
            name = str(adapter.get("Name") or "")
            if any(marker in description for marker in _TUNNEL_ADAPTER_MARKERS):
                active_tunnels.append({
                    "name": name,
                    "description": adapter.get("InterfaceDescription"),
                    "mac_address": adapter.get("MacAddress"),
                })

        if active_tunnels:
            yield AgentFinding(
                finding_type="policy_violation",
                severity="medium",
                title=f"Active VPN or tunnel adapter detected ({len(active_tunnels)})",
                description=(
                    f"{len(active_tunnels)} tunnelling adapter(s) are up on this host:\n\n"
                    + "\n".join(f"  • {t['name']} — {t['description']}" for t in active_tunnels)
                    + "\n\nTraffic over these adapters leaves the monitored network path, so "
                    "network-level inspection and egress policy do not apply to it. This is "
                    "expected on a device using a corporate VPN and unexpected on one that "
                    "should not be tunnelling. Confirm the tunnel is company-managed."
                ),
                raw_data={"adapters": active_tunnels},
                mitre_tactic="Command and Control",
                mitre_technique="T1572",
                asset_path=active_tunnels[0]["name"],
                confidence_score=0.9,
                tags=["vpn", "tunnel", "egress", "network"],
            )

    async def _scan_proxy(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        result = await ctx.windows_api.run_powershell(PS_PROXY_SETTINGS)
        if not result:
            return
        settings = result[0] if isinstance(result, list) else result
        if not isinstance(settings, dict):
            return

        auto_config = settings.get("AutoConfigURL")
        if auto_config:
            yield AgentFinding(
                finding_type="misconfiguration",
                severity="high",
                title="A proxy auto-configuration URL is set for the current user",
                description=(
                    f"Browser and system traffic is directed by the auto-configuration "
                    f"script at:\n\n{auto_config}\n\n"
                    f"A PAC file controls which proxy handles each destination, so whoever "
                    f"controls it can route selected traffic — banking sites, an internal "
                    f"application, or everything — through a host of their choosing. "
                    f"Attacker-set PAC URLs are a long-standing traffic interception "
                    f"technique. Verify this was set by policy."
                ),
                raw_data={"auto_config_url": str(auto_config)[:500]},
                mitre_tactic="Collection",
                mitre_technique="T1557",
                asset_path="HKCU\\...\\Internet Settings\\AutoConfigURL",
                confidence_score=0.8,
                tags=["proxy", "traffic_interception", "network"],
            )

        proxy_enabled = settings.get("ProxyEnable") in (1, "1", True)
        proxy_server = str(settings.get("ProxyServer") or "")
        if proxy_enabled and proxy_server:
            host = proxy_server.split(":")[0].split("=")[-1]
            scope = classify_address(host)
            if scope == "public":
                yield AgentFinding(
                    finding_type="misconfiguration",
                    severity="high",
                    title="System proxy points at an external host",
                    description=(
                        f"The configured proxy is '{proxy_server}', which resolves to a "
                        f"public address rather than an internal one.\n\n"
                        f"All proxied traffic passes through that host, where it can be "
                        f"observed or modified. Confirm this proxy is an approved service."
                    ),
                    raw_data={"proxy_server": proxy_server, "scope": scope},
                    mitre_tactic="Collection",
                    mitre_technique="T1557",
                    asset_path=proxy_server,
                    confidence_score=0.75,
                    tags=["proxy", "traffic_interception", "network"],
                )

    async def _scan_shares(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        shares = await ctx.windows_api.run_powershell(PS_SMB_SHARES)
        if not shares:
            return

        custom: list[dict[str, Any]] = []
        for share in shares:
            if not isinstance(share, dict):
                continue
            name = str(share.get("Name") or "")
            lowered = name.lower()
            if lowered in _DEFAULT_SHARES:
                continue
            # Drive-letter administrative shares (C$, D$) are also built in.
            if len(name) == 2 and name.endswith(_ADMIN_SHARE_SUFFIX):
                continue
            custom.append({
                "name": name,
                "path": share.get("Path"),
                "description": share.get("Description"),
            })

        if custom:
            yield AgentFinding(
                finding_type="exposed_service",
                severity="medium",
                title=f"Non-default SMB file shares are published ({len(custom)})",
                description=(
                    f"This host publishes {len(custom)} file share(s) beyond the Windows "
                    f"defaults:\n\n"
                    + "\n".join(f"  • {s['name']} → {s['path']}" for s in custom[:15])
                    + (f"\n  … and {len(custom) - 15} more" if len(custom) > 15 else "")
                    + "\n\nShares widen the host's attack surface and are a common route "
                    "for both data access and ransomware propagation. Confirm each is "
                    "required and that its permissions grant the narrowest access that works."
                ),
                raw_data={"shares": custom[:25]},
                mitre_tactic="Lateral Movement",
                mitre_technique="T1021.002",
                asset_path=custom[0]["name"],
                confidence_score=1.0,
                tags=["smb", "file_share", "attack_surface", "network"],
            )
