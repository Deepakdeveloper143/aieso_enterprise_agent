from __future__ import annotations

from app.agents.windows_api import PSCommand

# Network inventory commands. Like every other PSCommand these are frozen
# module-level constants: no caller-supplied value is ever interpolated into a
# PowerShell expression, which is what makes injection unreachable here.

PS_DNS_CACHE = PSCommand(
    name="dns_cache",
    script=(
        "Get-DnsClientCache -ErrorAction SilentlyContinue | "
        "Select-Object Entry,Name,Type,Status,TimeToLive,Data | "
        "ConvertTo-Json -Compress"
    ),
)

PS_DNS_SERVERS = PSCommand(
    name="dns_servers",
    script=(
        "Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.ServerAddresses.Count -gt 0 } | "
        "Select-Object InterfaceAlias,InterfaceIndex,"
        "@{N='Servers';E={$_.ServerAddresses -join ','}} | ConvertTo-Json -Compress"
    ),
)

PS_NET_ADAPTERS = PSCommand(
    name="net_adapters",
    script=(
        "Get-NetAdapter -ErrorAction SilentlyContinue | "
        "Select-Object Name,InterfaceDescription,Status,LinkSpeed,MacAddress,"
        "InterfaceIndex,Virtual | ConvertTo-Json -Compress"
    ),
)

PS_IP_INTERFACES = PSCommand(
    name="ip_interfaces",
    script=(
        "Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Select-Object InterfaceAlias,InterfaceIndex,Forwarding,Dhcp,ConnectionState | "
        "ConvertTo-Json -Compress"
    ),
)

PS_NET_ROUTES = PSCommand(
    name="net_routes",
    script=(
        "Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } | "
        "Select-Object InterfaceAlias,NextHop,RouteMetric,InterfaceMetric | "
        "ConvertTo-Json -Compress"
    ),
)

PS_FIREWALL_OUTBOUND_ALLOW = PSCommand(
    name="firewall_outbound_allow",
    script=(
        "Get-NetFirewallRule -Enabled True -Direction Outbound -Action Allow "
        "-ErrorAction SilentlyContinue | Select-Object -First 500 "
        "Name,DisplayName,Profile | ConvertTo-Json -Compress"
    ),
)

PS_SMB_SHARES = PSCommand(
    name="smb_shares",
    script=(
        "Get-SmbShare -ErrorAction SilentlyContinue | "
        "Select-Object Name,Path,Description,ShareType | ConvertTo-Json -Compress"
    ),
)

PS_PROXY_SETTINGS = PSCommand(
    name="proxy_settings",
    script=(
        "Get-ItemProperty -Path "
        "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' "
        "-ErrorAction SilentlyContinue | "
        "Select-Object ProxyEnable,ProxyServer,AutoConfigURL | ConvertTo-Json -Compress"
    ),
)
