from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Optional

from app.agents.scanner_base import BaseScanner, ScannerContext

__all__ = [
    "BaseScanner",
    "ScannerContext",
    "HIGH_RISK_LISTENING_PORTS",
    "SUSPICIOUS_REMOTE_PORTS",
    "REMOTE_ACCESS_PROCESSES",
    "SHELL_PROCESSES",
    "classify_address",
    "format_endpoint",
    "is_routable",
    "shannon_entropy",
    "looks_like_dga",
    "consonant_run_length",
]

# Ports that expose remote control or file access. Reachable from an untrusted
# network, each is a direct path to the host rather than to a single service.
HIGH_RISK_LISTENING_PORTS: dict[int, tuple[str, str]] = {
    23: ("Telnet", "credentials and session data are transmitted in cleartext"),
    445: ("SMB", "file shares and, historically, wormable remote code execution"),
    3389: ("RDP", "full interactive desktop access, and a constant credential-spraying target"),
    5900: ("VNC", "full desktop control, frequently deployed without authentication"),
    5985: ("WinRM HTTP", "remote command execution over an unencrypted transport"),
    1433: ("MSSQL", "direct database access"),
    3306: ("MySQL", "direct database access"),
    5432: ("PostgreSQL", "direct database access"),
    6379: ("Redis", "unauthenticated by default, and abusable to write files"),
    27017: ("MongoDB", "direct database access"),
    135: ("RPC endpoint mapper", "service enumeration and a lateral movement entry point"),
    139: ("NetBIOS", "legacy file sharing and host enumeration"),
    21: ("FTP", "credentials transmitted in cleartext"),
    69: ("TFTP", "unauthenticated file transfer"),
    111: ("RPCbind", "service enumeration"),
}

# Destination ports that are unusual for ordinary client software and common
# for command-and-control or covert transfer.
SUSPICIOUS_REMOTE_PORTS: dict[int, str] = {
    4444: "the Metasploit default handler port",
    4445: "a common Metasploit handler port",
    1337: "a conventional backdoor listener port",
    31337: "a conventional backdoor listener port",
    6667: "IRC, historically used for botnet command and control",
    6697: "IRC over TLS, historically used for botnet command and control",
    9001: "a common Tor relay port",
    9030: "a common Tor directory port",
    9050: "the Tor SOCKS proxy port",
    9051: "the Tor control port",
    1080: "a SOCKS proxy, which can tunnel arbitrary traffic",
    8080: "an HTTP proxy or alternate web port often used to evade egress filtering",
    5555: "a common remote administration and ADB port",
}

# Interactive interpreters. One of these holding an established outbound
# connection is the shape of a reverse shell.
SHELL_PROCESSES: frozenset[str] = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "bash.exe", "sh.exe",
})

# Legitimate remote-access tools. Presence is not malicious, but unmanaged
# installs are the most common hands-on-keyboard access route in intrusions.
REMOTE_ACCESS_PROCESSES: frozenset[str] = frozenset({
    "anydesk.exe", "teamviewer.exe", "tv_w32.exe", "tv_x64.exe",
    "screenconnect.clientservice.exe", "connectwisecontrol.client.exe",
    "vncserver.exe", "winvnc.exe", "tightvnc.exe", "ultravnc.exe",
    "ammyy.exe", "aa_v3.exe", "logmein.exe", "lmiguardiansvc.exe",
    "gotoassist.exe", "dwagent.exe", "rustdesk.exe", "supremo.exe",
    "atera_agent.exe", "splashtop.exe", "radmin.exe",
})

# These are the addresses this scanner *detects*, not ones it binds.
# Bandit flags the constant for containing the pattern the detector exists
# to find, so B104 is suppressed on the line itself.
_WILDCARD_ADDRESSES = {"0.0.0.0", "::", "*", ""}  # nosec B104


def format_endpoint(address: Optional[str], port: Optional[int]) -> str:
    """
    Render an address and port unambiguously.

    IPv6 addresses contain colons, so "2603:1061:14:152::1:443" cannot be split
    back into an address and a port. RFC 3986 bracket notation keeps the two
    separable, which matters because these strings are stored as asset paths
    and fed to remediation actions.
    """
    if not address:
        return str(port or "")
    if ":" in address and not address.startswith("["):
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def classify_address(address: Optional[str]) -> str:
    """
    Categorize an IP as loopback, private, link_local, multicast, public, or unknown.

    Used to separate genuinely external traffic from ordinary LAN activity, so
    that a busy corporate network does not produce a finding per internal host.
    """
    if not address:
        return "unknown"
    cleaned = address.strip("[]").split("%")[0]
    if cleaned in _WILDCARD_ADDRESSES:
        return "wildcard"
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_reserved or ip.is_unspecified:
        return "reserved"
    return "public"


def is_routable(address: Optional[str]) -> bool:
    """True only for addresses that reach the public internet."""
    return classify_address(address) == "public"


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


_VOWELS = set("aeiouy")


def consonant_run_length(label: str) -> int:
    """Longest consecutive consonant run — pronounceable names have short ones."""
    longest = current = 0
    for char in label.lower():
        if char.isalpha() and char not in _VOWELS:
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    return longest


# Hostnames that are random by design rather than by evasion.
#
# Two groups: content delivery networks, which derive edge hostnames from
# hashes; and platform providers, which give every project a randomly generated
# subdomain. A DGA heuristic that fires on these is useless in practice — the
# hostname of any Supabase, Vercel, or Netlify project would trip it, including
# this product's own backend.
#
# Malware is hosted on these platforms too, so this trades a small amount of
# recall for the false-positive rate that makes the signal usable at all.
# Detection of those cases belongs with indicator matching, not with a
# character-distribution heuristic.
_RANDOM_BY_DESIGN_SUFFIXES: tuple[str, ...] = (
    # Content delivery and cloud edge
    "akamai.net", "akamaiedge.net", "akadns.net", "edgekey.net", "edgesuite.net",
    "cloudfront.net", "amazonaws.com", "azureedge.net", "azure.com", "windows.net",
    "cloudapp.net", "trafficmanager.net", "msedge.net", "office.net", "office.com",
    "googleusercontent.com", "gvt1.com", "gstatic.com", "1e100.net",
    "fastly.net", "fbcdn.net", "cloudflare.net", "cdn.cloudflare.net",
    "digicert.com", "llnwd.net", "b-cdn.net", "sharepoint.com", "live.com",
    # Platform providers that mint a random subdomain per project
    "supabase.co", "supabase.in", "vercel.app", "netlify.app", "netlify.com",
    "herokuapp.com", "firebaseio.com", "firebaseapp.com", "appspot.com",
    "pages.dev", "workers.dev", "onrender.com", "railway.app", "fly.dev",
    "ondigitalocean.app", "azurewebsites.net", "cloudfunctions.net", "run.app",
    "githubusercontent.com", "github.io", "gitlab.io", "blob.core.windows.net",
    "table.core.windows.net", "queue.core.windows.net", "database.windows.net",
    "rds.amazonaws.com", "elb.amazonaws.com", "execute-api.amazonaws.com",
    # Reverse lookup and internal namespaces
    "in-addr.arpa", "ip6.arpa", "local", "internal",
)

_DGA_ENTROPY_THRESHOLD = 3.6
_DGA_MIN_LABEL_LENGTH = 10
_DGA_CONSONANT_RUN = 5


def looks_like_dga(hostname: str) -> tuple[bool, str]:
    """
    Heuristic check for an algorithmically generated domain.

    Returns (verdict, reason). Deliberately conservative: CDNs and cloud
    providers generate long high-entropy hostnames legitimately, and treating
    those as malicious would make the signal useless on any real network.
    """
    if not hostname:
        return False, ""

    name = hostname.lower().rstrip(".")
    if any(name == suffix or name.endswith("." + suffix) for suffix in _RANDOM_BY_DESIGN_SUFFIXES):
        return False, ""

    parts = name.split(".")
    if len(parts) < 2:
        return False, ""

    # Assess the most specific label; the registrable domain is rarely random.
    label = parts[0]
    if len(label) < _DGA_MIN_LABEL_LENGTH:
        return False, ""
    if not re.fullmatch(r"[a-z0-9-]+", label):
        return False, ""
    # A label that is entirely hexadecimal or digits is usually a content hash
    # or a shard identifier rather than a generated command-and-control domain.
    if re.fullmatch(r"[0-9a-f]+", label) or label.isdigit():
        return False, ""

    entropy = shannon_entropy(label)
    run = consonant_run_length(label)
    vowels = sum(1 for c in label if c in _VOWELS)
    vowel_ratio = vowels / len(label)

    reasons = []
    if entropy >= _DGA_ENTROPY_THRESHOLD:
        reasons.append(f"character entropy {entropy:.2f} over {len(label)} characters")
    if run >= _DGA_CONSONANT_RUN:
        reasons.append(f"a {run}-character consonant run")
    if vowel_ratio < 0.2:
        reasons.append(f"only {vowel_ratio:.0%} vowels")

    # Require two independent signals. Any one alone fires on ordinary
    # abbreviations and product names.
    if len(reasons) >= 2:
        return True, " and ".join(reasons)
    return False, ""
