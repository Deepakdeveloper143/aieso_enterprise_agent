from __future__ import annotations

import json
import logging
import os
from typing import Any, AsyncIterator, Iterator

from app.agents.security.scanners.base import BaseScanner, ScannerContext
from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# Chromium-family browsers keep extensions under a predictable profile path.
_CHROMIUM_BROWSERS: tuple[tuple[str, str], ...] = (
    ("Google Chrome", r"%LOCALAPPDATA%\Google\Chrome\User Data"),
    ("Microsoft Edge", r"%LOCALAPPDATA%\Microsoft\Edge\User Data"),
    ("Brave", r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data"),
)

# Extension permissions that enable credential theft or full traffic interception.
_HIGH_RISK_PERMISSIONS: dict[str, str] = {
    "<all_urls>": "read and modify data on every website the user visits",
    "http://*/*": "read and modify data on all HTTP sites",
    "https://*/*": "read and modify data on all HTTPS sites",
    "webRequest": "intercept and inspect network requests",
    "webRequestBlocking": "block or rewrite network requests in flight",
    "cookies": "read authentication cookies for any site",
    "debugger": "attach to pages via the DevTools protocol, bypassing page isolation",
    "nativeMessaging": "communicate with native applications outside the browser sandbox",
    "proxy": "reroute all browser traffic through an arbitrary proxy",
    "history": "read the complete browsing history",
    "management": "install, disable, or remove other extensions",
    "privacy": "modify browser privacy and security settings",
}

# Combinations that together constitute a credential-interception capability.
_CRITICAL_COMBINATIONS: tuple[tuple[frozenset[str], str], ...] = (
    (
        frozenset({"cookies", "<all_urls>"}),
        "read session cookies for every site, which is sufficient to hijack "
        "authenticated sessions without knowing any password",
    ),
    (
        frozenset({"webRequest", "webRequestBlocking", "<all_urls>"}),
        "intercept, inspect, and modify all web traffic, including credentials "
        "submitted to login forms",
    ),
    (
        frozenset({"debugger", "<all_urls>"}),
        "attach a debugger to any page, giving complete control over page content "
        "and stored credentials",
    ),
)

_MAX_EXTENSIONS_PER_BROWSER = 300


class BrowserScanner(BaseScanner):
    """
    Enumerates installed Chromium-family browser extensions and reports those
    holding permissions that enable credential theft, traffic interception, or
    persistence.
    """

    name = "browser"
    description = "Browser extension permission analysis"
    requires_windows = True

    async def scan(self, ctx: ScannerContext) -> AsyncIterator[AgentFinding]:
        for browser_name, user_data_template in _CHROMIUM_BROWSERS:
            user_data = os.path.expandvars(user_data_template)
            if not os.path.isdir(user_data):
                continue
            # Reading every extension manifest is blocking I/O; do it per
            # browser in a worker thread rather than on the event loop.
            for finding in await self.run_blocking(self._scan_browser, browser_name, user_data):
                yield finding

    def _scan_browser(self, browser_name: str, user_data: str) -> list[AgentFinding]:
        findings: list[AgentFinding] = []
        for profile_dir in self._profile_directories(user_data):
            extensions_root = os.path.join(profile_dir, "Extensions")
            if not os.path.isdir(extensions_root):
                continue
            findings.extend(self._scan_extensions(browser_name, profile_dir, extensions_root))
        return findings

    @staticmethod
    def _profile_directories(user_data: str) -> Iterator[str]:
        """Chromium stores profiles as 'Default', 'Profile 1', 'Profile 2', ..."""
        try:
            entries = os.listdir(user_data)
        except (PermissionError, OSError) as exc:
            logger.debug("Cannot list browser profiles in %s: %s", user_data, exc)
            return
        for entry in entries:
            if entry == "Default" or entry.startswith("Profile "):
                full = os.path.join(user_data, entry)
                if os.path.isdir(full):
                    yield full

    def _scan_extensions(
        self, browser_name: str, profile_dir: str, extensions_root: str
    ) -> Iterator[AgentFinding]:
        try:
            extension_ids = os.listdir(extensions_root)
        except (PermissionError, OSError) as exc:
            logger.debug("Cannot list extensions in %s: %s", extensions_root, exc)
            return

        for extension_id in extension_ids[:_MAX_EXTENSIONS_PER_BROWSER]:
            manifest = self._load_manifest(os.path.join(extensions_root, extension_id))
            if manifest is None:
                continue

            permissions = self._collect_permissions(manifest)
            if not permissions:
                continue

            finding = self._evaluate_permissions(
                browser_name=browser_name,
                profile_dir=profile_dir,
                extension_id=extension_id,
                manifest=manifest,
                permissions=permissions,
            )
            if finding:
                yield finding

    @staticmethod
    def _load_manifest(extension_dir: str) -> dict[str, Any] | None:
        """
        An extension directory contains one subdirectory per installed version.
        Read the manifest from the highest version present.
        """
        try:
            versions = sorted(
                entry for entry in os.listdir(extension_dir)
                if os.path.isdir(os.path.join(extension_dir, entry))
            )
        except (PermissionError, OSError, FileNotFoundError):
            return None
        if not versions:
            return None

        manifest_path = os.path.join(extension_dir, versions[-1], "manifest.json")
        try:
            with open(manifest_path, "r", encoding="utf-8") as handle:
                manifest = json.load(handle)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None
        return manifest if isinstance(manifest, dict) else None

    @staticmethod
    def _collect_permissions(manifest: dict[str, Any]) -> set[str]:
        """Merge permissions across manifest V2 and V3 field layouts."""
        collected: set[str] = set()
        for field in ("permissions", "optional_permissions", "host_permissions"):
            value = manifest.get(field)
            if isinstance(value, list):
                collected.update(str(item) for item in value)
        # V2 declares host access via content_scripts matches.
        content_scripts = manifest.get("content_scripts")
        if isinstance(content_scripts, list):
            for script in content_scripts:
                if isinstance(script, dict) and isinstance(script.get("matches"), list):
                    collected.update(str(match) for match in script["matches"])
        return collected

    def _evaluate_permissions(
        self,
        browser_name: str,
        profile_dir: str,
        extension_id: str,
        manifest: dict[str, Any],
        permissions: set[str],
    ) -> AgentFinding | None:
        risky = {perm: desc for perm, desc in _HIGH_RISK_PERMISSIONS.items() if perm in permissions}
        if not risky:
            return None

        extension_name = str(manifest.get("name") or extension_id)
        # Localized names appear as __MSG_appName__ placeholders; the ID is more useful then.
        if extension_name.startswith("__MSG_"):
            extension_name = extension_id

        critical_reason = next(
            (reason for combo, reason in _CRITICAL_COMBINATIONS if combo <= permissions),
            None,
        )

        if critical_reason:
            severity, confidence = "high", 0.85
            impact = f"Together, its permissions allow the extension to {critical_reason}."
        elif len(risky) >= 3:
            severity, confidence = "medium", 0.7
            impact = (
                "The breadth of these permissions gives the extension wide visibility "
                "into browsing activity."
            )
        else:
            severity, confidence = "low", 0.5
            impact = "Review whether this level of access is necessary for the extension's function."

        permission_lines = "\n".join(f"  • {perm} — can {desc}" for perm, desc in sorted(risky.items()))

        return AgentFinding(
            finding_type="policy_violation",
            severity=severity,
            title=f"{browser_name} extension with high-risk permissions: {extension_name}",
            description=(
                f"The extension '{extension_name}' (ID {extension_id}) is installed in "
                f"{browser_name} and holds the following high-risk permissions:\n\n"
                f"{permission_lines}\n\n{impact}\n\n"
                f"Browser extensions run inside an authenticated session, so a malicious "
                f"or compromised extension can exfiltrate data without triggering network "
                f"controls that inspect only unauthenticated traffic."
            ),
            raw_data={
                "browser": browser_name,
                "extension_id": extension_id,
                "extension_name": extension_name,
                "version": manifest.get("version"),
                "manifest_version": manifest.get("manifest_version"),
                "risky_permissions": sorted(risky.keys()),
                "all_permissions": sorted(permissions)[:100],
                "profile": os.path.basename(profile_dir),
            },
            mitre_tactic="Collection",
            mitre_technique="T1176",
            asset_path=os.path.join(profile_dir, "Extensions", extension_id),
            confidence_score=confidence,
            tags=["browser", "extension", "permissions"],
        )
