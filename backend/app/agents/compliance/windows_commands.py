from __future__ import annotations

from app.agents.windows_api import PSCommand

# Compliance-specific collection commands. Frozen module-level constants, like
# every other PSCommand in the system — no caller-supplied value ever reaches
# PowerShell.

# Get-BitLockerVolume is only present when the BitLocker feature is installed,
# which it is not on every SKU. The guard means an absent feature returns an
# empty list rather than a terminating error, so the control reports
# "not assessed" instead of the whole collection step failing.
PS_BITLOCKER_VOLUMES = PSCommand(
    name="bitlocker_volumes",
    script=(
        "if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { "
        "  $v = Get-BitLockerVolume -ErrorAction SilentlyContinue | "
        "    Select-Object MountPoint,VolumeType,"
        "    @{N='ProtectionStatus';E={$_.ProtectionStatus.ToString()}},"
        "    @{N='EncryptionMethod';E={$_.EncryptionMethod.ToString()}},"
        "    EncryptionPercentage; "
        "  if ($null -eq $v) { '[]' } else { $v | ConvertTo-Json -Compress } "
        "} else { '[]' }"
    ),
)

# Password and lockout policy, as the OS actually enforces it. `net accounts`
# is used rather than the Local Security Policy API because it is present on
# every SKU and needs no elevation to read.
PS_ACCOUNT_POLICY = PSCommand(
    name="account_policy",
    script=(
        "$raw = net accounts 2>$null; "
        "$out = @{}; "
        "foreach ($line in $raw) { "
        "  if ($line -match '^(.*?):\\s+(.*)$') { "
        "    $out[$matches[1].Trim()] = $matches[2].Trim() } }; "
        "$out | ConvertTo-Json -Compress"
    ),
)

# Windows Update posture. Reported rather than acted on — AI-ESO never installs
# updates; that is a change requiring the approval workflow.
PS_UPDATE_STATUS = PSCommand(
    name="update_status",
    script=(
        "$svc = Get-Service -Name wuauserv -ErrorAction SilentlyContinue; "
        "$last = (Get-HotFix -ErrorAction SilentlyContinue | "
        "  Sort-Object InstalledOn -Descending | Select-Object -First 1); "
        "[PSCustomObject]@{ "
        "  ServiceStatus = if ($svc) { $svc.Status.ToString() } else { 'absent' }; "
        "  ServiceStartType = if ($svc) { $svc.StartType.ToString() } else { 'absent' }; "
        "  LastHotfixId = if ($last) { $last.HotFixID } else { $null }; "
        "  LastInstalledOn = if ($last -and $last.InstalledOn) { "
        "    $last.InstalledOn.ToString('yyyy-MM-dd') } else { $null } "
        "} | ConvertTo-Json -Compress"
    ),
)
