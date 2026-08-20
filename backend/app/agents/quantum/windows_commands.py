from __future__ import annotations

from app.agents.windows_api import PSCommand

# Cryptographic inventory commands. Frozen module-level constants, like every
# other PSCommand in the system — no caller-supplied value reaches PowerShell.

PS_CERTIFICATE_STORE = PSCommand(
    name="certificate_store",
    script=(
        "$stores = @('Cert:\\LocalMachine\\My','Cert:\\CurrentUser\\My',"
        "'Cert:\\LocalMachine\\WebHosting'); "
        "$out = foreach ($s in $stores) { "
        "  Get-ChildItem $s -ErrorAction SilentlyContinue | "
        "  Select-Object -First 300 @{N='StorePath';E={$s}},Thumbprint,"
        "  @{N='RawData';E={[Convert]::ToBase64String($_.RawData)}} }; "
        "$out | ConvertTo-Json -Compress"
    ),
)

# Schannel is where Windows records which TLS/SSL protocol versions are
# permitted. Absent keys mean "OS default", which differs by Windows version,
# so the scanner reports only what is explicitly configured.
PS_SCHANNEL_PROTOCOLS = PSCommand(
    name="schannel_protocols",
    script=(
        "$base = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders"
        "\\SCHANNEL\\Protocols'; "
        "if (Test-Path $base) { "
        "  Get-ChildItem $base -Recurse -ErrorAction SilentlyContinue | "
        "  ForEach-Object { "
        "    $p = $_.PSPath; "
        "    $props = Get-ItemProperty -Path $p -ErrorAction SilentlyContinue; "
        "    [PSCustomObject]@{ "
        "      Path = $_.Name; "
        "      Enabled = $props.Enabled; "
        "      DisabledByDefault = $props.DisabledByDefault } } | "
        "  ConvertTo-Json -Compress } else { '[]' }"
    ),
)

# Get-TlsCipherSuite passes its entire result down the pipeline as a single
# item rather than as one object per suite. Piping it into Select-Object or
# ForEach-Object therefore yields one row whose properties are 28-element
# arrays — which JSON-decodes into a phantom row of nulls, and reads as "no
# cipher suites configured". Indexing the collection forces real per-suite
# objects.
PS_SCHANNEL_CIPHERS = PSCommand(
    name="schannel_ciphers",
    # Note the absence of an @() wrapper: Get-TlsCipherSuite returns a
    # collection that @() re-wraps as a single element, which reintroduces the
    # very flattening this indexing is meant to avoid. Assign it directly.
    script=(
        "$s = Get-TlsCipherSuite -ErrorAction SilentlyContinue; "
        "if ($null -eq $s -or $s.Count -eq 0) { '[]' } else { "
        "  $out = foreach ($i in 0..($s.Count - 1)) { "
        "    $c = $s[$i]; "
        "    [PSCustomObject]@{ "
        "      Name = $c.Name; Cipher = $c.Cipher; CipherLength = $c.CipherLength; "
        "      Hash = $c.Hash; Exchange = $c.Exchange } }; "
        "  $out | Select-Object -First 200 | ConvertTo-Json -Compress }"
    ),
)
