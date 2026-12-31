# netcfg.ps1 - Phase 4 user-mode NIC MAC layer.
#
# Derives a deterministic realistic unicast MAC per adapter from the adapter's
# original MAC and a seed, preserving the real vendor OUI when the original is
# a valid global-unicast MAC, and applies it through the vendor NetworkAddress
# keyword on the adapter's class key:
#
#   v2 domain = "hwidlab/net/v2/" + seed + ":" + orig_mac_12hex_lower
#   valid global original (unicast, not locally administered, not all-zero/
#     all-FF, OUI not 00:00:00/FF:FF:FF): keep first 3 bytes (OUI), set last
#     3 bytes = SHA-256(domain)[0:3]. If the result equals the original, retry
#     with ":" + attempt (0..31) until different.
#   invalid/LAA/multicast original: deterministic fallback from a curated list
#     of real globally administered OUI prefixes keyed by seed/original:
#       SHA-256("hwidlab/net/v2/fallback/" + seed + ":" + orig_lower)
#       OUI = curated[h[0] % 8], last 3 bytes = h[1:4]; retry with ":"+attempt
#       on collision. Curated list (all global-unicast):
#         00:1B:21 Intel, 00:E0:4C Realtek, 00:10:18 Broadcom, 3C:52:82 Intel,
#         50:EB:71 Intel, B4:2E:99 GIGA-BYTE, F4:8E:38 Dell, 2C:F0:5D Micro-Star
#     Never blindly clear bits to invent an unassigned/vendor-mismatched OUI
#     and never emit multicast/all-zero/all-FF for a derived MAC.
#   Adapter class (v4.5.27 validation): Ethernet derives a globally
#     administered unicast MAC. Wireless/Wi-Fi adapters (MediaType 802.11 /
#     NdisPhysicalMedium 9 / Wi-Fi|Wireless|WLAN name/description) require a
#     locally administered unicast MAC: the same canonical derivation is
#     computed, then the LAA bit (0x02) is set on the first octet (unicast bit
#     stays 0, OUI bytes 1-2 and tail preserved). Intel/Windows Native 802.11
#     drivers ignore a global NetworkAddress and keep the original MAC; an LAA
#     address is honored and matches NetworkAddress. CfgCtl gateway/DUID paths
#     remain globally administered (they are not adapter NetworkAddress keys).
#   Golden vectors (v4.5.24, shared with CfgCtl selftest):
#     seed-a, 00:1b:21:aa:bb:cc -> 00-1B-21-0B-DC-16 (OUI preserved)
#     seed-a, 02:00:00:00:00:99 -> 00-E0-4C-68-26-ED (LAA original fallback)
#     seed-a wireless 00:1b:21:aa:bb:cc -> 02-1B-21-0B-DC-16 (LAA bit set)
#     seed-a gateway seed-only  -> 00-1B-21-31-D0-73
#   NetworkAddress = derived token (12 hex, uppercase)
#
# Sibling MAC coherence (v4.5.29): adapters that originally share their first
# 5 MAC bytes (typical Intel Wi-Fi + Bluetooth PAN pair, and a Wi-Fi Direct
# virtual child) form a sibling group keyed by those 10 hex digits. The normal
# hwidlab/net/v2 derivation above is left BYTE-FOR-BYTE unchanged for every
# ordinary independently-derived adapter (including Ethernet), so the CfgCtl
# UUID-MAC cross-layer alignment and all existing golden vectors keep working.
# For a detected sibling group only, the shared 5-byte prefix is derived once:
#   domain = "hwidlab/net/v2/sibling/" + seed + ":" + orig_prefix10_lower
#   valid global prefix: keep OUI[0:3], bytes 3..4 = h[0..1], delta = h[2]
#   invalid/LAA prefix: curated fallback OUI = curated[h[0] % 8], bytes 3..4 =
#     h[1..2], delta = h[3]
#   each sibling's last byte = (orig_last + delta) mod 256, preserving the
#   sibling last-byte difference exactly; retry with ":"+attempt (0..31) if a
#   candidate equals an original / collides with another derived adapter.
#   Wireless and Bluetooth PAN (and Wi-Fi Direct virtual) siblings use the LAA
#   unicast bit rule, so the shared first 5 bytes stay coherent after Set-LAA.
#   Group membership/derived values are deterministic, seed-separated, and
#   journaled/restored like every other adapter (journal entry records the
#   original, derived spoof and sibling flag; revert restores the original).
#
# Drivers that hide the "Network Address" advanced property (e.g. Intel Wi-Fi)
# ignore the keyword until the Ndi\Params\NetworkAddress definition exists, so
# apply creates that parameter subkey the first time it is missing.
#
# Every change is journaled in C:\ProgramData\Microsoft\Windows\CacheData\state2.dat (per
# adapter InterfaceGuid: original MAC, derived MAC, whether we created the
# Ndi\Params\NetworkAddress subkey). The original MAC never leaves the machine;
# console output prints only booleans and derived tokens. The Ndi keyword
# default is synced to the spoofed value on every apply (it is world-readable);
# CfgCtl scrub-net and deep-clean re-sync it for class keys left behind by
# older builds. Hardware-backed PermanentAddress remains a documented residual.
#
# Registry copies (v4.5.7): besides NetworkAddress and the Ndi parameter
# default, apply scans the adapter's class/Ndi tree, its driver service key
# (Services\<Service>), Enum device key, Control\Network, Tcpip/Tcpip6
# interface keys and NetworkCards for copies of the original MAC (exact or
# embedded bare/dash/colon text, or 6-byte binary) and rewrites them to the
# derived MAC. Each rewritten value is recorded in the journal entry's
# "scrubs" list and restored by revert.
#
# NDIS PermanentAddress evidence (v4.5.28, why this is a residual):
#   * A miniport sets PermanentMacAddress/CurrentMacAddress via
#     NdisMSetMiniportAttributes(NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES) at
#     MiniportInitializeEx; NDIS caches both in its miniport/IF blocks.
#   * NdisReadNetworkAddress() reads ONLY the class-key NetworkAddress keyword;
#     drivers use it for CurrentMacAddress, while their permanent address stays
#     the hardware/NVRAM value (Windows driver samples, ntddndis OIDs).
#   * Get-NetAdapter/MSFT_NetAdapter.PermanentAddress (NetAdapterCim) and
#     MIB_IF_ROW2.PermanentPhysicalAddress (GetIfTable2) read the cached NDIS
#     permanent address, not a live OID_802_3_PERMANENT_ADDRESS query. The LWF
#     OID experiment in LAB-29 saw zero address OID queries after boot and left
#     PermanentAddress unchanged. Changing the cached value needs a signed
#     NDIS miniport/IM driver, a WMI provider replacement, or unsafe
#     version-specific kernel memory patching of NDIS internals (not done).
#   * We therefore do NOT write a bogus registry PermanentAddress keyword and
#     never claim Get-NetAdapter.PermanentAddress changed. We scrub every safe
#     registry copy, reapply the journaled copy plan on boot, and report
#     permanent_matches_spoof / permanent_residual booleans honestly.
#
# Bluetooth / virtual adapters (v4.5.29):
#   * Bluetooth PAN adapters (Bluetooth Device (Personal Area Network) / PAN
#     name or description) are classified separately and derive LAA-unicast
#     MACs like Wi-Fi. Registry NetworkAddress + NDI keyword + copy scrub are
#     attempted where the class key exists. Some Bluetooth PAN miniports
#     ignore the keyword (LAB-37); the output reports mac_equals_spoof=False
#     honestly instead of claiming the live MAC changed.
#   * Virtual Wi-Fi Direct (Microsoft Wi-Fi Direct Virtual Adapter / VWIFIMP)
#     and WAN Miniport adapters are identified. NetworkAddress spoofing and
#     registry copy scrub are attempted when a class key/keyword is reachable;
#     adapters without a class key (or WAN ports with no MAC) are reported
#     skipped_unsupported=True and never make the whole apply fail. A live
#     virtual adapter that cannot be changed in user mode is reported honestly.
#   * vwifimp/wanarp service state: Sync stopped vwifimp and wanarp because it
#     patched live driver/kernel state at runtime. This layer only writes the
#     persistent class-key NetworkAddress keyword and restarts the adapter (or
#     waits for reboot), so stopping/restarting vwifimp/wanarp is NOT needed;
#     those shared services are deliberately left untouched (no networking
#     disruption, no service-state journal mutation).
#   * Bluetooth/virtual keyword limit reporting (post-5.0.1): class-key lookup
#     falls back read-only to the PnP Enum instance Driver value when no
#     NetCfgInstanceId copy matches. Output reports driver_honors_keyword and
#     keyword_limit honestly; a driver that ignores NetworkAddress leaves the
#     live MAC hardware-backed (documented residual, never fatal to apply).
#   * Adapter InterfaceGuid/NetCfgInstanceId rotation is intentionally NOT
#     attempted: renaming the binding GUID breaks NDIS miniport add after boot.
#     Binding keys are preserved; status reports
#     interface_guid_rotation_safe=False reason=miniport_binding_preserved.
#     Derived MAC output is printed as spoof_sha8 (hash only, never raw).
#
# Actions:
#   apply   - derive + set NetworkAddress for each -Adapter, scrub registry
#             copies, journal, restart it (idempotent; re-derives from the
#             journal's original MAC, never from an already-spoofed MAC)
#   reapply - replay the journaled NetworkAddress/NDI/registry-copy scrub plan
#             without restarting adapters (boot task; write-ahead for any new
#             copy it finds; no-op without a journal)
#   revert  - delete NetworkAddress (and the parameter subkey we created),
#             restore scrubbed registry copies, drop the journal entry, restart
#   status  - tokens only: key found, value/subkey presence, matches journal,
#             permanent_differs / permanent_matches_spoof residual booleans
#
# Live kernel network layer (v5):
#   netplan.dat (encrypted, XOR-chained hwidlab/netplan/v1/ + seed) is written
#   after the MAC journal on every apply/reapply/revert and consumed by the
#   manually-mapped OemCfgFilter network helper (OemCfgLoader load/net-apply)
#   to patch live NDIS miniport/IF-block/OID/WMI/MIB_IF_ROW2 addresses, NIC
#   and Bluetooth driver-extension cached MAC/BD_ADDR copies, and optional
#   opt-in InterfaceGuid entries. A Bluetooth radio record (discovered from
#   PnP radio property or local BTHPORT\Parameters\Keys parent) derives an
#   LAA unicast BD_ADDR coherent with Wi-Fi/PAN siblings, journals key parent
#   rename/value scrubs and is restored by revert. -LiveGuid is opt-in
#   (default off: live GUID rewrite can break NetCfg/Tcpip mappings); no
#   vwifimp/wanarp service is stopped/restarted (memory-only live patch).
#   -NoKernelPlan disables writing the sidecar (kernel layer feature gate).
#   Every new copy/key rename is journaled before mutation; status/report
#   prints only derived tokens/booleans/counts, never original raw IDs.
#
# Note: restarting the Wi-Fi adapter drops a T3/remote session carried over
# Wi-Fi for a few seconds. Run apply/revert for Wi-Fi from a detached process
# (Start-Process powershell ... -RedirectStandardOutput log) and read the log
# after the session reconnects.
[CmdletBinding()]
param(
    [ValidateSet('apply', 'reapply', 'revert', 'status')]
    [string]$Action = 'status',
    [string]$Seed = '',
    [string[]]$Adapter = @('Wi-Fi 2', 'Ethernet 2'),
    [switch]$NoRestart,
    [switch]$LiveGuid,
    [switch]$NoKernelPlan,
    [switch]$SeedStdin,
    [string]$Journal = 'C:\ProgramData\Microsoft\Windows\CacheData\state2.dat',
    [string]$NetPlan = 'C:\ProgramData\OemCfg\netplan.dat'
)
if ($SeedStdin) {
    $Seed = [Console]::In.ReadLine()
    if ($null -eq $Seed) { $Seed = '' }
    $Seed = ([string]$Seed).Trim()
}

$ErrorActionPreference = 'Stop'
$ClassBase = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
$script:NetMacV2Domain = 'hwidlab/net/v2/'
$script:NetMacV2FallbackDomain = 'hwidlab/net/v2/fallback/'
$script:NetMacV2SiblingDomain = 'hwidlab/net/v2/sibling/'
$script:NetMacV2FallbackOuis = @('001b21', '00e04c', '001018', '3c5282', '50eb71', 'b42e99', 'f48e38', '2cf05d')

function Out([string]$s) { Write-Output $s }
function Get-ThingFingerprint([string]$v) {
    if (-not $v) { return '<none>' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($v))) -replace '-', '').ToLower().Substring(0, 8)) } finally { $sha.Dispose() }
}
function Protect-SeedToken([string]$seed) {
    $key = [Text.Encoding]::ASCII.GetBytes('hwidlab/seed-store/v1')
    $sb = [Text.Encoding]::UTF8.GetBytes($seed)
    $out = New-Object System.Text.StringBuilder
    [void]$out.Append('s2:')
    for ($i = 0; $i -lt $sb.Length; $i++) {
        $k = ([int]$key[$i % $key.Length] -bxor (($i * 0x3D + 0x5A) -band 0xFF))
        $c = ([int]$sb[$i] -bxor $k)
        [void]$out.Append($c.ToString('x2'))
    }
    return $out.ToString()
}
function Unprotect-SeedToken([string]$token) {
    if (-not $token) { return '' }
    $t = ([string]$token).Trim()
    if ($t -notmatch '\As2:([0-9a-fA-F]+)\z') { return '' }
    $hex = $Matches[1]
    if ($hex.Length -lt 2 -or ($hex.Length % 2) -ne 0 -or ($hex.Length / 2) -gt 63) { return '' }
    $key = [Text.Encoding]::ASCII.GetBytes('hwidlab/seed-store/v1')
    $out = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt ($hex.Length / 2); $i++) {
        $b = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
        $k = ([int]$key[$i % $key.Length] -bxor (($i * 0x3D + 0x5A) -band 0xFF))
        $c = ([int]$b -bxor $k)
        if ($c -lt 0x20 -or $c -gt 0x7E) { return '' }
        [void]$out.Append([char]$c)
    }
    return $out.ToString()
}

function Normalize-NetGuid([string]$g) {
    if ($null -eq $g) { return '' }
    return (([string]$g).Trim().Trim([char[]]'{}').ToUpperInvariant())
}

function Get-JournalEntryForGuid($entries, [string]$guid) {
    $want = Normalize-NetGuid $guid
    if (-not $want) { return $null }
    foreach ($e in @($entries)) {
        if ($null -eq $e -or -not $e.guid) { continue }
        if ((Normalize-NetGuid ([string]$e.guid)) -eq $want) { return $e }
    }
    return $null
}

function Convert-JournalXor([string]$seed, [byte[]]$data) {
    # XOR keystream chained from SHA-256("hwidlab/mac-journal/v2/" + seed)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $key = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("hwidlab/mac-journal/v2/$seed"))
        $out = New-Object byte[] $data.Length
        $pos = 0
        while ($pos -lt $data.Length) {
            for ($i = 0; $i -lt $key.Length -and $pos -lt $data.Length; $i++) {
                $out[$pos] = [byte]($data[$pos] -bxor $key[$i]); $pos++
            }
            if ($pos -lt $data.Length) { $key = $sha.ComputeHash($key) }
        }
        return ,$out
    } finally { $sha.Dispose() }
}

function Get-Journal {
    # Journal v2 is obfuscated: originals (MACs) are not readable as plain text.
    # v1 (plain JSON array) files are still accepted for backward compatibility.
    if (Test-Path -LiteralPath $Journal) {
        try {
            $raw = Get-Content -LiteralPath $Journal -Raw
            if ($raw -and $raw.Trim().Length -gt 0) {
                $parsed = $null
                if ($raw.StartsWith('# win-state journal v2') -or $raw.StartsWith('# netcfg journal v2') -or $raw.StartsWith('# mac journal v2')) {
                    $lines = @($raw -split "`r?`n")
                    $seed = ''
                    if ($lines.Count -gt 1 -and $lines[1] -match '^# seedv2 (s2:[0-9a-fA-F]+)$') {
                        $seed = Unprotect-SeedToken $Matches[1]
                    } elseif ($lines.Count -gt 1 -and $lines[1] -match '^# seed ([0-9a-fA-F]+)$') {
                        $seedHex = $Matches[1]
                        for ($i = 0; $i + 1 -lt $seedHex.Length; $i += 2) {
                            $seed += [char][Convert]::ToByte($seedHex.Substring($i, 2), 16)
                        }
                    }
                    $blob = (($lines[2..($lines.Count - 1)]) -join '').Trim()
                    $bytes = [Convert]::FromBase64String($blob)
                    $plain = Convert-JournalXor $seed $bytes
                    $parsed = ([Text.Encoding]::UTF8.GetString($plain)) | ConvertFrom-Json
                } else {
                    $parsed = $raw | ConvertFrom-Json
                }
                if ($null -ne $parsed) { return $parsed }
            }
        } catch { }
    }
    return @()
}

function Save-Journal($entries) {
    $dir = Split-Path -Parent $Journal
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $arr = @($entries)
    if ($arr.Count -eq 0) {
        if (Test-Path -LiteralPath $Journal) { Remove-Item -LiteralPath $Journal -Force -ErrorAction SilentlyContinue }
        return
    }
    $seed = ''
    if ($arr[0].seed) { $seed = [string]$arr[0].seed }
    # Serialize as a JSON array even when only one adapter is journaled
    # (Windows PowerShell 5.1 ConvertTo-Json unrolls single-element arrays).
    $items = @($arr | ForEach-Object { $_ | ConvertTo-Json -Depth 5 -Compress })
    $json = '[' + ($items -join ',') + ']'
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $enc = Convert-JournalXor $seed $bytes
    $text = "# win-state journal v2`n# seedv2 " + (Protect-SeedToken $seed) + "`n" + [Convert]::ToBase64String($enc) + "`n"
    $tmp = $Journal + '.tmp'
    [IO.File]::WriteAllText($tmp, $text, [Text.Encoding]::ASCII)
    Move-Item -LiteralPath $tmp -Destination $Journal -Force
}

# ---------------------------------------------------------------------------
# Live kernel network plan sidecar (v5): loader reads this encrypted file and
# sends it to the manually-mapped filter (OEMCFG_IOCTL_NET_APPLY). It carries
# the derived plan only; raw originals stay encrypted at rest (same chain XOR
# concept as the MAC journal, domain-separated) and are never printed.
# ---------------------------------------------------------------------------
function Convert-NetPlanXor([string]$seed, [byte[]]$data) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $key = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("hwidlab/netplan/v1/$seed"))
        $out = New-Object byte[] $data.Length
        $pos = 0
        while ($pos -lt $data.Length) {
            for ($i = 0; $i -lt $key.Length -and $pos -lt $data.Length; $i++) {
                $out[$pos] = [byte]($data[$pos] -bxor $key[$i]); $pos++
            }
            if ($pos -lt $data.Length) { $key = $sha.ComputeHash($key) }
        }
        return ,$out
    } finally { $sha.Dispose() }
}

function Get-DerivedNetGuid([string]$seed, [string]$guid) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $norm = (([string]$guid).Trim().Trim([char[]]'{}').ToLowerInvariant())
        $h = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes("hwidlab/net-guid/v1/net-interface:$norm:$seed"))
        $b = New-Object byte[] 16
        [Array]::Copy($h, 0, $b, 0, 16)
        $b[6] = [byte](($b[6] -band 0x0F) -bor 0x40)
        $b[8] = [byte](($b[8] -band 0x3F) -bor 0x80)
        $hex = (($b | ForEach-Object { $_.ToString('x2') }) -join '').ToUpperInvariant()
        return ('{' + $hex.Substring(0,8) + '-' + $hex.Substring(8,4) + '-' + $hex.Substring(12,4) + '-' + $hex.Substring(16,4) + '-' + $hex.Substring(20,12) + '}')
    } finally { $sha.Dispose() }
}

function Get-DerivedNicToken([string]$seed, [string]$kind, [string]$origLower, [int]$hexLen, [bool]$upper) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        for ($attempt = 0; $attempt -lt 32; $attempt++) {
            $dom = 'hwidlab/nicpnp/' + $kind + ':' + $origLower + ':' + $seed
            if ($attempt -gt 0) { $dom += ':' + $attempt }
            $h = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($dom))
            $hex = (($h[0..($hexLen / 2 - 1)] | ForEach-Object { $_.ToString('x2') }) -join '')
            if (-not $upper) { $hex = $hex.ToLowerInvariant() }
            if ($hex -match '^0+$' -or $hex -match '^[fF]+$') { continue }
            if ($hex.ToLowerInvariant() -eq $origLower.ToLowerInvariant()) { continue }
            return $hex
        }
        $h = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes('hwidlab/nicpnp/fallback:' + $kind + ':' + $origLower + ':' + $seed))
        $hex = (($h[0..($hexLen / 2 - 1)] | ForEach-Object { $_.ToString('x2') }) -join '')
        if (-not $upper) { $hex = $hex.ToLowerInvariant() }
        return $hex
    } finally { $sha.Dispose() }
}

function Get-DerivedPnpId([string]$seed, [string]$pnp) {
    if (-not $pnp) { return $pnp }
    $rx = [regex]'(?i)(?<![A-Za-z0-9])(VEN_|VID_|DEV_|PID_|SUBSYS_|REV_)([0-9a-f]+)'
    $sb = New-Object System.Text.StringBuilder
    $pos = 0
    foreach ($m in $rx.Matches($pnp)) {
        $prefix = $m.Groups[1].Value
        $val = $m.Groups[2].Value
        $kind = $prefix.Substring(0, $prefix.Length - 1).ToLowerInvariant()
        $wantLen = if ($kind -eq 'subsys') { 8 } elseif ($kind -eq 'rev') { 2 } else { 4 }
        if ($kind -eq 'rev') {
            if (($val.Length % 2) -ne 0) { $wantLen = 2 } else { $wantLen = [Math]::Min(8, $val.Length) }
        }
        if ($val.Length -lt $wantLen) { continue }
        $upper = ($prefix -ceq $prefix.ToUpperInvariant())
        $tok = Get-DerivedNicToken $seed $kind $val.Substring(0, $wantLen).ToLowerInvariant() $wantLen $upper
        [void]$sb.Append($pnp.Substring($pos, $m.Index - $pos))
        [void]$sb.Append($prefix)
        [void]$sb.Append($tok)
        $pos = $m.Index + $m.Length
        if ($m.Length -gt $prefix.Length + $wantLen) {
            [void]$sb.Append($val.Substring($wantLen))
            $pos = $m.Index + $m.Length
        }
    }
    [void]$sb.Append($pnp.Substring($pos))
    return $sb.ToString()
}

function Get-BluetoothRadioAddresses {
    # Local Bluetooth radio BD_ADDR candidates (OS-visible cached address).
    # Rediscovered from PnP property when available, else BTHPORT Keys parent
    # subkeys whose children are remote pairing records. Never prints raw IDs.
    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    $add = {
        param([string]$addr, [string]$keyPath)
        $norm = ($addr -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
        if ($norm.Length -ne 12 -or $seen.ContainsKey($norm)) { return }
        $seen[$norm] = $true
        [void]$out.Add([pscustomobject]@{ Address = $norm; KeyPath = $keyPath })
    }
    try {
        if (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) {
            foreach ($dev in @(Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue)) {
                foreach ($keyName in @('DEVPKEY_Bluetooth_RadioAddress')) {
                    try {
                        $prop = Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName $keyName -ErrorAction Stop
                        if ($null -ne $prop -and $null -ne $prop.Data) {
                            $data = $prop.Data
                            if ($data -is [byte[]] -and $data.Length -eq 6) {
                                $hex = (($data | ForEach-Object { $_.ToString('x2') }) -join '')
                                & $add $hex ''
                            } elseif (([string]$data -replace '[^0-9A-Fa-f]', '').Length -eq 12) {
                                & $add ([string]$data) ''
                            }
                        }
                    } catch { }
                }
            }
        }
    } catch { }
    try {
        $keysRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys'
        foreach ($k in @(Get-ChildItem -LiteralPath $keysRoot -ErrorAction SilentlyContinue)) {
            $nm = [string]$k.PSChildName
            if ($nm -notmatch '^[0-9A-Fa-f]{12}$') { continue }
            $hasRemote = @(Get-ChildItem -LiteralPath $k.PSPath -ErrorAction SilentlyContinue | Where-Object {
                $_.PSChildName -match '^[0-9A-Fa-f]{12}$' -and @(Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).PSObject.Properties.Name.Count -gt 0
            }).Count -gt 0
            if (-not $hasRemote) { continue }
            & $add $nm ([string]$k.PSPath)
        }
    } catch { }
    return $out
}

function Get-NetPlanFlags($e) {
    $f = 0
    if ($e.wireless -eq $true) { $f = $f -bor 1 }
    if ($e.bluetooth -eq $true) { $f = $f -bor 2 }
    if ($e.virtual -eq $true) { $f = $f -bor 4 }
    if ($e.sibling -eq $true) { $f = $f -bor 8 }
    if ($e.adapterClass -eq 'bluetooth_radio' -or $e.kind -eq 'bluetooth_radio') { $f = $f -bor 16 }
    return $f
}

function Save-NetPlan($entries, [string]$seed) {
    if ($NoKernelPlan) {
        if (Test-Path -LiteralPath $NetPlan) { Remove-Item -LiteralPath $NetPlan -Force -ErrorAction SilentlyContinue }
        return
    }
    $arr = @($entries)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($e in $arr) {
        if ($null -eq $e) { continue }
        $guidText = ''
        if ($e.guid -and ([string]$e.guid) -match '^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$') {
            $guidText = [string]$e.guid
        }
        $flags = Get-NetPlanFlags $e
        if ($e.kind -eq 'bluetooth_radio') {
            $orig = ([string]$e.original).ToLowerInvariant()
            $spoof = ([string]$e.spoof).ToLowerInvariant()
            if ($orig -match '^[0-9a-f]{12}$' -and $spoof -match '^[0-9a-f]{12}$') {
                $lines.Add('BT|' + $flags.ToString('x') + '|' + $orig + '|' + $spoof + '|-')
            }
            continue
        }
        $orig = ([string]$e.original).ToLowerInvariant()
        $spoof = ([string]$e.spoof).ToLowerInvariant()
        if ($orig -match '^[0-9a-f]{12}$' -and $spoof -match '^[0-9a-f]{12}$') {
            $lines.Add('MAC|' + $flags.ToString('x') + '|' + $orig + '|' + $spoof + '|' + $guidText)
        }
        if ($LiveGuid -and $guidText) {
            $gSeed = if ($e.seed) { [string]$e.seed } else { [string]$seed }
            $derivedGuid = Get-DerivedNetGuid $gSeed $guidText
            $normGuid = '{' + $guidText.Trim().Trim([char[]]'{}').ToUpperInvariant() + '}'
            $lines.Add('GUID|0|' + $normGuid + '|' + $derivedGuid + '|' + $guidText)
        }
        if ($e.pnpOriginal -and $e.pnpSpoof -and ([string]$e.pnpOriginal).Length -eq ([string]$e.pnpSpoof).Length) {
            $po = [string]$e.pnpOriginal
            $ps = [string]$e.pnpSpoof
            if ($po.Length -le 96 -and $po -cne $ps -and $po -notmatch '[|\r\n]' -and $ps -notmatch '[|\r\n]') {
                $lines.Add('PNP|' + $flags.ToString('x') + '|' + $po + '|' + $ps + '|' + $guidText)
            }
        }
    }
    if ($lines.Count -eq 0) {
        if (Test-Path -LiteralPath $NetPlan) { Remove-Item -LiteralPath $NetPlan -Force -ErrorAction SilentlyContinue }
        return
    }
    $effSeed = [string]$seed
    foreach ($e in $arr) { if ($null -ne $e -and $e.seed) { $effSeed = [string]$e.seed; break } }
    $plain = ($lines -join "`n")
    $enc = Convert-NetPlanXor $effSeed ([Text.Encoding]::UTF8.GetBytes($plain))
    $seedHex = (([Text.Encoding]::UTF8.GetBytes($effSeed)) | ForEach-Object { $_.ToString('x2') }) -join ''
    $text = "# netplan v1`n# seed $seedHex`n" + [Convert]::ToBase64String($enc) + "`n"
    $dir = Split-Path -Parent $NetPlan
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = $NetPlan + '.tmp'
    [IO.File]::WriteAllText($tmp, $text, [Text.Encoding]::ASCII)
    Move-Item -LiteralPath $tmp -Destination $NetPlan -Force
}

function Remove-NetPlan {
    if (Test-Path -LiteralPath $NetPlan) { Remove-Item -LiteralPath $NetPlan -Force -ErrorAction SilentlyContinue }
}

function Find-ClassKey($a) {
    $g = Normalize-NetGuid ([string]$a.InterfaceGuid)
    foreach ($k in Get-ChildItem $ClassBase -ErrorAction SilentlyContinue) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if (-not $p -or -not $p.NetCfgInstanceId) { continue }
        if ((Normalize-NetGuid ([string]$p.NetCfgInstanceId)) -eq $g -and $g) {
            return [pscustomobject]@{ Path = $k.PSPath; SubKey = $k.PSChildName; Props = $p }
        }
    }
    # Safe fallback for virtual / Bluetooth PAN adapters whose class key lacks
    # a matching NetCfgInstanceId copy: resolve the class subkey from the PnP
    # Enum instance Driver value (read-only lookup; never rewrites bindings or
    # InterfaceGuid/NetCfgInstanceId).
    try {
        $pnp = [string]$a.PNPDeviceID
        if ($pnp) {
            $enumKey = 'HKLM:\SYSTEM\CurrentControlSet\Enum\' + $pnp
            $drv = [string](Get-ItemProperty -LiteralPath $enumKey -Name 'Driver' -ErrorAction Stop).Driver
            $m = [regex]::Match($drv, '(?i)^\{4D36E972-E325-11CE-BFC1-08002BE10318\}\\(\d+)$')
            if ($m.Success) {
                $k = Get-Item -LiteralPath (Join-Path $ClassBase $m.Groups[1].Value) -ErrorAction SilentlyContinue
                if ($k) {
                    $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                    if ($p) { return [pscustomobject]@{ Path = $k.PSPath; SubKey = $k.PSChildName; Props = $p } }
                }
            }
        }
    } catch { }
    return $null
}

function Get-Sha256Ascii([string]$text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ,$sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($text)) } finally { $sha.Dispose() }
}

function Test-GlobalUnicastMac12([string]$mac12) {
    $m = ([string]$mac12).ToLowerInvariant()
    if ($m -notmatch '^[0-9a-f]{12}$') { return $false }
    if ($m -eq '000000000000' -or $m -eq 'ffffffffffff') { return $false }
    $oui = $m.Substring(0, 6)
    if ($oui -eq '000000' -or $oui -eq 'ffffff') { return $false }
    $b0 = [Convert]::ToByte($m.Substring(0, 2), 16)
    return (($b0 -band 0x03) -eq 0)
}

function Test-LocallyAdministeredUnicastMac12([string]$mac12) {
    $m = ([string]$mac12).ToLowerInvariant()
    if ($m -notmatch '^[0-9a-f]{12}$') { return $false }
    if ($m -eq '000000000000' -or $m -eq 'ffffffffffff') { return $false }
    $b0 = [Convert]::ToByte($m.Substring(0, 2), 16)
    return (($b0 -band 0x03) -eq 0x02)
}

function Set-MacLaa([string]$mac12) {
    $m = ([string]$mac12).ToLowerInvariant()
    if ($m -notmatch '^[0-9a-f]{12}$') { return $m }
    $b0 = [Convert]::ToByte($m.Substring(0, 2), 16)
    $b0 = (($b0 -bor 0x02) -band 0xFE)
    return ($b0.ToString('x2') + $m.Substring(2))
}

function Test-WirelessAdapter($a) {
    if (-not $a) { return $false }
    try {
        $media = [string]$a.MediaType
        $phys = [string]$a.PhysicalMediaType
        $name = [string]$a.Name
        $desc = [string]$a.InterfaceDescription
        $ndis = 0
        try { if ($null -ne $a.NdisPhysicalMedium) { $ndis = [int]$a.NdisPhysicalMedium } } catch { }
        if ($ndis -eq 9) { return $true }
        if ($media -match '(?i)802\.11|wireless|wlan') { return $true }
        if ($phys -match '(?i)802\.11|wireless|wlan') { return $true }
        if ($name -match '(?i)^wi-?fi|wireless|wlan') { return $true }
        if ($desc -match '(?i)wi-?fi|wireless|wlan|802\.11') { return $true }
    } catch { }
    return $false
}

function Test-BluetoothAdapter($a) {
    if (-not $a) { return $false }
    try {
        $name = [string]$a.Name
        $desc = [string]$a.InterfaceDescription
        $pnp = [string]$a.PNPDeviceID
        if ($name -match '(?i)bluetooth|personal area network') { return $true }
        if ($desc -match '(?i)bluetooth|personal area network|BTHPAN|BthPan') { return $true }
        if ($pnp -match '(?i)BTHENUM|BTHPAN|MS_BTHPAN') { return $true }
    } catch { }
    return $false
}

function Test-WifiDirectVirtualAdapter($a) {
    if (-not $a) { return $false }
    try {
        $name = [string]$a.Name
        $desc = [string]$a.InterfaceDescription
        $pnp = [string]$a.PNPDeviceID
        if ($name -match '(?i)wi-?fi direct virtual|hosted network virtual|virtual wi-?fi') { return $true }
        if ($desc -match '(?i)wi-?fi direct virtual|hosted network virtual|virtual wi-?fi|VWIFIMP') { return $true }
        if ($pnp -match '(?i)VWIFIMP_WFD|VWIFIMP|WIFI_DIRECT') { return $true }
    } catch { }
    return $false
}

function Test-WanVirtualAdapter($a) {
    if (-not $a) { return $false }
    try {
        $name = [string]$a.Name
        $desc = [string]$a.InterfaceDescription
        $pnp = [string]$a.PNPDeviceID
        if ($name -match '(?i)\bWAN Miniport\b') { return $true }
        if ($desc -match '(?i)\bWAN Miniport\b|MS_WAN|WAN Miniport') { return $true }
        if ($pnp -match '(?i)MS_WAN|WAN Miniport') { return $true }
    } catch { }
    return $false
}

function Test-VirtualAdapter($a) {
    if (-not $a) { return $false }
    if (Test-WifiDirectVirtualAdapter $a) { return $true }
    if (Test-WanVirtualAdapter $a) { return $true }
    try {
        $desc = [string]$a.InterfaceDescription
        $pnp = [string]$a.PNPDeviceID
        if ($desc -match '(?i)virtual adapter|virtual nic|hyper-v virtual|vmware virtual|virtualbox|loopback|kernel debug') { return $true }
        if ($pnp -match '(?i)^ROOT\\') { return $true }
    } catch { }
    return $false
}

function Get-NetAdapterClass($a) {
    if (-not $a) { return 'unknown' }
    if (Test-BluetoothAdapter $a) { return 'bluetooth_pan' }
    if (Test-WifiDirectVirtualAdapter $a) { return 'virtual_wifi_direct' }
    if (Test-WanVirtualAdapter $a) { return 'virtual_wan' }
    if (Test-WirelessAdapter $a) { return 'wireless' }
    if (Test-VirtualAdapter $a) { return 'virtual' }
    return 'ethernet'
}

function Test-LaaMacClass($a) {
    $cls = Get-NetAdapterClass $a
    return @('wireless', 'bluetooth_pan', 'virtual_wifi_direct') -contains $cls
}

function Test-GlobalUnicastMacPrefix10([string]$prefix10) {
    $m = ([string]$prefix10).ToLowerInvariant()
    if ($m -notmatch '^[0-9a-f]{10}$') { return $false }
    $oui = $m.Substring(0, 6)
    if ($oui -eq '000000' -or $oui -eq 'ffffff') { return $false }
    $b0 = [Convert]::ToByte($m.Substring(0, 2), 16)
    return (($b0 -band 0x03) -eq 0)
}

function Get-SiblingMacPrefix([string]$mac12) {
    $m = ([string]$mac12).ToLowerInvariant()
    if ($m -notmatch '^[0-9a-f]{12}$') { return '' }
    return $m.Substring(0, 10)
}

function Get-SiblingMacCandidate([string]$seed, [string]$orig12, [string]$prefix10, [int]$attempt, [switch]$Wireless) {
    $orig = ([string]$orig12).ToLowerInvariant()
    $prefix = ([string]$prefix10).ToLowerInvariant()
    if ($orig -notmatch '^[0-9a-f]{12}$' -or $prefix -notmatch '^[0-9a-f]{10}$') { return '' }
    if ($orig.Substring(0, 10) -ne $prefix) { return '' }
    $domain = $script:NetMacV2SiblingDomain + $seed + ':' + $prefix
    if ($attempt -gt 0) { $domain += ':' + $attempt }
    $h = Get-Sha256Ascii $domain
    if (Test-GlobalUnicastMacPrefix10 $prefix) {
        $shared5 = $prefix.Substring(0, 6) + (($h[0..1] | ForEach-Object { $_.ToString('x2') }) -join '')
        $delta = [int]$h[2]
    } else {
        $idx = [int]$h[0] % $script:NetMacV2FallbackOuis.Count
        $oui = [string]$script:NetMacV2FallbackOuis[$idx]
        $shared5 = $oui + (($h[1..2] | ForEach-Object { $_.ToString('x2') }) -join '')
        $delta = [int]$h[3]
    }
    $origLast = [Convert]::ToByte($orig.Substring(10, 2), 16)
    $newLast = (($origLast + $delta) % 256)
    $cand = $shared5 + $newLast.ToString('x2')
    if ($Wireless) { $cand = Set-MacLaa $cand }
    return $cand
}

function Get-DerivedSiblingMac([string]$seed, [string]$orig12, [string]$prefix10, [switch]$Wireless, [string[]]$Avoid = @()) {
    $orig = ([string]$orig12).ToLowerInvariant()
    $avoidSet = @{}
    foreach ($av in @($Avoid)) { if ($av) { $avoidSet[([string]$av).ToLowerInvariant()] = $true } }
    for ($attempt = 0; $attempt -lt 32; $attempt++) {
        $cand = Get-SiblingMacCandidate $seed $orig $prefix10 $attempt -Wireless:$Wireless
        if (-not $cand -or $cand -eq $orig) { continue }
        if ($avoidSet.ContainsKey($cand)) { continue }
        return $cand
    }
    return ''
}

function Get-DerivedMac([string]$seed, [string]$orig12, [switch]$Wireless, [string[]]$Avoid = @()) {
    $norm = ([string]$orig12).ToLowerInvariant()
    $isHex = ($norm -match '^[0-9a-f]{12}$')
    $out = ''
    $avoidSet = @{}
    foreach ($av in @($Avoid)) { if ($av) { $avoidSet[([string]$av).ToLowerInvariant()] = $true } }
    if ($isHex -and (Test-GlobalUnicastMac12 $norm)) {
        $oui = $norm.Substring(0, 6)
        $origTail = $norm.Substring(6, 6)
        for ($attempt = 0; $attempt -lt 32; $attempt++) {
            $domain = $script:NetMacV2Domain + $seed + ':' + $norm
            if ($attempt -gt 0) { $domain += ':' + $attempt }
            $h = Get-Sha256Ascii $domain
            $tail = (($h[0..2] | ForEach-Object { $_.ToString('x2') }) -join '')
            $cand = $oui + $tail
            if ($Wireless) { $cand = Set-MacLaa $cand }
            if ($tail -ne $origTail -and $cand -ne $norm -and -not $avoidSet.ContainsKey($cand.ToLowerInvariant())) { return $cand }
        }
    }
    $key = if ($isHex) { $norm } else { 'invalid:' + $norm }
    $last = ''
    for ($attempt = 0; $attempt -lt 32; $attempt++) {
        $domain = $script:NetMacV2FallbackDomain + $seed + ':' + $key
        if ($attempt -gt 0) { $domain += ':' + $attempt }
        $h = Get-Sha256Ascii $domain
        $idx = [int]$h[0] % $script:NetMacV2FallbackOuis.Count
        $oui = [string]$script:NetMacV2FallbackOuis[$idx]
        $tail = (($h[1..3] | ForEach-Object { $_.ToString('x2') }) -join '')
        $out = $oui + $tail
        if ($Wireless) { $out = Set-MacLaa $out }
        $last = $out
        if ((-not $isHex -or $out -ne $norm) -and -not $avoidSet.ContainsKey($out.ToLowerInvariant())) { return $out }
    }
    if ($last -eq $norm -and $last.Length -eq 12) {
        $b = [Convert]::ToByte($last.Substring(10, 2), 16)
        $last = $last.Substring(0, 10) + (($b -bxor 1).ToString('x2'))
    }
    if ($Wireless -and -not (Test-LocallyAdministeredUnicastMac12 $last)) { $last = Set-MacLaa $last }
    return $last
}

function Get-Mac12($a) { return (($a.MacAddress -replace '[^0-9A-Fa-f]', '').ToLower()) }

function Get-PermanentMac12($a) {
    if (-not $a) { return '' }
    try { return (([string]$a.PermanentAddress) -replace '[^0-9A-Fa-f]', '').ToUpper() } catch { return '' }
}

function Get-PermanentDiffers($a) {
    if (-not $a) { return $false }
    try {
        $cur = (([string]$a.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpper()
        $perm = Get-PermanentMac12 $a
        return ($perm.Length -eq 12 -and $cur.Length -eq 12 -and $perm -ne $cur)
    } catch { return $false }
}

function Get-EffectiveOriginalMac($a, $entries) {
    if (-not $a) { return '' }
    $j = Get-JournalEntryForGuid $entries ([string]$a.InterfaceGuid)
    if ($j -and ([string]$j.original) -match '^[0-9a-fA-F]{12}$') {
        return ([string]$j.original).ToLowerInvariant()
    }
    $cur = ([string]$a.MacAddress -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    $perm = ([string]$a.PermanentAddress -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    if ($perm.Length -eq 12 -and $perm -ne $cur) { return $perm }
    return $cur
}

function Get-SiblingMacPlan([string]$seed, $entries) {
    # Build a deterministic per-group derivation for adapters whose effective
    # originals share the first 5 MAC bytes. Ordinary adapters are NOT put in
    # this plan and keep the exact hwidlab/net/v2 derivation.
    $records = New-Object System.Collections.Generic.List[object]
    $seenGuid = @{}
    foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue)) {
        if (-not $a) { continue }
        if ([string]$a.Status -eq 'Not Present') { continue }
        $g = Normalize-NetGuid ([string]$a.InterfaceGuid)
        if ($g -and $seenGuid.ContainsKey($g)) { continue }
        $orig = Get-EffectiveOriginalMac $a $entries
        if ($orig -notmatch '^[0-9a-f]{12}$') { continue }
        if ($g) { $seenGuid[$g] = $true }
        $cls = Get-NetAdapterClass $a
        $laa = Test-LaaMacClass $a
        [void]$records.Add([pscustomobject]@{
            guid = $g; name = [string]$a.Name; orig = $orig; laa = [bool]$laa; cls = $cls
        })
    }
    foreach ($j in @($entries)) {
        if ($null -eq $j) { continue }
        if ([string]$j.kind -eq 'bluetooth_radio') { continue }
        $g = Normalize-NetGuid ([string]$j.guid)
        if ($g -and $seenGuid.ContainsKey($g)) { continue }
        $orig = ([string]$j.original).ToLowerInvariant()
        if ($orig -notmatch '^[0-9a-f]{12}$') { continue }
        if ($g) { $seenGuid[$g] = $true }
        $cls = 'ethernet'
        if ($j.bluetooth -eq $true) { $cls = 'bluetooth_pan' }
        elseif ($j.wireless -eq $true) { $cls = 'wireless' }
        [void]$records.Add([pscustomobject]@{
            guid = $g; name = [string]$j.name; orig = $orig; laa = [bool]$j.wireless; cls = $cls
        })
    }
    foreach ($r in @(Get-BluetoothRadioAddresses)) {
        if ($null -eq $r) { continue }
        $orig = ([string]$r.Address).ToLowerInvariant()
        if ($orig -notmatch '^[0-9a-f]{12}$') { continue }
        if ($seenGuid.ContainsKey($orig)) { continue }
        $seenGuid[$orig] = $true
        $rkey = Normalize-NetGuid ('radio:' + $orig)
        [void]$records.Add([pscustomobject]@{
            guid = $rkey; name = 'Bluetooth Radio'; orig = $orig; laa = $true; cls = 'bluetooth_radio'
        })
    }
    $groups = @{}
    $knownOriginals = @{}
    foreach ($r in $records) {
        $knownOriginals[$r.orig] = $true
        $p = $r.orig.Substring(0, 10)
        if (-not $groups.ContainsKey($p)) { $groups[$p] = New-Object System.Collections.Generic.List[object] }
        [void]$groups[$p].Add($r)
    }
    $plan = @{}
    $usedSpoofs = @{}
    foreach ($p in @($groups.Keys | Sort-Object)) {
        $members = @($groups[$p] | Sort-Object orig, guid)
        $origSet = @{}
        foreach ($m in $members) { $origSet[$m.orig] = $true }
        if ($origSet.Count -lt 2) { continue }
        $resolved = $null
        for ($attempt = 0; $attempt -lt 32; $attempt++) {
            $candByOrig = @{}
            $localUsed = @{}
            $ok = $true
            foreach ($m in $members) {
                if ($m.laa) { $cand = Get-SiblingMacCandidate $seed $m.orig $p $attempt -Wireless }
                else { $cand = Get-SiblingMacCandidate $seed $m.orig $p $attempt }
                if (-not $cand -or $cand -eq $m.orig) { $ok = $false; break }
                if ($localUsed.ContainsKey($cand)) { $ok = $false; break }
                if ($knownOriginals.ContainsKey($cand)) { $ok = $false; break }
                if ($usedSpoofs.ContainsKey($cand)) { $ok = $false; break }
                $localUsed[$cand] = $true
                $candByOrig[$m.orig] = $cand
            }
            if ($ok) { $resolved = $candByOrig; break }
        }
        if ($null -eq $resolved) { continue }
        foreach ($m in $members) {
            $cand = [string]$resolved[$m.orig]
            if (-not $cand) { continue }
            $usedSpoofs[$cand] = $true
            if ($m.guid) {
                $plan[$m.guid] = [pscustomobject]@{
                    spoof = $cand; original = $m.orig; prefix = $p; sibling = $true; className = $m.cls; laa = [bool]$m.laa
                }
            }
        }
    }
    return [pscustomobject]@{
        Plan = $plan; UsedSpoofs = $usedSpoofs; KnownOriginals = $knownOriginals; Records = $records
    }
}

function Get-MacBytes([string]$mac12) {
    $b = New-Object byte[] 6
    for ($i = 0; $i -lt 6; $i++) { $b[$i] = [Convert]::ToByte($mac12.Substring($i * 2, 2), 16) }
    return ,$b
}

function Test-MacBytesEqual([byte[]]$val, [byte[]]$orig) {
    if ($null -eq $val -or $null -eq $orig -or $val.Length -ne 6 -or $orig.Length -ne 6) { return $false }
    for ($i = 0; $i -lt 6; $i++) { if ([byte]$val[$i] -ne [byte]$orig[$i]) { return $false } }
    return $true
}

function Get-MacTextStyle([string]$value, [string]$orig12) {
    if ($null -eq $value) { return '' }
    $t = $value.Trim()
    $want = $orig12.ToUpper()
    if ($t -match '^[0-9A-Fa-f]{12}$' -and $t.ToUpper() -eq $want) { return 'bare' }
    if ($t -match '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$' -and (($t -replace '-', '').ToUpper() -eq $want)) { return 'dash' }
    if ($t -match '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$' -and (($t -replace ':', '').ToUpper() -eq $want)) { return 'colon' }
    return ''
}

function Format-MacLike([string]$original, [string]$spoof12, [string]$style) {
    $spoof = $spoof12.ToLower()
    if (-not ($original -cmatch '[a-f]')) { $spoof = $spoof.ToUpper() }
    if ($style -eq 'dash' -or $style -eq 'colon') {
        $sep = if ($style -eq 'dash') { '-' } else { ':' }
        $parts = @()
        for ($i = 0; $i -lt 12; $i += 2) { $parts += $spoof.Substring($i, 2) }
        return ($parts -join $sep)
    }
    return $spoof
}

function Rewrite-MacTextValue([string]$value, [string]$orig12, [string]$spoof12) {
    # Rewrite embedded MAC tokens in longer strings (e.g. "PermanentAddress=...")
    # while preserving separators/case. Bare 12-hex tokens must not be part of
    # a GUID, longer hex run, or dash-linked identifier. Returns $null if the
    # string does not contain exactly the original MAC token.
    if ($null -eq $value) { return $null }
    $orig = $orig12.ToLowerInvariant()
    $rx = [regex]'(?i)(?<![0-9a-f])(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}(?!\1[0-9a-f]{2})|(?<![0-9a-f-])[0-9a-f]{12}(?![0-9a-f-]))(?![0-9a-f])'
    $matches = $rx.Matches($value)
    if ($matches.Count -eq 0) { return $null }
    $sb = New-Object System.Text.StringBuilder
    $pos = 0
    $changed = $false
    foreach ($m in $matches) {
        $tok = [string]$m.Value
        $norm = ($tok -replace '[:-]', '').ToLowerInvariant()
        if ($norm -ne $orig) { continue }
        $style = if ($tok -match ':') { 'colon' } elseif ($tok -match '-') { 'dash' } else { 'bare' }
        $repl = Format-MacLike $tok $spoof12 $style
        [void]$sb.Append($value.Substring($pos, $m.Index - $pos))
        [void]$sb.Append($repl)
        $pos = $m.Index + $m.Length
        $changed = $true
    }
    if (-not $changed) { return $null }
    [void]$sb.Append($value.Substring($pos))
    return $sb.ToString()
}

function Convert-RegProviderPath([string]$name) {
    $prefix = 'HKEY_LOCAL_MACHINE\'
    if ($name -and $name.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return ('HKLM:\' + $name.Substring($prefix.Length))
    }
    return $name
}

function Get-NicScrubRoots($a, $ck) {
    $roots = New-Object System.Collections.Generic.List[string]
    if ($ck -and $ck.Path) { $roots.Add([string]$ck.Path) }
    $guid = '{' + ($a.InterfaceGuid.Trim('{}')) + '}'
    $roots.Add('HKLM:\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\' + $guid)
    $roots.Add('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $guid)
    $roots.Add('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\' + $guid)
    if ($ck -and $ck.Props -and $ck.Props.DeviceInstanceID) {
        $roots.Add('HKLM:\SYSTEM\CurrentControlSet\Enum\' + ([string]$ck.Props.DeviceInstanceID))
    }
    if ($ck -and $ck.Props -and $ck.Props.Service) {
        $svc = [string]$ck.Props.Service
        if ($svc) { $roots.Add('HKLM:\SYSTEM\CurrentControlSet\Services\' + $svc) }
    }
    $ncRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards'
    foreach ($k in @(Get-ChildItem -LiteralPath $ncRoot -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $p) { continue }
        $sn = [string]$p.ServiceName
        if ($sn -and ($sn -ieq $guid -or $sn -ieq ([string]$a.InterfaceGuid))) { $roots.Add([string]$k.PSPath) }
    }
    $seen = @{}
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($r in $roots) {
        if (-not $r) { continue }
        $key = $r.ToLower()
        if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; $out.Add($r) }
    }
    return $out
}

function Get-MacRegistryScrubPlan($roots, [string]$orig12, [string]$spoof12, $priorScrubs) {
    # Read-only planning pass: compute all registry copy rewrites and the
    # journal records (original values) BEFORE any mutation. The caller saves
    # the write-ahead journal first, then applies Updates.
    $list = New-Object System.Collections.Generic.List[object]
    $updates = New-Object System.Collections.Generic.List[object]
    $seen = @{}
    foreach ($s in @($priorScrubs)) {
        if ($null -eq $s) { continue }
        $sp = [string]$s.path
        $sn = [string]$s.name
        if (-not $sp -or -not $sn) { continue }
        $k = $sp.ToLower() + '|' + $sn.ToLower()
        if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $list.Add($s) }
    }
    $origBytes = Get-MacBytes $orig12
    $spoofBytes = Get-MacBytes $spoof12
    foreach ($sc in $list) {
        $sp = [string]$sc.path
        $sn = [string]$sc.name
        if (-not $sp -or -not $sn) { continue }
        if (-not (Test-Path -LiteralPath $sp)) { continue }
        $kind = if ($sc.kind) { [string]$sc.kind } else { 'String' }
        $newVal = $null
        if ([string]$sc.encoding -eq 'base64' -or ($kind -eq 'Binary' -and [string]$sc.encoding -ne 'text')) {
            $newVal = [byte[]]$spoofBytes.Clone()
        } else {
            $origText = [string]$sc.original
            $style = Get-MacTextStyle $origText $orig12
            if ($style) { $newVal = Format-MacLike $origText $spoof12 $style }
            else {
                $rewritten = Rewrite-MacTextValue $origText $orig12 $spoof12
                if ($null -ne $rewritten) { $newVal = $rewritten }
            }
        }
        if ($null -eq $newVal) { continue }
        [void]$updates.Add([pscustomobject]@{ path = $sp; name = $sn; kind = $kind; newValue = $newVal })
    }
    $skipNames = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider', 'PSComputerName')
    $skipDirs = @('Properties', 'Configuration', 'Security')
    foreach ($root in @($roots)) {
        if (-not $root) { continue }
        $queue = New-Object System.Collections.Generic.Queue[string]
        $queue.Enqueue([string]$root)
        $visited = 0
        while ($queue.Count -gt 0 -and $visited -lt 400) {
            $p = $queue.Dequeue()
            $key = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
            if (-not $key) { continue }
            $visited++
            $item = $null
            try { $item = Get-ItemProperty -LiteralPath $p -ErrorAction Stop } catch { $item = $null }
            if ($null -ne $item) {
                foreach ($prop in $item.PSObject.Properties) {
                    $name = [string]$prop.Name
                    if ($skipNames -contains $name) { continue }
                    $val = $prop.Value
                    $kind = ''
                    try { $kind = [string]$key.GetValueKind($name) } catch { $kind = '' }
                    if (-not $kind) {
                        if ($val -is [byte[]]) { $kind = 'Binary' } elseif ($val -is [string]) { $kind = 'String' } else { continue }
                    }
                    if ($kind -ne 'String' -and $kind -ne 'ExpandString' -and $kind -ne 'Binary') { continue }
                    $newVal = $null
                    if ($kind -eq 'Binary') {
                        if ($val -is [byte[]] -and (Test-MacBytesEqual $val $origBytes)) { $newVal = [byte[]]$spoofBytes.Clone() }
                    } else {
                        $style = Get-MacTextStyle ([string]$val) $orig12
                        if ($style) { $newVal = Format-MacLike ([string]$val) $spoof12 $style }
                        else {
                            $rewritten = Rewrite-MacTextValue ([string]$val) $orig12 $spoof12
                            if ($null -ne $rewritten) { $newVal = $rewritten }
                        }
                    }
                    if ($null -eq $newVal) { continue }
                    $storePath = Convert-RegProviderPath ([string]$key.Name)
                    $rk = $storePath.ToLower() + '|' + $name.ToLower()
                    if ($seen.ContainsKey($rk)) { continue }
                    $rec = [pscustomobject]@{
                        path     = $storePath
                        name     = $name
                        kind     = $kind
                        encoding = $(if ($kind -eq 'Binary') { 'base64' } else { 'text' })
                        original = $(if ($kind -eq 'Binary') { [Convert]::ToBase64String([byte[]]$val) } else { [string]$val })
                    }
                    $seen[$rk] = $true
                    $list.Add($rec)
                    [void]$updates.Add([pscustomobject]@{ path = $storePath; name = $name; kind = $kind; newValue = $newVal })
                }
            }
            foreach ($c in @(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue)) {
                $cn = [string]$c.PSChildName
                if ($skipDirs -contains $cn) { continue }
                $queue.Enqueue([string]$c.PSPath)
            }
        }
    }
    return [pscustomobject]@{ Scrubs = $list.ToArray(); Updates = $updates.ToArray() }
}

function Test-RegValueSame($current, $want) {
    if ($null -eq $current -or $null -eq $want) { return $false }
    if ($want -is [byte[]]) {
        if (-not ($current -is [byte[]]) -or $current.Length -ne $want.Length) { return $false }
        for ($i = 0; $i -lt $want.Length; $i++) { if ([byte]$current[$i] -ne [byte]$want[$i]) { return $false } }
        return $true
    }
    return ([string]$current -ceq [string]$want)
}

function Invoke-MacRegistryScrubApply($updates) {
    $updated = 0
    foreach ($u in @($updates)) {
        if ($null -eq $u) { continue }
        $sp = [string]$u.path
        $sn = [string]$u.name
        if (-not $sp -or -not $sn) { continue }
        $cur = $null
        try { $cur = (Get-ItemProperty -LiteralPath $sp -Name $sn -ErrorAction Stop).$sn } catch { $cur = $null }
        if (Test-RegValueSame $cur $u.newValue) { continue }
        try {
            New-ItemProperty -LiteralPath $sp -Name $sn -Value $u.newValue -PropertyType ([string]$u.kind) -Force -ErrorAction Stop | Out-Null
            # pace registry mutations to soften ETW-visible burst detection (not a concealment guarantee)
            Start-Sleep -Milliseconds 4
            $updated++
        } catch { }
    }
    return $updated
}

function Restore-MacRegistryScrubs($scrubs) {
    $restored = 0
    foreach ($sc in @($scrubs)) {
        if ($null -eq $sc) { continue }
        $sp = [string]$sc.path
        $sn = [string]$sc.name
        if (-not $sp -or -not $sn) { continue }
        if (-not (Test-Path -LiteralPath $sp)) {
            try { New-Item -Path $sp -Force -ErrorAction Stop | Out-Null } catch { continue }
        }
        $val = $null
        if ([string]$sc.encoding -eq 'base64') { $val = [Convert]::FromBase64String([string]$sc.original) }
        else { $val = [string]$sc.original }
        $kind = if ($sc.kind) { [string]$sc.kind } else { 'String' }
        try {
            New-ItemProperty -LiteralPath $sp -Name $sn -Value $val -PropertyType $kind -Force -ErrorAction Stop | Out-Null
            Start-Sleep -Milliseconds 4
            $restored++
        } catch { }
    }
    return $restored
}

# Create the Ndi\Params\NetworkAddress keyword definition when missing.
# The "default" placeholder must hold the current spoofed MAC, never the
# original one or a stale value from an earlier seed (it is world-readable in
# the registry). If the subkey already exists, always sync default to spoof.
# Returns $true when this call created the subkey.
function Ensure-ParamKey([string]$classPath, [string]$spoof12) {
    $p = Join-Path $classPath 'Ndi\Params\NetworkAddress'
    if (Test-Path -LiteralPath $p) {
        $cur = ''
        try { $cur = [string](Get-ItemProperty -LiteralPath $p -Name 'default' -ErrorAction Stop).default } catch { }
        if ($cur.ToUpper() -ne $spoof12.ToUpper()) {
            New-ItemProperty -LiteralPath $p -Name 'default' -Value $spoof12.ToUpper() -PropertyType String -Force | Out-Null
        }
        return $false
    }
    New-Item -Path $p -Force | Out-Null
    New-ItemProperty -LiteralPath $p -Name 'ParamDesc' -Value 'Network Address' -PropertyType String -Force | Out-Null
    New-ItemProperty -LiteralPath $p -Name 'default' -Value $spoof12.ToUpper() -PropertyType String -Force | Out-Null
    New-ItemProperty -LiteralPath $p -Name 'LimitText' -Value '12' -PropertyType String -Force | Out-Null
    New-ItemProperty -LiteralPath $p -Name 'Optional' -Value '1' -PropertyType String -Force | Out-Null
    New-ItemProperty -LiteralPath $p -Name 'type' -Value 'edit' -PropertyType String -Force | Out-Null
    New-ItemProperty -LiteralPath $p -Name 'UpperCase' -Value '1' -PropertyType String -Force | Out-Null
    return $true
}

function Restart-Adapter([string]$name) {
    try {
        Restart-NetAdapter -Name $name -Confirm:$false -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

# Accept both -Adapter 'Wi-Fi 2','Ethernet 2' and a single comma-joined list
# (powershell.exe -File passes string arrays as one comma-joined token).
$adapterNames = @()
foreach ($x in $Adapter) { $adapterNames += @(($x -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

$entries = @(Get-Journal)

if ($Action -eq 'status') {
    Out ("journal_entries=" + $entries.Count)
    Out "interface_guid_rotation_safe=False reason=miniport_binding_preserved (NetCfgInstanceId/InterfaceGuid kept)"
    Out ("kernel_plan_present=" + (Test-Path -LiteralPath $NetPlan) + " kernel_plan_enabled=" + (-not [bool]$NoKernelPlan) + " live_guid_opt_in=" + [bool]$LiveGuid)
    foreach ($name in $adapterNames) {
        $a = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
        if (-not $a) { Out ("adapter=$name present=False"); continue }
        $ck = Find-ClassKey $a
        $cur = Get-Mac12 $a
        $j = Get-JournalEntryForGuid $entries ([string]$a.InterfaceGuid)
        $hasVal = [bool]($ck -and ($null -ne $ck.Props.NetworkAddress))
        $paramKey = [bool]($ck -and (Test-Path -LiteralPath (Join-Path $ck.Path 'Ndi\Params\NetworkAddress')))
        $ndiDefaultMatch = $false
        if ($hasVal -and $paramKey) {
            try {
                $dp = Get-ItemProperty -LiteralPath (Join-Path $ck.Path 'Ndi\Params\NetworkAddress') -Name 'default' -ErrorAction Stop
                $ndiDefaultMatch = ([string]$dp.default).ToUpper() -eq ([string]$ck.Props.NetworkAddress).ToUpper()
            } catch { }
        }
        $globalUnicast = Test-GlobalUnicastMac12 $cur
        $laaUnicast = Test-LocallyAdministeredUnicastMac12 $cur
        $wifiOnly = Test-WirelessAdapter $a
        $bluetooth = Test-BluetoothAdapter $a
        $virtual = Test-VirtualAdapter $a
        $adapterClass = Get-NetAdapterClass $a
        $wireless = Test-LaaMacClass $a
        $classOk = if ($wireless) { $laaUnicast } else { $globalUnicast }
        $scrubCount = 0
        if ($j -and ($j.PSObject.Properties.Name -contains 'scrubs')) { $scrubCount = @($j.scrubs).Count }
        $perm = Get-PermanentMac12 $a
        $permPresent = ($perm.Length -eq 12)
        $permMatchesSpoof = [bool]($j -and $permPresent -and ($perm -eq ([string]$j.spoof).ToUpper()))
        $permTarget = if ($j -and $j.spoof) { ([string]$j.spoof).ToUpperInvariant() } else { $cur.ToUpperInvariant() }
        $permResidual = [bool]($permPresent -and ($perm -ne $permTarget))
        Out ("adapter=$name status=" + $a.Status + " class_key=" + $(if ($ck) { $ck.SubKey } else { 'none' }) +
             " wireless=$wifiOnly bluetooth=$bluetooth virtual=$virtual adapter_class=$adapterClass" +
             " mac_class=" + $(if ($wireless) { 'laa_unicast' } else { 'global_unicast' }) +
             " has_network_address_value=" + $hasVal + " param_key_present=" + $paramKey +
             " ndi_default_matches=" + $ndiDefaultMatch +
             " current_is_global_unicast=" + $globalUnicast + " current_is_laa_unicast=" + $laaUnicast +
             " mac_class_ok=" + $classOk + " journaled=" + [bool]$j +
             " journal_scrubs=$scrubCount permanent_differs=" + (Get-PermanentDiffers $a) +
             " permanent_present=$permPresent permanent_matches_spoof=$permMatchesSpoof permanent_residual=$permResidual" +
             " current_equals_journal_spoof=" + [bool]($j -and ($j.spoof -eq $cur)))
    }
    exit 0
}

if ($Action -eq 'apply') {
    if (-not $Seed -or $Seed -notmatch '\A[\x20-\x7E]{1,63}\z') {
        throw 'invalid -Seed: apply requires a seed (1-63 printable ASCII characters)'
    }
    $siblingPlan = Get-SiblingMacPlan $Seed $entries
    $usedSpoofs = $siblingPlan.UsedSpoofs
    foreach ($name in $adapterNames) {
        $a = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
        if (-not $a) { Out ("adapter=$name present=False"); continue }
        $restartName = [string]$a.Name
        $wifiOnly = Test-WirelessAdapter $a
        $bluetooth = Test-BluetoothAdapter $a
        $virtual = Test-VirtualAdapter $a
        $adapterClass = Get-NetAdapterClass $a
        $wireless = Test-LaaMacClass $a
        $ck = Find-ClassKey $a
        if (-not $ck) {
            if ($virtual) {
                Out ("adapter=$name present=True class_key_found=False virtual=True adapter_class=$adapterClass spoof_supported=False skipped_unsupported=True reason=no_class_key")
            } else {
                Out ("adapter=$name class_key_found=False adapter_class=$adapterClass spoof_supported=False")
            }
            continue
        }
        $cur = Get-Mac12 $a
        $j = Get-JournalEntryForGuid $entries ([string]$a.InterfaceGuid)
        $paramPath = Join-Path $ck.Path 'Ndi\Params\NetworkAddress'
        $keyNow = Test-Path -LiteralPath $paramPath
        $hadDefaultNow = $false
        $defaultNow = ''
        if ($keyNow) {
            try {
                $dp = Get-ItemProperty -LiteralPath $paramPath -Name 'default' -ErrorAction Stop
                $hadDefaultNow = $true
                $defaultNow = [string]$dp.default
            } catch { }
        }
        $hasMeta = ($j -and ($j.PSObject.Properties.Name -contains 'paramKeyExisted'))
        if ($j) {
            $orig = [string]$j.original
            $createdParam = [bool]$j.createdParamKey
            $hadValue = [bool]$j.hadValue
            if ($hasMeta) {
                $paramKeyExisted = [bool]$j.paramKeyExisted
                $hadDefault = [bool]$j.hadDefault
                $origDefault = [string]$j.origDefault
            } else {
                $paramKeyExisted = $keyNow
                $hadDefault = $hadDefaultNow
                $origDefault = $defaultNow
            }
            $origSource = 'journal'
        } else {
            # No journal: recover original from PermanentAddress when the live
            # MAC differs (partial prior apply/crash; old LAA spoof or v4.5.24
            # global OUI-preserving spoof) instead of treating the spoofed MAC
            # as the original.
            $perm = ''
            try { $perm = (([string]$a.PermanentAddress) -replace '[^0-9A-Fa-f]', '').ToLower() } catch { }
            if ($perm.Length -eq 12 -and $perm -ne $cur) {
                $orig = $perm
                $origSource = 'permanent_fallback'
            } else {
                $orig = $cur
                $origSource = 'current'
            }
            $createdParam = $false
            $hadValue = ($null -ne $ck.Props.NetworkAddress)
            $paramKeyExisted = $keyNow
            $hadDefault = $hadDefaultNow
            $origDefault = $defaultNow
        }
        $guidNorm = Normalize-NetGuid ([string]$a.InterfaceGuid)
        $planEntry = $null
        if ($guidNorm -and $siblingPlan.Plan.ContainsKey($guidNorm)) { $planEntry = $siblingPlan.Plan[$guidNorm] }
        $isSibling = [bool]($planEntry -and ([string]$planEntry.original -eq ([string]$orig).ToLowerInvariant()))
        $spoof = ''
        if ($isSibling) {
            $spoof = [string]$planEntry.spoof
        } else {
            $avoidList = New-Object System.Collections.Generic.List[string]
            foreach ($k in @($usedSpoofs.Keys)) { $avoidList.Add([string]$k) }
            foreach ($k in @($siblingPlan.KnownOriginals.Keys)) {
                if ([string]$k -ne ([string]$orig).ToLowerInvariant()) { $avoidList.Add([string]$k) }
            }
            $spoof = Get-DerivedMac $Seed $orig -Wireless:$wireless -Avoid @($avoidList.ToArray())
            if (-not $spoof) { $spoof = Get-DerivedMac $Seed $orig -Wireless:$wireless }
            $usedSpoofs[$spoof] = $true
        }
        if (-not $keyNow -and -not $paramKeyExisted) { $createdParam = $true }
        $priorScrubs = @()
        if ($j -and ($j.PSObject.Properties.Name -contains 'scrubs')) { $priorScrubs = @($j.scrubs) }
        $scrubRoots = @(Get-NicScrubRoots $a $ck)
        # Plan registry copy rewrites (read-only) before persisting the
        # write-ahead journal and before the first mutation.
        $scrubPlan = Get-MacRegistryScrubPlan $scrubRoots $orig $spoof $priorScrubs
        $rec = [pscustomobject]@{
            guid            = $a.InterfaceGuid
            name            = $a.Name
            classKey        = $ck.SubKey
            original        = $orig
            spoof           = $spoof
            seed            = $Seed
            createdParamKey = $createdParam
            hadValue        = $hadValue
            paramKeyExisted = $paramKeyExisted
            hadDefault      = $hadDefault
            origDefault     = $origDefault
            origSource      = $origSource
            wireless        = [bool]$wireless
            bluetooth       = [bool]$bluetooth
            virtual         = [bool]$virtual
            adapterClass    = $adapterClass
            sibling         = [bool]$isSibling
            pnpOriginal     = $(if ($a.PNPDeviceID) { [string]$a.PNPDeviceID } else { '' })
            pnpSpoof        = $(if ($a.PNPDeviceID) { Get-DerivedPnpId $Seed ([string]$a.PNPDeviceID) } else { '' })
            scrubs          = @($scrubPlan.Scrubs)
        }
        if ($guidNorm) {
            $entries = @($entries | Where-Object { (Normalize-NetGuid ([string]$_.guid)) -ne $guidNorm }) + @($rec)
        } else {
            $entries = @($entries | Where-Object { $_.guid -ne $a.InterfaceGuid }) + @($rec)
        }
        Save-Journal $entries
        Save-NetPlan $entries $Seed

        $madeParam = Ensure-ParamKey $ck.Path $spoof
        if ($madeParam -and -not $paramKeyExisted) { $createdParam = $true }
        New-ItemProperty -LiteralPath $ck.Path -Name 'NetworkAddress' -Value $spoof.ToUpper() -PropertyType String -Force | Out-Null
        $updated = Invoke-MacRegistryScrubApply $scrubPlan.Updates

        $restarted = $false
        if (-not $NoRestart) { $restarted = Restart-Adapter $restartName }
        if ($restarted) { Start-Sleep -Seconds 3 }
        $a2 = Get-NetAdapter -Name $restartName -ErrorAction SilentlyContinue
        if (-not $a2) {
            $wantGuid2 = Normalize-NetGuid ([string]$a.InterfaceGuid)
            if ($wantGuid2) {
                $a2 = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
                    (Normalize-NetGuid ([string]$_.InterfaceGuid)) -eq $wantGuid2
                } | Select-Object -First 1
            }
        }
        $after = if ($a2) { Get-Mac12 $a2 } else { '' }
        $permAfter = Get-PermanentMac12 $a2
        $permPresent = ($permAfter.Length -eq 12)
        $permMatches = ($permPresent -and ($permAfter -eq $spoof.ToUpper()))
        $macEquals = ($after -eq $spoof)
        $honors = if ($NoRestart) { 'pending_restart' } else { [bool]$macEquals }
        $keywordIgnored = ((-not $NoRestart) -and (-not $macEquals))
        $keywordLimit = ($keywordIgnored -and (@('bluetooth_pan', 'virtual_wifi_direct', 'virtual_wan', 'virtual') -contains $adapterClass))
        $spoofSha8 = (([BitConverter]::ToString((Get-Sha256Ascii $spoof))).Replace('-', '').ToLower()).Substring(0, 8)
        Out ("adapter=$name spoof_sha8=$spoofSha8 wireless=$wifiOnly bluetooth=$bluetooth virtual=$virtual adapter_class=$adapterClass sibling=$isSibling" +
        Out ("adapter=$name spoof_fp=" + (Get-ThingFingerprint $spoof) + " wireless=$wifiOnly bluetooth=$bluetooth virtual=$virtual adapter_class=$adapterClass sibling=$isSibling" +
             " mac_class=" + $(if ($wireless) { 'laa_unicast' } else { 'global_unicast' }) +
             " registry_set=True param_key_created=$madeParam registry_copies_updated=" +
             $updated + " restarted=$restarted " +
             "mac_equals_spoof=$macEquals" +
             " driver_honors_keyword=$honors" +
             " keyword_limit=$keywordLimit" +
             " mac_is_global_unicast=" + (Test-GlobalUnicastMac12 $after) +
             " mac_is_laa_unicast=" + (Test-LocallyAdministeredUnicastMac12 $after) +
             " permanent_differs=" + (Get-PermanentDiffers $a2) +
             " permanent_present=$permPresent permanent_matches_spoof=$permMatches" +
             " permanent_residual=" + ($permPresent -and -not $permMatches) +
             " status=" + $(if ($a2) { $a2.Status } else { 'missing' }) +
             " ipv4_count=" + $(if ($a2) { @(Get-NetIPAddress -InterfaceIndex $a2.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count } else { 0 }))
    }
    # Bluetooth radio BD_ADDR plan (OS-visible cached address + BTHPORT key
    # parent rename/value scrub, all journaled; firmware controller address is
    # hardware-only). Siblings of Wi-Fi/PAN adapters share the derived prefix.
    foreach ($r in @(Get-BluetoothRadioAddresses)) {
        if ($null -eq $r) { continue }
        $orig = ([string]$r.Address).ToLowerInvariant()
        if ($orig -notmatch '^[0-9a-f]{12}$') { continue }
        $rkey = Normalize-NetGuid ('radio:' + $orig)
        $rplan = $null
        if ($rkey -and $siblingPlan.Plan.ContainsKey($rkey)) { $rplan = $siblingPlan.Plan[$rkey] }
        $rj = @($entries | Where-Object {
            $null -ne $_ -and [string]$_.kind -eq 'bluetooth_radio' -and
            ([string]$_.original).ToLowerInvariant() -eq $orig
        } | Select-Object -First 1)
        $spoof = ''
        if ($rj -and ([string]$rj.spoof) -match '^[0-9a-fA-F]{12}$') { $spoof = ([string]$rj.spoof).ToLowerInvariant() }
        elseif ($rplan) { $spoof = [string]$rplan.spoof }
        else {
            $avoidList = New-Object System.Collections.Generic.List[string]
            foreach ($k in @($usedSpoofs.Keys)) { $avoidList.Add([string]$k) }
            foreach ($k in @($siblingPlan.KnownOriginals.Keys)) {
                if ([string]$k -ne $orig) { $avoidList.Add([string]$k) }
            }
            $spoof = Get-DerivedMac $Seed $orig -Wireless -Avoid @($avoidList.ToArray())
            if (-not $spoof) { $spoof = Get-DerivedMac $Seed $orig -Wireless }
            $usedSpoofs[$spoof] = $true
        }
        $priorScrubs = @()
        if ($rj -and ($rj.PSObject.Properties.Name -contains 'scrubs')) { $priorScrubs = @($rj.scrubs) }
        $radioRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters'
        $scrubPlan = Get-MacRegistryScrubPlan @($radioRoot) $orig $spoof $priorScrubs
        $rec = [pscustomobject]@{
            kind         = 'bluetooth_radio'
            guid         = ('radio:' + $orig)
            name         = 'Bluetooth Radio'
            original     = $orig
            spoof        = $spoof
            seed         = $Seed
            wireless     = $true
            bluetooth    = $true
            virtual      = $false
            adapterClass = 'bluetooth_radio'
            sibling      = [bool]$rplan
            radioKey     = [string]$r.KeyPath
            scrubs       = @($scrubPlan.Scrubs)
        }
        $entries = @($entries | Where-Object {
            -not ($null -ne $_ -and [string]$_.kind -eq 'bluetooth_radio' -and
                  ([string]$_.original).ToLowerInvariant() -eq $orig)
        }) + @($rec)
        Save-Journal $entries
        Save-NetPlan $entries $Seed
        $keyRenamed = $false
        if ($rec.radioKey) {
            try {
                $psParent = $rec.radioKey.Substring(0, $rec.radioKey.LastIndexOf('\'))
                $existing = @(Get-ChildItem -LiteralPath $psParent -ErrorAction SilentlyContinue | Where-Object {
                    $_.PSChildName -ieq $spoof.ToUpperInvariant()
                } | Select-Object -First 1)
                if ($existing) { $keyRenamed = $true }
                elseif (Test-Path -LiteralPath $rec.radioKey) {
                    Rename-Item -LiteralPath $rec.radioKey -NewName $spoof.ToUpperInvariant() -ErrorAction Stop
                    $keyRenamed = $true
                }
            } catch { $keyRenamed = $false }
        }
        $updated = Invoke-MacRegistryScrubApply $scrubPlan.Updates
        Out ("bluetooth_radio=True spoof_set=True wireless=True sibling=" + [bool]$rplan +
             " registry_copies_updated=" + $updated + " radio_key_renamed=" + $keyRenamed)
    }
    Save-NetPlan $entries $Seed
    exit 0
}

if ($Action -eq 'reapply') {
    # Boot/periodic replay of the journaled NetworkAddress/NDI/copy scrub plan.
    # Does not restart adapters; every new scrub record is written to the
    # journal BEFORE mutating the registry (write-ahead), and revert restores
    # all recorded originals. No-op when no journal exist or adapter absent.
    if ($entries.Count -eq 0) { Remove-NetPlan; Out 'reapply journal_entries=0'; exit 0 }
    foreach ($j in @($entries)) {
        if ($null -eq $j) { continue }
        $name = [string]$j.name
        $guid = [string]$j.guid
        $guidNorm = Normalize-NetGuid $guid
        $orig = [string]$j.original
        $spoof = [string]$j.spoof
        if ([string]$j.kind -eq 'bluetooth_radio') {
            if ($orig -notmatch '^[0-9a-fA-F]{12}$' -or $spoof -notmatch '^[0-9a-fA-F]{12}$') {
                Out ("bluetooth_radio=True reapply_skipped=True reason=bad_journal")
                continue
            }
            $priorScrubs = @()
            if ($j.PSObject.Properties.Name -contains 'scrubs') { $priorScrubs = @($j.scrubs) }
            $scrubPlan = Get-MacRegistryScrubPlan @('HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters') $orig.ToLowerInvariant() $spoof.ToLowerInvariant() $priorScrubs
            $newScrubs = @()
            $priorKeys = @{}
            foreach ($s in $priorScrubs) { if ($s -and $s.path -and $s.name) { $priorKeys[([string]$s.path).ToLower() + '|' + ([string]$s.name).ToLower()] = $true } }
            foreach ($s in @($scrubPlan.Scrubs)) {
                if ($null -eq $s -or -not $s.path -or -not $s.name) { continue }
                $k = ([string]$s.path).ToLower() + '|' + ([string]$s.name).ToLower()
                if (-not $priorKeys.ContainsKey($k)) { $priorKeys[$k] = $true; $newScrubs += $s }
            }
            if ($newScrubs.Count -gt 0) {
                if ($j.PSObject.Properties.Name -contains 'scrubs') { $j.scrubs = @($priorScrubs + $newScrubs) }
                else { $j | Add-Member -NotePropertyName scrubs -NotePropertyValue @($newScrubs) -Force }
                Save-Journal $entries
            }
            $updated = Invoke-MacRegistryScrubApply $scrubPlan.Updates
            $keyRenamed = $false
            if ($j.radioKey) {
                try {
                    $psParent = ([string]$j.radioKey).Substring(0, ([string]$j.radioKey).LastIndexOf('\'))
                    $existing = @(Get-ChildItem -LiteralPath $psParent -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -ieq $spoof.ToUpperInvariant() } | Select-Object -First 1)
                    if ($existing) { $keyRenamed = $true }
                    elseif (Test-Path -LiteralPath ([string]$j.radioKey)) {
                        Rename-Item -LiteralPath ([string]$j.radioKey) -NewName $spoof.ToUpperInvariant() -ErrorAction Stop
                        $keyRenamed = $true
                    }
                } catch { $keyRenamed = $false }
            }
            Out ("bluetooth_radio=True reapply=True new_scrubs=" + $newScrubs.Count + " registry_copies_updated=" + $updated + " radio_key_renamed=" + $keyRenamed)
            continue
        }
        if (-not $guidNorm -or $orig -notmatch '^[0-9a-fA-F]{12}$' -or $spoof -notmatch '^[0-9a-fA-F]{12}$') {
            Out ("adapter=$name reapply_skipped=True reason=bad_journal")
            continue
        }
        $a = $null
        try { $a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { (Normalize-NetGuid ([string]$_.InterfaceGuid)) -eq $guidNorm } | Select-Object -First 1 } catch { }
        if (-not $a) { Out ("adapter=$name present=False reapply_skipped=True"); continue }
        $ck = Find-ClassKey $a
        if (-not $ck) { Out ("adapter=$name class_key_found=False reapply_skipped=True"); continue }
        $priorScrubs = @()
        if ($j.PSObject.Properties.Name -contains 'scrubs') { $priorScrubs = @($j.scrubs) }
        $priorKeys = @{}
        foreach ($s in $priorScrubs) {
            if ($s -and $s.path -and $s.name) {
                $priorKeys[([string]$s.path).ToLower() + '|' + ([string]$s.name).ToLower()] = $true
            }
        }
        $scrubRoots = @(Get-NicScrubRoots $a $ck)
        $scrubPlan = Get-MacRegistryScrubPlan $scrubRoots $orig $spoof $priorScrubs
        $newScrubs = @()
        foreach ($s in @($scrubPlan.Scrubs)) {
            if ($null -eq $s -or -not $s.path -or -not $s.name) { continue }
            $k = ([string]$s.path).ToLower() + '|' + ([string]$s.name).ToLower()
            if (-not $priorKeys.ContainsKey($k)) { $priorKeys[$k] = $true; $newScrubs += $s }
        }
        $journalChanged = $false
        if ($newScrubs.Count -gt 0) {
            if ($j.PSObject.Properties.Name -contains 'scrubs') { $j.scrubs = @($priorScrubs + $newScrubs) }
            else { $j | Add-Member -NotePropertyName scrubs -NotePropertyValue @($newScrubs) -Force }
            $journalChanged = $true
        }
        $paramPath = Join-Path $ck.Path 'Ndi\Params\NetworkAddress'
        $paramMissing = -not (Test-Path -LiteralPath $paramPath)
        $paramKeyWasOriginal = (($j.PSObject.Properties.Name -contains 'paramKeyExisted') -and $j.paramKeyExisted -eq $true)
        # Only mark the key as created-by-us when it did not exist before the
        # original apply. If it existed originally, keep createdParamKey false
        # and preserve origDefault/hadDefault so revert restores the original
        # keyword definition instead of deleting the key.
        if ($paramMissing -and -not [bool]$j.createdParamKey -and -not $paramKeyWasOriginal) {
            if ($j.PSObject.Properties.Name -contains 'createdParamKey') { $j.createdParamKey = $true }
            else { $j | Add-Member -NotePropertyName createdParamKey -NotePropertyValue $true -Force }
            $journalChanged = $true
        }
        if ($journalChanged) {
            $entries = @($entries | ForEach-Object { if ((Normalize-NetGuid ([string]$_.guid)) -eq $guidNorm) { $j } else { $_ } })
            Save-Journal $entries
        }
        $madeParam = Ensure-ParamKey $ck.Path $spoof
        $naUpdated = $false
        $curNA = ''
        try { $curNA = [string](Get-ItemProperty -LiteralPath $ck.Path -Name 'NetworkAddress' -ErrorAction Stop).NetworkAddress } catch { }
        if ($curNA.ToUpper() -ne $spoof.ToUpper()) {
            New-ItemProperty -LiteralPath $ck.Path -Name 'NetworkAddress' -Value $spoof.ToUpper() -PropertyType String -Force | Out-Null
            $naUpdated = $true
        }
        $updated = Invoke-MacRegistryScrubApply $scrubPlan.Updates
        $a2 = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
        if (-not $a2) { $a2 = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { (Normalize-NetGuid ([string]$_.InterfaceGuid)) -eq $guidNorm } | Select-Object -First 1 }
        $perm = Get-PermanentMac12 $a2
        $permPresent = ($perm.Length -eq 12)
        $permMatches = ($permPresent -and ($perm -eq $spoof.ToUpper()))
        Out ("adapter=$name reapply=True network_address_updated=$naUpdated param_key_created=$madeParam new_scrubs=" +
             $newScrubs.Count + " registry_copies_updated=$updated permanent_present=$permPresent" +
             " permanent_matches_spoof=$permMatches permanent_residual=" + ($permPresent -and -not $permMatches))
    }
    Save-NetPlan $entries $Seed
    exit 0
}

if ($Action -eq 'revert') {
    # Revert only the adapters requested via -Adapter (name or wildcard); do
    # not implicitly revert other journaled adapters. Bluetooth radio records
    # are reverted too (they are not net adapters but belong to the MAC layer).
    foreach ($rj in @($entries | Where-Object { $null -ne $_ -and [string]$_.kind -eq 'bluetooth_radio' })) {
        $rorig = ([string]$rj.original).ToLowerInvariant()
        $rspoof = ([string]$rj.spoof).ToLowerInvariant()
        $rRestored = 0
        if ($rj.PSObject.Properties.Name -contains 'scrubs') {
            $rRestored = Restore-MacRegistryScrubs @($rj.scrubs)
        }
        $keyRestored = $false
        if ($rj.radioKey -and $rorig -match '^[0-9a-f]{12}$' -and $rspoof -match '^[0-9a-f]{12}$') {
            try {
                $rkPath = [string]$rj.radioKey
                $psParent = $rkPath.Substring(0, $rkPath.LastIndexOf('\'))
                $origLeaf = $rkPath.Substring($rkPath.LastIndexOf('\') + 1)
                $spoofLeaf = $rspoof.ToUpperInvariant()
                $spoofPs = $psParent + '\' + $spoofLeaf
                if (-not (Test-Path -LiteralPath $spoofPs)) {
                    $cand = @(Get-ChildItem -LiteralPath $psParent -ErrorAction SilentlyContinue | Where-Object {
                        $_.PSChildName -ieq $spoofLeaf
                    } | Select-Object -First 1)
                    if ($cand) { $spoofPs = [string]$cand.PSPath }
                }
                if ((Test-Path -LiteralPath $spoofPs) -and -not (Test-Path -LiteralPath $rkPath)) {
                    Rename-Item -LiteralPath $spoofPs -NewName $origLeaf -ErrorAction Stop
                    $keyRestored = $true
                } elseif (Test-Path -LiteralPath $rkPath) {
                    $keyRestored = $true
                }
            } catch { $keyRestored = $false }
        }
        $radioRemoved = $true
        if ($rj.radioKey -and -not $keyRestored) { $radioRemoved = $false }
        if ($radioRemoved) {
            $entries = @($entries | Where-Object {
                -not ($null -ne $_ -and [string]$_.kind -eq 'bluetooth_radio' -and
                      ([string]$_.original).ToLowerInvariant() -eq $rorig)
            })
            $radioJournalDirty = $true
        }
        Out ("bluetooth_radio=True restored_registry_copies=" + $rRestored +
             " key_restored=" + $keyRestored + " journal_present=" + (-not $radioRemoved))
    }
    if ($radioJournalDirty) { Save-Journal $entries }
    foreach ($name in $adapterNames) {
        $jHint = @($entries | Where-Object { $_ -and ([string]$_.name -ieq $name) } | Select-Object -First 1)
        $a = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
        if (-not $a -and $jHint -and $jHint.guid) {
            $wantGuid = Normalize-NetGuid ([string]$jHint.guid)
            if ($wantGuid) {
                $a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
                    (Normalize-NetGuid ([string]$_.InterfaceGuid)) -eq $wantGuid
                } | Select-Object -First 1
            }
        }
        if (-not $a) { Out ("adapter=$name present=False journal_present=" + [bool]$jHint); continue }
        $ck = Find-ClassKey $a
        if (-not $ck) { Out ("adapter=$name class_key_found=False"); continue }
        $j = Get-JournalEntryForGuid $entries ([string]$a.InterfaceGuid)
        if (-not $j -and $jHint) { $j = $jHint }
        $restartName = [string]$a.Name
        $curMac = Get-Mac12 $a
        $removedValue = $false
        if ($null -ne $ck.Props.NetworkAddress) {
            Remove-ItemProperty -LiteralPath $ck.Path -Name 'NetworkAddress' -ErrorAction SilentlyContinue
            $removedValue = $true
        }
        $removedParam = $false
        $restoredScrubs = 0
        $p = Join-Path $ck.Path 'Ndi\Params\NetworkAddress'
        if (-not $j) {
            # Journal absent (e.g. crash before write-ahead or legacy manual
            # apply): fall back to PermanentAddress to restore param default
            # and any registry copies that equal the current derived MAC.
            $perm = ''
            try { $perm = (([string]$a.PermanentAddress) -replace '[^0-9A-Fa-f]', '').ToUpper() } catch { }
            if ($perm.Length -eq 12 -and $perm -ne $curMac.ToUpper()) {
                try {
                    $fbPlan = Get-MacRegistryScrubPlan (Get-NicScrubRoots $a $ck) $curMac $perm.ToLower() @()
                    $restoredScrubs = Invoke-MacRegistryScrubApply $fbPlan.Updates
                } catch { }
                if (Test-Path -LiteralPath $p) {
                    try {
                        $def = [string](Get-ItemProperty -LiteralPath $p -Name 'default' -ErrorAction Stop).default
                        if ($def -and $def.ToUpper() -eq $curMac.ToUpper()) {
                            New-ItemProperty -LiteralPath $p -Name 'default' -Value $perm -PropertyType String -Force | Out-Null
                        }
                    } catch { }
                }
            }
        }
        if ($j -and $j.createdParamKey -eq $true) {
            if (Test-Path -LiteralPath $p) {
                Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
                $removedParam = $true
            }
        } elseif ($j -and ($j.PSObject.Properties.Name -contains 'paramKeyExisted') -and $j.paramKeyExisted -eq $true) {
            if (Test-Path -LiteralPath $p) {
                $hadOriginalDefault = (($j.PSObject.Properties.Name -contains 'hadDefault') -and $j.hadDefault -eq $true)
                if ($hadOriginalDefault) {
                    $origDef = ''
                    if ($j.PSObject.Properties.Name -contains 'origDefault' -and $null -ne $j.origDefault) { $origDef = [string]$j.origDefault }
                    New-ItemProperty -LiteralPath $p -Name 'default' -Value $origDef -PropertyType String -Force | Out-Null
                } else {
                    Remove-ItemProperty -LiteralPath $p -Name 'default' -ErrorAction SilentlyContinue
                }
            }
        }
        if ($j -and ($j.PSObject.Properties.Name -contains 'scrubs')) {
            $restoredScrubs = Restore-MacRegistryScrubs @($j.scrubs)
        }
        if ($j) {
            $guidNorm = Normalize-NetGuid ([string]$a.InterfaceGuid)
            $entries = @($entries | Where-Object { (Normalize-NetGuid ([string]$_.guid)) -ne $guidNorm })
            Save-Journal $entries
        }
        $restarted = $false
        if (-not $NoRestart) { $restarted = Restart-Adapter $name }
        if ($restarted) { Start-Sleep -Seconds 3 }
        $a2 = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
        $after = if ($a2) { Get-Mac12 $a2 } else { '' }
        $permAfter = Get-PermanentMac12 $a2
        Out ("adapter=$name removed_value=$removedValue removed_param_key=$removedParam restored_registry_copies=" +
             $restoredScrubs + " journal_present=" + [bool]$j + " restarted=$restarted " +
             "mac_is_global_unicast=" + (Test-GlobalUnicastMac12 $after) +
             " mac_is_laa_unicast=" + (Test-LocallyAdministeredUnicastMac12 $after) +
             " permanent_present=" + ($permAfter.Length -eq 12) +
             " permanent_matches_current=" + [bool]($after -and ($permAfter -eq $after.ToUpper())) +
             " status=" + $(if ($a2) { $a2.Status } else { 'missing' }))
    }
    if (@($entries).Count -eq 0) { Remove-NetPlan } else { Save-NetPlan $entries $Seed }
    exit 0
}
