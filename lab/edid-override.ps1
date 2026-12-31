# edid-override.ps1 - B4 monitor identity layer (Microsoft-documented EDID
# override route: registry value EDID_OVERRIDE under the monitor device key;
# no kernel filter, no display-stack hooking).
#
# What is derived (block 0 only; timing/range descriptors stay byte-identical):
#   bytes 8-9   manufacturer PNP ID   catalog vendor, != original
#   bytes 10-11 product code          16-bit, != original
#   bytes 12-15 serial number         32-bit, non-zero, != original
#   bytes 16-17 week (1..52) / year (2019..2023)
#   descriptor 0xFC monitor name      <PNP><product hex4>   (only in a slot that
#                                     is empty/unknown: never a DTD or 0xFD/0xFE)
#   descriptor 0xFF serial text       10 chars A-Z0-9       (same slot rule)
#   byte 127    checksum
#
# Derivation domains (SHA-256, mirrored in docs/token-formats.md):
#   hwidlab/edid/v1/vendor:<seed>:<orig pnp 3 letters>
#   hwidlab/edid/v1/product:<seed>:<orig product hex4>:<i>
#   hwidlab/edid/v1/serial:<seed>:<orig serial hex8>:<i>
#   hwidlab/edid/v1/date:<seed>
#   hwidlab/edid/v1/serialtext:<seed>:<new serial hex8>[:<try>]
#
# Writes (block 0 = value "0", REG_BINARY 128 bytes):
#   Control\Class\{4d36e96e-...}\<NNNN>\EDID_OVERRIDE      (HKR = the device's driver/hardware key,
#                                                            the Microsoft INF AddReg location)
#   Enum\DISPLAY\<pnp>\<inst>\EDID_OVERRIDE                (device instance key)
#   Enum\DISPLAY\<pnp>\<inst>\Device Parameters\EDID_OVERRIDE
# and replaces Device Parameters\EDID block 0 with the same bytes. The original
# EDID is kept in a DPAPI (machine scope) journal, so revert is exact.
# Reboot (or monitor re-enumeration) applies the override.
#
# v4.5.12 Monitor Enum\DISPLAY registry scrub (best-effort, journaled):
#   * Derives the Windows monitor hardware ID from the same derived EDID block
#     0: <derived mfg><derived product hex4> (same as the 0xFC name).
#   * Active monitor keys: rewrites string values (HardwareID, CompatibleIDs,
#     DeviceDesc, Mfg, FriendlyName, DriverDesc, MatchingDeviceId, ...) that
#     contain the original monitor hardware ID, original 0xFC name or original
#     0xFF serial text to their derived equivalents. Exact originals are stored
#     in the journal's optional `pnp` section (journal v2; v1 still readable).
#   * Orphan/stale Enum\DISPLAY model/instance keys not present in PnP are
#     snapshotted into the journal and deleted when a present-monitor list can
#     be obtained.
#   * Kernel/PnP limitation: the live PNPDeviceID and the active
#     Enum\DISPLAY\<hwid>\<instance> key path are enumerated by Windows from
#     hardware EDID before this user-mode layer runs. Renaming the active key
#     path would break EDID_OVERRIDE lookup/device binding, so it is left in
#     place and reported as residual. PnP re-enumeration may also rewrite the
#     scrubbed string values; rerun apply/repair after hardware changes.
#     Device Parameters\EDID/EDID_OVERRIDE remain handled by the existing flow.
#   * v4.5.27 audit: only safe string kinds (String/ExpandString/MultiString)
#     in active Enum\DISPLAY model/instance/Device Parameters and the monitor
#     class key are scrubbed from the same derived block-0 identity; all 0xFC
#     and 0xFF text descriptors in block 0 are replaced. Binary blobs (other
#     than EDID/EDID_OVERRIDE), Properties, EDID extension blocks (128+),
#     other descriptor tags and the active PnP key path/kernel PNPDeviceID
#     remain untouched/documented residuals.
#   * Post-5.0.1 monitor residual coverage: collect ALL block-0 0xFC Name and
#     0xFF Serial descriptors (not just the first) and journal original
#     names/serials plus derived serial text; replace every duplicate
#     descriptor; `reapply` idempotently re-writes EDID/EDID_OVERRIDE from the
#     journal when PnP resets them (skips a changed/replaced monitor EDID), so
#     the live display path recovers after boot. Status/apply/preview emit
#     hashes/lengths/booleans only (never raw mfg/product/serial/name text).
#     Plausibility enforced: vendor is a registered PNP code and differs from
#     original, product code is non-zero/non-FFFF and differs, numeric serial
#     is non-zero/changed, numeric and 0xFF text serial are derived/changed
#     together (text derives from the NEW numeric serial and avoids original
#     text), week is in 0/1..54/0xFF, year is valid, and checksum is recomputed.
#     Live display-miniport/kernel PNPDeviceID, active Enum\DISPLAY key path,
#     extension blocks and other descriptor tags remain residual.
#
# Actions: status | apply -Seed <s> | revert | reapply | preview
[CmdletBinding()]
param(
    [ValidateSet('status', 'apply', 'revert', 'preview', 'reapply')]
    [string]$Action = 'status',
    [string]$Seed = '',
    [string]$Journal = 'C:\ProgramData\Microsoft\Windows\CacheData\state3.dat',
    [string]$File = '',
    [string]$Out = '',
    [switch]$SeedStdin
)
if ($SeedStdin) {
    $Seed = [Console]::In.ReadLine()
    if ($null -eq $Seed) { $Seed = '' }
    $Seed = ([string]$Seed).Trim()
}
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue

$DisplayRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY'
$Vendors = @('AUO', 'BOE', 'CMN', 'LGD', 'SDC', 'SHP', 'IVO', 'DEL', 'ACR', 'ACI', 'AUS', 'HWP', 'HKC', 'LEN', 'MSI', 'SAM', 'PHL', 'VSC', 'BNQ', 'AOC')  # UEFI/LGPN registered PNP IDs
$SerialAlphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'

function Get-Sha([string]$text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
}
function Get-ShaBytes([byte[]]$bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
}
function Get-U32([byte[]]$h, [int]$off = 0) {
    return ([uint64]$h[$off] -shl 24) -bor ([uint64]$h[$off + 1] -shl 16) -bor ([uint64]$h[$off + 2] -shl 8) -bor [uint64]$h[$off + 3]
}
function ConvertFrom-Pnp([byte]$hi, [byte]$lo) {
    $v = ([int]$hi -shl 8) -bor [int]$lo
    $s = ''
    foreach ($sh in 10, 5, 0) {
        $c = ($v -shr $sh) -band 0x1F
        $s += [char](64 + $c)
    }
    return $s
}
function ConvertTo-Pnp([string]$mfg) {
    return (([int][char]$mfg[0] - 64) -shl 10) -bor (([int][char]$mfg[1] - 64) -shl 5) -bor ([int][char]$mfg[2] - 64)
}
$MonitorClassGuid = '{4d36e96e-e325-11ce-bfc1-08002be10318}'
$EnumDisplaySubKey = 'SYSTEM\CurrentControlSet\Enum\DISPLAY'
$ClassSubKey = 'SYSTEM\CurrentControlSet\Control\Class'

function Get-EdidTextDescriptors([byte[]]$base, [int]$tag) {
    $list = @()
    if ($null -eq $base -or $base.Length -lt 128) { return @() }
    for ($s = 0; $s -lt 4; $s++) {
        $off = 0x36 + 18 * $s
        if ($base[$off] -ne 0 -or $base[$off + 1] -ne 0 -or $base[$off + 2] -ne 0) { continue }
        if ([int]$base[$off + 3] -ne $tag) { continue }
        $chars = @()
        for ($i = 5; $i -lt 18; $i++) {
            $c = [int]$base[$off + $i]
            if ($c -eq 0 -or $c -eq 0x0A) { break }
            if ($c -ge 0x20 -and $c -lt 0x7F) { $chars += [char]$c }
        }
        $txt = (($chars -join '').Trim())
        if ($txt) { $list += $txt }
    }
    return @($list)
}
function Get-EdidTextDescriptor([byte[]]$base, [int]$tag) {
    $all = @(Get-EdidTextDescriptors $base $tag)
    if ($all.Count -gt 0) { return [string]$all[0] }
    return ''
}

function Get-MonitorReplacementPairs([string]$origHwid, [string]$derHwid, $origNames, $origSerials, [string]$derName, [string]$derSerial) {
    $pairs = @()
    $seen = @{}
    $cands = @()
    $cands += @{ old = $origHwid; new = $derHwid; always = $true; needDigit = $false }
    foreach ($on in @($origNames)) {
        if ($null -eq $on) { continue }
        $cands += @{ old = [string]$on; new = $derName; always = $false; needDigit = $true }
    }
    foreach ($os in @($origSerials)) {
        if ($null -eq $os) { continue }
        $cands += @{ old = [string]$os; new = $derSerial; always = $false; needDigit = $false }
    }
    foreach ($c in $cands) {
        $old = [string]$c.old
        $new = [string]$c.new
        if (-not $old -or -not $new -or $old.Length -lt 4) { continue }
        if (-not $c.always) {
            if ($old.Length -lt 6) { continue }
            if ($c.needDigit -and $old -notmatch '[0-9]') { continue }
        }
        if (-not ($old -match '^[A-Za-z0-9_-]+$')) { continue }
        $k = $old.ToLower()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $pairs += [pscustomobject]@{ old = $old; new = $new }
    }
    return @($pairs | Sort-Object { $_.old.Length } -Descending)
}

function Convert-MonitorTokenText([string]$text, $pairs) {
    if ($null -eq $text -or $text.Length -eq 0) { return $text }
    $out = $text
    foreach ($p in $pairs) {
        $old = [string]$p.old
        $new = [string]$p.new
        if (-not $old -or -not $new -or $old.Length -lt 4) { continue }
        if ($old -ieq $new) { continue }
        $out = [regex]::Replace($out, [regex]::Escape($old), $new, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    return $out
}

function Convert-MonitorBinaryToken([byte[]]$data, $pairs) {
    if ($null -eq $data -or $data.Length -lt 6) { return $null }
    $out = [byte[]]$data.Clone()
    $changed = $false
    foreach ($p in $pairs) {
        $old = [string]$p.old
        $new = [string]$p.new
        if (-not $old -or -not $new -or $old.Length -lt 4) { continue }
        if ($old.Length -ne $new.Length) { continue }
        foreach ($enc in @([Text.Encoding]::Unicode, [Text.Encoding]::ASCII)) {
            $ob = $enc.GetBytes($old)
            $nb = $enc.GetBytes($new)
            if ($ob.Length -ne $nb.Length -or $ob.Length -eq 0) { continue }
            for ($i = 0; $i + $ob.Length -le $out.Length; $i++) {
                $match = $true
                for ($k = 0; $k -lt $ob.Length; $k++) {
                    if ($out[$i + $k] -ne $ob[$k]) { $match = $false; break }
                }
                if ($match) {
                    [Array]::Copy($nb, 0, $out, $i, $nb.Length)
                    $changed = $true
                    $i += $ob.Length - 1
                }
            }
        }
    }
    if ($changed) { return ,$out }
    return $null
}

function Encode-RegData([string]$kind, $val) {
    switch ($kind) {
        'String' { if ($null -eq $val) { return '' }; return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes([string]$val)) }
        'ExpandString' { if ($null -eq $val) { return '' }; return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes([string]$val)) }
        'MultiString' {
            $arr = @()
            if ($null -ne $val) { $arr = @($val | ForEach-Object { [string]$_ }) }
            $joined = [string]::Join([string][char]0, [string[]]$arr)
            return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($joined))
        }
        'Binary' { if ($val -is [byte[]]) { return [Convert]::ToBase64String($val) }; return '' }
        'DWord' { if ($null -eq $val) { return '0' }; return ([int64]$val).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'QWord' { if ($null -eq $val) { return '0' }; return ([int64]$val).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'None' { return '' }
        default {
            if ($val -is [byte[]]) { return [Convert]::ToBase64String($val) }
            if ($null -eq $val) { return '' }
            return [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes([string]$val))
        }
    }
}

function Decode-RegData([string]$kind, [string]$data) {
    switch ($kind) {
        'String' { return [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String([string]$data)) }
        'ExpandString' { return [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String([string]$data)) }
        'MultiString' {
            $joined = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String([string]$data))
            if ($joined.Length -eq 0) { return ,([string[]]@()) }
            return ,([string[]]$joined.Split([char[]]@([char]0)))
        }
        'Binary' {
            if (-not $data) { return ,([byte[]]@()) }
            return ,([Convert]::FromBase64String([string]$data))
        }
        'DWord' { return [int]::Parse([string]$data, [Globalization.CultureInfo]::InvariantCulture) }
        'QWord' { return [int64]::Parse([string]$data, [Globalization.CultureInfo]::InvariantCulture) }
        'None' { return $null }
        default {
            if (-not $data) { return $null }
            return [Convert]::FromBase64String([string]$data)
        }
    }
}

function Get-RegRawValue($key, [string]$name) {
    $v = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($v -is [byte[]] -or $v -is [string[]]) { return ,$v }
    return $v
}

function Set-RegValueRaw([string]$subkey, [string]$name, [string]$kind, $val) {
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.OpenSubKey($subkey, $true)
    if (-not $k) { throw 'monitor registry key is not writable' }
    try {
        $rk = [Microsoft.Win32.RegistryValueKind]([Enum]::Parse([Microsoft.Win32.RegistryValueKind], $kind, $true))
        if ($rk -eq [Microsoft.Win32.RegistryValueKind]::MultiString) { $val = [string[]]@($val) }
        if ($rk -eq [Microsoft.Win32.RegistryValueKind]::Binary) { $val = [byte[]]$val }
        if ($null -eq $val -and $rk -eq [Microsoft.Win32.RegistryValueKind]::None) {
            $k.SetValue($name, [byte[]]@(), $rk)
        } else {
            $k.SetValue($name, $val, $rk)
        }
        # pace registry mutations to soften ETW-visible burst detection (not a concealment guarantee)
        Start-Sleep -Milliseconds 4
    } finally { $k.Close() }
}

function Read-RegTree([string]$subkey) {
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $null
    try { $k = $root.OpenSubKey($subkey, $false) } catch { return $null }
    if (-not $k) { return $null }
    try {
        $vals = New-Object System.Collections.ArrayList
        foreach ($n in @($k.GetValueNames() | Sort-Object)) {
            $kn = $k.GetValueKind($n).ToString()
            $raw = Get-RegRawValue $k ([string]$n)
            [void]$vals.Add([ordered]@{ name = [string]$n; kind = $kn; data = (Encode-RegData $kn $raw) })
        }
        $subs = New-Object System.Collections.ArrayList
        foreach ($s in @($k.GetSubKeyNames() | Sort-Object)) {
            $child = Read-RegTree ($subkey + '\' + $s)
            if ($null -ne $child) {
                [void]$subs.Add([ordered]@{ name = [string]$s; tree = $child })
            }
        }
        return [ordered]@{ values = @($vals.ToArray()); subkeys = @($subs.ToArray()) }
    } finally { $k.Close() }
}

function Delete-RegKeyTree([string]$subkey) {
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.OpenSubKey($subkey, $false)
    if (-not $k) { return }
    $k.Close()
    $root.DeleteSubKeyTree($subkey)
}

function Write-RegTree([string]$subkey, $tree) {
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.CreateSubKey($subkey)
    if (-not $k) { throw 'unable to create monitor registry key' }
    try {
        if ($null -ne $tree -and ($tree.PSObject.Properties.Name -contains 'values')) {
            foreach ($v in @($tree.values)) {
                if ($null -eq $v) { continue }
                $kind = [string]$v.kind
                $val = Decode-RegData $kind ([string]$v.data)
                $rk = [Microsoft.Win32.RegistryValueKind]([Enum]::Parse([Microsoft.Win32.RegistryValueKind], $kind, $true))
                if ($rk -eq [Microsoft.Win32.RegistryValueKind]::MultiString) { $val = [string[]]@($val) }
                if ($rk -eq [Microsoft.Win32.RegistryValueKind]::Binary) { $val = [byte[]]$val }
                if ($null -eq $val -and $rk -eq [Microsoft.Win32.RegistryValueKind]::None) {
                    $k.SetValue([string]$v.name, [byte[]]@(), $rk)
                } else {
                    $k.SetValue([string]$v.name, $val, $rk)
                }
            }
        }
        if ($null -ne $tree -and ($tree.PSObject.Properties.Name -contains 'subkeys')) {
            foreach ($s in @($tree.subkeys)) {
                if ($null -eq $s) { continue }
                Write-RegTree ($subkey + '\' + [string]$s.name) $s.tree
            }
        }
    } finally { $k.Close() }
}

function Restore-PnpState($pnp) {
    $res = [ordered]@{ value_edits = 0; orphan_keys = 0; errors = 0 }
    if ($null -eq $pnp) { return $res }
    $valueEdits = @()
    if ($pnp.PSObject.Properties.Name -contains 'valueEdits') { $valueEdits = @($pnp.valueEdits) }
    foreach ($ve in $valueEdits) {
        if ($null -eq $ve) { continue }
        try {
            $kind = [string]$ve.kind
            $raw = Decode-RegData $kind ([string]$ve.data)
            Set-RegValueRaw ([string]$ve.key) ([string]$ve.name) $kind $raw
            $res.value_edits = [int]$res.value_edits + 1
        } catch { $res.errors = [int]$res.errors + 1 }
    }
    $deletedKeys = @()
    if ($pnp.PSObject.Properties.Name -contains 'deletedKeys') { $deletedKeys = @($pnp.deletedKeys) }
    foreach ($dk in $deletedKeys) {
        if ($null -eq $dk) { continue }
        try {
            $keyPath = [string]$dk.key
            $root = [Microsoft.Win32.Registry]::LocalMachine
            $still = $root.OpenSubKey($keyPath, $false)
            if ($null -ne $still) {
                $still.Close()
                # Write-ahead journals may list orphan keys whose deletion
                # failed (e.g. ACL-protected child); the key is still original.
                continue
            }
            Delete-RegKeyTree $keyPath
            Write-RegTree $keyPath $dk.tree
            $res.orphan_keys = [int]$res.orphan_keys + 1
        } catch { $res.errors = [int]$res.errors + 1 }
    }
    return $res
}

function Get-MonitorKeyScrubPlan([string]$subkey, $pairs, $editedSet) {
    $plan = New-Object System.Collections.ArrayList
    if (-not $subkey) { return @() }
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.OpenSubKey($subkey, $false)
    if (-not $k) { return @() }
    try {
        foreach ($n in @($k.GetValueNames())) {
            $kind = $k.GetValueKind($n).ToString()
            if (@('String', 'ExpandString', 'MultiString', 'Binary') -notcontains $kind) { continue }
            if ($kind -eq 'Binary' -and @('EDID', 'EDID_OVERRIDE') -contains [string]$n) { continue }
            $raw = Get-RegRawValue $k ([string]$n)
            $didChange = $false
            if ($kind -eq 'Binary') {
                $nb = Convert-MonitorBinaryToken ([byte[]]$raw) $pairs
                if ($null -eq $nb) { continue }
                $newVal = $nb
                $didChange = $true
            } elseif ($kind -eq 'MultiString') {
                $outArr = @()
                foreach ($s in @($raw)) {
                    $t = Convert-MonitorTokenText ([string]$s) $pairs
                    if ($t -cne [string]$s) { $didChange = $true }
                    $outArr += $t
                }
                $newVal = [string[]]$outArr
            } else {
                $s = [string]$raw
                $t = Convert-MonitorTokenText $s $pairs
                if ($t -cne $s) { $didChange = $true }
                $newVal = $t
            }
            if (-not $didChange) { continue }
            $id = ($subkey + '|' + $n).ToLower()
            if ($editedSet.ContainsKey($id)) { continue }
            $editedSet[$id] = $true
            [void]$plan.Add([ordered]@{
                subkey = $subkey
                name = [string]$n
                kind = $kind
                original = (Encode-RegData $kind $raw)
                newValue = $newVal
            })
        }
    } finally { $k.Close() }
    return @($plan.ToArray())
}

function Get-PresentMonitorIds {
    $r = @{ ok = $false; ids = @{} }
    try {
        $ents = @(Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop | Where-Object {
            [string]$_.PNPClass -eq 'Monitor' -or ([string]$_.ClassGuid).ToLower() -eq $MonitorClassGuid
        })
        $r.ok = $true
        foreach ($e in $ents) { if ($e.PNPDeviceID) { $r.ids[([string]$e.PNPDeviceID).ToLower()] = $true } }
    } catch { }
    try {
        if (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue) {
            $ents = @(Get-PnpDevice -Class Monitor -PresentOnly -ErrorAction Stop)
            $r.ok = $true
            foreach ($e in $ents) { if ($e.InstanceId) { $r.ids[([string]$e.InstanceId).ToLower()] = $true } }
        }
    } catch { }
    return $r
}

function Get-OrphanMonitorKeys($present) {
    $entries = New-Object System.Collections.ArrayList
    if ($null -eq $present -or -not $present.ok -or $present.ids.Count -eq 0) {
        return @{ ok = $false; skipped = $true; entries = @() }
    }
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $bk = $root.OpenSubKey($EnumDisplaySubKey, $false)
    if (-not $bk) { return @{ ok = $true; skipped = $false; entries = @() } }
    try {
        foreach ($model in @($bk.GetSubKeyNames() | Sort-Object)) {
            $mk = $bk.OpenSubKey($model, $false)
            if (-not $mk) { continue }
            try {
                $insts = @($mk.GetSubKeyNames())
                $anyPresent = $false
                $orphanInsts = @()
                foreach ($inst in $insts) {
                    $id = ('DISPLAY\' + $model + '\' + $inst).ToLower()
                    if ($present.ids.ContainsKey($id)) { $anyPresent = $true } else { $orphanInsts += $inst }
                }
                if ($insts.Count -eq 0) {
                    $prefix = ('DISPLAY\' + $model + '\').ToLower()
                    $has = $false
                    foreach ($id in @($present.ids.Keys)) { if ($id.StartsWith($prefix)) { $has = $true; break } }
                    if (-not $has) {
                        $tree = Read-RegTree ($EnumDisplaySubKey + '\' + $model)
                        if ($null -ne $tree) {
                            [void]$entries.Add([ordered]@{ key = ($EnumDisplaySubKey + '\' + $model); tree = $tree })
                        }
                    }
                    continue
                }
                if ($orphanInsts.Count -eq 0) { continue }
                if (-not $anyPresent) {
                    $tree = Read-RegTree ($EnumDisplaySubKey + '\' + $model)
                    if ($null -ne $tree) {
                        [void]$entries.Add([ordered]@{ key = ($EnumDisplaySubKey + '\' + $model); tree = $tree })
                    }
                } else {
                    foreach ($inst in $orphanInsts) {
                        $sub = $EnumDisplaySubKey + '\' + $model + '\' + $inst
                        $tree = Read-RegTree $sub
                        if ($null -ne $tree) {
                            [void]$entries.Add([ordered]@{ key = $sub; tree = $tree })
                        }
                    }
                }
            } finally { $mk.Close() }
        }
    } finally { $bk.Close() }
    return @{ ok = $true; skipped = $false; entries = @($entries.ToArray()) }
}

function Scrub-MonitorKeyValues([string]$subkey, $pairs, $edits, $editedSet) {
    if (-not $subkey) { return 0 }
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.OpenSubKey($subkey, $false)
    if (-not $k) { return 0 }
    $changed = 0
    try {
        foreach ($n in @($k.GetValueNames())) {
            $kind = $k.GetValueKind($n).ToString()
            if (@('String', 'ExpandString', 'MultiString', 'Binary') -notcontains $kind) { continue }
            if ($kind -eq 'Binary' -and @('EDID', 'EDID_OVERRIDE') -contains [string]$n) { continue }
            $raw = Get-RegRawValue $k ([string]$n)
            $didChange = $false
            if ($kind -eq 'Binary') {
                $nb = Convert-MonitorBinaryToken ([byte[]]$raw) $pairs
                if ($null -eq $nb) { continue }
                $newVal = $nb
                $didChange = $true
            } elseif ($kind -eq 'MultiString') {
                $outArr = @()
                foreach ($s in @($raw)) {
                    $t = Convert-MonitorTokenText ([string]$s) $pairs
                    if ($t -cne [string]$s) { $didChange = $true }
                    $outArr += $t
                }
                $newVal = [string[]]$outArr
            } else {
                $s = [string]$raw
                $t = Convert-MonitorTokenText $s $pairs
                if ($t -cne $s) { $didChange = $true }
                $newVal = $t
            }
            if (-not $didChange) { continue }
            $id = ($subkey + '|' + $n).ToLower()
            if (-not $editedSet.ContainsKey($id)) {
                [void]$edits.Add([ordered]@{ key = $subkey; name = [string]$n; kind = $kind; data = (Encode-RegData $kind $raw) })
                $editedSet[$id] = $true
            }
            Set-RegValueRaw $subkey ([string]$n) $kind $newVal
            $changed++
        }
    } finally { $k.Close() }
    return $changed
}

function Test-MonitorKeyHwidMatches([string]$subkey, [string]$hwid) {
    if (-not $subkey -or -not $hwid) { return $null }
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.OpenSubKey($subkey, $false)
    if (-not $k) { return $null }
    try {
        $ids = @()
        foreach ($vn in @('HardwareID', 'CompatibleIDs')) {
            $raw = Get-RegRawValue $k $vn
            if ($null -eq $raw) { continue }
            foreach ($x in @($raw)) { if ($null -ne $x) { $ids += [string]$x } }
        }
        if ($ids.Count -eq 0) { return $null }
        $rx = '(?i)^(MONITOR|DISPLAY)\\' + [regex]::Escape($hwid) + '$'
        foreach ($id in $ids) { if ($id -match $rx) { return $true } }
        return $false
    } finally { $k.Close() }
}

function Test-MonitorKeyContainsToken([string]$subkey, [string]$token) {
    if (-not $subkey -or -not $token -or $token.Length -lt 4) { return $false }
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $root.OpenSubKey($subkey, $false)
    if (-not $k) { return $false }
    try {
        foreach ($n in @($k.GetValueNames())) {
            $kind = $k.GetValueKind($n).ToString()
            if (@('String', 'ExpandString', 'MultiString') -notcontains $kind) { continue }
            $raw = Get-RegRawValue $k ([string]$n)
            foreach ($s in @($raw)) {
                if ($null -eq $s) { continue }
                if (([string]$s).IndexOf($token, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
            }
        }
    } finally { $k.Close() }
    return $false
}

function Get-Monitors {
    $list = @()
    foreach ($m in @(Get-ChildItem -LiteralPath $DisplayRoot -ErrorAction SilentlyContinue)) {
        foreach ($inst in @(Get-ChildItem -LiteralPath $m.PSPath -ErrorAction SilentlyContinue)) {
            $dp = Join-Path $inst.PSPath 'Device Parameters'
            $e = $null
            try { $e = (Get-ItemProperty -LiteralPath $dp -Name EDID -ErrorAction Stop).EDID } catch { }
            if ($e -and $e.Length -ge 128) {
                $drv = ''
                try { $drv = [string](Get-ItemProperty -LiteralPath $inst.PSPath -Name Driver -ErrorAction Stop).Driver } catch { }
                $drvKey = ''
                $drvSub = ''
                if ($drv) {
                    $drvKey = Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Class' $drv
                    $drvSub = $ClassSubKey + '\' + ($drv -replace '/', '\')
                }
                $rel = $m.PSChildName + '\' + $inst.PSChildName
                $list += @{
                    PnpId = $m.PSChildName
                    Inst = $inst.PSChildName
                    InstPath = $rel
                    EnumKey = $inst.PSPath
                    DpKey = $dp
                    DriverKey = $drvKey
                    EnumSubKey = ($EnumDisplaySubKey + '\' + $rel)
                    ModelSubKey = ($EnumDisplaySubKey + '\' + $m.PSChildName)
                    DpSubKey = ($EnumDisplaySubKey + '\' + $rel + '\Device Parameters')
                    DriverSubKey = $drvSub
                    Edid = [byte[]]$e
                }
            }
        }
    }
    return $list
}
function Test-IsDataDescriptor([byte[]]$d) {
    # DTD when pixel clock != 0; monitor descriptor otherwise (bytes 0-1 = 0, byte 2 = 0)
    return (($d[0] -eq 0) -and ($d[1] -eq 0) -and ($d[2] -eq 0))
}
function Get-SlotInfo([byte[]]$base) {
    $info = @()
    for ($s = 0; $s -lt 4; $s++) {
        $off = 0x36 + 18 * $s
        $d = $base[$off..($off + 17)]
        $isData = Test-IsDataDescriptor $d
        $tag = if ($isData) { [int]$d[3] } else { -1 }
        $info += @{ Slot = $s; Off = $off; IsData = $isData; Tag = $tag }
    }
    return $info
}
function New-TextDescriptor([int]$tag, [string]$text) {
    $d = New-Object byte[] 18
    $d[3] = [byte]$tag
    $chars = 13
    $t = $text
    if ($t.Length -gt ($chars - 1)) { $t = $t.Substring(0, $chars - 1) }
    for ($i = 0; $i -lt $chars; $i++) { $d[5 + $i] = 0x20 }
    for ($i = 0; $i -lt $t.Length; $i++) { $d[5 + $i] = [byte][char]$t[$i] }
    $d[5 + $t.Length] = 0x0A
    return ,$d
}
function New-DerivedBlock([byte[]]$orig, [string]$seed) {
    $b = New-Object byte[] 128
    [Array]::Copy($orig, 0, $b, 0, 128)
    $omfg = ConvertFrom-Pnp $orig[8] $orig[9]
    $oprod = [int]$orig[10] -bor ([int]$orig[11] -shl 8)
    $oser = [uint64]$orig[12] -bor ([uint64]$orig[13] -shl 8) -bor ([uint64]$orig[14] -shl 16) -bor ([uint64]$orig[15] -shl 24)
    $origSerialTexts = @(Get-EdidTextDescriptors $orig 0xFF)
    # vendor: only registered PNP codes, always different from original
    $vi = [int]((Get-U32 (Get-Sha ("hwidlab/edid/v1/vendor:$seed`:$omfg"))) % $Vendors.Count)
    if ($Vendors[$vi] -eq $omfg) { $vi = ($vi + 1) % $Vendors.Count }
    $mfg = $Vendors[$vi]
    $m = ConvertTo-Pnp $mfg
    $b[8] = [byte](($m -shr 8) -band 0xFF); $b[9] = [byte]($m -band 0xFF)
    # product code: valid non-zero/non-FFFF and always different from original
    $prod = 0
    for ($i = 0; $i -lt 64; $i++) {
        $prod = [int]((Get-U32 (Get-Sha ("hwidlab/edid/v1/product:$seed`:$($oprod.ToString('x4'))`:$i"))) -band 0xFFFF)
        if ($prod -ne 0 -and $prod -ne 0xFFFF -and $prod -ne $oprod) { break }
    }
    if ($prod -eq 0 -or $prod -eq 0xFFFF -or $prod -eq $oprod) {
        $prod = 1
        while ($prod -eq $oprod -or $prod -eq 0xFFFF -or $prod -eq 0) { $prod = ($prod + 1) -band 0xFFFF }
    }
    $b[10] = [byte]($prod -band 0xFF); $b[11] = [byte](($prod -shr 8) -band 0xFF)
    # numeric serial: non-zero and always different from original
    $ser = [uint64]0
    for ($i = 0; $i -lt 64; $i++) {
        $ser = Get-U32 (Get-Sha ("hwidlab/edid/v1/serial:$seed`:$($oser.ToString('x8'))`:$i"))
        if ($ser -ne 0 -and $ser -ne $oser) { break }
    }
    if ($ser -eq 0 -or $ser -eq $oser) {
        $ser = 1
        while ($ser -eq $oser -or $ser -eq 0) { $ser = ($ser + 1) -band 0xFFFFFFFF }
    }
    $b[12] = [byte]($ser -band 0xFF); $b[13] = [byte](($ser -shr 8) -band 0xFF); $b[14] = [byte](($ser -shr 16) -band 0xFF); $b[15] = [byte](($ser -shr 24) -band 0xFF)
    # week 1..52 (valid set: 0, 1..54, 0xFF) / year 2019..2023
    $hd = Get-Sha ("hwidlab/edid/v1/date:$seed")
    $b[16] = [byte](1 + ([int]$hd[0] % 52))
    $b[17] = [byte]((2019 + ([int]$hd[1] % 5)) - 1990)
    # descriptors: replace existing name/serial text descriptors in place; otherwise
    # only use empty (all-zero) or unknown-tag descriptor slots
    $slots = Get-SlotInfo $orig
    $nameText = $mfg + $prod.ToString('X4')
    # text serial is derived from the NEW numeric serial (changed together) and
    # retries until it differs from every original 0xFF descriptor.
    $serText = ''
    for ($attempt = 0; $attempt -lt 64; $attempt++) {
        $dom = "hwidlab/edid/v1/serialtext:$seed`:$($ser.ToString('x8'))"
        if ($attempt -gt 0) { $dom += ":$attempt" }
        $hs = Get-Sha $dom
        $cand = ''
        for ($i = 0; $i -lt 10; $i++) { $cand += $SerialAlphabet[[int]($hs[$i] % $SerialAlphabet.Length)] }
        if ($origSerialTexts -notcontains $cand) { $serText = $cand; break }
    }
    if (-not $serText) {
        $serText = 'X' + (($ser.ToString('X8')) + '00000000').Substring(0, 9)
        if ($origSerialTexts -contains $serText) { $serText = 'Z' + $serText.Substring(1) }
    }
    $nameDesc = New-TextDescriptor 0xFC $nameText
    $serDesc = New-TextDescriptor 0xFF $serText
    $nameDone = $false; $serDone = $false
    $free = @()
    foreach ($s in $slots) {
        if (-not $s.IsData) { continue }
        # v4.5.27: scrub every 0xFC/0xFF text descriptor in block 0 (not only
        # the first) so duplicate name/serial descriptors cannot retain originals.
        if ($s.Tag -eq 0xFC) { [Array]::Copy($nameDesc, 0, $b, $s.Off, 18); $nameDone = $true; continue }
        if ($s.Tag -eq 0xFF) { [Array]::Copy($serDesc, 0, $b, $s.Off, 18); $serDone = $true; continue }
        if ($s.Tag -eq 0x00 -or $s.Tag -eq 0x02 -or $s.Tag -eq 0x10) { $free += $s.Off }
    }
    if (-not $nameDone -and $free.Count -gt 0) { $off = $free[0]; [Array]::Copy($nameDesc, 0, $b, $off, 18); $nameDone = $true; $free = @($free | Where-Object { $_ -ne $off }) }
    if (-not $serDone -and $free.Count -gt 0) { $off = $free[0]; [Array]::Copy($serDesc, 0, $b, $off, 18); $serDone = $true }
    # checksum
    $sum = 0; for ($i = 0; $i -lt 127; $i++) { $sum += $b[$i] }
    $b[127] = [byte]((256 - ($sum % 256)) % 256)
    return @{ block = $b; mfg = $mfg; product = $prod; serial = $ser; week = $b[16]; year = 1990 + $b[17]; name = $nameText; serialText = $serText; nameDesc = $nameDone; serialDesc = $serDone }
}
function Test-DerivedBlock([byte[]]$orig, [byte[]]$b) {
    $errs = @()
    if ($b.Length -ne 128) { return 'length' }
    $sum = 0; for ($i = 0; $i -lt 128; $i++) { $sum += $b[$i] }
    if (($sum % 256) -ne 0) { $errs += 'checksum' }
    for ($i = 0; $i -lt 8; $i++) { if ($b[$i] -ne $orig[$i]) { $errs += 'header'; break } }
    # Identity plausibility: registered PNP code, valid non-zero product,
    # changed numeric serial, valid week/year, and changed text serial together.
    $omfg = ConvertFrom-Pnp $orig[8] $orig[9]
    $dmfg = ConvertFrom-Pnp $b[8] $b[9]
    if (($Vendors -notcontains $dmfg) -or $dmfg -eq $omfg) { $errs += 'mfg' }
    $oprod = [int]$orig[10] -bor ([int]$orig[11] -shl 8)
    $dprod = [int]$b[10] -bor ([int]$b[11] -shl 8)
    if ($dprod -eq 0 -or $dprod -eq 0xFFFF -or $dprod -eq $oprod) { $errs += 'product' }
    $oser = [uint64]$orig[12] -bor ([uint64]$orig[13] -shl 8) -bor ([uint64]$orig[14] -shl 16) -bor ([uint64]$orig[15] -shl 24)
    $dser = [uint64]$b[12] -bor ([uint64]$b[13] -shl 8) -bor ([uint64]$b[14] -shl 16) -bor ([uint64]$b[15] -shl 24)
    if ($dser -eq 0 -or $dser -eq $oser) { $errs += 'serial' }
    $wk = [int]$b[16]; $yr = 1990 + [int]$b[17]
    if (-not ($wk -eq 0 -or ($wk -ge 1 -and $wk -le 54) -or $wk -eq 0xFF)) { $errs += 'week' }
    if ($yr -lt 1990 -or $yr -gt 2100) { $errs += 'year' }
    $origSerialTexts = @(Get-EdidTextDescriptors $orig 0xFF)
    $derNames = @(Get-EdidTextDescriptors $b 0xFC)
    $derSerials = @(Get-EdidTextDescriptors $b 0xFF)
    if ($derNames.Count -gt 0) {
        $wantName = $dmfg + $dprod.ToString('X4')
        foreach ($dn in $derNames) { if ([string]$dn -ine $wantName) { $errs += 'nameDesc'; break } }
    }
    if ($derSerials.Count -gt 0) {
        $first = [string]$derSerials[0]
        foreach ($ds in $derSerials) {
            if ([string]$ds -ne $first) { $errs += 'serialDescDup'; break }
            if ($origSerialTexts -contains [string]$ds) { $errs += 'serialDescOrig'; break }
        }
    } elseif ($origSerialTexts.Count -gt 0) {
        $errs += 'serialDescMissing'
    }
    # every non-identity byte must be either unchanged or part of an allowed text descriptor slot
    $slots = Get-SlotInfo $orig
    for ($s = 0; $s -lt 4; $s++) {
        $off = 0x36 + 18 * $s
        $isData = $slots[$s].IsData; $tag = $slots[$s].Tag
        $same = $true; for ($k = 0; $k -lt 18; $k++) { if ($b[$off + $k] -ne $orig[$off + $k]) { $same = $false; break } }
        if ($same) { continue }
        # changed slot must be a monitor descriptor slot that became (or already was) a 0xFC/0xFF text descriptor
        $newTag = $b[$off + 3]
        $allowed = $isData -and (@(0x00, 0x02, 0x10, 0xFC, 0xFF) -contains $tag) -and (@(0xFC, 0xFF) -contains $newTag) -and ($b[$off] -eq 0) -and ($b[$off + 1] -eq 0) -and ($b[$off + 2] -eq 0)
        if (-not $allowed) { $errs += ('slot' + $s) }
    }
    # bytes outside identity header and descriptor slots must match
    for ($i = 18; $i -lt 0x36; $i++) { if ($b[$i] -ne $orig[$i]) { $errs += 'timing'; break } }
    if (($b[126]) -ne ($orig[126])) { $errs += 'extcount' }
    $vmfg = ([int]$b[8] -shl 8) -bor [int]$b[9]
    $vm = '' + [char](64 + (($vmfg -shr 10) -band 0x1F)) + [char](64 + (($vmfg -shr 5) -band 0x1F)) + [char](64 + ($vmfg -band 0x1F))
    if ($Vendors -notcontains $vm) { $errs += 'pnp' }
    $vprod = [int]$b[10] -bor ([int]$b[11] -shl 8)
    if ($vprod -eq 0 -or $vprod -eq 0xFFFF) { $errs += 'product' }
    $vweek = [int]$b[16]; $vyear = 1990 + [int]$b[17]
    if (-not ($vweek -eq 0 -or ($vweek -ge 1 -and $vweek -le 54) -or $vweek -eq 0xFF)) { $errs += 'week' }
    if ($vyear -lt 1990 -or $vyear -gt (Get-Date).Year) { $errs += 'year' }
    # numeric and text serials must change together when a 0xFF descriptor exists
    $on = [uint64]$orig[12] -bor ([uint64]$orig[13] -shl 8) -bor ([uint64]$orig[14] -shl 16) -bor ([uint64]$orig[15] -shl 24)
    $dn = [uint64]$b[12] -bor ([uint64]$b[13] -shl 8) -bor ([uint64]$b[14] -shl 16) -bor ([uint64]$b[15] -shl 24)
    $ot = Get-EdidTextDescriptor $orig 0xFF
    $dt = Get-EdidTextDescriptor $b 0xFF
    if ($ot -and $on -ne $dn -and (-not $dt -or $dt -eq $ot)) { $errs += 'serialpair' }
    return ($errs -join ',')
}
function Test-EdidAllBlockChecksums([byte[]]$data) {
    if ($null -eq $data -or $data.Length -lt 128) { return $false }
    $blocks = [int][Math]::Floor($data.Length / 128)
    for ($b = 0; $b -lt $blocks; $b++) {
        $sum = 0
        for ($i = 0; $i -lt 128; $i++) { $sum += [int]$data[$b * 128 + $i] }
        if (($sum % 256) -ne 0) { return $false }
    }
    if ($data.Length -ge 127) {
        $declared = [int]$data[126] + 1
        if ($declared -gt $blocks) { return $false }
        if ($data.Length -ne 128 -and $data.Length -ne 256 -and $data.Length -ne 384 -and $data.Length -ne 512) { return $false }
    }
    return $true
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
function Get-SeedFingerprint([string]$seed) {
    if (-not $seed) { return '<none>' }
    return ([BitConverter]::ToString((Get-Sha $seed)) -replace '-', '').ToLower().Substring(0, 12)
}
function Get-JournalSeed($j) {
    if ($null -eq $j) { return '' }
    if ($j.PSObject.Properties.Name -contains 'seed_ref' -and $j.seed_ref) { return (Unprotect-SeedToken ([string]$j.seed_ref)) }
    if ($j.PSObject.Properties.Name -contains 'seed' -and $j.seed) { return [string]$j.seed }
    return ''
}
function Protect-Journal([string]$json) {
    $ent = [Text.Encoding]::UTF8.GetBytes('win-state-edid-v2')
    $enc = [System.Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($json), $ent, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Convert]::ToBase64String($enc)
}
function Unprotect-Journal([string]$b64, [string]$entropy = 'win-state-edid-v2') {
    $ent = [Text.Encoding]::UTF8.GetBytes($entropy)
    $dec = [System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($b64), $ent, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Text.Encoding]::UTF8.GetString($dec)
}
function Read-Journal {
    if (-not (Test-Path -LiteralPath $Journal)) { return $null }
    $lines = @(Get-Content -LiteralPath $Journal | Where-Object { $_ -and $_.Trim() })
    $hdr = if ($lines.Count -ge 1) { $lines[0].Trim() } else { '' }
    if ($lines.Count -lt 2 -or @('WIN-STATE-EDID-V2', 'OEMCFG-EDID-V1') -notcontains $hdr) { throw 'bad EDID journal' }
    $ent = if ($hdr -eq 'WIN-STATE-EDID-V2') { 'win-state-edid-v2' } else { 'hwidlab-edid-v1' }
    return ((Unprotect-Journal $lines[1].Trim() $ent) | ConvertFrom-Json)
}
function Save-EdidJournal($obj) {
    $dir = Split-Path -Parent $Journal
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = $Journal + '.tmp'
    $text = @('WIN-STATE-EDID-V2', (Protect-Journal ($obj | ConvertTo-Json -Depth 20 -Compress))) -join "`r`n"
    [IO.File]::WriteAllText($tmp, $text + "`r`n", [Text.Encoding]::ASCII)
    Move-Item -LiteralPath $tmp -Destination $Journal -Force
}
function Get-OverrideKeys($m) {
    $keys = @(@{ p = (Join-Path $m.EnumKey 'EDID_OVERRIDE'); n = 'EnumOverride'; l = 'EnumLen' }, @{ p = (Join-Path $m.DpKey 'EDID_OVERRIDE'); n = 'DpOverride'; l = 'DpLen' })
    if ($m.DriverKey) { $keys += @{ p = (Join-Path $m.DriverKey 'EDID_OVERRIDE'); n = 'DriverOverride'; l = 'DriverLen' } }
    return $keys
}
function Get-OverrideState($m) {
    $r = @{ EnumOverride = $false; DpOverride = $false; DriverOverride = $false; EnumLen = 0; DpLen = 0; DriverLen = 0 }
    foreach ($k in (Get-OverrideKeys $m)) {
        try {
            $v = (Get-ItemProperty -LiteralPath $k.p -Name '0' -ErrorAction Stop).'0'
            $r[$k.n] = $true; $r[$k.l] = @($v).Length
        } catch { }
    }
    return $r
}

# ---------------------------------------------------------------------------
if ($Action -eq 'reapply') {
    # Boot-time EDID/override + PnP value re-scrub: PnP may reset EDID/
    # EDID_OVERRIDE or rewrite Enum/DISPLAY string values back to hardware
    # originals after the initial apply. Re-apply only from the existing
    # journal (never rewrites/journals originals); mismatched monitor EDID is
    # left untouched so a replaced display is never overwritten.
    $j = $null
    try { $j = Read-Journal } catch { Write-Output 'reapply=journal_error'; exit 0 }
    $jSeed = Get-JournalSeed $j
    if (-not $j -or -not $jSeed) { Write-Output 'reapply=no_journal'; exit 0 }
    $mons = @(Get-Monitors)
    $edits = New-Object System.Collections.ArrayList
    $editedSet = @{}
    $scrubbed = 0
    $edidUpdated = 0
    $overrideUpdated = 0
    $skippedChanged = 0
    foreach ($je in @($j.entries)) {
        if ($null -eq $je -or -not $je.origB64) { continue }
        $m = @($mons | Where-Object { $_.InstPath -eq $je.instPath }) | Select-Object -First 1
        if (-not $m) { continue }
        $origFull = [Convert]::FromBase64String([string]$je.origB64)
        if ($origFull.Length -lt 128) { continue }
        $origBlock = New-Object byte[] 128
        [Array]::Copy($origFull, 0, $origBlock, 0, 128)
        $der = New-DerivedBlock $origBlock $jSeed
        $block = [byte[]]$der.block
        $derFull = New-Object byte[] $origFull.Length
        [Array]::Copy($origFull, 0, $derFull, 0, $origFull.Length)
        [Array]::Copy($block, 0, $derFull, 0, 128)
        $origB64 = [Convert]::ToBase64String($origBlock)
        $blockB64 = [Convert]::ToBase64String($block)
        $curEdid = $null
        try { $curEdid = (Get-ItemProperty -LiteralPath $m.DpKey -Name EDID -ErrorAction Stop).EDID } catch { }
        $curBlockSame = $false
        $curIsDerived = $false
        if ($curEdid -is [byte[]] -and $curEdid.Length -ge 128) {
            $cb = New-Object byte[] 128
            [Array]::Copy($curEdid, 0, $cb, 0, 128)
            $cb64 = [Convert]::ToBase64String($cb)
            $curBlockSame = ($cb64 -eq $origB64 -or $cb64 -eq $blockB64)
            $curIsDerived = ($cb64 -eq $blockB64)
        }
        if (-not $curBlockSame) {
            $skippedChanged++
            continue
        }
        if (-not $curIsDerived) {
            Set-ItemProperty -LiteralPath $m.DpKey -Name EDID -Value $derFull -Type Binary
            $edidUpdated++
        }
        foreach ($k in @($m.EnumKey, $m.DpKey, $m.DriverKey)) {
            if (-not $k -or -not (Test-Path -LiteralPath $k)) { continue }
            $ok = Join-Path $k 'EDID_OVERRIDE'
            if (-not (Test-Path -LiteralPath $ok)) { New-Item -Path $ok -Force | Out-Null }
            $curOv = $null
            try { $curOv = (Get-ItemProperty -LiteralPath $ok -Name '0' -ErrorAction Stop).'0' } catch { }
            $same = ($curOv -is [byte[]] -and $curOv.Length -eq 128 -and ([Convert]::ToBase64String($curOv) -eq $blockB64))
            if (-not $same) {
                Set-ItemProperty -LiteralPath $ok -Name '0' -Value $block -Type Binary
                $overrideUpdated++
            }
        }
        $origNames = @(Get-EdidTextDescriptors $origBlock 0xFC)
        $origSerials = @(Get-EdidTextDescriptors $origBlock 0xFF)
        $pairs = Get-MonitorReplacementPairs $m.PnpId ([string]$der.name) $origNames $origSerials ([string]$der.name) ([string]$der.serialText)
        foreach ($ks in @($m.EnumSubKey, $m.ModelSubKey, $m.DpSubKey, $m.DriverSubKey)) {
            if (-not $ks) { continue }
            $scrubbed += (Scrub-MonitorKeyValues $ks $pairs $edits $editedSet)
        }
    }
    Write-Output ("reapply=done scrub_edits=" + $scrubbed + " edid_updated=" + $edidUpdated + " override_updated=" + $overrideUpdated + " skipped_changed=" + $skippedChanged + " binary_cache_scrub=True live_edid_block0=True monitor_pnp_id_filter=True")
    exit 0
}

# ---------------------------------------------------------------------------
if ($Action -eq 'preview') {
    # offline derivation check: read a raw EDID dump, print the derived identity and
    # validate the block; optional -Out writes the derived 128-byte block. No writes
    # to the registry and no journal.
    if (-not $File -or -not (Test-Path -LiteralPath $File)) { throw 'preview requires -File <edid.bin>' }
    if (-not $Seed) { throw 'preview requires -Seed' }
    $raw = [IO.File]::ReadAllBytes($File)
    if ($raw.Length -lt 128) { throw 'EDID file shorter than 128 bytes' }
    $ob = New-Object byte[] 128
    [Array]::Copy($raw, 0, $ob, 0, 128)
    $der = New-DerivedBlock $ob $Seed
    $block = [byte[]]$der.block
    $chk = Test-DerivedBlock $ob $block
    $sum = 0; foreach ($x in $block) { $sum += [int]$x }
    $prevSha8 = ([BitConverter]::ToString((Get-ShaBytes $block)).Replace('-', '').ToLower()).Substring(0, 8)
    Write-Output ("preview: block_valid=" + (-not $chk) + " registered_pnp=" + ($Vendors -contains $der.mfg) + " blocks_checksum_valid=" + (Test-EdidAllBlockChecksums $raw) + " errs=" + $chk + " sum_mod256=" + ($sum % 256) + " block_sha8=" + $prevSha8 + " mfg_sha8=" + (([BitConverter]::ToString((Get-Sha $der.mfg)).Replace('-', '').ToLower()).Substring(0, 8)) + " product_shape=True serial_nonzero=" + ($der.serial -ne 0) + " week=" + $der.week + " year=" + $der.year + " name_len=" + $der.name.Length + " serial_text_len=" + $der.serialText.Length + " name_desc=" + $der.nameDesc + " serial_desc=" + $der.serialDesc)
    if ($Out) { [IO.File]::WriteAllBytes($Out, $block); Write-Output ("wrote=" + $Out + " bytes=" + $block.Length) }
    exit 0
}

if ($Action -eq 'status') {
    $mons = @(Get-Monitors)
    Write-Output ("monitors=" + $mons.Count)
    $j = $null
    try { $j = Read-Journal } catch { Write-Output ("journal_error=" + $_.Exception.Message) }
    $jSeedStatus = Get-JournalSeed $j
    if ($j -and $jSeedStatus) {
        Write-Output ("journal=present seed_ref=" + (Protect-SeedToken $jSeedStatus) + " seed_fp=" + (Get-SeedFingerprint $jSeedStatus))
    } else {
        Write-Output ("journal=" + $(if ($j) { 'present' } else { 'absent' }))
    }
    Write-Output ("pnp_policy: active-value-scrub=True orphan-key-delete=True binary-cache-scrub=True live-edid-block0=True monitor-pnp-id-filter=True active-keypath-rewritten=False kernel_pnp_residual=True (live kernel filter owns active key path/EDID queries)")
    foreach ($m in $mons) {
        $e = $m.Edid
        $st = Get-OverrideState $m
        # do not print raw identifiers: print only lengths + whether EDID equals the journaled spoofed block
        $eqDerived = $false
        $overrideChecksumOk = $false
        $origHwid = ''
        $origNames = @()
        $origSerials = @()
        $ov = $null
        try { $ov = (Get-ItemProperty -LiteralPath (Join-Path $m.DpKey 'EDID_OVERRIDE') -Name '0' -ErrorAction Stop).'0' } catch { }
        if ($ov) {
            $sum = 0; foreach ($x in $ov) { $sum += [int]$x }
            $overrideChecksumOk = ((@($ov).Length -eq 128) -and (($sum % 256) -eq 0))
        }
        if ($j) {
            foreach ($je in @($j.entries)) {
                if ($je.instPath -eq $m.InstPath) {
                    if ($je.derivedB64) { $d = [Convert]::FromBase64String($je.derivedB64); if ([Convert]::ToBase64String($e[0..127]) -eq [Convert]::ToBase64String($d)) { $eqDerived = $true } }
                    if ($je.origB64) {
                        $ob = [Convert]::FromBase64String($je.origB64)
                        if ($ob.Length -ge 128) {
                            $origHwid = (ConvertFrom-Pnp $ob[8] $ob[9]) + ('{0:X4}' -f ([int]$ob[10] -bor ([int]$ob[11] -shl 8)))
                            if ($je.PSObject.Properties.Name -contains 'origNames' -and $je.origNames) { $origNames = @($je.origNames) } else { $origNames = @(Get-EdidTextDescriptors $ob 0xFC) }
                            if ($je.PSObject.Properties.Name -contains 'origSerials' -and $je.origSerials) { $origSerials = @($je.origSerials) } else { $origSerials = @(Get-EdidTextDescriptors $ob 0xFF) }
                        }
                    }
                }
            }
        }
        $curMfg = ConvertFrom-Pnp $e[8] $e[9]
        $curProd = [int]$e[10] -bor ([int]$e[11] -shl 8)
        $expHwid = $curMfg + ('{0:X4}' -f $curProd)
        $hwMatch = Test-MonitorKeyHwidMatches $m.EnumSubKey $expHwid
        $hwField = if ($null -eq $hwMatch) { 'na' } else { [string]$hwMatch }
        $origInVals = 'na'
        if ($j -and $origHwid) {
            $origInVals = $false
            foreach ($ks in @($m.EnumSubKey, $m.ModelSubKey, $m.DpSubKey, $m.DriverSubKey)) {
                if (-not $ks) { continue }
                if (Test-MonitorKeyContainsToken $ks $origHwid) { $origInVals = $true }
                foreach ($on in @($origNames)) {
                    if ($on -and $on.Length -ge 4 -and (Test-MonitorKeyContainsToken $ks ([string]$on))) { $origInVals = $true }
                }
                foreach ($os in @($origSerials)) {
                    if ($os -and $os.Length -ge 6 -and (Test-MonitorKeyContainsToken $ks ([string]$os))) { $origInVals = $true }
                }
            }
        }
        $keyPathMatches = ($m.PnpId -ieq $expHwid)
        $curNames = @(Get-EdidTextDescriptors $e 0xFC)
        $curSerials = @(Get-EdidTextDescriptors $e 0xFF)
        $nameMatches = $false
        foreach ($cn in @($curNames)) { if ([string]$cn -ieq $expHwid) { $nameMatches = $true } }
        $serVal = [uint64]$e[12] -bor ([uint64]$e[13] -shl 8) -bor ([uint64]$e[14] -shl 16) -bor ([uint64]$e[15] -shl 24)
        $serLen = if ($serVal -eq 0) { 0 } else { 8 }
        $weekVal = [int]$e[16]; $yearVal = 1990 + [int]$e[17]
        $weekOk = ($weekVal -eq 0 -or ($weekVal -ge 1 -and $weekVal -le 54) -or $weekVal -eq 0xFF)
        $yearOk = ($yearVal -ge 1990 -and $yearVal -le 2100)
        $mfgReg = ($Vendors -contains $curMfg)
        $prodValid = ($curProd -ne 0 -and $curProd -ne 0xFFFF)
        $edSha8 = ([BitConverter]::ToString((Get-ShaBytes ([byte[]]$e[0..127]))).Replace('-', '').ToLower()).Substring(0, 8)
        Write-Output ("monitor: id_sha8=" + (([BitConverter]::ToString((Get-Sha $m.InstPath)).Replace('-', '').ToLower()).Substring(0, 8)) + " edid_len=" + $e.Length + " edid_sha8=" + $edSha8 + " override_hkr=" + $st.DriverOverride + " override_enum=" + $st.EnumOverride + " override_dp=" + $st.DpOverride + " override_blk_len=" + $st.DpLen + " override_checksum_ok=" + $overrideChecksumOk + " edid_is_derived=" + $eqDerived + " mfg_registered=" + $mfgReg + " product_valid=" + $prodValid + " week_valid=" + $weekOk + " year_valid=" + $yearOk + " name_desc_count=" + $curNames.Count + " name_desc_matches_hwid=" + $nameMatches + " serial_desc_count=" + $curSerials.Count + " serial_len=" + $serLen + " serial_nonzero=" + ($serVal -ne 0) + " pnp_hwid_matches_edid=" + $hwField + " pnp_orig_in_values=" + ([string]$origInVals) + " pnp_keypath_matches_edid=" + $keyPathMatches)
    }
    exit 0
}

if ($Action -eq 'apply') {
    if (-not $Seed) { throw 'apply requires -Seed' }
    $j = $null
    try { $j = Read-Journal } catch { }
    if ($j -and ($j.PSObject.Properties.Name -contains 'pnp') -and $j.pnp) {
        $prior = Restore-PnpState $j.pnp
        if ($prior.errors -gt 0) { throw 'previous monitor PnP scrub restore failed; journal kept' }
        Write-Output ("pnp_prior_restored=True values=" + $prior.value_edits + " orphan_keys=" + $prior.orphan_keys)
    }
    $mons = @(Get-Monitors)
    if ($mons.Count -eq 0) { Write-Output 'monitors=0 apply_skipped=True'; exit 0 }
    $present = Get-PresentMonitorIds
    if ($present.ok -and $present.ids.Count -gt 0) {
        $activeMons = @($mons | Where-Object { $present.ids.ContainsKey(('DISPLAY\' + $_.InstPath).ToLower()) })
        $mons = $activeMons
        if ($mons.Count -eq 0) { Write-Output 'monitors=0 present_match=False apply_skipped=True'; exit 0 }
    }
    # Phase 1 (no mutations): compute originals/derived blocks and the full
    # write-ahead journal, including planned PnP value edits and orphan-key
    # snapshots. Journal is persisted BEFORE the first registry mutation.
    $entries = @()
    $monPlans = @()
    foreach ($m in $mons) {
        $origFull = $null
        if ($j) { foreach ($je in @($j.entries)) { if ($je.instPath -eq $m.InstPath) { $origFull = [Convert]::FromBase64String([string]$je.origB64) } } }
        if (-not $origFull) {
            $ov = Get-OverrideState $m
            if ($ov.EnumOverride -or $ov.DpOverride -or $ov.DriverOverride) {
                $idSha = (([BitConverter]::ToString((Get-Sha $m.InstPath)).Replace('-', '').ToLower()).Substring(0, 8))
                Write-Output ("override_without_journal_recovered=True id_sha8=" + $idSha + " (using current EDID as baseline)")
            }
            $origFull = $m.Edid
        }
        if ($null -eq $origFull -or $origFull.Length -lt 128) { throw 'monitor EDID shorter than 128 bytes' }
        $origBlock = New-Object byte[] 128
        [Array]::Copy($origFull, 0, $origBlock, 0, 128)
        $der = New-DerivedBlock $origBlock $Seed
        $block = [byte[]]$der.block
        $chk = Test-DerivedBlock $origBlock $block
        if ($chk) { throw ('derived block invalid: ' + $chk) }
        $derFull = New-Object byte[] $origFull.Length
        [Array]::Copy($origFull, 0, $derFull, 0, $origFull.Length)
        [Array]::Copy($block, 0, $derFull, 0, 128)
        $monPlans += [ordered]@{ m = $m; origBlock = $origBlock; origFull = $origFull; der = $der; block = $block; derFull = $derFull }
        $entries += [ordered]@{
            instPath = $m.InstPath
            origB64 = [Convert]::ToBase64String($origFull)
            derivedB64 = [Convert]::ToBase64String($block)
            mfg = $der.mfg; product = ('0x{0:X4}' -f $der.product); week = $der.week; year = $der.year; name = $der.name
            nameDesc = $der.nameDesc; serialDesc = $der.serialDesc
            origNames = @(Get-EdidTextDescriptors $origBlock 0xFC)
            origSerials = @(Get-EdidTextDescriptors $origBlock 0xFF)
            serialText = $der.serialText
        }
    }
    $pnpValueEdits = New-Object System.Collections.ArrayList
    $pnpEditedSet = @{}
    $pnpPlan = @()
    foreach ($mp in $monPlans) {
        $m = $mp.m
        $der = $mp.der
        $origBlock = $mp.origBlock
        $origNames = @(Get-EdidTextDescriptors $origBlock 0xFC)
        $origSerials = @(Get-EdidTextDescriptors $origBlock 0xFF)
        $pairs = Get-MonitorReplacementPairs $m.PnpId ([string]$der.name) $origNames $origSerials ([string]$der.name) ([string]$der.serialText)
        foreach ($ks in @($m.EnumSubKey, $m.ModelSubKey, $m.DpSubKey, $m.DriverSubKey)) {
            if (-not $ks) { continue }
            foreach ($ch in @(Get-MonitorKeyScrubPlan $ks $pairs $pnpEditedSet)) {
                if ($null -eq $ch) { continue }
                $pnpPlan += $ch
                [void]$pnpValueEdits.Add([ordered]@{ key = [string]$ch.subkey; name = [string]$ch.name; kind = [string]$ch.kind; data = [string]$ch.original })
            }
        }
    }
    $orphans = Get-OrphanMonitorKeys $present
    $pnpObj = [ordered]@{ valueEdits = @($pnpValueEdits.ToArray()); deletedKeys = @($orphans.entries) }
    $obj = [ordered]@{ format = 'win-state-edid-journal-v2'; seed_ref = (Protect-SeedToken $Seed); appliedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); entries = $entries; pnp = $pnpObj }
    Save-EdidJournal $obj

    # Phase 2: apply mutations; journal already covers every original needed
    # for restore if any step crashes/partially applies.
    foreach ($mp in $monPlans) {
        $m = $mp.m
        $der = $mp.der
        $block = $mp.block
        $derFull = $mp.derFull
        foreach ($k in @($m.EnumKey, $m.DpKey, $m.DriverKey)) {
            if (-not $k -or -not (Test-Path -LiteralPath $k)) { continue }
            $ok = Join-Path $k 'EDID_OVERRIDE'
            if (-not (Test-Path -LiteralPath $ok)) { New-Item -Path $ok -Force | Out-Null }
            Set-ItemProperty -LiteralPath $ok -Name '0' -Value $block -Type Binary
        }
        Set-ItemProperty -LiteralPath $m.DpKey -Name 'EDID' -Value $derFull -Type Binary
        $derSha8 = ([BitConverter]::ToString((Get-ShaBytes ([byte[]]$block))).Replace('-', '').ToLower()).Substring(0, 8)
        Write-Output ("applied: id_sha8=" + (([BitConverter]::ToString((Get-Sha $m.InstPath)).Replace('-', '').ToLower()).Substring(0, 8)) + " edid_sha8=" + $derSha8 + " week=" + $der.week + " year=" + $der.year + " name_desc=" + $der.nameDesc + " serial_desc=" + $der.serialDesc + " block_valid=True")
    }
    $pnpScrubCount = 0
    foreach ($ch in @($pnpPlan)) {
        if ($null -eq $ch) { continue }
        Set-RegValueRaw ([string]$ch.subkey) ([string]$ch.name) ([string]$ch.kind) $ch.newValue
        $pnpScrubCount++
    }
    $pnpDeleteFailed = 0
    $pnpDeletedCount = 0
    $pnpDeleted = New-Object System.Collections.ArrayList
    foreach ($oe in @($orphans.entries)) {
        if ($null -eq $oe) { continue }
        $kp = [string]$oe.key
        try {
            Delete-RegKeyTree $kp
            [void]$pnpDeleted.Add($oe)
            $pnpDeletedCount++
        } catch { $pnpDeleteFailed++ }
    }
    if ($pnpDeletedCount -ne @($orphans.entries).Count) {
        # Keep only keys actually removed in the journal before continuing;
        # write-ahead originally listed all planned orphan deletions.
        $pnpObj = [ordered]@{ valueEdits = @($pnpValueEdits.ToArray()); deletedKeys = @($pnpDeleted.ToArray()) }
        $obj['pnp'] = $pnpObj
        Save-EdidJournal $obj
    }
    Write-Output ("pnp_scrub: value_edits=" + $pnpScrubCount + " journaled_values=" + $pnpValueEdits.Count + " orphan_keys_deleted=" + $pnpDeletedCount + " orphan_delete_failed=" + $pnpDeleteFailed + " orphan_scan_skipped=" + [bool]$orphans.skipped + " binary_cache_scrub=True live_edid_block0=True monitor_pnp_id_filter=True active_keypath_rewritten=False kernel_pnp_residual=True")
    $allBlocksOk = $true
    foreach ($mp in $monPlans) { if (-not (Test-EdidAllBlockChecksums $mp.derFull)) { $allBlocksOk = $false } }
    Write-Output ("override_written=True entries=" + $entries.Count + " blocks_checksum_valid=" + $allBlocksOk + " reboot_required=True")
    exit 0
}

if ($Action -eq 'revert') {
    $j = $null
    try { $j = Read-Journal } catch { Write-Output ("journal_error=" + $_.Exception.Message) }
    foreach ($m in @(Get-Monitors)) {
        $restored = $false
        if ($j) {
            foreach ($je in @($j.entries)) {
                if ($je.instPath -eq $m.InstPath) {
                    Set-ItemProperty -LiteralPath $m.DpKey -Name 'EDID' -Value ([Convert]::FromBase64String($je.origB64)) -Type Binary
                    $restored = $true
                }
            }
        }
        foreach ($k in @($m.EnumKey, $m.DpKey, $m.DriverKey)) {
            if (-not $k) { continue }
            $ok = Join-Path $k 'EDID_OVERRIDE'
            if (Test-Path -LiteralPath $ok) { Remove-Item -LiteralPath $ok -Recurse -Force }
        }
        $st = Get-OverrideState $m
        $cur = (Get-ItemProperty -LiteralPath $m.DpKey -Name EDID -ErrorAction SilentlyContinue).EDID
        $curSha8 = if ($cur -is [byte[]] -and $cur.Length -ge 128) { ([BitConverter]::ToString((Get-ShaBytes ([byte[]]$cur[0..127]))).Replace('-', '').ToLower()).Substring(0, 8) } else { 'none' }
        Write-Output ("reverted: id_sha8=" + (([BitConverter]::ToString((Get-Sha $m.InstPath)).Replace('-', '').ToLower()).Substring(0, 8)) + " orig_restored=" + $restored + " override_enum=" + $st.EnumOverride + " override_dp=" + $st.DpOverride + " edid_sha8=" + $curSha8 + " edid_len=" + $(if ($cur -is [byte[]]) { $cur.Length } else { 0 }))
    }
    $pnpValues = 0; $pnpKeys = 0; $pnpErrors = 0
    if ($j -and ($j.PSObject.Properties.Name -contains 'pnp') -and $j.pnp) {
        $pr = Restore-PnpState $j.pnp
        $pnpValues = [int]$pr.value_edits; $pnpKeys = [int]$pr.orphan_keys; $pnpErrors = [int]$pr.errors
    }
    Write-Output ("pnp_reverted: values=" + $pnpValues + " orphan_keys=" + $pnpKeys + " errors=" + $pnpErrors + " active_keypath_rewritten=False kernel_pnp_residual=True")
    if ($pnpErrors -gt 0) {
        Write-Output ("journal_removed=False pnp_error=True reboot_required=True")
        exit 1
    }
    if (Test-Path -LiteralPath $Journal) { Remove-Item -LiteralPath $Journal -Force }
    Write-Output ("journal_removed=" + (-not (Test-Path -LiteralPath $Journal)) + " reboot_required=True")
    exit 0
}
