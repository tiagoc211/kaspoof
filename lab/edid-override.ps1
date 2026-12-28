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
#   hwidlab/edid/v1/serialtext:<seed>:<orig serial hex8>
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
# Actions: status | apply -Seed <s> | revert
[CmdletBinding()]
param(
    [ValidateSet('status', 'apply', 'revert', 'preview')]
    [string]$Action = 'status',
    [string]$Seed = '',
    [string]$Journal = 'C:\ProgramData\OemCfg\edid-journal.dat',
    [string]$File = '',
    [string]$Out = ''
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue

$DisplayRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY'
$Vendors = @('AUO', 'BOE', 'LGD', 'CMN', 'IVO', 'CSO', 'SHP', 'SDC', 'HWP', 'LEN', 'DEL', 'ACR', 'ACI', 'AUS', 'PAN', 'HKC', 'TCL', 'XMI', 'VSC', 'MSI')
$SerialAlphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'

function Get-Sha([string]$text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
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
                if ($drv) { $drvKey = Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Class' $drv }
                $list += @{ PnpId = $m.PSChildName; Inst = $inst.PSChildName; InstPath = ($m.PSChildName + '\' + $inst.PSChildName); EnumKey = $inst.PSPath; DpKey = $dp; DriverKey = $drvKey; Edid = [byte[]]$e }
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
    # vendor
    $vi = [int]((Get-U32 (Get-Sha ("hwidlab/edid/v1/vendor:$seed`:$omfg"))) % $Vendors.Count)
    if ($Vendors[$vi] -eq $omfg) { $vi = ($vi + 1) % $Vendors.Count }
    $mfg = $Vendors[$vi]
    $m = ConvertTo-Pnp $mfg
    $b[8] = [byte](($m -shr 8) -band 0xFF); $b[9] = [byte]($m -band 0xFF)
    # product code
    $prod = 0
    for ($i = 0; $i -lt 64; $i++) {
        $prod = [int]((Get-U32 (Get-Sha ("hwidlab/edid/v1/product:$seed`:$($oprod.ToString('x4'))`:$i"))) -band 0xFFFF)
        if ($prod -ne 0 -and $prod -ne 0xFFFF -and $prod -ne $oprod) { break }
    }
    $b[10] = [byte]($prod -band 0xFF); $b[11] = [byte](($prod -shr 8) -band 0xFF)
    # serial number
    $ser = [uint64]0
    for ($i = 0; $i -lt 64; $i++) {
        $ser = Get-U32 (Get-Sha ("hwidlab/edid/v1/serial:$seed`:$($oser.ToString('x8'))`:$i"))
        if ($ser -ne 0 -and $ser -ne $oser) { break }
    }
    $b[12] = [byte]($ser -band 0xFF); $b[13] = [byte](($ser -shr 8) -band 0xFF); $b[14] = [byte](($ser -shr 16) -band 0xFF); $b[15] = [byte](($ser -shr 24) -band 0xFF)
    # week / year
    $hd = Get-Sha ("hwidlab/edid/v1/date:$seed")
    $b[16] = [byte](1 + ([int]$hd[0] % 52))
    $b[17] = [byte]((2019 + ([int]$hd[1] % 5)) - 1990)
    # descriptors: replace existing name/serial text descriptors in place; otherwise
    # only use empty (all-zero) or unknown-tag descriptor slots
    $slots = Get-SlotInfo $orig
    $nameText = $mfg + $prod.ToString('X4')
    $hs = Get-Sha ("hwidlab/edid/v1/serialtext:$seed`:$($oser.ToString('x8'))")
    $serText = ''
    for ($i = 0; $i -lt 10; $i++) { $serText += $SerialAlphabet[[int]($hs[$i] % $SerialAlphabet.Length)] }
    $nameDesc = New-TextDescriptor 0xFC $nameText
    $serDesc = New-TextDescriptor 0xFF $serText
    $nameDone = $false; $serDone = $false
    $free = @()
    foreach ($s in $slots) {
        if (-not $s.IsData) { continue }
        if ($s.Tag -eq 0xFC -and -not $nameDone) { [Array]::Copy($nameDesc, 0, $b, $s.Off, 18); $nameDone = $true; continue }
        if ($s.Tag -eq 0xFF -and -not $serDone) { [Array]::Copy($serDesc, 0, $b, $s.Off, 18); $serDone = $true; continue }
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
    return ($errs -join ',')
}
function Protect-Journal([string]$json) {
    $ent = [Text.Encoding]::UTF8.GetBytes('hwidlab-edid-v1')
    $enc = [System.Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($json), $ent, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Convert]::ToBase64String($enc)
}
function Unprotect-Journal([string]$b64) {
    $ent = [Text.Encoding]::UTF8.GetBytes('hwidlab-edid-v1')
    $dec = [System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($b64), $ent, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Text.Encoding]::UTF8.GetString($dec)
}
function Read-Journal {
    if (-not (Test-Path -LiteralPath $Journal)) { return $null }
    $lines = @(Get-Content -LiteralPath $Journal | Where-Object { $_ -and $_.Trim() })
    if ($lines.Count -lt 2 -or $lines[0].Trim() -ne 'OEMCFG-EDID-V1') { throw 'bad EDID journal' }
    return ((Unprotect-Journal $lines[1].Trim()) | ConvertFrom-Json)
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
    Write-Output ("preview: block_valid=" + (-not $chk) + " errs=" + $chk + " sum_mod256=" + ($sum % 256) + " mfg=" + $der.mfg + " product=" + ('0x{0:X4}' -f $der.product) + " serial=" + ('0x{0:X8}' -f $der.serial) + " week=" + $der.week + " year=" + $der.year + " name=" + $der.name + " serial_text=" + $der.serialText + " name_desc=" + $der.nameDesc + " serial_desc=" + $der.serialDesc)
    if ($Out) { [IO.File]::WriteAllBytes($Out, $block); Write-Output ("wrote=" + $Out + " bytes=" + $block.Length) }
    exit 0
}

if ($Action -eq 'status') {
    $mons = @(Get-Monitors)
    Write-Output ("monitors=" + $mons.Count)
    $j = $null
    try { $j = Read-Journal } catch { Write-Output ("journal_error=" + $_.Exception.Message) }
    Write-Output ("journal=" + $(if ($j) { 'present' } else { 'absent' }) + " seed=" + $(if ($j) { [string]$j.seed } else { '' }))
    foreach ($m in $mons) {
        $e = $m.Edid
        $st = Get-OverrideState $m
        # do not print raw identifiers: print only lengths + whether EDID equals the journaled spoofed block
        $eqDerived = $false
        $overrideChecksumOk = $false
        $ov = $null
        try { $ov = (Get-ItemProperty -LiteralPath (Join-Path $m.DpKey 'EDID_OVERRIDE') -Name '0' -ErrorAction Stop).'0' } catch { }
        if ($ov) {
            $sum = 0; foreach ($x in $ov) { $sum += [int]$x }
            $overrideChecksumOk = ((@($ov).Length -eq 128) -and (($sum % 256) -eq 0))
        }
        if ($j) {
            foreach ($je in @($j.entries)) { if ($je.instPath -eq $m.InstPath -and $je.derivedB64) { $d = [Convert]::FromBase64String($je.derivedB64); if ([Convert]::ToBase64String($e[0..127]) -eq [Convert]::ToBase64String($d)) { $eqDerived = $true } } }
        }
        $serVal = [uint64]$e[12] -bor ([uint64]$e[13] -shl 8) -bor ([uint64]$e[14] -shl 16) -bor ([uint64]$e[15] -shl 24)
        $serLen = if ($serVal -eq 0) { 0 } else { 8 }
        Write-Output ("monitor: id_sha8=" + (([BitConverter]::ToString((Get-Sha $m.InstPath)).Replace('-', '').ToLower()).Substring(0, 8)) + " edid_len=" + $e.Length + " override_hkr=" + $st.DriverOverride + " override_enum=" + $st.EnumOverride + " override_dp=" + $st.DpOverride + " override_blk_len=" + $st.DpLen + " override_checksum_ok=" + $overrideChecksumOk + " edid_is_derived=" + $eqDerived + " mfg=" + (ConvertFrom-Pnp $e[8] $e[9]) + " product=" + ('0x{0:X4}' -f ([int]$e[10] -bor ([int]$e[11] -shl 8))) + " serial_len=" + $serLen + " week=" + $e[16] + " year=" + (1990 + $e[17]))
    }
    exit 0
}

if ($Action -eq 'apply') {
    if (-not $Seed) { throw 'apply requires -Seed' }
    $mons = @(Get-Monitors)
    if ($mons.Count -eq 0) { Write-Output 'monitors=0 apply_skipped=True'; exit 0 }
    # originals: from the journal when it exists (re-apply with a new seed), else from the live EDID
    $j = $null
    try { $j = Read-Journal } catch { }
    $entries = @()
    foreach ($m in $mons) {
        $origFull = $null
        if ($j) { foreach ($je in @($j.entries)) { if ($je.instPath -eq $m.InstPath) { $origFull = [Convert]::FromBase64String($je.origB64) } } }
        if (-not $origFull) {
            $ov = Get-OverrideState $m
            if ($ov.EnumOverride -or $ov.DpOverride -or $ov.DriverOverride) { throw ('override present without journal for ' + $m.PnpId) }
            $origFull = $m.Edid
        }
        $origBlock = New-Object byte[] 128
        [Array]::Copy($origFull, 0, $origBlock, 0, 128)
        $der = New-DerivedBlock $origBlock $Seed
        $block = [byte[]]$der.block
        $chk = Test-DerivedBlock $origBlock $block
        if ($chk) { throw ('derived block invalid: ' + $chk) }
        # full EDID: derived block 0 + original extension blocks
        $derFull = New-Object byte[] $origFull.Length
        [Array]::Copy($origFull, 0, $derFull, 0, $origFull.Length)
        [Array]::Copy($block, 0, $derFull, 0, 128)
        foreach ($k in @($m.EnumKey, $m.DpKey, $m.DriverKey)) {
            if (-not $k -or -not (Test-Path -LiteralPath $k)) { continue }
            $ok = Join-Path $k 'EDID_OVERRIDE'
            if (-not (Test-Path -LiteralPath $ok)) { New-Item -Path $ok -Force | Out-Null }
            Set-ItemProperty -LiteralPath $ok -Name '0' -Value $block -Type Binary
        }
        Set-ItemProperty -LiteralPath $m.DpKey -Name 'EDID' -Value $derFull -Type Binary
        $entries += [ordered]@{
            instPath = $m.InstPath
            origB64 = [Convert]::ToBase64String($origFull)
            derivedB64 = [Convert]::ToBase64String($block)
            mfg = $der.mfg; product = ('0x{0:X4}' -f $der.product); week = $der.week; year = $der.year; name = $der.name
            nameDesc = $der.nameDesc; serialDesc = $der.serialDesc
        }
        Write-Output ("applied: id_sha8=" + (([BitConverter]::ToString((Get-Sha $m.InstPath)).Replace('-', '').ToLower()).Substring(0, 8)) + " mfg=" + $der.mfg + " product=" + ('0x{0:X4}' -f $der.product) + " week=" + $der.week + " year=" + $der.year + " name=" + $der.name + " name_desc=" + $der.nameDesc + " serial_desc=" + $der.serialDesc + " block_valid=True")
    }
    $obj = [ordered]@{ format = 'oemcfg-edid-journal-v1'; seed = $Seed; appliedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); entries = $entries }
    $dir = Split-Path -Parent $Journal
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = $Journal + '.tmp'
    Set-Content -LiteralPath $tmp -Value @('OEMCFG-EDID-V1', (Protect-Journal ($obj | ConvertTo-Json -Depth 6 -Compress))) -Encoding ASCII
    Move-Item -LiteralPath $tmp -Destination $Journal -Force
    Write-Output ("override_written=True entries=" + $entries.Count + " reboot_required=True")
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
        Write-Output ("reverted: id_sha8=" + (([BitConverter]::ToString((Get-Sha $m.InstPath)).Replace('-', '').ToLower()).Substring(0, 8)) + " orig_restored=" + $restored + " override_enum=" + $st.EnumOverride + " override_dp=" + $st.DpOverride + " mfg=" + (ConvertFrom-Pnp $cur[8] $cur[9]) + " week=" + $cur[16] + " year=" + (1990 + $cur[17]))
    }
    if (Test-Path -LiteralPath $Journal) { Remove-Item -LiteralPath $Journal -Force }
    Write-Output ("journal_removed=" + (-not (Test-Path -LiteralPath $Journal)) + " reboot_required=True")
    exit 0
}
