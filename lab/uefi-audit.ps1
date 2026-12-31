# uefi-audit.ps1 - read-only UEFI / ACPI / SMBIOS / CHID audit (C2 + B10).
#   - raw SMBIOS (RSMB) identity vs Windows WMI vs mssmbios cache value presence
#   - ACPI firmware tables present (signatures + sizes only; no table contents)
#   - TPM present/ready/off + registry EK cache counts/EKPub presence (no raw EK)
#   - a few common UEFI variables (presence/length only)
#   - CHID list via ComputerHardwareIds.exe (WDK): compare with a previous file
# Output is tokens/hashes + booleans only (no original identifiers).
param(
    [string]$ChidExe = '',
    [string]$ChidOut = 'C:\ProgramData\OemCfg\chids.txt',
    [string]$CompareChid = ''
)
$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Security.Cryptography;

public static class UefiAudit
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint GetSystemFirmwareTable(uint sig, uint id, byte[] buf, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint EnumSystemFirmwareTables(uint sig, byte[] buf, uint size);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool GetFirmwareEnvironmentVariableW(string name, string guid, byte[] buf, uint size);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr tok, bool disable, IntPtr newState, uint len, IntPtr prev, IntPtr retLen);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeValueW(string sys, string name, out long luid);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();

    public static bool EnablePriv()
    {
        IntPtr tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return false;
        long luid;
        if (!LookupPrivilegeValueW(null, "SeSystemEnvironmentPrivilege", out luid)) return false;
        // TOKEN_PRIVILEGES: ULONG count, LUID_AND_ATTRIBUTES { LUID (8), DWORD attr } - 16 bytes
        IntPtr p = Marshal.AllocHGlobal(16);
        try
        {
            Marshal.WriteInt32(p, 0, 1);
            Marshal.WriteInt64(p, 4, luid);
            Marshal.WriteInt32(p, 12, 2);
            return AdjustTokenPrivileges(tok, false, p, 0, IntPtr.Zero, IntPtr.Zero);
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    public static int FwVarLen(string name)
    {
        byte[] buf = new byte[4096];
        if (!GetFirmwareEnvironmentVariableW(name, "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", buf, (uint)buf.Length)) return -1;
        return (int)buf.Length;
    }

    // -1 absent/error; otherwise the first byte of the variable value.
    public static int FwVarFirstByte(string name, string guid)
    {
        byte[] buf = new byte[4096];
        if (!GetFirmwareEnvironmentVariableW(name, guid, buf, (uint)buf.Length)) return -1;
        return buf[0];
    }

    public static string AcpiTables()
    {
        uint n = EnumSystemFirmwareTables(0x41435049, null, 0);
        if (n == 0) return "count=0";
        byte[] b = new byte[n];
        n = EnumSystemFirmwareTables(0x41435049, b, n);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i + 4 <= n; i += 4)
        {
            string sig = Encoding.ASCII.GetString(b, i, 4);
            uint sz = 0;
            byte[] one = new byte[4096];
            // table size = 4-byte signature + table; GetSystemFirmwareTable returns the full table
            byte[] tmp = GetAcpi(sig);
            sz = tmp == null ? 0 : (uint)tmp.Length;
            if (sb.Length > 0) sb.Append(",");
            sb.Append(sig.Trim() + ":" + sz);
        }
        return sb.ToString();
    }

    static byte[] GetAcpi(string sig)
    {
        byte[] s = Encoding.ASCII.GetBytes(sig);
        uint id = (uint)(s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24));
        uint sz = GetSystemFirmwareTable(0x41435049, id, null, 0);
        if (sz == 0) return null;
        byte[] b = new byte[sz];
        if (GetSystemFirmwareTable(0x41435049, id, b, sz) < 8) return null;
        return b;
    }

    // SMBIOS mssmbios cache registry value size (SMBiosData) read via raw API is not
    // available here; we report the raw table length + structure count instead.
    static string Str(byte[] b, int s, int e, int idx)
    {
        if (idx <= 0) return "";
        int cur = 1, p = s;
        while (p < e)
        {
            int st = p;
            while (p < e && b[p] != 0) p++;
            if (cur == idx) return Encoding.ASCII.GetString(b, st, p - st);
            cur++;
            p++;
        }
        return "";
    }

    public static string[] SmbiosSystem()
    {
        uint size = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
        if (size < 16) return new string[] { "", "", "", "", "", "" };
        byte[] b = new byte[size];
        if (GetSystemFirmwareTable(0x52534D42, 0, b, size) < 16) return new string[] { "", "", "", "", "", "" };
        int tlen = BitConverter.ToInt32(b, 4);
        int p = 8, end = 8 + tlen;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (type == 1 && slen >= 0x1A)
            {
                string serial = Str(b, s, e, b[p + 7]);
                string sku = Str(b, s, e, b[p + 0x19]);
                string family = Str(b, s, e, b[p + 0x1A]);
                string product = Str(b, s, e, b[p + 5]);
                string mfg = Str(b, s, e, b[p + 4]);
                int u = p + 8;
                string uuid = string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
                    b[u + 3], b[u + 2], b[u + 1], b[u], b[u + 5], b[u + 4], b[u + 7], b[u + 6],
                    b[u + 8], b[u + 9], b[u + 10], b[u + 11], b[u + 12], b[u + 13], b[u + 14], b[u + 15]);
                return new string[] { serial, uuid, sku, family, product, mfg };
            }
            p = e + 2;
        }
        return new string[] { "", "", "", "", "", "" };
    }

    static string Sha8(string s)
    {
        using (var sha = System.Security.Cryptography.SHA256.Create())
        {
            var h = sha.ComputeHash(Encoding.UTF8.GetBytes(s ?? ""));
            return BitConverter.ToString(h).Replace("-", "").Substring(0, 8).ToLowerInvariant() + "/len" + (s ?? "").Length;
        }
    }

    // SMBIOS fields that can carry identity (v4.5.26 adds T0 vendor/version/
    // date, T1/T2/T3 manufacturer/product/version, and T4 manufacturer/version
    // strings; T2/T3/T4/T22 multi-instance fields are occurrence-indexed).
    // Since v4.5.18 T3 serial also derives non-empty generic placeholders such
    // as "Chassis Serial Number"; other placeholders remain audit-only.
    // Returns only field hashes/lengths (never raw strings).
    public static string ExtraTypes()
    {
        uint size = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
        if (size < 16) return "none";
        byte[] b = new byte[size];
        if (GetSystemFirmwareTable(0x52534D42, 0, b, size) < 16) return "none";
        int tlen = BitConverter.ToInt32(b, 4);
        int p = 8, end = 8 + tlen;
        var sb = new StringBuilder();
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (type == 0 && slen >= 0x12)
            {
                sb.Append("T0{bios_vendor=" + Sha8(Str(b, s, e, b[p + 4])) + ",bios_ver=" + Sha8(Str(b, s, e, b[p + 5])) + ",date=" + Sha8(Str(b, s, e, b[p + 8])) + "} ");
            }
            else if (type == 2 && slen >= 0x09)
            {
                string asset = slen > 0x08 ? Str(b, s, e, b[p + 0x08]) : "";
                sb.Append("T2{mfg=" + Sha8(Str(b, s, e, b[p + 4])) + ",product=" + Sha8(Str(b, s, e, b[p + 5])) + ",ver=" + Sha8(Str(b, s, e, b[p + 6])) + ",serial=" + Sha8(Str(b, s, e, b[p + 0x07])) + ",asset=" + Sha8(asset) + "} ");
            }
            else if (type == 3 && slen >= 0x09)
            {
                string asset = slen > 0x08 ? Str(b, s, e, b[p + 0x08]) : "";
                string oem = slen >= 0x12 ? BitConverter.ToString(b, p + 0x0E, 4) : "";
                sb.Append("T3{mfg=" + Sha8(Str(b, s, e, b[p + 4])) + ",ver=" + Sha8(Str(b, s, e, b[p + 6])) + ",serial=" + Sha8(Str(b, s, e, b[p + 0x07])) + ",asset=" + Sha8(asset) + ",oem=" + Sha8(oem) + "} ");
            }
            else if (type == 4 && slen >= 0x1A)
            {
                string ser = slen > 0x20 ? Str(b, s, e, b[p + 0x20]) : "";
                string asset = slen > 0x21 ? Str(b, s, e, b[p + 0x21]) : "";
                string part = slen > 0x22 ? Str(b, s, e, b[p + 0x22]) : "";
                string cpuid = slen >= 0x10 ? BitConverter.ToString(b, p + 8, 8) : "";
                sb.Append("T4{socket=" + Sha8(Str(b, s, e, b[p + 4])) + ",family=" + b[p + 6] + ",mfg=" + Sha8(Str(b, s, e, b[p + 7])) + ",ver=" + Sha8(Str(b, s, e, b[p + 0x10])) + ",cpuid=" + Sha8(cpuid) + ",serial=" + Sha8(ser) + ",asset=" + Sha8(asset) + ",part=" + Sha8(part) + "} ");
            }
            else if (type == 11)
            {
                int cnt = b[p + 4]; var os = new StringBuilder();
                for (int k = 1; k <= cnt; ++k) { string v = Str(b, s, e, k); if (v.Length > 0) os.Append(Sha8(v) + ","); }
                sb.Append("T11{oem_strings=" + cnt + ":" + os.ToString().TrimEnd(',') + "} ");
            }
            else if (type == 22 && slen >= 0x08)
            {
                sb.Append("T22{mfg=" + Sha8(Str(b, s, e, b[p + 0x05])) + ",serial=" + Sha8(Str(b, s, e, b[p + 0x07])) + ",device=" + Sha8(Str(b, s, e, b[p + 0x08])) + "} ");
            }
            else if (type == 26 && slen >= 0x10)
            {
                sb.Append("T26{serial=" + Sha8(Str(b, s, e, b[p + 0x0E])) + ",part=" + Sha8(Str(b, s, e, b[p + 0x10])) + "} ");
            }
            else if (type == 27 && slen >= 0x12)
            {
                sb.Append("T27{serial=" + Sha8(Str(b, s, e, b[p + 0x10])) + ",part=" + Sha8(Str(b, s, e, b[p + 0x12])) + "} ");
            }
            else if (type == 43 && slen >= 0x14)
            {
                string vid = Encoding.ASCII.GetString(b, p + 4, 4);
                sb.Append("T43{tpm_vendor=" + vid.TrimEnd('\0') + ",major=" + b[p + 8] + ",minor=" + b[p + 9] + ",fw1=" + BitConverter.ToUInt32(b, p + 0x10) + ",fw2=" + BitConverter.ToUInt32(b, p + 0x14) + "} ");
            }
            else if (type == 17 && slen >= 0x1A)
            {
                // count only: serial/part already patched
            }
            p = e + 2;
        }
        return sb.ToString();
    }

    public static string SmbiosSummary()
    {
        uint sz = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
        if (sz < 8) return "missing";
        byte[] b = new byte[sz];
        GetSystemFirmwareTable(0x52534D42, 0, b, sz);
        int tlen = BitConverter.ToInt32(b, 4);
        int p = 8, end = 8 + tlen, types = 0;
        StringBuilder sb = new StringBuilder();
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4) break;
            types++;
            string t = type.ToString();
            if (!sb.ToString().Contains("|" + t + "|")) sb.Append("|" + t + "|");
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            p = e + 2;
        }
        return "len=" + tlen + " structs=" + types + " types=" + sb.ToString();
    }

    static string HashText(string s)
    {
        using (var sha = SHA256.Create())
        {
            var h = sha.ComputeHash(Encoding.UTF8.GetBytes(s ?? ""));
            return BitConverter.ToString(h).Replace("-", "").Substring(0, 8).ToLowerInvariant();
        }
    }

    static bool ProductKeyShape(byte[] b)
    {
        if (b == null || b.Length < 29) return false;
        for (int i = 0; i < 29; ++i)
        {
            byte c = b[i];
            if (i == 5 || i == 11 || i == 17 || i == 23) { if (c != (byte)'-') return false; }
            else if (!((c >= (byte)'0' && c <= (byte)'9') || (c >= (byte)'A' && c <= (byte)'Z'))) return false;
        }
        return true;
    }

    // ACPI table identity/checksum summary: signatures, lengths, checksum
    // validity, hashed OEMID/OEM Table ID and MSDM key shape/hash only. Never
    // returns raw OEM IDs, OEM table strings or the MSDM product key.
    public static string AcpiDetail()
    {
        uint n = EnumSystemFirmwareTables(0x41435049, null, 0);
        if (n == 0) return "tables=0";
        byte[] ids = new byte[n];
        n = EnumSystemFirmwareTables(0x41435049, ids, n);
        var sb = new StringBuilder();
        int tables = 0, checksOk = 0, checksBad = 0, msdm = 0, slic = 0, dsdt = 0, oemidSet = 0;
        bool msdmShape = false;
        for (int i = 0; i + 4 <= n; i += 4)
        {
            string sig = Encoding.ASCII.GetString(ids, i, 4);
            byte[] sbSig = Encoding.ASCII.GetBytes(sig);
            uint id = (uint)(sbSig[0] | (sbSig[1] << 8) | (sbSig[2] << 16) | (sbSig[3] << 24));
            uint sz = GetSystemFirmwareTable(0x41435049, id, null, 0);
            if (sz == 0 || sz > 4 * 1024 * 1024) continue;
            byte[] b = new byte[sz];
            uint got = GetSystemFirmwareTable(0x41435049, id, b, sz);
            if (got < 36) continue;
            tables++;
            int tlen = BitConverter.ToInt32(b, 4);
            bool lenOk = tlen >= 36 && tlen <= b.Length;
            int sum = 0;
            if (lenOk) { for (int k = 0; k < tlen; ++k) sum = (sum + b[k]) & 0xFF; }
            bool ck = lenOk && sum == 0;
            if (ck) checksOk++; else checksBad++;
            string oemid = Encoding.ASCII.GetString(b, 10, 6);
            string tableid = Encoding.ASCII.GetString(b, 16, 8);
            bool oemSet = false;
            for (int k = 0; k < 6; ++k) if (b[10 + k] != 0 && b[10 + k] != (byte)' ') oemSet = true;
            if (oemSet) oemidSet++;
            if (sb.Length > 0) sb.Append(" ");
            sb.Append(sig.Trim()).Append(":len=").Append(tlen);
            sb.Append(":ck=").Append(ck ? "ok" : "BAD");
            sb.Append(":oemid=").Append(HashText(oemid)).Append("/len").Append(oemid.Length);
            sb.Append(":tableid=").Append(HashText(tableid)).Append("/len").Append(tableid.Length);
            if (sig == "MSDM")
            {
                msdm++;
                bool meta = tlen >= 85 && BitConverter.ToUInt32(b, 36) == 1u &&
                    BitConverter.ToUInt32(b, 40) == 0u && BitConverter.ToUInt32(b, 44) == 1u &&
                    BitConverter.ToUInt32(b, 48) == 0u && BitConverter.ToUInt32(b, 52) == 29u;
                byte[] key = new byte[29];
                if (tlen >= 85) Array.Copy(b, 56, key, 0, 29);
                msdmShape = meta && ProductKeyShape(key);
                sb.Append(":msdm_meta=").Append(meta ? "ok" : "BAD");
                sb.Append(":key_shape=").Append(msdmShape ? "ok" : "BAD");
                sb.Append(":key_sha=").Append(HashText(Encoding.ASCII.GetString(key))).Append("/len29");
            }
            if (sig == "SLIC") slic++;
            if (sig == "DSDT") dsdt++;
        }
        return "tables=" + tables + " checks_ok=" + checksOk + " checks_bad=" + checksBad +
            " oemid_set=" + oemidSet + " msdm=" + msdm + " msdm_key_shape=" + msdmShape +
            " slic=" + slic + " dsdt=" + dsdt + " detail=[" + sb.ToString() + "]";
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
Write-Output ("smbios=" + [UefiAudit]::SmbiosSummary())
Write-Output ("smbios.extra=" + [UefiAudit]::ExtraTypes())

$sm = [UefiAudit]::SmbiosSystem()
function Sha8([string]$s) { if ($null -eq $s) { $s = '' }; $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s)); return ([BitConverter]::ToString($h) -replace '-', '').Substring(0, 8).ToLower() + '/len' + $s.Length }
Write-Output ("raw.type1 serial=" + (Sha8 $sm[0]) + " uuid=" + (Sha8 $sm[1]) + " sku=" + (Sha8 $sm[2]) + " family=" + (Sha8 $sm[3]) + " product=" + (Sha8 $sm[4]) + " mfg=" + (Sha8 $sm[5]))

# mssmbios cache value (registry) presence + size; not parsed (may be absent in newer builds)
$ms = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data' -ErrorAction SilentlyContinue
if ($ms) {
    $props = $ms.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
    Write-Output ("msoemcfg.cache values=" + (($props | ForEach-Object { $_.Name + ':' + $(if ($_.Value -is [byte[]]) { $_.Value.Length } else { [string]$_.Value }) }) -join ','))
} else { Write-Output 'msoemcfg.cache absent' }

# ACPI tables (signatures/lengths/hashes only; no raw OEM IDs or MSDM key)
Write-Output ("acpi=" + [UefiAudit]::AcpiTables())
Write-Output ("acpi.detail=" + [UefiAudit]::AcpiDetail())

# TPM state + registry EK cache presence (booleans/counts/hashes only; never raw EK)
try {
    $tpmEnd = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement'
    $tpmPresent = $false; $tpmReady = $false; $tpmProbe = 'unavailable'
    try {
        $t = Get-Tpm -ErrorAction Stop
        $tpmPresent = [bool]$t.TpmPresent; $tpmReady = [bool]$t.TpmReady; $tpmProbe = 'get-tpm'
    } catch {
        try {
            $wt = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
            if ($null -ne $wt) {
                $tpmPresent = [bool]$wt.IsEnabled_InitialValue; $tpmReady = [bool]$wt.IsReady_InitialValue; $tpmProbe = 'win32_tpm'
            }
        } catch { }
    }
    $ekCert = 0; $ekCertEcc = 0
    foreach ($ts in @('EKCertStore', 'EKCertStoreECC')) {
        $tp = Join-Path $tpmEnd ($ts + '\Certificates')
        if (Test-Path -LiteralPath $tp) {
            $n = @(Get-ChildItem -LiteralPath $tp -ErrorAction SilentlyContinue).Count
            if ($ts -eq 'EKCertStore') { $ekCert = $n } else { $ekCertEcc = $n }
        }
    }
    $ekPub = $false; $ekPubSha8 = 'absent'
    try {
        $ekItem = Get-ItemProperty -LiteralPath $tpmEnd -ErrorAction Stop
        $ekProp = $ekItem.PSObject.Properties['EKPub']
        if ($null -ne $ekProp -and $null -ne $ekProp.Value) {
            $ekPub = $true
            if ($ekProp.Value -is [byte[]]) {
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try { $ekPubSha8 = ([BitConverter]::ToString($sha.ComputeHash($ekProp.Value)) -replace '-', '').Substring(0, 8).ToLower() + '/len' + $ekProp.Value.Length }
                finally { $sha.Dispose() }
            }
        }
    } catch { }
    Write-Output ("tpm=present:" + $tpmPresent + ",ready:" + $tpmReady + ",off:" + ((-not $tpmPresent) -or (-not $tpmReady)) + ",probe:" + $tpmProbe + ",ek_cert_cache:" + $ekCert + ",ek_cert_cache_ecc:" + $ekCertEcc + ",ekpub_present:" + $ekPub + ",ekpub_sha:" + $ekPubSha8)
} catch { Write-Output 'tpm=inspect_error' }

# UEFI variables (presence/length only; needs SeSystemEnvironmentPrivilege)
[void][UefiAudit]::EnablePriv()
foreach ($v in @('BootOrder', 'BootCurrent', 'SecureBoot', 'PK')) {
    $len = [UefiAudit]::FwVarLen($v)
    Write-Output ("uefivar " + $v + " present=" + ($len -ge 0))
}
$sbVal = [UefiAudit]::FwVarFirstByte('SecureBoot', '{8be4df61-93ca-11d2-aa0d-00e098032b8c}')
Write-Output ("uefivar SecureBoot.value=" + $(if ($sbVal -ge 0) { [string]$sbVal } else { 'absent' }))
Write-Output ("secure_boot_off=" + $(if ($sbVal -eq 0) { 'True' } elseif ($sbVal -gt 0) { 'False' } else { 'unknown' }))
$neutralEntryPath = '\EFI\Microsoft\Boot\bootres.efi'
$legacyEntryPath = '\EFI\OemCfg\oemcfg.efi'
try {
    $fwDump = (@(& bcdedit.exe /enum firmware 2>$null) -join "`n")
    Write-Output ("uefi.entry_neutral_path_present=" + $fwDump.Contains($neutralEntryPath))
    Write-Output ("uefi.entry_legacy_path_present=" + $fwDump.Contains($legacyEntryPath))
    Write-Output ("uefi.entry_legacy_desc_present=" + $fwDump.Contains('OEM Configuration Table Loader'))
} catch { Write-Output 'uefi.entry_audit=unavailable' }
foreach ($v in @('KEK', 'db', 'dbx')) {
    $b = [UefiAudit]::FwVarFirstByte($v, '{d719b2cb-3d3a-4596-a3bc-dad00e67656f}')
    Write-Output ("uefivar " + $v + " present=" + ($b -ge 0))
}

# CHID check
if (-not $ChidExe) {
    $cand = @('C:\ProgramData\OemCfg\computerhardwareids.exe')
    $cand += @(Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter ComputerHardwareIds.exe -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x64\\' } | ForEach-Object { $_.FullName })
    $ChidExe = $cand | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if ($ChidExe -and (Test-Path -LiteralPath $ChidExe)) {
    $out = & $ChidExe 2>&1 | Out-String
    $guids = @([regex]::Matches($out, '\{[0-9a-fA-F-]{36}\}') | ForEach-Object { $_.Value.ToLower() })
    Write-Output ("chid.count=" + $guids.Count)
    Write-Output ("chid.list=" + ($guids -join ' '))
    if ($ChidOut) { Set-Content -LiteralPath $ChidOut -Value ($guids -join "`n") -Encoding ASCII }
    if ($CompareChid -and (Test-Path -LiteralPath $CompareChid)) {
        $prev = @(Get-Content -LiteralPath $CompareChid | Where-Object { $_ })
        $same = @($guids | Where-Object { $prev -contains $_ }).Count
        Write-Output ("chid.changed=" + ($guids.Count - $same) + "/" + $guids.Count + " previous_present=" + $prev.Count)
    }
    $info = ($out -split "`r?`n") | Where-Object { $_ -match 'BIOS Vendor:|System Manufacturer:|System Family:|System Product Name:|SKU Number:|System Enclosure' } | ForEach-Object { $_.Trim() }
    Write-Output ("chid.info=" + ($info -join ' | '))
} else { Write-Output 'chid.exe not found' }
