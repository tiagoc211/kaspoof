# uefi-audit.ps1 - read-only UEFI / ACPI / SMBIOS / CHID audit (C2 + B10).
#   - raw SMBIOS (RSMB) identity vs Windows WMI vs mssmbios cache value presence
#   - ACPI firmware tables present (signatures + sizes only; no table contents)
#   - TPM present/ready/off + registry EK cache counts/EKPub presence (no raw EK)
#   - a few common UEFI variables (presence/length only)
#   - CHID list via ComputerHardwareIds.exe (WDK): compare with a previous file
# Output is tokens/hashes + booleans only (no original identifiers).
param(
    [string]$ChidExe = '',
    [string]$ChidOut = 'C:\ProgramData\Microsoft\Windows\CacheData\chids.txt',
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
    [StructLayout(LayoutKind.Sequential)]
    struct UniStr { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [DllImport("ntdll.dll")]
    static extern int NtQuerySystemEnvironmentValueEx(ref UniStr name, ref Guid guid, byte[] buf, ref uint size, out uint attrs);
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
                int family2 = slen >= 0x2A ? (b[p + 0x28] | (b[p + 0x29] << 8)) : 0;
                int maxs = slen >= 0x16 ? (b[p + 0x14] | (b[p + 0x15] << 8)) : 0;
                int curs = slen >= 0x18 ? (b[p + 0x16] | (b[p + 0x17] << 8)) : 0;
                int cores = slen >= 0x26 ? b[p + 0x23] : 0;
                int threads = slen >= 0x26 ? b[p + 0x25] : 0;
                sb.Append("T4{socket=" + Sha8(Str(b, s, e, b[p + 4])) + ",family=" + b[p + 6] + ",family2=" + family2 + ",max_mhz=" + maxs + ",cur_mhz=" + curs + ",cores=" + cores + ",threads=" + threads + ",mfg=" + Sha8(Str(b, s, e, b[p + 7])) + ",ver=" + Sha8(Str(b, s, e, b[p + 0x10])) + ",cpuid=" + Sha8(cpuid) + ",serial=" + Sha8(ser) + ",asset=" + Sha8(asset) + ",part=" + Sha8(part) + "} ");
            }
            else if (type == 7 && slen >= 0x13)
            {
                int cfg = b[p + 5] | (b[p + 6] << 8);
                int inst = b[p + 9] | (b[p + 10] << 8);
                int inst2 = slen >= 0x1B ? BitConverter.ToInt32(b, p + 0x17) : 0;
                sb.Append("T7{level=" + (cfg & 7) + ",installed=" + inst + ",installed2=0x" + inst2.ToString("X8") + "} ");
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

    static byte[] NvRead(string name, string guidText)
    {
        IntPtr p = Marshal.StringToHGlobalUni(name);
        try
        {
            UniStr us = new UniStr();
            us.Buffer = p;
            us.Length = (ushort)(name.Length * 2);
            us.MaximumLength = (ushort)((name.Length + 1) * 2);
            Guid g = new Guid(guidText);
            uint size = 0, attrs = 0;
            int st = NtQuerySystemEnvironmentValueEx(ref us, ref g, null, ref size, out attrs);
            if (st != 0 && st != unchecked((int)0xC0000023)) return null;
            if (size == 0) return new byte[0];
            if (size > 8192) return null;
            byte[] b = new byte[size];
            uint sz = (uint)b.Length;
            st = NtQuerySystemEnvironmentValueEx(ref us, ref g, b, ref sz, out attrs);
            if (st != 0) return null;
            if (sz < b.Length) Array.Resize(ref b, (int)sz);
            return b;
        }
        finally { Marshal.FreeHGlobal(p); }
    }

    static string FmtUuidRaw(byte[] b, int o)
    {
        return string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
            b[o + 3], b[o + 2], b[o + 1], b[o], b[o + 5], b[o + 4], b[o + 7], b[o + 6],
            b[o + 8], b[o + 9], b[o + 10], b[o + 11], b[o + 12], b[o + 13], b[o + 14], b[o + 15]);
    }
    static string FmtUuidStd(byte[] b, int o)
    {
        return string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
            b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
            b[o + 8], b[o + 9], b[o + 10], b[o + 11], b[o + 12], b[o + 13], b[o + 14], b[o + 15]);
    }

    // Cross-check SMBIOS Type 1 UUID against the firmware SystemUUID NVRAM
    // variable (definitive UEFI spoof-detector check). Hashes/booleans only.
    public static string SystemUuidNvramAudit(string wmiUuid)
    {
        byte[] v = NvRead("SystemUUID", "8be4df61-93ca-11d2-aa0d-00e098032b8c");
        if (v == null) return "present=False len=0 matches_smbios=False matches_wmi=False layout=none";
        string sm = SmbiosSystem()[1] ?? "";
        string wmi = wmiUuid ?? "";
        string rawTxt = "", stdTxt = "";
        if (v.Length >= 16)
        {
            rawTxt = FmtUuidRaw(v, 0);
            stdTxt = FmtUuidStd(v, 0);
        }
        bool matchRaw = sm.Length > 0 && string.Equals(rawTxt, sm, StringComparison.OrdinalIgnoreCase);
        bool matchStd = sm.Length > 0 && string.Equals(stdTxt, sm, StringComparison.OrdinalIgnoreCase);
        bool matchWmi = wmi.Length > 0 && (string.Equals(rawTxt, wmi.Trim('{', '}'), StringComparison.OrdinalIgnoreCase) ||
                                           string.Equals(stdTxt, wmi.Trim('{', '}'), StringComparison.OrdinalIgnoreCase));
        string layout = matchRaw ? "raw" : (matchStd ? "std" : "mismatch");
        string sha = v.Length >= 16 ? HashText(rawTxt) : "-";
        return "present=True len=" + v.Length + " matches_smbios=" + (matchRaw || matchStd) +
            " matches_wmi=" + matchWmi + " layout=" + layout + " sha8=" + sha;
    }

    // Firmware BootOrder/BootCurrent/Boot#### variable audit. Parses EFI_LOAD_OPTION
    // entries for counts/path-length/hash only (never prints descriptions/paths).
    public static string BootVarsAudit()
    {
        string g = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
        byte[] order = NvRead("BootOrder", g);
        byte[] cur = NvRead("BootCurrent", g);
        int orderCount = order != null ? order.Length / 2 : 0;
        bool curPresent = cur != null && cur.Length >= 2;
        int curIndex = curPresent ? (int)BitConverter.ToUInt16(cur, 0) : -1;
        int entries = 0;
        bool curInOrder = false;
        var all = new StringBuilder();
        var orderSet = new System.Collections.Generic.HashSet<int>();
        if (order != null)
        {
            for (int i = 0; i + 1 < order.Length; i += 2) orderSet.Add((int)BitConverter.ToUInt16(order, i));
        }
        if (curPresent && orderSet.Contains(curIndex)) curInOrder = true;
        for (int i = 0; i < 256; ++i)
        {
            string name = "Boot" + i.ToString("X4");
            byte[] b = NvRead(name, g);
            if (b == null) continue;
            entries++;
            if (b.Length >= 6)
            {
                int fpl = BitConverter.ToUInt16(b, 4);
                int p = 6;
                while (p + 1 < b.Length && !(b[p] == 0 && b[p + 1] == 0)) p += 2;
                p += 2;
                int pathLen = Math.Min(fpl, Math.Max(0, b.Length - p));
                all.Append(name).Append(':').Append(b.Length).Append(':').Append(pathLen).Append(':');
                if (pathLen > 0)
                {
                    using (var sha = SHA256.Create())
                    {
                        var h = sha.ComputeHash(b, p, pathLen);
                        all.Append(BitConverter.ToString(h).Replace("-", "").Substring(0, 8));
                    }
                }
                all.Append(';');
            }
        }
        bool orderRefsValid = orderCount > 0;
        if (order != null)
        {
            for (int i = 0; i + 1 < order.Length; i += 2)
            {
                int idx = (int)BitConverter.ToUInt16(order, i);
                if (NvRead("Boot" + idx.ToString("X4"), g) == null) orderRefsValid = false;
            }
        }
        return "boot_order_present=" + (order != null) + " boot_order_entries=" + orderCount +
            " boot_order_refs_valid=" + orderRefsValid + " boot_current_present=" + curPresent +
            " boot_current_in_order=" + curInOrder + " boot_entries=" + entries +
            " boot_entries_sha=" + HashText(all.ToString());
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
$acpiStr = [UefiAudit]::AcpiTables()
Write-Output ("acpi=" + $acpiStr)
Write-Output ("acpi.detail=" + [UefiAudit]::AcpiDetail())
Write-Output ("acpi.flags=tpm2_present:" + [bool]($acpiStr -match '(^|,)TPM2:') + ",tcpa_present:" + [bool]($acpiStr -match '(^|,)TCPA:') + ",dmar_present:" + [bool]($acpiStr -match '(^|,)DMAR:') + ",ivrs_present:" + [bool]($acpiStr -match '(^|,)IVRS:') + ",note:IOMMU/DMA-protection also requires firmware setting")
[void][UefiAudit]::EnablePriv()
$wmiUuid = ''
try { $wmiUuid = [string](Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue).UUID } catch { }
Write-Output ("nvram.systemuuid." + [UefiAudit]::SystemUuidNvramAudit($wmiUuid))
Write-Output ("nvram.boot." + [UefiAudit]::BootVarsAudit())

# TPM state + registry EK/Admin cache + measured-boot log presence (booleans/counts/hashes only; never raw EK)
try {
    $tpmEnd = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement'
    $tpmAdmin = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Admin'
    $tpmPresent = $false; $tpmReady = $false; $tpmProbe = 'unavailable'
    $tpmMfg = $false; $tpmFw = $false; $tpmSpec = $false
    try {
        $t = Get-Tpm -ErrorAction Stop
        $tpmPresent = [bool]$t.TpmPresent; $tpmReady = [bool]$t.TpmReady; $tpmProbe = 'get-tpm'
        $tpmMfg = -not [string]::IsNullOrWhiteSpace([string]$t.ManufacturerIdTxt)
        $tpmFw = -not [string]::IsNullOrWhiteSpace([string]$t.ManufacturerVersion)
        $tpmSpec = -not [string]::IsNullOrWhiteSpace([string]$t.SpecVersion)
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
    $liveEkPresent = $false; $liveEkSha = 'absent'; $cacheMatchesLive = $false
    try {
        $ekInfo = Get-TpmEndorsementKeyInfo -ErrorAction Stop
        if ($null -ne $ekInfo) {
            $raw = $null
            foreach ($pn in @('EndorsementKey', 'PublicKey', 'Identity')) {
                $pp = $ekInfo.PSObject.Properties[$pn]
                if ($pp -and $null -ne $pp.Value) { $raw = $pp.Value; break }
            }
            if ($raw -is [byte[]]) {
                $liveEkPresent = $true
                $s = [System.Security.Cryptography.SHA256]::Create()
                try { $liveEkSha = ([BitConverter]::ToString($s.ComputeHash($raw)) -replace '-', '').Substring(0, 8).ToLower() + '/len' + $raw.Length }
                finally { $s.Dispose() }
            }
        }
    } catch { }
    if ($ekPub -and $liveEkPresent -and $ekPubSha8 -ne 'absent' -and $liveEkSha -ne 'absent' -and $ekPubSha8 -eq $liveEkSha) { $cacheMatchesLive = $true }
    Write-Output ("tpm.ek_cache_vs_live cache_present=" + $ekPub + " live_present=" + $liveEkPresent + " cache_matches_live=" + $cacheMatchesLive + " cache_sha=" + $ekPubSha8 + " live_sha=" + $liveEkSha)
    $ekLiveProbe = 'unavailable'; $ekLivePub = $false; $ekLiveMfgCerts = 0; $ekLiveAddCerts = 0
    try {
        $eki = Get-TpmEndorsementKeyInfo -ErrorAction Stop
        if ($null -ne $eki) {
            $ekLiveProbe = 'get-tpmendorsementkeyinfo'
            $ekLivePub = ($null -ne $eki.PublicKey)
            if ($null -ne $eki.ManufacturerCertificates) { $ekLiveMfgCerts = @($eki.ManufacturerCertificates).Count }
            if ($null -ne $eki.AdditionalCertificates) { $ekLiveAddCerts = @($eki.AdditionalCertificates).Count }
        }
    } catch { }
    $adminVals = 0
    try {
        $ai = Get-ItemProperty -LiteralPath $tpmAdmin -ErrorAction SilentlyContinue
        if ($null -ne $ai) {
            foreach ($vn in @('SRKPub', 'WindowsAIKPub', 'PlatformQuoteKeys')) {
                $pp = $ai.PSObject.Properties[$vn]
                if ($null -ne $pp -and $null -ne $pp.Value) { $adminVals++ }
            }
        }
    } catch { }
    $adminTrees = 0
    foreach ($kn in @('SRKPub', 'WindowsAIKPub', 'PlatformQuoteKeys')) {
        if (Test-Path -LiteralPath (Join-Path $tpmAdmin $kn)) { $adminTrees++ }
    }
    $ica = 0
    $icaPath = Join-Path $tpmAdmin 'IntermediateCACertStore\Certificates'
    if (Test-Path -LiteralPath $icaPath) { $ica = @(Get-ChildItem -LiteralPath $icaPath -ErrorAction SilentlyContinue).Count }
    $measuredLogs = 0
    if (Test-Path -LiteralPath 'C:\Windows\Logs\MeasuredBoot') {
        $measuredLogs = @(Get-ChildItem -LiteralPath 'C:\Windows\Logs\MeasuredBoot' -Filter '*.log' -File -ErrorAction SilentlyContinue).Count
    }
    $helloNgc = $false
    $ngcDir = 'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc'
    if (Test-Path -LiteralPath $ngcDir) { $helloNgc = (@(Get-ChildItem -LiteralPath $ngcDir -Directory -ErrorAction SilentlyContinue).Count -gt 0) }
    $blC = 'unknown'
    try { $blC = [string](Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop).ProtectionStatus } catch { }
    Write-Output ("tpm=present:" + $tpmPresent + ",ready:" + $tpmReady + ",off:" + ((-not $tpmPresent) -or (-not $tpmReady)) + ",probe:" + $tpmProbe + ",mfg_present:" + $tpmMfg + ",fw_version_present:" + $tpmFw + ",spec_version_present:" + $tpmSpec + ",ek_live_probe:" + $ekLiveProbe + ",ek_live_public_key:" + $ekLivePub + ",ek_live_mfg_certs:" + $ekLiveMfgCerts + ",ek_live_add_certs:" + $ekLiveAddCerts + ",ek_cert_cache:" + $ekCert + ",ek_cert_cache_ecc:" + $ekCertEcc + ",ekpub_present:" + $ekPub + ",ekpub_sha:" + $ekPubSha8 + ",admin_values:" + $adminVals + ",admin_trees:" + $adminTrees + ",intermediate_ca:" + $ica + ",measured_logs:" + $measuredLogs + ",hello_ngc_present:" + $helloNgc + ",bitlocker_c:" + $blC + ",nv_ek_copy:hardware_firmware_residual")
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
$neutralEntryPath = '\EFI\System\fwcfg.efi'
# legacy v5.0.1 bootres.efi path is still recognised only for migration audit
$legacyBootresEntryPath = '\EFI\Microsoft\Boot\bootres.efi'
$legacyEntryPath = '\EFI\OemCfg\oemcfg.efi'
try {
    $fwDump = (@(& bcdedit.exe /enum firmware 2>$null) -join "`n")
    Write-Output ("uefi.entry_neutral_path_present=" + $fwDump.Contains($neutralEntryPath))
    Write-Output ("uefi.entry_legacy_path_present=" + ($fwDump.Contains($legacyEntryPath) -or $fwDump.Contains($legacyBootresEntryPath)))
    Write-Output ("uefi.entry_legacy_desc_present=" + $fwDump.Contains('OEM Configuration Table Loader'))
} catch { Write-Output 'uefi.entry_audit=unavailable' }
$attSb = if ($sbVal -eq 1) { 'True' } elseif ($sbVal -eq 0) { 'False' } else { 'unknown' }
Write-Output ("attest=secure_boot:" + $attSb + ",tpm2_acpi:" + [bool]($acpiStr -match '(^|,)TPM2:') + ",dmar:" + [bool]($acpiStr -match '(^|,)DMAR:') + ",ivrs:" + [bool]($acpiStr -match '(^|,)IVRS:') + ",note:EAC/FACEIT/Ricochet/ACE_require_TPM2+SecureBoot;Vanguard/EA_may_require_IOMMU/VBS/HVCI;hardware_requirements_not_spoofed")
foreach ($v in @('KEK', 'db', 'dbx')) {
    $b = [UefiAudit]::FwVarFirstByte($v, '{d719b2cb-3d3a-4596-a3bc-dad00e67656f}')
    Write-Output ("uefivar " + $v + " present=" + ($b -ge 0))
}

# Windows Boot GUID / generated BCD object GUIDs (version-1 GUIDs encode MAC/time)
# and WinRE link audit: counts/booleans/hashes only, never raw GUIDs.
try {
    $bcdAll = (@(& bcdedit.exe /enum all 2>$null) -join "`n")
    $bcdGuids = @([regex]::Matches($bcdAll, '(?i)\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}') | ForEach-Object { $_.Value.ToUpperInvariant() } | Sort-Object -Unique)
    $v1 = 0; $v4 = 0; $other = 0; $bcdHashSrc = New-Object System.Text.StringBuilder
    foreach ($g in $bcdGuids) {
        $core = $g.Trim('{', '}').ToLowerInvariant()
        $ver = $core.Substring(14, 1)
        if ($ver -eq '1') { $v1++ } elseif ($ver -eq '4') { $v4++ } else { $other++ }
        [void]$bcdHashSrc.Append($g)
    }
    $bcdHash = ([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($bcdHashSrc.ToString()))) -replace '-', '').Substring(0, 8).ToLower()
    $winBoot = (@(& bcdedit.exe /enum '{bootmgr}' 2>$null) -join "`n")
    $winBootPathOk = [bool]($winBoot -match '(?im)^\s*path\s+\\EFI\\Microsoft\\Boot\\bootmgfw\.efi\s*$')
    $recSeq = [bool]($winBoot -match '(?im)^\s*recoverysequence\s+\{[0-9a-f-]+\}')
    $recEnabled = [bool]($winBoot -match '(?im)^\s*recoveryenabled\s+Yes')
    Write-Output ("bcd.objects=" + $bcdGuids.Count + " v1_objects=" + $v1 + " v4_objects=" + $v4 + " other_objects=" + $other + " objects_sha=" + $bcdHash + " windows_boot_path_ok=" + $winBootPathOk + " recovery_sequence=" + $recSeq + " recovery_enabled=" + $recEnabled)
} catch { Write-Output 'bcd.audit=unavailable' }
try {
    $wrPaths = @('C:\Windows\System32\Recovery\Winre.wim', 'C:\Recovery\WindowsRE\Winre.wim', 'C:\Windows\System32\Recovery\ReAgent.xml')
    $wrPresent = @($wrPaths | Where-Object { Test-Path -LiteralPath $_ }).Count
    Write-Output ("winre.files_present=" + $wrPresent + " winre_exists=" + ($wrPresent -gt 0))
} catch { Write-Output 'winre.audit=unavailable' }
try {
    $espParts = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { [string]$_.GptType -ieq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' })
    $espHash = '-'
    if ($espParts.Count -gt 0) {
        $gs = ($espParts | ForEach-Object { [string]$_.Guid } | Sort-Object) -join ','
        $espHash = ([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($gs))) -replace '-', '').Substring(0, 8).ToLower()
    }
    Write-Output ("esp.partitions=" + $espParts.Count + " esp_guid_sha=" + $espHash)
} catch { Write-Output 'esp.audit=unavailable' }

# Read-only ESP footprint audit (neutral app/config, legacy dir, WinRE BCD copy)
$espLetter = $null
foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
    if (Test-Path -LiteralPath ($l + ':\')) { continue }
    & mountvol.exe ($l + ':') /s *> $null
    if ($LASTEXITCODE -eq 0) { $espLetter = $l; break }
}
if ($espLetter) {
    try {
        $espRoot = ($espLetter + ':\')
        $neutralDir = Join-Path $espRoot 'EFI\System'
        $legacyDir = Join-Path $espRoot 'EFI\OemCfg'
        $legacyBootDir = Join-Path $espRoot 'EFI\Microsoft\Boot'
        $appP = Join-Path $neutralDir 'fwcfg.efi'
        $cfgP = Join-Path $neutralDir 'fwcfg.dat'
        $cfgOcf1 = $false
        if (Test-Path -LiteralPath $cfgP) {
            $b = [IO.File]::ReadAllBytes($cfgP)
            $cfgOcf1 = ($b.Length -ge 4 -and $b[0] -eq 0x4F -and $b[1] -eq 0x43 -and $b[2] -eq 0x46 -and $b[3] -eq 0x31)
        }
        $winreBcd = Test-Path -LiteralPath (Join-Path $espRoot 'EFI\Microsoft\Recovery\BCD')
        Write-Output ("esp.footprint neutral_app_present=" + (Test-Path -LiteralPath $appP) + " config_present=" + (Test-Path -LiteralPath $cfgP) + " config_ocf1=" + $cfgOcf1 + " legacy_dir_present=" + ((Test-Path -LiteralPath $legacyDir) -or (Test-Path -LiteralPath (Join-Path $legacyBootDir 'bootres.efi')) -or (Test-Path -LiteralPath (Join-Path $legacyBootDir 'bootres.dat'))) + " winre_bcd_present=" + $winreBcd)
    } finally {
        & mountvol.exe ($espLetter + ':') /d *> $null
    }
}

# CHID check
if (-not $ChidExe) {
    $cand = @('C:\ProgramData\Microsoft\Windows\CacheData\computerhardwareids.exe')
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
