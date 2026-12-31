# full-audit.ps1 - comprehensive read-only identifier / residual / footprint audit.
#
# Enumerates every documented identifier surface and residual from the
# coverage matrix (docs/audit-coverage-matrix.md) and emits PASS / FAIL / INFO
# lines. Every value printed is a hash, length, count, boolean or fixed enum;
# raw IDs, MACs, serials, UUIDs, GPU IDs, seeds and keys are never printed.
# The script performs no repository/system mutation; it only mounts the ESP
# temporarily (mountvol /s then /d) to inspect the staged UEFI config/artifacts.
#
# Check IDs are stable and mapped one-to-one in docs/audit-coverage-matrix.md.
param(
    [switch]$SkipConsistency
)
$ErrorActionPreference = 'Stop'

$src = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

public static class FullAuditNative
{
    const uint GENERIC_READ = 0x80000000;
    const uint GENERIC_WRITE = 0x40000000;
    const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2;
    const uint OPEN_EXISTING = 3;
    const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;
    const uint IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C;
    const uint IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0;
    const uint FSCTL_ALLOW_EXTENDED_DASD_IO = 0x00090083;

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
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr templ);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(IntPtr h, long distance, out long newPos, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(IntPtr h, byte[] buf, int len, out int read, IntPtr ov);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int len, out int read);
    [DllImport("iphlpapi.dll")]
    static extern uint GetIfEntry2(IntPtr row);

    public static string Sha8(string s)
    {
        if (s == null) s = "";
        using (var sha = SHA256.Create())
        {
            byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(s));
            return BitConverter.ToString(h).Replace("-", "").Substring(0, 8).ToLowerInvariant() + "/len" + s.Length;
        }
    }

    public static string Sha8Bytes(byte[] b)
    {
        if (b == null) b = new byte[0];
        using (var sha = SHA256.Create())
        {
            byte[] h = sha.ComputeHash(b);
            return BitConverter.ToString(h).Replace("-", "").Substring(0, 8).ToLowerInvariant() + "/len" + b.Length;
        }
    }

    public static bool EnablePriv()
    {
        IntPtr tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return false;
        long luid;
        if (!LookupPrivilegeValueW(null, "SeSystemEnvironmentPrivilege", out luid)) return false;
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

    // ---------- SMBIOS ----------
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

    public static byte[] RawSmbios()
    {
        uint size = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
        if (size < 8) return null;
        byte[] b = new byte[size];
        uint got = GetSystemFirmwareTable(0x52534D42, 0, b, size);
        if (got < 8 || got > size) return null;
        if (got < size) Array.Resize(ref b, (int)got);
        return b;
    }

    public static bool SmbiosHeaderValid(byte[] b)
    {
        if (b == null || b.Length < 8) return false;
        int tlen = BitConverter.ToInt32(b, 4);
        return tlen >= 4 && 8 + tlen <= b.Length;
    }

    public static string[] SmbiosSystem()
    {
        string[] empty = new string[] { "", "", "", "", "", "", "" };
        byte[] b = RawSmbios();
        if (!SmbiosHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 1 && slen >= 0x1A)
            {
                string serial = Str(b, s, e, b[p + 7]);
                string sku = Str(b, s, e, b[p + 0x19]);
                string family = Str(b, s, e, b[p + 0x1A]);
                string product = Str(b, s, e, b[p + 5]);
                string mfg = Str(b, s, e, b[p + 4]);
                string version = Str(b, s, e, b[p + 6]);
                int u = p + 8;
                string uuid = string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
                    b[u + 3], b[u + 2], b[u + 1], b[u], b[u + 5], b[u + 4], b[u + 7], b[u + 6],
                    b[u + 8], b[u + 9], b[u + 10], b[u + 11], b[u + 12], b[u + 13], b[u + 14], b[u + 15]);
                return new string[] { serial, uuid, sku, family, product, mfg, version };
            }
            p = e + 2;
        }
        return empty;
    }

    public static string[] SmbiosBaseboard()
    {
        string[] empty = new string[] { "", "", "", "", "" };
        byte[] b = RawSmbios();
        if (!SmbiosHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 2 && slen >= 8)
            {
                string asset = slen > 8 ? Str(b, s, e, b[p + 8]) : "";
                return new string[] { Str(b, s, e, b[p + 4]), Str(b, s, e, b[p + 5]),
                    Str(b, s, e, b[p + 6]), Str(b, s, e, b[p + 7]), asset };
            }
            p = e + 2;
        }
        return empty;
    }

    public static string[] SmbiosChassis()
    {
        string[] empty = new string[] { "", "", "", "" };
        byte[] b = RawSmbios();
        if (!SmbiosHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 3 && slen >= 8)
            {
                string asset = slen > 8 ? Str(b, s, e, b[p + 8]) : "";
                return new string[] { Str(b, s, e, b[p + 4]), Str(b, s, e, b[p + 6]),
                    Str(b, s, e, b[p + 7]), asset };
            }
            p = e + 2;
        }
        return empty;
    }

    public static string[] SmbiosType0()
    {
        string[] empty = new string[] { "", "", "" };
        byte[] b = RawSmbios();
        if (!SmbiosHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 0 && slen >= 0x12)
            {
                return new string[] { Str(b, s, e, b[p + 4]), Str(b, s, e, b[p + 5]), Str(b, s, e, b[p + 8]) };
            }
            p = e + 2;
        }
        return empty;
    }

    public static string[] SmbiosType4()
    {
        string[] empty = new string[] { "", "", "", "", "", "", "" };
        byte[] b = RawSmbios();
        if (!SmbiosHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 4 && slen >= 0x1A)
            {
                string socket = Str(b, s, e, b[p + 4]);
                string mfg = Str(b, s, e, b[p + 7]);
                string ver = slen > 0x10 ? Str(b, s, e, b[p + 0x10]) : "";
                string ser = slen > 0x20 ? Str(b, s, e, b[p + 0x20]) : "";
                string asset = slen > 0x21 ? Str(b, s, e, b[p + 0x21]) : "";
                string part = slen > 0x22 ? Str(b, s, e, b[p + 0x22]) : "";
                string cpuid = slen >= 0x10 ? BitConverter.ToString(b, p + 8, 8) : "";
                return new string[] { socket, mfg, ver, ser, asset, part, cpuid };
            }
            p = e + 2;
        }
        return empty;
    }

    // Type 22 portable battery: location, manufacturer, manufacture date,
    // serial, device name, chemistry (hashed by the caller only).
    public static string[] SmbiosType22()
    {
        string[] empty = new string[] { "", "", "", "", "", "" };
        byte[] b = RawSmbios();
        if (!SmbiosHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 22 && slen >= 0x0A)
            {
                string loc = Str(b, s, e, b[p + 4]);
                string mfg = Str(b, s, e, b[p + 5]);
                string serial = slen > 7 ? Str(b, s, e, b[p + 7]) : "";
                string dev = slen > 8 ? Str(b, s, e, b[p + 8]) : "";
                string date = Str(b, s, e, b[p + 6]);
                string chem = Str(b, s, e, b[p + 9]);
                return new string[] { loc, mfg, date, serial, dev, chem };
            }
            p = e + 2;
        }
        return empty;
    }

    // Returns: slots, populated, then populated records (mfg, serial, asset, part,
    // firmware, moduleMfgId, moduleProdId) separated by 0x1F, records by 0x1E.
    public static string SmbiosType17()
    {
        byte[] b = RawSmbios();
        if (!SmbiosHeaderValid(b)) return "0\u001e0";
        int slots = 0, populated = 0;
        var recs = new List<string>();
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 17 && slen >= 0x17)
            {
                slots++;
                ushort sz = BitConverter.ToUInt16(b, p + 0x0C);
                bool pop = sz != 0;
                if (sz == 0xFFFF && slen >= 0x20) pop = BitConverter.ToUInt32(b, p + 0x1C) != 0;
                if (pop)
                {
                    populated++;
                    string mfg = Str(b, s, e, b[p + 0x17]);
                    string ser = Str(b, s, e, b[p + 0x18]);
                    string asset = Str(b, s, e, b[p + 0x19]);
                    string part = Str(b, s, e, b[p + 0x1A]);
                    string fw = slen > 0x2B ? Str(b, s, e, b[p + 0x2B]) : "";
                    string mid = slen >= 0x2E ? BitConverter.ToUInt16(b, p + 0x2C).ToString("X4") : "";
                    string pid = slen >= 0x30 ? BitConverter.ToUInt16(b, p + 0x2E).ToString("X4") : "";
                    recs.Add(string.Join("\u001f", new string[] { mfg, ser, asset, part, fw, mid, pid }));
                }
            }
            p = e + 2;
        }
        var sb = new StringBuilder();
        sb.Append(slots.ToString()).Append("\u001e").Append(populated.ToString());
        foreach (string r in recs) sb.Append("\u001e").Append(r);
        return sb.ToString();
    }

    // ---------- ACPI ----------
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

    public static string AcpiInfo()
    {
        uint n = EnumSystemFirmwareTables(0x41435049, null, 0);
        if (n == 0) return "tables=0 sigs= msdm_present=False msdm_len=0 slic_present=False slic_len=0 dsdt_present=False ssdt_count=0 xsdt_present=False";
        byte[] b = new byte[n];
        n = EnumSystemFirmwareTables(0x41435049, b, n);
        var sigs = new List<string>();
        bool msdm = false, slic = false, dsdt = false, xsdt = false;
        int msdmLen = 0, slicLen = 0, ssdt = 0;
        string msdmSha = "-", slicSha = "-";
        for (int i = 0; i + 4 <= n; i += 4)
        {
            string sig = Encoding.ASCII.GetString(b, i, 4);
            byte[] t = GetAcpi(sig);
            int len = t == null ? 0 : t.Length;
            sigs.Add(sig.Trim() + ":" + len);
            if (sig == "MSDM") { msdm = true; msdmLen = len; if (t != null) msdmSha = Sha8Bytes(t); }
            else if (sig == "SLIC") { slic = true; slicLen = len; if (t != null) slicSha = Sha8Bytes(t); }
            else if (sig == "DSDT") dsdt = true;
            else if (sig == "SSDT") ssdt++;
            else if (sig == "XSDT") xsdt = true;
        }
        return "tables=" + (n / 4) + " sigs=" + string.Join(",", sigs.ToArray()) +
            " msdm_present=" + (msdm ? "True" : "False") + " msdm_len=" + msdmLen + " msdm_sha8=" + msdmSha +
            " slic_present=" + (slic ? "True" : "False") + " slic_len=" + slicLen + " slic_sha8=" + slicSha +
            " dsdt_present=" + (dsdt ? "True" : "False") + " ssdt_count=" + ssdt +
            " xsdt_present=" + (xsdt ? "True" : "False");
    }

    // ---------- firmware vars ----------
    public static bool FwVarPresent(string name, string guid)
    {
        byte[] buf = new byte[4096];
        return GetFirmwareEnvironmentVariableW(name, guid, buf, (uint)buf.Length);
    }

    public static int FwVarFirstByte(string name, string guid)
    {
        byte[] buf = new byte[4096];
        if (!GetFirmwareEnvironmentVariableW(name, guid, buf, (uint)buf.Length)) return -1;
        return buf[0];
    }

    // Hash/length summary of a firmware variable (BootOrder/Boot####/etc.);
    // trailing zero padding is trimmed. Never returns raw variable contents.
    public static string FwVarInfo(string name, string guid)
    {
        byte[] buf = new byte[4096];
        if (!GetFirmwareEnvironmentVariableW(name, guid, buf, (uint)buf.Length)) return "present=0";
        int len = buf.Length;
        while (len > 0 && buf[len - 1] == 0) len--;
        byte[] d = new byte[len];
        Array.Copy(buf, d, len);
        return "present=1 len=" + len + " sha8=" + Sha8Bytes(d) + " first0=" + (len > 0 ? buf[0].ToString() : "-");
    }

    // Native NDIS MIB_IF_ROW2 current/permanent address corroboration via
    // GetIfEntry2 (hashes only). Row layout: InterfaceLuid(8), InterfaceIndex(4),
    // GUID(16), Alias[257], Description[257], PhysicalAddressLength, PhysicalAddress[32],
    // PermanentPhysicalAddress[32] (offsets 1056/1060/1092 in MIB_IF_ROW2).
    public static string IfRow2Info(int ifIndex)
    {
        IntPtr row = Marshal.AllocHGlobal(4096);
        try
        {
            for (int i = 0; i < 4096; i++) Marshal.WriteByte(row, i, 0);
            Marshal.WriteInt32(row, 8, ifIndex);
            uint rc = GetIfEntry2(row);
            if (rc != 0) return "ok=0 err=" + rc;
            int len = Marshal.ReadInt32(row, 1056);
            if (len < 0) len = 0;
            if (len > 32) len = 32;
            byte[] cur = new byte[len];
            byte[] perm = new byte[len];
            if (len > 0)
            {
                Marshal.Copy(new IntPtr(row.ToInt64() + 1060), cur, 0, len);
                Marshal.Copy(new IntPtr(row.ToInt64() + 1092), perm, 0, len);
            }
            bool permNonZero = false;
            for (int i = 0; i < perm.Length; i++) if (perm[i] != 0) { permNonZero = true; break; }
            return "ok=1 len=" + len + " current_sha8=" + Sha8Bytes(cur) +
                " permanent_sha8=" + Sha8Bytes(perm) + " permanent_present=" + (permNonZero ? "1" : "0");
        }
        catch (Exception) { return "ok=0 err=exception"; }
        finally { Marshal.FreeHGlobal(row); }
    }

    // KUSER_SHARED_DATA+0x274 ProcessorFeatures[64] (EAC reads this via the
    // fixed user-mode page). Hash/count only; hardware/firmware CPU features.
    public static string SharedUserDataFeatures()
    {
        byte[] buf = new byte[64];
        int got = 0;
        IntPtr addr = new IntPtr(0x7FFE0000L + 0x274L);
        if (!ReadProcessMemory(GetCurrentProcess(), addr, buf, 64, out got) || got != 64)
            return "ok=0 read=" + got;
        int nz = 0;
        for (int i = 0; i < 64; i++) if (buf[i] != 0) nz++;
        return "ok=1 bytes=64 nonzero=" + nz + " sha8=" + Sha8Bytes(buf);
    }

    // ---------- CPUID/UUID shape helpers ----------
    public static bool IsCanonicalUuidText(string s, bool allowBraces)
    {
        if (s == null) return false;
        string core = s;
        if (core.Length == 38 && core[0] == '{' && core[37] == '}')
        {
            if (!allowBraces) return false;
            core = core.Substring(1, 36);
        }
        else if (core.Length != 36) return false;
        for (int i = 0; i < 36; i++)
        {
            char c = core[i];
            if (i == 8 || i == 13 || i == 18 || i == 23)
            {
                if (c != '-') return false;
            }
            else
            {
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) return false;
            }
        }
        return true;
    }

    public static bool IsDerivedV4UuidText(string s)
    {
        if (s == null) return false;
        string core = s;
        if (core.Length == 38 && core[0] == '{' && core[37] == '}')
            core = core.Substring(1, 36);
        if (!IsCanonicalUuidText(core, false)) return false;
        char ver = core[14], var = core[19];
        return ver == '4' && (var == '8' || var == '9' || var == 'a' || var == 'b' || var == 'A' || var == 'B');
    }

    public static string Utf16Z(byte[] b, int off, int len)
    {
        if (b == null) return "";
        var sb = new StringBuilder();
        for (int i = 0; i + 1 < len && off + i + 1 < b.Length; i += 2)
        {
            int ch = b[off + i] | (b[off + i + 1] << 8);
            if (ch == 0) break;
            sb.Append((char)ch);
        }
        return sb.ToString();
    }

    // ---------- storage query / raw ----------
    static IntPtr OpenDisk(string path)
    {
        IntPtr h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1))
            h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        return h;
    }

    static byte[] Query(IntPtr h, int propId, int queryType, byte[] extra, int outLen)
    {
        int inLen = 12 + (extra == null ? 0 : extra.Length);
        byte[] inBuf = new byte[inLen];
        Array.Copy(BitConverter.GetBytes(propId), 0, inBuf, 0, 4);
        Array.Copy(BitConverter.GetBytes(queryType), 0, inBuf, 4, 4);
        if (extra != null) Array.Copy(extra, 0, inBuf, 8, extra.Length);
        byte[] outBuf = new byte[outLen];
        int ret = 0;
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, inBuf, inLen, outBuf, outLen, out ret, IntPtr.Zero)) return null;
        if (ret <= 0 || ret > outLen) ret = outLen;
        byte[] r = new byte[ret];
        Array.Copy(outBuf, r, ret);
        return r;
    }

    static string Asc(byte[] b, int off, int max)
    {
        if (b == null || off <= 0 || off >= b.Length) return "";
        int n = 0;
        while (off + n < b.Length && n < max && b[off + n] != 0) n++;
        return Encoding.ASCII.GetString(b, off, n).Trim();
    }

    public static string DiskDescriptorInfo(string path)
    {
        IntPtr h = OpenDisk(path);
        if (h == new IntPtr(-1)) return "ok=0 err=" + Marshal.GetLastWin32Error();
        try
        {
            byte[] b = Query(h, 0, 0, null, 1024);
            if (b == null) return "ok=0 err=" + Marshal.GetLastWin32Error();
            if (b.Length < 28) return "ok=0 err=short";
            int vendor = BitConverter.ToInt32(b, 12), product = BitConverter.ToInt32(b, 16);
            int rev = BitConverter.ToInt32(b, 20), serial = BitConverter.ToInt32(b, 24);
            return "ok=1 vendor=" + Sha8(Asc(b, vendor, 64)) +
                " product=" + Sha8(Asc(b, product, 128)) +
                " rev=" + Sha8(Asc(b, rev, 64)) +
                " serial=" + Sha8(Asc(b, serial, 128));
        }
        finally { CloseHandle(h); }
    }

    public static string DiskUniqueIdInfo(string path)
    {
        IntPtr h = OpenDisk(path);
        if (h == new IntPtr(-1)) return "ok=0 err=" + Marshal.GetLastWin32Error();
        try
        {
            byte[] b = Query(h, 3, 0, null, 4096);
            if (b == null) return "ok=0 err=" + Marshal.GetLastWin32Error();
            return "ok=1 bytes=" + b.Length + " sha8=" + Sha8Bytes(b);
        }
        finally { CloseHandle(h); }
    }

    static byte[] PsdInput(int proto, int dataType, int reqValue, int reqSub, int dataLen)
    {
        byte[] p = new byte[40];
        Array.Copy(BitConverter.GetBytes(proto), 0, p, 0, 4);
        Array.Copy(BitConverter.GetBytes(dataType), 0, p, 4, 4);
        Array.Copy(BitConverter.GetBytes(reqValue), 0, p, 8, 4);
        Array.Copy(BitConverter.GetBytes(reqSub), 0, p, 12, 4);
        Array.Copy(BitConverter.GetBytes(40), 0, p, 16, 4);
        Array.Copy(BitConverter.GetBytes(dataLen), 0, p, 20, 4);
        return p;
    }

    public static string DiskProtocolInfo(string path, int propId)
    {
        IntPtr h = OpenDisk(path);
        if (h == new IntPtr(-1)) return "ok=0 err=" + Marshal.GetLastWin32Error();
        try
        {
            byte[] extra = PsdInput(2, 1, 1, 0, 4096);
            byte[] b = Query(h, propId, 0, extra, 8 + 40 + 4096 + 64);
            if (b == null) return "ok=0 err=" + Marshal.GetLastWin32Error();
            if (b.Length < 36) return "ok=0 err=short";
            int proto = BitConverter.ToInt32(b, 8), dtype = BitConverter.ToInt32(b, 12);
            int reqv = BitConverter.ToInt32(b, 16), reqs = BitConverter.ToInt32(b, 20);
            int off = BitConverter.ToInt32(b, 24), len = BitConverter.ToInt32(b, 28);
            int dataStart = 8 + off;
            string dataHash = "-";
            if (off >= 40 && dataStart >= 0 && dataStart < b.Length && len > 0)
            {
                int n = Math.Min(len, b.Length - dataStart);
                byte[] d = new byte[n];
                Array.Copy(b, dataStart, d, 0, n);
                dataHash = Sha8Bytes(d);
            }
            return "ok=1 bytes=" + b.Length + " proto=" + proto + " dtype=" + dtype +
                " req=0x" + reqv.ToString("X") + " sub=" + reqs + " data_len=" + len +
                " data_sha8=" + dataHash;
        }
        finally { CloseHandle(h); }
    }

    static byte[] ReadAt(IntPtr h, long offset, int length)
    {
        long pos;
        if (!SetFilePointerEx(h, offset, out pos, 0)) return null;
        byte[] buf = new byte[length];
        byte[] tmp = new byte[Math.Min(length, 65536)];
        int total = 0;
        while (total < length)
        {
            int want = Math.Min(tmp.Length, length - total);
            int got = 0;
            if (!ReadFile(h, tmp, want, out got, IntPtr.Zero) || got <= 0) break;
            Array.Copy(tmp, 0, buf, total, got);
            total += got;
        }
        if (total == 0) return null;
        if (total < length) Array.Resize(ref buf, total);
        return buf;
    }

    static uint Crc32Raw(byte[] b, int off, int len)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < len && off + i < b.Length; i++)
        {
            crc ^= b[off + i];
            for (int k = 0; k < 8; k++)
                crc = ((crc & 1u) != 0) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
        return crc;
    }

    static uint Crc32Std(byte[] b, int off, int len)
    {
        return Crc32Raw(b, off, len) ^ 0xFFFFFFFFu;
    }

    public static uint Crc32Check(byte[] b, int len)
    {
        return Crc32Raw(b, 0, len);
    }

    static string GuidText(byte[] b, int off)
    {
        return string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
            b[off + 3], b[off + 2], b[off + 1], b[off], b[off + 5], b[off + 4], b[off + 7], b[off + 6],
            b[off + 8], b[off + 9], b[off + 10], b[off + 11], b[off + 12], b[off + 13], b[off + 14], b[off + 15]);
    }

    static string ParseGpt(IntPtr h, long offset, int sectorSize)
    {
        byte[] hdr = ReadAt(h, offset, sectorSize);
        if (hdr == null || hdr.Length < 92) return "present=0";
        if (Encoding.ASCII.GetString(hdr, 0, 8) != "EFI PART") return "present=0";
        int hdrSize = BitConverter.ToInt32(hdr, 12);
        if (hdrSize < 92 || hdrSize > sectorSize || hdrSize > hdr.Length) return "present=0";
        uint storedCrc = BitConverter.ToUInt32(hdr, 16);
        byte[] tmp = new byte[hdrSize];
        Array.Copy(hdr, tmp, hdrSize);
        Array.Clear(tmp, 16, 4);
        bool hdrCrcOk = (Crc32Std(tmp, 0, hdrSize) == storedCrc);
        string diskGuid = GuidText(hdr, 56);
        long entriesLba = BitConverter.ToInt64(hdr, 72);
        int numEntries = BitConverter.ToInt32(hdr, 80);
        int entrySize = BitConverter.ToInt32(hdr, 84);
        uint storedEntriesCrc = BitConverter.ToUInt32(hdr, 88);
        var guids = new List<string>();
        bool entriesCrcOk = false;
        int partCount = 0;
        if (numEntries >= 0 && numEntries <= 1024 && entrySize >= 128 && entrySize <= 4096)
        {
            long len64 = (long)numEntries * (long)entrySize;
            if (len64 >= 0 && len64 <= 4 * 1024 * 1024 && entriesLba >= 0 && entriesLba < (long)int.MaxValue)
            {
                long arrOff = entriesLba * sectorSize;
                byte[] entries = ReadAt(h, arrOff, (int)len64);
                if (entries != null && entries.Length == len64)
                {
                    entriesCrcOk = (Crc32Std(entries, 0, entries.Length) == storedEntriesCrc);
                    for (int i = 0; i < numEntries; i++)
                    {
                        int eo = i * entrySize;
                        bool typeNonZero = false;
                        for (int k = 0; k < 16; k++) if (entries[eo + k] != 0) { typeNonZero = true; break; }
                        if (!typeNonZero) continue;
                        partCount++;
                        guids.Add(GuidText(entries, eo + 16));
                    }
                }
            }
        }
        guids.Sort(StringComparer.Ordinal);
        var uniqGuids = new List<string>();
        foreach (string g in guids) if (uniqGuids.Count == 0 || uniqGuids[uniqGuids.Count - 1] != g) uniqGuids.Add(g);
        string partHash = Sha8(string.Join("|", uniqGuids.ToArray()));
        return "present=1 hdr_crc=" + (hdrCrcOk ? "True" : "False") +
            " entries_crc=" + (entriesCrcOk ? "True" : "False") +
            " disk_guid_sha8=" + Sha8(diskGuid) +
            " part_count=" + partCount + " part_guids_sha8=" + partHash;
    }

    public static string RawDiskLayoutInfo(string path)
    {
        IntPtr h = OpenDisk(path);
        if (h == new IntPtr(-1)) return "ok=0 err=" + Marshal.GetLastWin32Error();
        try
        {
            long diskSize = 0;
            byte[] lenBuf = new byte[8];
            int ret = 0;
            if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, null, 0, lenBuf, 8, out ret, IntPtr.Zero))
                diskSize = BitConverter.ToInt64(lenBuf, 0);
            int sectorSize = 512;
            byte[] geo = new byte[32];
            if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, null, 0, geo, 32, out ret, IntPtr.Zero))
            {
                int bps = BitConverter.ToInt32(geo, 20);
                if (bps == 512 || bps == 4096) sectorSize = bps;
            }
            byte[] first = ReadAt(h, 0, Math.Max(4096, sectorSize));
            if (first == null || first.Length < 512) return "ok=0 err=read";
            bool mbrSig = (first[510] == 0x55 && first[511] == 0xAA);
            uint sig = BitConverter.ToUInt32(first, 440);
            bool protective = false;
            for (int i = 0; i < 4; i++)
            {
                int off = 446 + i * 16;
                if (off + 16 <= first.Length && first[off + 4] == 0xEE) protective = true;
            }
            string primary = ParseGpt(h, sectorSize, sectorSize);
            string backup = "present=0";
            if (diskSize > (long)sectorSize * 2)
                backup = ParseGpt(h, diskSize - sectorSize, sectorSize);
            return "ok=1 sector=" + sectorSize + " size=" + diskSize +
                " mbr_sig=" + (mbrSig ? "True" : "False") +
                " mbr_sig_sha8=" + Sha8(sig.ToString("X8")) +
                " protective=" + (protective ? "True" : "False") +
                " primary{" + primary + "} backup{" + backup + "}";
        }
        finally { CloseHandle(h); }
    }

    static int VolumePhysicalSectorSize(IntPtr h)
    {
        byte[] q = new byte[12];
        Array.Copy(BitConverter.GetBytes(5), 0, q, 0, 4); // StorageAccessAlignmentProperty
        byte[] outb = new byte[32];
        int got = 0;
        if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, q, q.Length, outb, outb.Length, out got, IntPtr.Zero) || got < 24)
            return 4096;
        int value = BitConverter.ToInt32(outb, 20);
        if (value < 512 || value > 4096 || (value & (value - 1)) != 0) return 4096;
        return value;
    }

    static byte[] ReadVolumeRange(IntPtr h, long offset, int length, int blockSpan)
    {
        int span = blockSpan;
        while (span < length && span < 65536) span <<= 1;
        long blockStart = offset - (offset % span);
        int within = (int)(offset - blockStart);
        byte[] blk = ReadAt(h, blockStart, span);
        if (blk == null || blk.Length < within + length) return null;
        byte[] outb = new byte[length];
        Array.Copy(blk, within, outb, 0, length);
        return outb;
    }

    public static string VolumeVbrInfo(string path)
    {
        IntPtr h = OpenDisk(path);
        if (h == new IntPtr(-1)) return "ok=0 err=" + Marshal.GetLastWin32Error();
        try
        {
            int ignored = 0;
            DeviceIoControl(h, FSCTL_ALLOW_EXTENDED_DASD_IO, null, 0, null, 0, out ignored, IntPtr.Zero);
            byte[] b = ReadAt(h, 0, 4096);
            if (b == null || b.Length < 512) return "ok=0 err=read";
            bool ntfs = b.Length >= 11 && Encoding.ASCII.GetString(b, 3, 8) == "NTFS    ";
            if (!ntfs) return "ok=1 fs=other bps=0 serial_sha8=- backup_present=0";
            int bps = BitConverter.ToUInt16(b, 0x0B);
            if (bps != 512 && bps != 1024 && bps != 2048 && bps != 4096) bps = 512;
            ulong total = BitConverter.ToUInt64(b, 0x28);
            ulong serial64 = BitConverter.ToUInt64(b, 0x48);
            uint serial = (uint)(serial64 & 0xFFFFFFFFu);
            string serialSha = Sha8(serial.ToString("X8"));
            string serial64Sha = Sha8(serial64.ToString("X16"));
            bool backupPresent = false, backupMatch = false, backupMatch64 = false;
            string backupSha = "-", backupSha64 = "-";
            if (total > 0 && total <= (ulong)(long.MaxValue / bps))
            {
                long backupOff = (long)(total * (ulong)bps);
                int block = VolumePhysicalSectorSize(h);
                if (block < bps) block = bps;
                byte[] bb = ReadVolumeRange(h, backupOff, bps, block);
                if (bb != null && bb.Length >= 0x50 && Encoding.ASCII.GetString(bb, 3, 8) == "NTFS    ")
                {
                    backupPresent = true;
                    ulong bs64 = BitConverter.ToUInt64(bb, 0x48);
                    uint bs = (uint)(bs64 & 0xFFFFFFFFu);
                    backupSha = Sha8(bs.ToString("X8"));
                    backupSha64 = Sha8(bs64.ToString("X16"));
                    backupMatch = (bs == serial);
                    backupMatch64 = (bs64 == serial64);
                }
            }
            return "ok=1 fs=NTFS bps=" + bps + " serial_sha8=" + serialSha + " serial64_sha8=" + serial64Sha +
                " backup_present=" + (backupPresent ? "1" : "0") +
                " backup_serial_sha8=" + backupSha + " backup_serial64_sha8=" + backupSha64 +
                " backup_matches=" + (backupMatch ? "1" : "0") +
                " backup_matches64=" + (backupMatch64 ? "1" : "0");
        }
        finally { CloseHandle(h); }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp

$script:pass = 0
$script:fail = 0
$script:info = 0
$script:list = 0

function Sha8([string]$s) {
    if ($null -eq $s) { $s = '' }
    return ([FullAuditNative]::Sha8([string]$s))
}
function Sha8Bytes([byte[]]$b) {
    return ([FullAuditNative]::Sha8Bytes($b))
}
function Decode-SeedToken([string]$token) {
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
function Out-Line([string]$line) { Write-Output $line }
function Add-Pass([string]$id, [string]$detail) {
    $script:pass++
    Out-Line ("PASS " + $id + " " + $detail)
}
function Add-Fail([string]$id, [string]$detail) {
    $script:fail++
    Out-Line ("FAIL " + $id + " " + $detail)
}
function Add-Info([string]$id, [string]$detail) {
    $script:info++
    Out-Line ("INFO " + $id + " " + $detail)
}
function Add-List([string]$id, [string]$detail) {
    $script:list++
    Out-Line ("LIST " + $id + " " + $detail)
}
function Res([string]$id, [bool]$ok, [string]$detail) {
    if ($ok) { Add-Pass $id $detail } else { Add-Fail $id $detail }
}
function TrimVal([string]$s) {
    if ($null -eq $s) { return '' }
    return ([string]$s).Trim().Trim([char]0)
}
function NormUuid([string]$s) {
    if ($null -eq $s) { return '' }
    return ([string]$s).Trim().Trim([char[]]'{}').ToUpperInvariant()
}
function EqRes([string]$id, [string]$actual, [string]$expected, [string]$detail) {
    $a = TrimVal $actual
    $b = TrimVal $expected
    $ok = ($a -ceq $b)
    $d = $detail + ' equal=' + $ok
    if (-not $ok) { $d += ' actual_sha8=' + (Sha8 $a) + ' expected_sha8=' + (Sha8 $b) }
    Res $id $ok $d
}
function MultiEq([string]$id, [string[]]$values, [string]$detail) {
    $vals = @()
    foreach ($v in @($values)) { $vals += (TrimVal ([string]$v)) }
    if ($vals.Count -eq 0) { Add-Info $id ($detail + ' fields=0'); return }
    $first = $vals[0]
    $ok = $true
    $hashes = @()
    foreach ($v in $vals) {
        if ($v -cne $first) { $ok = $false }
        $hashes += (Sha8 $v)
    }
    $d = $detail + ' fields=' + $vals.Count + ' match=' + $ok
    if (-not $ok) { $d += ' values_sha8=' + ($hashes -join ',') }
    Res $id $ok $d
}
function Get-FileSha8([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return 'absent' }
    $sha = $null; $fs = $null
    try {
        $fi = Get-Item -LiteralPath $path -ErrorAction Stop
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [System.IO.File]::OpenRead($path)
        $h = $sha.ComputeHash($fs)
        return (([BitConverter]::ToString($h) -replace '-', '').Substring(0, 8).ToLowerInvariant() + '/len' + $fi.Length)
    } catch { return 'unreadable' } finally {
        if ($fs) { $fs.Dispose() }
        if ($sha) { $sha.Dispose() }
    }
}
function Parse-Tokens([string]$text) {
    $r = @{}
    foreach ($m in [regex]::Matches([string]$text, '([A-Za-z0-9_]+)=([^\s{}]+)')) {
        $r[$m.Groups[1].Value] = $m.Groups[2].Value
    }
    return $r
}
function Get-BoolToken($tokens, [string]$name) {
    if ($null -eq $tokens -or -not $tokens.ContainsKey($name)) { return $false }
    return ([string]$tokens[$name] -match '^(?i)(true|1)$')
}

function Test-WirelessNetAdapter($na) {
    if (-not $na) { return $false }
    try {
        $nd = 0
        try { if ($null -ne $na.NdisPhysicalMedium) { $nd = [int]$na.NdisPhysicalMedium } } catch { }
        if ($nd -eq 9) { return $true }
        if ([string]$na.MediaType -match '(?i)802\.11|wireless|wlan') { return $true }
        if ([string]$na.PhysicalMediaType -match '(?i)802\.11|wireless|wlan') { return $true }
        if ([string]$na.InterfaceDescription -match '(?i)wi-?fi|wireless|wlan|802\.11') { return $true }
        if ([string]$na.Name -match '(?i)^wi-?fi|wireless|wlan') { return $true }
    } catch { }
    return $false
}
function Test-BluetoothNetAdapter($na) {
    if (-not $na) { return $false }
    try {
        if ([string]$na.Name -match '(?i)bluetooth|personal area network') { return $true }
        if ([string]$na.InterfaceDescription -match '(?i)bluetooth|personal area network|BTHPAN|BthPan') { return $true }
        if ([string]$na.PNPDeviceID -match '(?i)BTHENUM|BTHPAN|MS_BTHPAN') { return $true }
    } catch { }
    return $false
}
function Test-VirtualNetAdapter($na) {
    if (-not $na) { return $false }
    try {
        $desc = [string]$na.InterfaceDescription
        $nm = [string]$na.Name
        $pnp = [string]$na.PNPDeviceID
        if ($desc -match '(?i)wi-?fi direct virtual|hosted network virtual|virtual wi-?fi|VWIFIMP|virtual adapter|virtual nic|hyper-v virtual|vmware virtual|virtualbox|\bWAN Miniport\b') { return $true }
        if ($nm -match '(?i)wi-?fi direct virtual|hosted network virtual|virtual wi-?fi|\bWAN Miniport\b') { return $true }
        if ($pnp -match '(?i)VWIFIMP|MS_WAN|WAN Miniport|^ROOT\\') { return $true }
    } catch { }
    return $false
}
function Test-LaaClassNetAdapter($na) {
    if (-not $na) { return $false }
    if (Test-WirelessNetAdapter $na) { return $true }
    if (Test-BluetoothNetAdapter $na) { return $true }
    return $false
}
function Get-MacBits([string]$mac) {
    $r = @{ valid = $false; global = $false; laa = $false }
    $m = ([string]$mac).ToUpperInvariant()
    if ($m.Length -eq 12 -and $m -ne '000000000000' -and $m -ne 'FFFFFFFFFFFF' -and $m -match '^[0-9A-F]{12}$') {
        try {
            $b0 = [Convert]::ToByte($m.Substring(0, 2), 16)
            $r.valid = $true
            $r.laa = (($b0 -band 0x03) -eq 0x02)
            $r.global = (($b0 -band 0x03) -eq 0 -and $m.Substring(0, 6) -ne '000000' -and $m.Substring(0, 6) -ne 'FFFFFF')
        } catch { }
    }
    return $r
}
function Normalize-NetGuid([string]$g) {
    if ($null -eq $g) { return '' }
    return (([string]$g).Trim().Trim([char[]]'{}').ToUpperInvariant())
}
function Get-HexBytes([string]$hex) {
    if ($null -eq $hex) { return ,([byte[]]@()) }
    $h = ([string]$hex -replace '[^0-9A-Fa-f]', '')
    if (($h.Length % 2) -ne 0) { return ,([byte[]]@()) }
    $b = New-Object byte[] ($h.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) {
        try { $b[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16) } catch { return ,([byte[]]@()) }
    }
    return ,$b
}

function Get-EspInfo {
    $r = @{ available = $false; mode = ''; seedPresent = $false; seedSha = ''; seedLen = 0; report = ''; chain = ''; fields = ''; fileCount = 0; hasEfi = $false; efiLen = 0; efiSha = 'absent'; hasConfig = $false; diagFiles = 0; extraFiles = 0; legacy = $false; neutral = $false }
    $letter = ''
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
            if (Test-Path -LiteralPath ($l + ':\')) { continue }
            $null = & mountvol.exe ($l + ':') /s 2>$null
            if ($LASTEXITCODE -eq 0) { $letter = $l; break }
        }
        if ($letter) {
            $root = $letter + ':\EFI\System'
            $efiName = "fwcfg.efi"
            $cfgName = "fwcfg.dat"
            $r.neutral = (Test-Path -LiteralPath $root)
            if (-not $r.neutral) {
                # legacy v5.0.1 locations (read-only migration audit)
                $root = $letter + ':\EFI\OemCfg'
                $efiName = "oemcfg.efi"
                $cfgName = "config.txt"
                if (-not (Test-Path -LiteralPath $root)) {
                    $root = $letter + ':\EFI\Microsoft\Boot'
                    $efiName = "bootres.efi"
                    $cfgName = "bootres.dat"
                }
            }
            if (Test-Path -LiteralPath $root) {
                $r.available = $true
                $r.legacy = (-not $r.neutral)
                $files = @(Get-ChildItem -LiteralPath $root -File -ErrorAction SilentlyContinue)
                $r.fileCount = $files.Count
                foreach ($f in $files) {
                    $n = $f.Name.ToLowerInvariant()
                    if ($n -eq $efiName) {
                        $r.hasEfi = $true; $r.efiLen = [int]$f.Length; $r.efiSha = Get-FileSha8 $f.FullName
                    } elseif ($n -eq $cfgName) {
                        $r.hasConfig = $true
                        $bytes = $null
                        try { $bytes = [IO.File]::ReadAllBytes($f.FullName) } catch { }
                        $text = ''
                        if ($null -ne $bytes) {
                            if ($bytes.Length -ge 4 -and $bytes[0] -eq 0x4F -and $bytes[1] -eq 0x43 -and $bytes[2] -eq 0x46 -and $bytes[3] -eq 0x31) {
                                $key = [Text.Encoding]::ASCII.GetBytes('OemCfgCfgV2Key!!')
                                $plain = New-Object byte[] ($bytes.Length - 4)
                                for ($i = 4; $i -lt $bytes.Length; $i++) { $plain[$i - 4] = [byte]($bytes[$i] -bxor $key[($i - 4) % $key.Length]) }
                                $text = [Text.Encoding]::ASCII.GetString($plain)
                            } else {
                                $text = [Text.Encoding]::ASCII.GetString($bytes)
                            }
                        }
                        foreach ($ln in @($text -split "`r?`n")) {
                            $t = [string]$ln
                            if ($t -match '^mode=(.*)$') { $r.mode = $Matches[1].Trim() }
                            elseif ($t -match '^seedv2=(.*)$') {
                                $sv = Decode-SeedToken $Matches[1].Trim()
                                $r.seedLen = $sv.Length
                                $r.seedPresent = ($sv.Length -gt 0)
                                if ($sv.Length -gt 0) { $r.seedSha = Sha8 $sv }
                            }
                            elseif ($t -match '^seed=(.*)$') {
                                $sv = $Matches[1].Trim()
                                $r.seedLen = $sv.Length
                                $r.seedPresent = ($sv.Length -gt 0)
                                if ($sv.Length -gt 0) { $r.seedSha = Sha8 $sv }
                            }
                            elseif ($t -match '^report=(.*)$') { $r.report = $Matches[1].Trim() }
                            elseif ($t -match '^chain=(.*)$') { $r.chain = $Matches[1].Trim() }
                            elseif ($t -match '^fields=(.*)$') { $r.fields = $Matches[1].Trim() }
                        }
                    } elseif ($n -match 'report|raw|dump|log|\.rpt$|^p[01]\.bin$|^cl\.txt$') {
                        $r.diagFiles++
                    } else {
                        $r.extraFiles++
                    }
                }
            }
        }
    } catch { } finally {
        if ($letter) { & mountvol.exe ($letter + ':') /d *> $null }
        $ErrorActionPreference = $prev
    }
    return $r
}

function Get-CfgStatusInfo {
    $r = @{ ok = $false; journalExists = $false; records = 0; journalSeedSha = ''; tpmLayerKnown = $false; tpmLayerActive = $false; arpRoute = $false; arpNeighbor = $false; arpStatic = $false; arpState = ''; arpMacSha = ''; volumeVbrSha = ''; volumeVbrBackupSha = ''; volumeVbrBackupMatches = $false; permanentResidual = 0; permanentAdapters = 0; permanentMatches = 0; compatible = $false }
    $exe = 'C:\ProgramData\Microsoft\Windows\CacheData\devctl.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return $r }
    try {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $out = (& $exe status --json 2>$null | Out-String) } finally { $ErrorActionPreference = $prev }
        if (-not $out.Trim()) { return $r }
        $j = $out | ConvertFrom-Json
        if ($null -eq $j) { return $r }
        $r.compatible = $true
        if ($null -ne $j.journal) {
            $r.journalExists = [bool]$j.journal.exists
            if ($null -ne $j.journal.records) { $r.records = [int]$j.journal.records }
            if ($j.journal.seed_ref) {
                $sv = Decode-SeedToken ([string]$j.journal.seed_ref)
                if ($sv) { $r.journalSeedSha = Sha8 $sv }
            } elseif ($j.journal.seed_fp) { $r.journalSeedSha = [string]$j.journal.seed_fp }
        }
        if ($null -ne $j.tpm) {
            $r.tpmLayerKnown = [bool]$j.tpm.layerKnown
            $r.tpmLayerActive = [bool]$j.tpm.layerActive
        }
        if ($null -ne $j.arp) {
            $r.arpRoute = [bool]$j.arp.routeFound
            $r.arpNeighbor = [bool]$j.arp.neighborFound
            if ($null -ne $j.arp.static) { $r.arpStatic = [bool]$j.arp.static }
            if ($j.arp.neighborState) { $r.arpState = [string]$j.arp.neighborState }
            if ($j.arp.neighborMac) { $r.arpMacSha = Sha8 (([string]$j.arp.neighborMac).ToUpperInvariant()) }
        }
        if ($null -ne $j.volume) {
            if ($j.volume.vbrSerial) { $r.volumeVbrSha = Sha8 (([string]$j.volume.vbrSerial).ToUpperInvariant()) }
            if ($j.volume.vbrBackupSerial) { $r.volumeVbrBackupSha = Sha8 (([string]$j.volume.vbrBackupSerial).ToUpperInvariant()) }
            if ($null -ne $j.volume.vbrBackupMatches) { $r.volumeVbrBackupMatches = [bool]$j.volume.vbrBackupMatches }
        }
        if ($null -ne $j.permanentMac) {
            if ($null -ne $j.permanentMac.residual) { $r.permanentResidual = [int]$j.permanentMac.residual }
            if ($null -ne $j.permanentMac.adapters) { $r.permanentAdapters = [int]$j.permanentMac.adapters }
            if ($null -ne $j.permanentMac.spoofMatchesCurrent) { $r.permanentMatches = [int]$j.permanentMac.spoofMatchesCurrent }
        }
    } catch { }
    return $r
}

$script:CfgJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
$script:MacJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state2.dat'
$script:EdidJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state3.dat'
$script:ProcJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state4.dat'
$script:ProgramData = 'C:\ProgramData\Microsoft\Windows\CacheData'
$script:Repo = 'C:\ProgramData\Microsoft\Windows\CacheData\app'
# legacy v5.0.1 runtime artifacts (cleanup/absence checks only): cfg-journal.dat, netcfg-journal.dat, edid-journal.dat, procctl-journal.dat, C:\OemCfgLab
# legacy audit text outputs replaced by neutral CacheData\needles.dat, audit-r.dat, audit-f.dat: audit-needles.txt, leak-audit.txt, fs-leak-report.txt

$cfgActive = Test-Path -LiteralPath $script:CfgJournal
$macActive = Test-Path -LiteralPath $script:MacJournal
$edidActive = Test-Path -LiteralPath $script:EdidJournal
$procActive = Test-Path -LiteralPath $script:ProcJournal
$anyJournal = $cfgActive -or $macActive -or $edidActive -or $procActive
$esp = Get-EspInfo
$cfgInfo = Get-CfgStatusInfo

Add-Info 'audit.state' ('cfg_journal=' + $cfgActive + ' mac_journal=' + $macActive +
    ' edid_journal=' + $edidActive + ' proc_journal=' + $procActive +
    ' any_journal=' + $anyJournal + ' esp_available=' + $esp.available +
    ' esp_mode=' + $(if ($esp.mode) { $esp.mode } else { 'none' }) +
    ' esp_seed_present=' + $esp.seedPresent)

# ---------------------------------------------------------------------------
# SMBIOS / cached copies
# ---------------------------------------------------------------------------
$rawSm = $null
try { $rawSm = [FullAuditNative]::RawSmbios() } catch { }
$rawValid = ($null -ne $rawSm -and [FullAuditNative]::SmbiosHeaderValid($rawSm))
Res 'smbios.raw.header_valid' $rawValid ('bytes=' + $(if ($null -ne $rawSm) { $rawSm.Length } else { 0 }) + ' active=' + $anyJournal)

$sm = @([FullAuditNative]::SmbiosSystem())
$bbSm = @([FullAuditNative]::SmbiosBaseboard())
$chSm = @([FullAuditNative]::SmbiosChassis())
$t0 = @([FullAuditNative]::SmbiosType0())
$t4 = @([FullAuditNative]::SmbiosType4())
$cs = $null; $bios = $null; $csp = $null; $bb = $null; $ch = $null
try {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
    $csp = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
    $bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
    $ch = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue
} catch { }

if ($rawValid -and $bios -and $csp) {
    $s1 = TrimVal $sm[0]; $s2 = TrimVal ([string]$bios.SerialNumber); $s3 = TrimVal ([string]$csp.IdentifyingNumber)
    $ok = ($s1 -ceq $s2 -and $s1 -ceq $s3)
    $d = 'bios_equal=' + ($s1 -ceq $s2) + ' csp_equal=' + ($s1 -ceq $s3)
    if (-not $ok) { $d += ' raw_sha8=' + (Sha8 $s1) + ' bios_sha8=' + (Sha8 $s2) + ' csp_sha8=' + (Sha8 $s3) }
    Res 'smbios.system.serial_matches_wmi' $ok $d

    $u1 = NormUuid $sm[1]; $u2 = NormUuid ([string]$csp.UUID)
    $ok = ($u1.Length -gt 0 -and $u1 -ceq $u2)
    $d = 'uuid_shape=' + [FullAuditNative]::IsCanonicalUuidText($u1, $false)
    if (-not $ok) { $d += ' raw_sha8=' + (Sha8 $u1) + ' wmi_sha8=' + (Sha8 $u2) }
    Res 'smbios.system.uuid_matches_wmi' $ok $d

    $pairs = @(
        @($sm[5], [string]$cs.Manufacturer),
        @($sm[4], [string]$cs.Model),
        @($sm[6], [string]$csp.Version),
        @($sm[2], [string]$cs.SystemSKUNumber),
        @($sm[3], [string]$cs.SystemFamily))
    $matched = 0
    foreach ($p in $pairs) { if ((TrimVal $p[0]) -ceq (TrimVal $p[1])) { $matched++ } }
    Res 'smbios.system.product_matches_wmi' ($matched -eq $pairs.Count) ('fields=' + $pairs.Count + ' matched=' + $matched + ' includes_type1_version=True')
} else {
    Add-Info 'smbios.system.serial_matches_wmi' 'available=False raw_valid=' + $rawValid
    Add-Info 'smbios.system.uuid_matches_wmi' 'available=False raw_valid=' + $rawValid
    Add-Info 'smbios.system.product_matches_wmi' 'available=False raw_valid=' + $rawValid
}

if ($rawValid -and $null -ne $bb) {
    $pairs = @(
        @($bbSm[0], [string]$bb.Manufacturer),
        @($bbSm[1], [string]$bb.Product),
        @($bbSm[2], [string]$bb.Version),
        @($bbSm[3], [string]$bb.SerialNumber))
    $matched = 0
    foreach ($p in $pairs) { if ((TrimVal $p[0]) -ceq (TrimVal $p[1])) { $matched++ } }
    Res 'smbios.baseboard_matches_wmi' ($matched -eq $pairs.Count) ('fields=' + $pairs.Count + ' matched=' + $matched)
} else {
    Add-Info 'smbios.baseboard_matches_wmi' ('available=False raw_valid=' + $rawValid + ' wmi=' + ($null -ne $bb))
}
$bbRawNonEmpty = @($bbSm | Where-Object { (TrimVal ([string]$_)) -ne '' }).Count
$bbWmiValues = @()
if ($null -ne $bb) { $bbWmiValues = @([string]$bb.Manufacturer, [string]$bb.Product, [string]$bb.Version, [string]$bb.SerialNumber) }
$bbWmiNonEmpty = @($bbWmiValues | Where-Object { (TrimVal $_) -ne '' }).Count
Add-List 'smbios.baseboard_fallback_info' ('type2_present=' + ($bbRawNonEmpty -gt 0) + ' type2_fields=' + $bbRawNonEmpty +
    ' wmi_fallback_fields=' + $bbWmiNonEmpty + ' raw_sha8=' + (Sha8 ((@($bbSm | ForEach-Object { TrimVal ([string]$_) })) -join '|')) +
    ' wmi_sha8=' + (Sha8 ((@($bbWmiValues | ForEach-Object { TrimVal $_ })) -join '|')) + ' source=type2_then_wmi_fallback')

if ($rawValid -and $null -ne $ch) {
    $pairs = @(
        @($chSm[0], [string]$ch.Manufacturer),
        @($chSm[1], [string]$ch.Version),
        @($chSm[2], [string]$ch.SerialNumber),
        @($chSm[3], [string]$ch.SMBIOSAssetTag))
    $matched = 0
    foreach ($p in $pairs) { if ((TrimVal $p[0]) -ceq (TrimVal $p[1])) { $matched++ } }
    Res 'smbios.chassis_matches_wmi' ($matched -eq $pairs.Count) ('fields=' + $pairs.Count + ' matched=' + $matched)
} else {
    Add-Info 'smbios.chassis_matches_wmi' ('available=False raw_valid=' + $rawValid + ' wmi=' + ($null -ne $ch))
}
$chType = -1
$chTypeHash = '-'
try {
    $rawChBytes = [FullAuditNative]::RawSmbios()
    if ($null -ne $rawChBytes -and [FullAuditNative]::SmbiosHeaderValid($rawChBytes)) {
        $chLen = [BitConverter]::ToInt32($rawChBytes, 4)
        $chPos = 8; $chEnd = 8 + $chLen
        while ($chPos + 4 -le $chEnd) {
            $ty = $rawChBytes[$chPos]; $sl = $rawChBytes[$chPos + 1]
            if ($sl -lt 4 -or $chPos + $sl -gt $chEnd) { break }
            $se = $chPos + $sl
            while ($se + 1 -lt $chEnd -and -not ($rawChBytes[$se] -eq 0 -and $rawChBytes[$se + 1] -eq 0)) { $se++ }
            if ($se + 1 -ge $chEnd) { break }
            if ($ty -eq 3) { $chType = [int]$rawChBytes[$chPos + 5]; $chTypeHash = Sha8 ([string]$chType); break }
            $chPos = $se + 2
        }
    }
} catch { }
Add-List 'smbios.chassis_type_info' ('type_byte=' + $chType + ' type_sha8=' + $chTypeHash +
    ' fields_sha8=' + (Sha8 ((@($chSm | ForEach-Object { TrimVal ([string]$_) })) -join '|')) + ' source=type3')

if ($rawValid -and $null -ne $bios) {
    $vOk = ((TrimVal $t0[0]) -ceq (TrimVal ([string]$bios.Manufacturer))) -and ((TrimVal $t0[1]) -ceq (TrimVal ([string]$bios.SMBIOSBIOSVersion)))
    $dOk = $false
    try {
        $rd = [datetime]$bios.ReleaseDate
        $inv = [Globalization.CultureInfo]::InvariantCulture
        $sl = $rd.ToString('MM/dd/yyyy', $inv)
        $su = $rd.ToUniversalTime().ToString('MM/dd/yyyy', $inv)
        $dOk = ((TrimVal $t0[2]) -ceq $sl) -or ((TrimVal $t0[2]) -ceq $su)
    } catch { }
    Res 'smbios.bios_matches_wmi' ($vOk -and $dOk) ('vendor_ver_match=' + $vOk + ' date_match=' + $dOk + ' raw_date_sha8=' + (Sha8 $t0[2]))
} else {
    Add-Info 'smbios.bios_matches_wmi' ('available=False raw_valid=' + $rawValid + ' wmi=' + ($null -ne $bios))
}
Add-List 'smbios.bios_fields_info' ('type0_vendor_sha8=' + (Sha8 $t0[0]) + ' type0_version_sha8=' + (Sha8 $t0[1]) +
    ' type0_date_sha8=' + (Sha8 $t0[2]) + ' raw_sha8=' + $(if ($rawValid) { Sha8Bytes $rawSm } else { '-' }) +
    ' wmi_vendor_sha8=' + (Sha8 ([string]$bios.Manufacturer)) + ' wmi_version_sha8=' + (Sha8 ([string]$bios.SMBIOSBIOSVersion)) +
    ' wmi_release_sha8=' + (Sha8 ([string]$bios.ReleaseDate)))

$cpuWmi = $null
try { $cpuWmi = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1 } catch { }
Add-Info 'smbios.type4_info' ('socket_sha8=' + (Sha8 $t4[0]) + ' mfg_sha8=' + (Sha8 $t4[1]) +
    ' version_sha8=' + (Sha8 $t4[2]) + ' serial_sha8=' + (Sha8 $t4[3]) +
    ' asset_sha8=' + (Sha8 $t4[4]) + ' part_sha8=' + (Sha8 $t4[5]) +
    ' cpuid_sha8=' + (Sha8 $t4[6]) + ' wmi_name_sha8=' + (Sha8 ([string]$cpuWmi.Name)) +
    ' residual=type4_strings_covered_cpuid_hardware')

$type17Raw = ''
try { $type17Raw = [FullAuditNative]::SmbiosType17() } catch { }
$type17Parts = @($type17Raw -split [char]0x1E)
$dimmSlots = 0; $dimmPopulated = 0
if ($type17Parts.Count -ge 2) {
    [void][int]::TryParse($type17Parts[0], [ref]$dimmSlots)
    [void][int]::TryParse($type17Parts[1], [ref]$dimmPopulated)
}
$dimmRecords = @()
if ($type17Parts.Count -gt 2) { $dimmRecords = @($type17Parts[2..($type17Parts.Count - 1)]) }
$rawDimms = @()
foreach ($rec in $dimmRecords) {
    $f = @($rec -split [char]0x1F)
    if ($f.Count -ge 7) { $rawDimms += [pscustomobject]@{ mfg = $f[0]; serial = $f[1]; asset = $f[2]; part = $f[3]; fw = $f[4]; mid = $f[5]; pid = $f[6] } }
}
$rawSerialSet = @($rawDimms | ForEach-Object { TrimVal $_.serial } | Where-Object { $_ -ne '' })
$rawPartSet = @($rawDimms | ForEach-Object { TrimVal $_.part } | Where-Object { $_ -ne '' })
$rawMfgSet = @($rawDimms | ForEach-Object { TrimVal $_.mfg } | Where-Object { $_ -ne '' })
$wmiMem = @()
try { $wmiMem = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue) } catch { }
$wmiSerialSet = @($wmiMem | ForEach-Object { TrimVal ([string]$_.SerialNumber) } | Where-Object { $_ -ne '' })
$wmiPartSet = @($wmiMem | ForEach-Object { TrimVal ([string]$_.PartNumber) } | Where-Object { $_ -ne '' })
$wmiMfgSet = @($wmiMem | ForEach-Object { TrimVal ([string]$_.Manufacturer) } | Where-Object { $_ -ne '' })
$rawSerSorted = @($rawSerialSet | Sort-Object)
$wmiSerSorted = @($wmiSerialSet | Sort-Object)
$rawPartSorted = @($rawPartSet | Sort-Object)
$wmiPartSorted = @($wmiPartSet | Sort-Object)
$rawMfgSorted = @($rawMfgSet | Sort-Object)
$wmiMfgSorted = @($wmiMfgSet | Sort-Object)
$type17Ok = ($dimmPopulated -eq $wmiMem.Count) -and (($rawSerSorted -join '|') -ceq ($wmiSerSorted -join '|')) -and (($rawPartSorted -join '|') -ceq ($wmiPartSorted -join '|')) -and (($rawMfgSorted -join '|') -ceq ($wmiMfgSorted -join '|'))
if ($dimmPopulated -eq 0 -and $wmiMem.Count -eq 0) {
    Add-Info 'smbios.type17_matches_wmi' 'populated=0 slots=' + $dimmSlots
} else {
    Res 'smbios.type17_matches_wmi' $type17Ok ('slots=' + $dimmSlots + ' populated=' + $dimmPopulated + ' wmi=' + $wmiMem.Count +
        ' serial_count=' + $rawSerialSet.Count + '/' + $wmiSerialSet.Count +
        ' part_count=' + $rawPartSet.Count + '/' + $wmiPartSet.Count +
        ' mfg_count=' + $rawMfgSet.Count + '/' + $wmiMfgSet.Count)
}
$rawSerialAll = (@($rawDimms | ForEach-Object { $_.serial }) -join '|')
$rawPartAll = (@($rawDimms | ForEach-Object { $_.part }) -join '|')
$rawMidAll = (@($rawDimms | ForEach-Object { $_.mid }) -join '|')
Add-Info 'memory.type17_fields' ('slots=' + $dimmSlots + ' populated=' + $dimmPopulated +
    ' serial_sha8=' + (Sha8 $rawSerialAll) + ' part_sha8=' + (Sha8 $rawPartAll) +
    ' mfg_sha8=' + (Sha8 ((@($rawDimms | ForEach-Object { $_.mfg })) -join '|')) +
    ' jedec_mfg_sha8=' + (Sha8 $rawMidAll) + ' coverage=type17_smbios')

$msCache = $null
$msPresent = $false
try {
    $msProp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data' -Name 'SMBiosData' -ErrorAction Stop
    if ($msProp.SMBiosData -is [byte[]]) { $msCache = $msProp.SMBiosData; $msPresent = $true }
} catch { }
if ($msPresent) {
    $cacheHdr = [FullAuditNative]::SmbiosHeaderValid($msCache)
    Res 'smbios.cache_header_valid' ([bool]$cacheHdr) ('bytes=' + $msCache.Length + ' raw_present=' + $rawValid)
    $cacheSha = Sha8Bytes $msCache
    $rawSha = if ($rawValid) { Sha8Bytes $rawSm } else { 'absent' }
    $same = [bool]($rawValid -and ($msCache.Length -eq $rawSm.Length) -and ($cacheSha -ceq $rawSha))
    Add-Info 'smbios.cache_alignment' ('cache_matches_raw=' + $same + ' cache_sha8=' + $cacheSha +
        ' raw_sha8=' + $rawSha + ' active=' + $anyJournal +
        ' residual=firmware_raw_table_original_until_uefi_reboot')
} else {
    Add-Info 'smbios.cache_header_valid' 'present=False'
    Add-Info 'smbios.cache_alignment' 'cache_present=False raw_present=' + $rawValid
}

$copyChecked = 0; $copyMismatch = 0
$copySources = @(
    @{ Path = 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'; Values = @('SystemManufacturer','SystemProductName','SystemVersion','SystemSKU','SystemFamily','BIOSVendor','BIOSVersion','BaseBoardManufacturer','BaseBoardProduct','BaseBoardVersion','ChassisManufacturer','ChassisVersion','ChassisSerialNumber','ChassisAssetTag') },
    @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation'; Values = @('SystemManufacturer','SystemProductName','SystemVersion','SystemSKU','SystemFamily','BIOSVendor','BIOSVersion','BaseBoardManufacturer','BaseBoardProduct','BaseBoardVersion','ChassisManufacturer','ChassisVersion','ChassisSerialNumber','ChassisAssetTag') },
    @{ Path = 'HKLM:\SYSTEM\HardwareConfig\Current'; Values = @('SystemManufacturer','SystemProductName','SystemVersion','SystemSKU','SystemFamily','BIOSVendor','BIOSVersion','BaseBoardManufacturer','BaseBoardProduct','BaseBoardVersion','ChassisManufacturer','ChassisVersion','ChassisSerialNumber','ChassisAssetTag') }
)
$expectedMap = @{
    SystemManufacturer = [string]$cs.Manufacturer
    SystemProductName = [string]$cs.Model
    SystemVersion = [string]$csp.Version
    SystemSKU = [string]$cs.SystemSKUNumber
    SystemFamily = [string]$cs.SystemFamily
    BIOSVendor = [string]$bios.Manufacturer
    BIOSVersion = [string]$bios.SMBIOSBIOSVersion
    BaseBoardManufacturer = [string]$bb.Manufacturer
    BaseBoardProduct = [string]$bb.Product
    BaseBoardVersion = [string]$bb.Version
    ChassisManufacturer = [string]$ch.Manufacturer
    ChassisVersion = [string]$ch.Version
    ChassisSerialNumber = [string]$ch.SerialNumber
    ChassisAssetTag = [string]$ch.SMBIOSAssetTag
}
foreach ($src in $copySources) {
    try {
        $p = Get-ItemProperty -LiteralPath $src.Path -ErrorAction SilentlyContinue
        if ($null -eq $p) { continue }
        foreach ($vn in $src.Values) {
            $prop = $p.PSObject.Properties[$vn]
            if ($null -eq $prop -or [string]::IsNullOrWhiteSpace([string]$prop.Value)) { continue }
            $copyChecked++
            if ((TrimVal ([string]$prop.Value)) -cne (TrimVal ([string]$expectedMap[$vn]))) { $copyMismatch++ }
        }
    } catch { }
}
if ($copyChecked -gt 0) {
    Res 'smbios.cached_registry_copies' ($copyMismatch -eq 0) ('fields_checked=' + $copyChecked + ' fields_mismatched=' + $copyMismatch)
} else {
    Add-Info 'smbios.cached_registry_copies' 'fields_checked=0'
}

# ---------------------------------------------------------------------------
# ACPI / SLIC / firmware / ESP / boot entry
# ---------------------------------------------------------------------------
$acpi = ''
try { $acpi = [FullAuditNative]::AcpiInfo() } catch { }
$acpiTok = Parse-Tokens $acpi
Add-Info 'acpi.tables' $acpi
$msdmPresent = Get-BoolToken $acpiTok 'msdm_present'
$msdmSha = if ($acpiTok.ContainsKey('msdm_sha8')) { $acpiTok['msdm_sha8'] } else { '-' }
Add-Info 'acpi.msdm_residual' ('present=' + $msdmPresent + ' len=' + $(if ($acpiTok.ContainsKey('msdm_len')) { $acpiTok['msdm_len'] } else { 0 }) + ' table_sha8=' + $msdmSha + ' residual=acpi_table_untouched_product_key')
$slicPresent = Get-BoolToken $acpiTok 'slic_present'
$slicSha = if ($acpiTok.ContainsKey('slic_sha8')) { $acpiTok['slic_sha8'] } else { '-' }
Add-Info 'acpi.slic_residual' ('present=' + $slicPresent + ' len=' + $(if ($acpiTok.ContainsKey('slic_len')) { $acpiTok['slic_len'] } else { 0 }) + ' table_sha8=' + $slicSha + ' residual=acpi_table_untouched')
Add-List 'system.firmware_product_key_info' ('msdm_present=' + $msdmPresent + ' msdm_len=' + $(if ($acpiTok.ContainsKey('msdm_len')) { $acpiTok['msdm_len'] } else { 0 }) +
    ' msdm_sha8=' + $msdmSha + ' slic_present=' + $slicPresent + ' slic_len=' + $(if ($acpiTok.ContainsKey('slic_len')) { $acpiTok['slic_len'] } else { 0 }) +
    ' slic_sha8=' + $slicSha + ' residual=oem_key_firmware_abi_untouched')
$acpiPnpCount = 0
try { $acpiPnpCount = @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI' -ErrorAction SilentlyContinue).Count } catch { }
Add-Info 'acpi.pnp_ids_residual' ('device_keys=' + $acpiPnpCount + ' residual=acpi_oem_ids_unpatched')

$fw = @{}
try {
    [void][FullAuditNative]::EnablePriv()
    $fw['BootOrder'] = [FullAuditNative]::FwVarPresent('BootOrder', '{8be4df61-93ca-11d2-aa0d-00e098032b8c}')
    $fw['BootCurrent'] = [FullAuditNative]::FwVarPresent('BootCurrent', '{8be4df61-93ca-11d2-aa0d-00e098032b8c}')
    $fw['SecureBoot'] = [FullAuditNative]::FwVarFirstByte('SecureBoot', '{8be4df61-93ca-11d2-aa0d-00e098032b8c}')
    $fw['PK'] = [FullAuditNative]::FwVarPresent('PK', '{8be4df61-93ca-11d2-aa0d-00e098032b8c}')
    $fw['KEK'] = [FullAuditNative]::FwVarPresent('KEK', '{d719b2cb-3d3a-4596-a3bc-dad00e67656f}')
    $fw['db'] = [FullAuditNative]::FwVarPresent('db', '{d719b2cb-3d3a-4596-a3bc-dad00e67656f}')
    $fw['dbx'] = [FullAuditNative]::FwVarPresent('dbx', '{d719b2cb-3d3a-4596-a3bc-dad00e67656f}')
} catch { }
Add-Info 'firmware.uefi_vars' ('boot_order=' + [bool]$fw['BootOrder'] + ' boot_current=' + [bool]$fw['BootCurrent'] +
    ' secureboot_var=' + ([int]$fw['SecureBoot'] -ge 0) + ' pk=' + [bool]$fw['PK'] + ' kek=' + [bool]$fw['KEK'] +
    ' db=' + [bool]$fw['db'] + ' dbx=' + [bool]$fw['dbx'])

$sbOff = $false; $sbKnown = $false
try {
    $sbOn = Confirm-SecureBootUEFI -ErrorAction Stop
    $sbKnown = $true
    $sbOff = (-not [bool]$sbOn)
} catch { }
if ($sbKnown) {
    Res 'firmware.secure_boot_off' $sbOff ('secure_boot_on=' + (-not $sbOff) + ' required=off')
} else {
    Add-Info 'firmware.secure_boot_off' 'probe=unavailable required=off'
}

if ($esp.available) {
    Add-Info 'firmware.esp_config' ('mode=' + $esp.mode + ' seed_present=' + $esp.seedPresent + ' seed_sha8=' + $(if ($esp.seedSha) { $esp.seedSha } else { '-' }) +
        ' seed_len=' + $esp.seedLen + ' report=' + $esp.report + ' chain=' + $esp.chain + ' fields=' + $esp.fields +
        ' files=' + $esp.fileCount + ' efi_present=' + $esp.hasEfi + ' efi_sha8=' + $esp.efiSha +
        ' neutral_path=' + $esp.neutral + ' legacy_path=' + $esp.legacy +
        ' residual=unsigned_uefi_esp_obfuscated_seed_config')
    $espMode = $esp.mode
    $seedPresent = $esp.seedPresent
    $espExpected = ($cfgActive -and $espMode -eq 'patch' -and $seedPresent) -or ((-not $cfgActive) -and $espMode -ne 'patch')
    Res 'firmware.esp_journal_consistent' $espExpected ('cfg_journal=' + $cfgActive + ' esp_mode=' + $espMode + ' seed_present=' + $seedPresent)
    $stale = ($esp.diagFiles -gt 0) -or ($esp.report -eq '1')
    Res 'firmware.esp_stale_diagnostics_absent' (-not $stale) ('diag_files=' + $esp.diagFiles + ' extra_files=' + $esp.extraFiles + ' report_flag=' + $(if ($esp.report) { $esp.report } else { 'unset' }))
} else {
    Add-Info 'firmware.esp_config' 'available=False'
    Add-Info 'firmware.esp_journal_consistent' 'available=False'
    Add-Info 'firmware.esp_stale_diagnostics_absent' 'available=False'
}

$bcdText = ''
try {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $bcdText = (& bcdedit.exe /enum firmware 2>$null | Out-String) } finally { $ErrorActionPreference = $prev }
} catch { }
$neutralPathHits = ([regex]::Matches($bcdText, '(?i)\\EFI\\System\\fwcfg\.efi')).Count
$oemPathHits = ([regex]::Matches($bcdText, '(?i)\\EFI\\(OemCfg\\oemcfg|Microsoft\\Boot\\bootres)\.efi')).Count
$legacyDesc = ([regex]::Matches($bcdText, '(?i)OEM Configuration Table Loader')).Count
if ($neutralPathHits -gt 0 -or $oemPathHits -gt 0) {
    Res 'firmware.boot_entry' (($neutralPathHits -gt 0) -and ($oemPathHits -eq 0) -and ($legacyDesc -eq 0)) ('neutral_paths=' + $neutralPathHits + ' legacy_paths=' + $oemPathHits + ' legacy_desc_present=' + ($legacyDesc -gt 0) + ' description=generic')
} else {
    Add-Info 'firmware.boot_entry' 'path_present=False legacy_desc_present=' + ($legacyDesc -gt 0)
}
Add-Info 'firmware.nvram_path_residual' ('neutral_path_mentions=' + $neutralPathHits + ' legacy_path_mentions=' + $oemPathHits + ' residual=unsigned_uefi_firmware_path_visible')

# Boot configuration inventory (hashes/counts only): BootOrder/BootCurrent/
# Boot#### variables, BCD object GUIDs, WinRE link, ESP partition.
try {
    $fwGuid = '{8be4df61-93ca-11d2-aa0d-00e098032b8c}'
    $bo = [FullAuditNative]::FwVarInfo('BootOrder', $fwGuid)
    $bc = [FullAuditNative]::FwVarInfo('BootCurrent', $fwGuid)
    $boTok = Parse-Tokens $bo
    $bcTok = Parse-Tokens $bc
    $bootOrderCount = 0
    $bootOrderSha = '-'
    $bootOrderBytes = $null
    try {
        # Read BootOrder bytes again is not exposed raw; derive count from len/2
        # and report the variable hash/length only.
        if (Get-BoolToken $boTok 'present') {
            $boLen = 0
            if ($boTok.ContainsKey('len')) { [void][int]::TryParse($boTok['len'], [ref]$boLen) }
            $bootOrderCount = [int]($boLen / 2)
            $bootOrderSha = $boTok['sha8']
        }
    } catch { }
    $bootVarNames = @()
    $bootVarHashes = @()
    for ($i = 0; $i -le 0x20; $i++) {
        $vn = 'Boot' + $i.ToString('X4')
        $vi = [FullAuditNative]::FwVarInfo($vn, $fwGuid)
        $vt = Parse-Tokens $vi
        if (Get-BoolToken $vt 'present') {
            $bootVarNames += $vn
            if ($vt.ContainsKey('sha8')) { $bootVarHashes += $vt['sha8'] }
        }
    }
    Add-List 'boot.firmware_vars_info' ('boot_order_present=' + (Get-BoolToken $boTok 'present') + ' boot_order_entries=' + $bootOrderCount +
        ' boot_order_sha8=' + $bootOrderSha + ' boot_current_present=' + (Get-BoolToken $bcTok 'present') +
        ' boot_current_sha8=' + $(if ($bcTok.ContainsKey('sha8')) { $bcTok['sha8'] } else { '-' }) +
        ' boot_entries=' + $bootVarNames.Count + ' boot_entries_sha8=' + (Sha8 ((@($bootVarHashes | Sort-Object)) -join '|')) +
        ' residual=firmware_boot_order_untouched')

    $bcdAll = ''
    try {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $bcdAll = (& bcdedit.exe /enum all 2>$null | Out-String) } finally { $ErrorActionPreference = $prev }
    } catch { }
    $bcdGuids = @([regex]::Matches($bcdAll, '\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}') | ForEach-Object { $_.Value.ToUpperInvariant() } | Sort-Object -Unique)
    $bcdBootmgrHash = '-'
    if ($bcdAll -match '\{bootmgr\}') { $bcdBootmgrHash = Sha8 ('{bootmgr}') }
    Add-List 'boot.bcd_objects_info' ('bcd_guid_count=' + $bcdGuids.Count + ' bcd_guids_sha8=' + (Sha8 (($bcdGuids | Sort-Object) -join '|')) +
        ' bootmgr_present=' + [bool]($bcdAll -match '\{bootmgr\}') + ' bootmgr_sha8=' + $bcdBootmgrHash +
        ' winre_refs=' + ([regex]::Matches($bcdAll, '(?i)winre|winpe|recovery|ramdisk')).Count +
        ' residual=generated_bcd_object_guids_not_rewritten')

    $reagentXml = 'C:\Windows\System32\Recovery\ReAgent.xml'
    $reagentPresent = Test-Path -LiteralPath $reagentXml
    Add-List 'boot.winre_info' ('reagent_xml_present=' + $reagentPresent +
        ' reagent_sha8=' + $(if ($reagentPresent) { Get-FileSha8 $reagentXml } else { 'absent' }) +
        ' bcd_winre_refs=' + ([regex]::Matches($bcdAll, '(?i)winre|winpe|recovery|ramdisk')).Count +
        ' residual=winre_link_and_recovery_state_untouched')

    $espParts = @()
    try {
        $espParts = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { ([string]$_.GptType).Trim('{','}') -ieq 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b' })
    } catch { }
    $espGuids = @($espParts | ForEach-Object { NormUuid ([string]$_.Guid) } | Where-Object { $_ -ne '' } | Sort-Object -Unique)
    Add-List 'boot.esp_partition_info' ('esp_partitions=' + $espParts.Count + ' esp_guid_sha8=' + (Sha8 (($espGuids | Sort-Object) -join '|')) +
        ' mounted_esp_available=' + $esp.available + ' residual=esp_partition_guid_not_renamed')

    $idConfigKeys = 0; $idConfigVals = @(); $bootGuidVals = @()
    try {
        foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB' -Recurse -ErrorAction SilentlyContinue)) {
            $idConfigKeys++
            $kp = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $kp) { continue }
            foreach ($prop in $kp.PSObject.Properties) {
                if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                if ($null -ne $prop.Value) { $idConfigVals += (Sha8 ([string]$prop.Value)) }
            }
        }
        foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control' -ErrorAction SilentlyContinue)) {
            try {
                $kp = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $kp) { continue }
                foreach ($prop in $kp.PSObject.Properties) {
                    if ($prop.Name -match '(?i)boot.*guid|guid.*boot' -and $null -ne $prop.Value) { $bootGuidVals += (Sha8 ([string]$prop.Value)) }
                }
            } catch { }
        }
    } catch { }
    Add-List 'boot.guid_info' ('idconfigdb_keys=' + $idConfigKeys + ' idconfigdb_values_sha8=' + (Sha8 ((@($idConfigVals | Sort-Object)) -join '|')) +
        ' boot_guid_values=' + $bootGuidVals.Count + ' boot_guid_sha8=' + (Sha8 ((@($bootGuidVals | Sort-Object)) -join '|')) +
        ' residual=boot_configuration_guid_not_spoofed')
} catch {
    Add-List 'boot.firmware_vars_info' 'error=inspect_failed'
    Add-List 'boot.bcd_objects_info' 'error=inspect_failed'
    Add-List 'boot.winre_info' 'error=inspect_failed'
    Add-List 'boot.esp_partition_info' 'error=inspect_failed'
    Add-List 'boot.guid_info' 'error=inspect_failed'
}

# ---------------------------------------------------------------------------
# TPM
# ---------------------------------------------------------------------------
$tpmPresent = $false; $tpmReady = $false; $tpmEnabled = $false; $tpmActivated = $false; $tpmProbe = 'unavailable'
try {
    $t = Get-Tpm -ErrorAction Stop
    $tpmPresent = [bool]$t.TpmPresent; $tpmReady = [bool]$t.TpmReady
    $tpmEnabled = [bool]$t.TpmEnabled; $tpmActivated = [bool]$t.TpmActivated
    $tpmProbe = 'get-tpm'
} catch {
    try {
        $wt = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
        if ($null -ne $wt) {
            $tpmPresent = [bool]$wt.IsEnabled_InitialValue; $tpmReady = [bool]$wt.IsReady_InitialValue
            $tpmEnabled = [bool]$wt.IsEnabled_InitialValue; $tpmActivated = [bool]$wt.IsActivated_InitialValue
            $tpmProbe = 'win32_tpm'
        }
    } catch { }
}
$tpmOff = (-not $tpmPresent) -or (-not $tpmReady)
$tpmService = 'absent'
try {
    $tsvc = Get-Service -Name TPM -ErrorAction SilentlyContinue
    if ($null -ne $tsvc) { $tpmService = [string]$tsvc.Status }
} catch { }
Add-Info 'tpm.state' ('present=' + $tpmPresent + ' ready=' + $tpmReady + ' enabled=' + $tpmEnabled +
    ' activated=' + $tpmActivated + ' off=' + $tpmOff + ' service=' + $tpmService + ' probe=' + $tpmProbe)
Add-Info 'tpm.hardware_residual' ('present=' + $tpmPresent + ' ready=' + $tpmReady + ' off=' + $tpmOff +
    ' residual=hardware_ek_tpm2_challenge ' + $(if ($tpmOff) { 'mitigation=firmware_tpm_off' } else { 'mitigation=none_direct_challenge_possible' }))

$ekCertStore = 0; $ekCertEcc = 0; $ekPubPresent = $false; $ekPubSha = 'absent'
$tpmEnd = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement'
try {
    foreach ($ts in @('EKCertStore', 'EKCertStoreECC')) {
        $tp = Join-Path $tpmEnd ($ts + '\Certificates')
        if (Test-Path -LiteralPath $tp) {
            $n = @(Get-ChildItem -LiteralPath $tp -ErrorAction SilentlyContinue).Count
            if ($ts -eq 'EKCertStore') { $ekCertStore = $n } else { $ekCertEcc = $n }
        }
    }
    try {
        $ekItem = Get-ItemProperty -LiteralPath $tpmEnd -ErrorAction Stop
        $ekProp = $ekItem.PSObject.Properties['EKPub']
        if ($null -ne $ekProp -and $null -ne $ekProp.Value) {
            $ekPubPresent = $true
            if ($ekProp.Value -is [byte[]]) { $ekPubSha = Sha8Bytes $ekProp.Value }
            else { $ekPubSha = Sha8 ([string]$ekProp.Value) }
        }
    } catch { }
} catch { }
$ekCertEntries = $ekCertStore + $ekCertEcc
$staleEk = ($ekCertEntries -gt 0) -or $ekPubPresent
$tpmLayerKnown = [bool]$cfgInfo.tpmLayerKnown
$tpmLayerActive = [bool]$cfgInfo.tpmLayerActive
Add-Info 'tpm.layer_state' ('layer_active=' + $tpmLayerActive + ' layer_known=' + $tpmLayerKnown + ' cfg_status_available=' + $cfgInfo.compatible + ' coverage=registry_cache_only')
Add-Info 'tpm.endorsement_caches' ('ek_cert_store=' + $ekCertStore + ' ek_cert_store_ecc=' + $ekCertEcc +
    ' entries=' + $ekCertEntries + ' ekpub_present=' + $ekPubPresent + ' ekpub_sha8=' + $ekPubSha +
    ' stale_ek_cache=' + $staleEk)
if ($tpmLayerActive) {
    Res 'tpm.ek_cert_cache_cleared' ($ekCertEntries -eq 0) ('entries=' + $ekCertEntries + ' layer_active=True')
    Res 'tpm.ekpub_cache_cleared' (-not $ekPubPresent) ('ekpub_present=' + $ekPubPresent + ' layer_active=True')
} else {
    Add-Info 'tpm.ek_cert_cache_cleared' ('entries=' + $ekCertEntries + ' layer_active=False residual=apply_not_active_or_skipped')
    Add-Info 'tpm.ekpub_cache_cleared' ('ekpub_present=' + $ekPubPresent + ' layer_active=False residual=apply_not_active_or_skipped')
}
$otherTpm = 0
foreach ($p in @(
    (Join-Path $tpmEnd 'Admin'), (Join-Path $tpmEnd 'Admin\SRKPub'),
    (Join-Path $tpmEnd 'WindowsAIKPub'), (Join-Path $tpmEnd 'PlatformQuoteKeys'),
    (Join-Path $tpmEnd 'IntermediateCACertStore'), (Join-Path $tpmEnd 'EKCertStore'),
    (Join-Path $tpmEnd 'EKCertStoreECC'))) {
    if (Test-Path -LiteralPath $p) { $otherTpm++ }
}
Add-Info 'tpm.other_caches_residual' ('present_paths=' + $otherTpm + ' residual=srk_aik_pcr_quotes_intermediate_ca_and_owner_auth_untouched')

# TPM module identity (manufacturer/firmware/spec), EK certificate identity,
# AIK/EKPub caches and firmware-NVRAM EK probe (hashes/counts only).
$tpmModParts = @()
$tpmModCount = 0
try {
    $wt2 = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue
    if ($null -ne $wt2) {
        foreach ($pn in @('ManufacturerIdTxt', 'ManufacturerVersion', 'SpecVersion', 'ManufacturerId', 'ManufacturerVersionFull20', 'PhysicalPresenceVersionInfo', 'ManagedAuthLevel')) {
            $pp = $wt2.PSObject.Properties[$pn]
            if ($null -ne $pp -and $null -ne $pp.Value) {
                $tpmModCount++
                $tpmModParts += ($pn + '=' + (Sha8 ([string]$pp.Value)))
            }
        }
    }
} catch { }
if ($tpmModCount -eq 0) {
    try {
        $tobj = Get-Tpm -ErrorAction Stop
        foreach ($pn in @('ManufacturerIdTxt', 'ManufacturerVersion', 'SpecVersion', 'ManufacturerId', 'ManufacturerVersionFull20')) {
            $pp = $tobj.PSObject.Properties[$pn]
            if ($null -ne $pp -and $null -ne $pp.Value) {
                $tpmModCount++
                $tpmModParts += ($pn + '=' + (Sha8 ([string]$pp.Value)))
            }
        }
    } catch { }
}
Add-List 'tpm.module_info' ('properties=' + $tpmModCount + ' ' + (($tpmModParts | Sort-Object) -join ' ') + ' state_present=' + $tpmPresent + ' state_ready=' + $tpmReady + ' residual=hardware_tpm_module_identity')

$ekCertIdentity = @()
$ekCertReadable = 0; $ekCertTotalSeen = 0
try {
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    foreach ($storeName in @('EKCertStore', 'EKCertStoreECC')) {
        $cp = Join-Path $tpmEnd ($storeName + '\Certificates')
        if (-not (Test-Path -LiteralPath $cp)) { continue }
        foreach ($ck in @(Get-ChildItem -LiteralPath $cp -ErrorAction SilentlyContinue)) {
            $ekCertTotalSeen++
            try {
                $kp = Get-ItemProperty -LiteralPath $ck.PSPath -ErrorAction Stop
                $blob = $null
                foreach ($propName in @('Blob', '(default)', '')) {
                    $prop = $null
                    if ($propName -eq '(default)' -or $propName -eq '') { $prop = $kp.PSObject.Properties['(default)']; if ($null -eq $prop) { $prop = $kp.PSObject.Properties[''] } }
                    else { $prop = $kp.PSObject.Properties[$propName] }
                    if ($null -ne $prop -and $prop.Value -is [byte[]] -and $prop.Value.Length -gt 32) { $blob = [byte[]]$prop.Value; break }
                }
                if ($null -eq $blob) {
                    foreach ($prop in $kp.PSObject.Properties) {
                        if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                        if ($prop.Value -is [byte[]] -and $prop.Value.Length -gt 32) { $blob = [byte[]]$prop.Value; break }
                    }
                }
                if ($null -ne $blob) {
                    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (,$blob)
                    $ser = ''
                    try { $ser = $cert.GetSerialString() } catch { $ser = [string]$cert.SerialNumber }
                    $ekCertReadable++
                    $ekCertIdentity += ('serial=' + (Sha8 $ser) + ':thumb=' + (Sha8 ([string]$cert.Thumbprint)) + ':issuer=' + (Sha8 ([string]$cert.Issuer)))
                }
            } catch { }
        }
    }
} catch { }
Add-List 'tpm.ek_cert_identity_info' ('cert_entries=' + $ekCertTotalSeen + ' parsed=' + $ekCertReadable +
    ' identity_sha8=' + (Sha8 ((@($ekCertIdentity | Sort-Object)) -join '|')) + ' residual=hardware_ek_cert_identity_when_present')

$tpmKeyHashes = @(); $tpmKeyCount = 0
foreach ($kpPath in @($tpmEnd, (Join-Path $tpmEnd 'Admin'))) {
    try {
        $kpObj = Get-ItemProperty -LiteralPath $kpPath -ErrorAction SilentlyContinue
        if ($null -eq $kpObj) { continue }
        foreach ($prop in $kpObj.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            if ($prop.Name -match '(?i)ekpub|aikpub|srkpub|windowsaik|quote') {
                $tpmKeyCount++
                if ($prop.Value -is [byte[]]) { $tpmKeyHashes += ($prop.Name + '=' + (Sha8Bytes $prop.Value)) }
                else { $tpmKeyHashes += ($prop.Name + '=' + (Sha8 ([string]$prop.Value))) }
            }
        }
    } catch { }
}
Add-List 'tpm.ek_aik_hashes_info' ('values=' + $tpmKeyCount + ' sha8=' + (Sha8 ((@($tpmKeyHashes | Sort-Object)) -join '|')) +
    ' ekpub_registry_sha8=' + $ekPubSha + ' residual=hardware_aik_srk_ekpub_hashes')

$ekProbeAvailable = $false; $ekProbeSha = '-'; $ekProbeMatch = $false; $ekProbeProbe = 'unavailable'
try {
    if (Get-Command Get-TpmEndorsementKeyInfo -ErrorAction SilentlyContinue) {
        $ekObj = Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256 -ErrorAction Stop
        if ($null -ne $ekObj) {
            $ekProbeAvailable = $true; $ekProbeProbe = 'get-tpmendorsementkeyinfo'
            $pk = $null
            try { $pk = $ekObj.PSObject.Properties['PublicKey'] } catch { }
            if ($null -ne $pk -and $null -ne $pk.Value) {
                $pv = $pk.Value
                if ($pv -is [byte[]]) { $ekProbeSha = Sha8Bytes $pv }
                elseif ($pv -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) { $ekProbeSha = Sha8Bytes ([byte[]]$pv.RawData) }
                else { $ekProbeSha = Sha8 ([string]$pv) }
                $ekProbeMatch = ($ekProbeSha -ceq $ekPubSha)
            }
        }
    }
} catch { $ekProbeProbe = 'error' }
Add-List 'tpm.nvram_ek_match_info' ('probe=' + $ekProbeProbe + ' available=' + $ekProbeAvailable + ' public_key_sha8=' + $ekProbeSha +
    ' registry_ekpub_sha8=' + $ekPubSha + ' match=' + $ekProbeMatch + ' residual=firmware_nvram_ek_hardware_backed')

# ---------------------------------------------------------------------------
# CPU / memory hardware residuals
# ---------------------------------------------------------------------------
$cpuReg = $null
try { $cpuReg = Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue } catch { }
if ($null -ne $cpuReg -and $null -ne $cpuWmi) {
    EqRes 'cpu.name_cache_matches_wmi' ([string]$cpuReg.ProcessorNameString) ([string]$cpuWmi.Name) 'cache=ProcessorNameString wmi=Win32_Processor.Name'
    $hasUpdate = $null -ne $cpuReg.PSObject.Properties['Update Revision']
    $hasPrev = $null -ne $cpuReg.PSObject.Properties['Previous Update Revision']
    $us = '-'; $ps = '-'
    if ($hasUpdate -and $cpuReg.'Update Revision' -is [byte[]]) { $us = Sha8Bytes $cpuReg.'Update Revision' }
    if ($hasPrev -and $cpuReg.'Previous Update Revision' -is [byte[]]) { $ps = Sha8Bytes $cpuReg.'Previous Update Revision' }
    Add-Info 'cpu.ucode_cache_info' ('update_present=' + $hasUpdate + ' previous_present=' + $hasPrev + ' update_sha8=' + $us + ' previous_sha8=' + $ps)
} else {
    Add-Info 'cpu.name_cache_matches_wmi' ('available=False reg=' + ($null -ne $cpuReg) + ' wmi=' + ($null -ne $cpuWmi))
    Add-Info 'cpu.ucode_cache_info' 'available=False'
}
if ($null -ne $cpuWmi) {
    $spec = ([string]$cpuWmi.Manufacturer) + '|' + ([string]$cpuWmi.Family) + '|' + ([string]$cpuWmi.Model) + '|' + ([string]$cpuWmi.Stepping) + '|' + ([string]$cpuWmi.NumberOfCores) + '|' + ([string]$cpuWmi.NumberOfLogicalProcessors) + '|' + ([string]$cpuWmi.MaxClockSpeed)
    Add-Info 'cpu.wmi_id_residual' ('processor_id_sha8=' + (Sha8 ([string]$cpuWmi.ProcessorId)) + ' spec_sha8=' + (Sha8 $spec) + ' residual=hardware_cpuid')
} else {
    Add-Info 'cpu.wmi_id_residual' 'available=False residual=hardware_cpuid'
}
Add-Info 'cpu.cpuid_direct_residual' 'direct_query=hardware_only residual=1 mitigation=procctl_cosmetic_only'
$procEnvCount = 0
try { $procEnvCount = @(Get-ChildItem Env: | Where-Object { $_.Name -like 'PROCESSOR_*' }).Count } catch { }
Add-Info 'cpu.env_processor_residual' ('vars=' + $procEnvCount + ' residual=hardware_only')
Add-Info 'memory.spd_direct_residual' 'interface=smbus_i2c range=0x50-0x57 hardware_only=True residual=1 mitigation=type17_smbios_only'

# Battery: SMBIOS Type 22 and battery interface serial/unique ID.
$t22 = @([FullAuditNative]::SmbiosType22())
Add-List 'battery.smbios_type22_info' ('present=' + [bool]((@($t22 | Where-Object { (TrimVal ([string]$_)) -ne '' })).Count -gt 0) +
    ' location_sha8=' + (Sha8 $t22[0]) + ' mfg_sha8=' + (Sha8 $t22[1]) + ' date_sha8=' + (Sha8 $t22[2]) +
    ' serial_sha8=' + (Sha8 $t22[3]) + ' device_sha8=' + (Sha8 $t22[4]) + ' chemistry_sha8=' + (Sha8 $t22[5]) +
    ' residual=type22_strings_covered_on_laptop_only')
$battStatic = @()
try { $battStatic = @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryStaticData -ErrorAction SilentlyContinue) } catch { }
$battWin32 = @()
try { $battWin32 = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) } catch { }
$battVals = @()
$battFieldCount = 0
foreach ($b in $battStatic) {
    foreach ($pn in @('SerialNumber', 'UniqueID', 'ManufactureName', 'DeviceName', 'Chemistry')) {
        $pp = $b.PSObject.Properties[$pn]
        if ($null -ne $pp -and $null -ne $pp.Value) {
            $battFieldCount++
            $battVals += ($pn + '=' + (Sha8 ([string]$pp.Value)))
        }
    }
}
Add-List 'battery.interface_info' ('battery_static_devices=' + $battStatic.Count + ' win32_battery=' + $battWin32.Count +
    ' fields=' + $battFieldCount + ' fields_sha8=' + (Sha8 ((@($battVals | Sort-Object)) -join '|')) +
    ' residual=battery_interface_serial_unique_id_not_rewritten')

# ---------------------------------------------------------------------------
# GPU
# ---------------------------------------------------------------------------
$gpu = $null
try { $gpu = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.PNPDeviceID -like 'PCI\*' } | Select-Object -First 1 } catch { }
if ($null -ne $gpu) {
    $gpuClassGuid = '{4d36e968-e325-11ce-bfc1-08002be10318}'
    $gpuPnp = [string]$gpu.PNPDeviceID
    Add-Info 'gpu.name_driver_info' ('name_sha8=' + (Sha8 ([string]$gpu.Name)) +
        ' mfg_sha8=' + (Sha8 ([string]$gpu.AdapterCompatibility)) +
        ' driver_version_sha8=' + (Sha8 ([string]$gpu.DriverVersion)) +
        ' driver_date_sha8=' + (Sha8 ([string]$gpu.DriverDate)) +
        ' residual=driver_version_date_vendor_kernel')
    Add-Info 'gpu.pnp_path_residual' ('pnp_sha8=' + (Sha8 $gpuPnp) + ' pnp_len=' + $gpuPnp.Length + ' residual=kernel_enumerated_active_key_path')

    $pnpPci = ''
    if ($gpuPnp -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') { $pnpPci = ($Matches[1] + ':' + $Matches[2]).ToUpperInvariant() }
    $gpuRegPci = ''; $gpuHwIds = @(); $gpuClassKey = $null
    $gpuKey = $null
    if ($gpuPnp -match '^(PCI\\[^\\]+)') {
        try {
            $devKey = Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI' ($Matches[1] -replace '^PCI\\', '')
            $gpuInst = @(Get-ChildItem -LiteralPath $devKey -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($gpuInst.Count -gt 0) {
                $gpuKey = $gpuInst[0]
                foreach ($vn in @('HardwareID', 'CompatibleIDs')) {
                    try {
                        $rv = (Get-ItemProperty -LiteralPath $gpuInst[0].PSPath -Name $vn -ErrorAction Stop).$vn
                        foreach ($x in @($rv)) { if ($null -ne $x) { $gpuHwIds += [string]$x } }
                    } catch { }
                }
            }
        } catch { }
    }
    foreach ($id in $gpuHwIds) {
        if ($id -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') { $gpuRegPci = ($Matches[1] + ':' + $Matches[2]).ToUpperInvariant(); break }
    }
    $classRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $gpuClassGuid
    $classCandidates = @()
    try { $classCandidates = @(Get-ChildItem $classRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' }) } catch { }
    if ($gpuRegPci) {
        foreach ($ck in $classCandidates) {
            try {
                $md = [string](Get-ItemProperty -LiteralPath $ck.PSPath -Name MatchingDeviceId -ErrorAction Stop).MatchingDeviceId
                if ($md -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})' -and (($Matches[1] + ':' + $Matches[2]).ToUpperInvariant() -eq $gpuRegPci)) { $gpuClassKey = $ck; break }
            } catch { }
        }
    }
    if ($null -eq $gpuClassKey -and $classCandidates.Count -gt 0) { $gpuClassKey = $classCandidates[0] }
    $pnpPciSha = if ($pnpPci) { Sha8 $pnpPci } else { '-' }
    $regPciSha = if ($gpuRegPci) { Sha8 $gpuRegPci } else { '-' }
    Add-Info 'gpu.pci_ids_residual' ('pnp_pci_sha8=' + $pnpPciSha + ' reg_pci_sha8=' + $regPciSha +
        ' differs=' + [bool]($pnpPci -and $gpuRegPci -and ($pnpPci -ne $gpuRegPci)) +
        ' hwid_count=' + $gpuHwIds.Count + ' residual=direct_pci_config_space')
    if ($null -ne $gpuClassKey) {
        $cp = $null
        try { $cp = Get-ItemProperty -LiteralPath $gpuClassKey.PSPath -ErrorAction Stop } catch { }
        if ($null -ne $cp) {
            $regChecks = 0; $regMatched = 0
            foreach ($pair in @(
                @([string]$gpu.Name, [string]$cp.DriverDesc),
                @([string]$gpu.VideoProcessor, [string]$cp.'HardwareInformation.ChipType'),
                @([string]$gpu.Name, [string]$cp.'HardwareInformation.AdapterString'))) {
                $regChecks++
                if ((TrimVal $pair[0]) -ceq (TrimVal $pair[1])) { $regMatched++ }
            }
            if ($gpuRegPci) {
                $regChecks++
                try {
                    $md = [string]$cp.MatchingDeviceId
                    $mdOk = ($md -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})' -and (($Matches[1] + ':' + $Matches[2]).ToUpperInvariant() -eq $gpuRegPci))
                    if ($mdOk) { $regMatched++ }
                } catch { }
            }
            Res 'gpu.registry_consistency' ($regMatched -eq $regChecks) ('checks=' + $regChecks + ' matched=' + $regMatched)
            Add-Info 'gpu.vbios_registry_info' ('bios_sha8=' + (Sha8 ([string]$cp.'HardwareInformation.BiosString')) +
                ' vbios_version_sha8=' + (Sha8 ((@($cp.VideoBiosVersion)) -join '|')) +
                ' vbios_date_sha8=' + (Sha8 ([string]$cp.VideoBiosDate)))
        } else {
            Add-Info 'gpu.registry_consistency' 'class_key_unreadable=True'
            Add-Info 'gpu.vbios_registry_info' 'available=False'
        }
    } else {
        Add-Info 'gpu.registry_consistency' 'class_key_missing=True'
        Add-Info 'gpu.vbios_registry_info' 'available=False'
    }

    # Reachable GPU UUID copies (same roots as CfgCtl/consistency-check).
    function Test-GpuUuidValueName([string]$name) {
        if ($null -eq $name) { return $false }
        $norm = ([string]$name).ToLowerInvariant() -replace '[ _\-\.]', ''
        return $norm -in @('uuid','gpuuid','gpuguid','adapteruuid','adapterguid','deviceuuid','deviceguid','usermodedriverguid','clientuuid','persistenceidentifier','chipsetmatchid','hardwareinformationgpuuid','hardwareinformationadapteruuid','hardwareinformationdeviceuuid')
    }
    function Test-GpuUuidProtectedName([string]$name) {
        if ($null -eq $name) { return $false }
        return ([string]$name).ToLowerInvariant() -in @('containerid','parentidprefix','classguid','driver','service','netcfginstanceid')
    }
    function Convert-GpuRegValueTexts($val) {
        $texts = New-Object System.Collections.ArrayList
        if ($null -eq $val) { return @() }
        if ($val -is [byte[]]) {
            $t = [FullAuditNative]::Utf16Z($val, 0, $val.Length)
            if ($t) { [void]$texts.Add($t) }
        } elseif ($val -is [string]) {
            if ($val) { [void]$texts.Add($val) }
        } elseif ($val -is [System.Array]) {
            foreach ($item in $val) { if ($item -is [string] -and $item) { [void]$texts.Add($item) } }
        } else { [void]$texts.Add([string]$val) }
        return $texts.ToArray()
    }
    $script:gpuUuidCount = 0
    $script:gpuUuidCanonical = $true
    $script:gpuUuidV4 = $true
    $script:gpuUuidHashes = New-Object System.Collections.ArrayList
    $script:gpuUuidDistinct = @{}
    $script:gpuNvCache = 0
    $script:gpuNvHashes = New-Object System.Collections.ArrayList
    function Add-GpuUuidText([string]$text, [string]$surface) {
        if (-not $text) { return }
        $script:gpuUuidCount++
        if (-not [FullAuditNative]::IsCanonicalUuidText($text, $true)) { $script:gpuUuidCanonical = $false; return }
        if (-not [FullAuditNative]::IsDerivedV4UuidText($text)) { $script:gpuUuidV4 = $false }
        $norm = $text.ToUpperInvariant().Trim('{','}')
        $script:gpuUuidDistinct[$norm] = $true
        [void]$script:gpuUuidHashes.Add($norm)
    }
    function Scan-GpuUuidKey([string]$surface, [string]$path) {
        $up = $null
        try { $up = Get-ItemProperty -LiteralPath $path -ErrorAction Stop } catch { return }
        if ($null -eq $up) { return }
        foreach ($prop in $up.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            if (Test-GpuUuidProtectedName $prop.Name) { continue }
            $texts = @(Convert-GpuRegValueTexts $prop.Value)
            $joined = ($texts | Where-Object { $_ }) -join "`n"
            if ($surface -like 'nvidia_*' -and $joined) {
                $isCacheName = $prop.Name -in @('ClientUUID','PersistenceIdentifier','ChipsetMatchID')
                if ($isCacheName -or $joined -match '(?i)(?<![A-Za-z0-9])GPU-') {
                    $script:gpuNvCache++
                    [void]$script:gpuNvHashes.Add((Sha8 $joined))
                }
            }
            foreach ($text in $texts) {
                if (-not $text) { continue }
                $foundToken = $false
                foreach ($m in [regex]::Matches($text, '(?i)(?<![A-Za-z0-9])GPU-')) {
                    $foundToken = $true
                    $start = $m.Index + 4
                    if ($start + 36 -le $text.Length) {
                        $cand = $text.Substring($start, 36)
                        $bOk = (($start + 36) -ge $text.Length) -or (-not [char]::IsLetterOrDigit($text[$start + 36]))
                        if ($bOk -and [FullAuditNative]::IsCanonicalUuidText($cand, $false)) { Add-GpuUuidText $cand $surface }
                        else { $script:gpuUuidCount++; $script:gpuUuidCanonical = $false }
                    } else { $script:gpuUuidCount++; $script:gpuUuidCanonical = $false }
                }
                if ($foundToken) { continue }
                if (-not (Test-GpuUuidValueName $prop.Name)) { continue }
                $trim = $text.Trim()
                if (-not $trim) { continue }
                if ([FullAuditNative]::IsCanonicalUuidText($trim, $true)) { Add-GpuUuidText $trim $surface }
                elseif (($prop.Name -ieq 'UserModeDriverGUID') -or (($trim.Length -eq 36 -or $trim.Length -eq 38) -and $trim.Contains('-'))) { $script:gpuUuidCount++; $script:gpuUuidCanonical = $false }
            }
        }
    }
    try {
        $enumPciRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
        foreach ($dk in @(Get-ChildItem -LiteralPath $enumPciRoot -ErrorAction SilentlyContinue)) {
            foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue)) {
                $ig = ''
                try { $ig = [string](Get-ItemProperty -LiteralPath $ik.PSPath -Name 'ClassGUID' -ErrorAction Stop).ClassGUID } catch { }
                if ($ig -ine $gpuClassGuid) { continue }
                Scan-GpuUuidKey 'enum_instances' $ik.PSPath
                $dpPath = Join-Path $ik.PSPath 'Device Parameters'
                if (Test-Path -LiteralPath $dpPath) { Scan-GpuUuidKey 'enum_device_params' $dpPath }
            }
        }
        foreach ($ckk in @(Get-ChildItem -LiteralPath $classRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' })) { Scan-GpuUuidKey 'display_class' $ckk.PSPath }
        $allVideoRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Video'
        foreach ($vk in @(Get-ChildItem -LiteralPath $allVideoRoot -ErrorAction SilentlyContinue)) {
            foreach ($sk in @(Get-ChildItem -LiteralPath $vk.PSPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d' })) { Scan-GpuUuidKey 'control_video' $sk.PSPath }
        }
        foreach ($ns in @(
            'HKLM:\SOFTWARE\NVIDIA Corporation\Global',
            'HKLM:\SOFTWARE\NVIDIA Corporation\Global\CoProcManager',
            'HKLM:\SOFTWARE\WOW6432Node\NVIDIA Corporation\Global',
            'HKLM:\SOFTWARE\WOW6432Node\NVIDIA Corporation\Global\CoProcManager')) {
            if (Test-Path -LiteralPath $ns) { Scan-GpuUuidKey 'nvidia' $ns }
        }
    } catch { }
    $distinctCount = @($script:gpuUuidDistinct.Keys).Count
    $sortedHash = @($script:gpuUuidHashes | Sort-Object -Unique)
    $uuidHash = if ($sortedHash.Count -gt 0) { Sha8 ($sortedHash -join '|') } else { '-' }
    Add-Info 'gpu.uuid_copies' ('copies=' + $script:gpuUuidCount + ' distinct=' + $distinctCount +
        ' sha8=' + $uuidHash + ' canonical=' + $script:gpuUuidCanonical + ' derived_v4=' + $script:gpuUuidV4 +
        ' state=' + $(if ($cfgActive) { 'active' } else { 'original' }) + ' residual=live_kernel_driver_uuid')
    if ($script:gpuUuidCount -gt 0) {
        Res 'gpu.uuid_canonical' ([bool]$script:gpuUuidCanonical) ('copies=' + $script:gpuUuidCount + ' canonical=' + $script:gpuUuidCanonical + ' derived_v4=' + $script:gpuUuidV4)
    } else {
        Add-Info 'gpu.uuid_canonical' 'copies=0'
    }
    $nvHash = if ($script:gpuNvHashes.Count -gt 0) { (@($script:gpuNvHashes | Sort-Object -Unique) -join ',') } else { '-' }
    Add-Info 'gpu.uuid_vendor_caches' ('values=' + $script:gpuNvCache + ' sha8=' + $nvHash + ' residual=vendor_cache_partial')
    Add-Info 'gpu.live_uuid_residual' 'kernel_graphics_driver=residual dxgi=residual nvapi=residual nvml=residual state=' + $(if ($cfgActive) { 'active' } else { 'original' })

    # Vendor board serial / AMD unique_id / NVML residual inventory.
    $gpuVendorCount = 0; $gpuVendorHashes = @()
    function Scan-GpuVendorIdKey([string]$path) {
        $up = $null
        try { $up = Get-ItemProperty -LiteralPath $path -ErrorAction Stop } catch { return }
        if ($null -eq $up) { return }
        foreach ($prop in $up.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            if ($prop.Name -match '(?i)board.?serial|serial.?number|unique.?id|uniqueid|adapter.?serial|boardserial') {
                $script:gpuVendorCount++
                $v = $prop.Value
                if ($v -is [byte[]]) { $script:gpuVendorHashes += ($prop.Name + '=' + (Sha8Bytes $v)) }
                elseif ($null -ne $v) { $script:gpuVendorHashes += ($prop.Name + '=' + (Sha8 ([string]$v))) }
            }
        }
    }
    $script:gpuVendorCount = 0
    $script:gpuVendorHashes = @()
    try {
        foreach ($dk in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI' -ErrorAction SilentlyContinue)) {
            foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue)) {
                $ig = ''
                try { $ig = [string](Get-ItemProperty -LiteralPath $ik.PSPath -Name 'ClassGUID' -ErrorAction Stop).ClassGUID } catch { }
                if ($ig -ine $gpuClassGuid) { continue }
                Scan-GpuVendorIdKey $ik.PSPath
                $dp = Join-Path $ik.PSPath 'Device Parameters'
                if (Test-Path -LiteralPath $dp) { Scan-GpuVendorIdKey $dp }
            }
        }
        foreach ($ckk in @(Get-ChildItem -LiteralPath $classRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' })) { Scan-GpuVendorIdKey $ckk.PSPath }
        foreach ($vk in @(Get-ChildItem -LiteralPath $allVideoRoot -ErrorAction SilentlyContinue)) {
            foreach ($sk in @(Get-ChildItem -LiteralPath $vk.PSPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d' })) { Scan-GpuVendorIdKey $sk.PSPath }
        }
        foreach ($nv in @(
            'HKLM:\SOFTWARE\NVIDIA Corporation\Global',
            'HKLM:\SOFTWARE\NVIDIA Corporation\Global\CoProcManager',
            'HKLM:\SOFTWARE\WOW6432Node\NVIDIA Corporation\Global',
            'HKLM:\SOFTWARE\WOW6432Node\NVIDIA Corporation\Global\CoProcManager',
            'HKLM:\SOFTWARE\AMD', 'HKLM:\SOFTWARE\WOW6432Node\AMD')) {
            if (Test-Path -LiteralPath $nv) { Scan-GpuVendorIdKey $nv }
        }
    } catch { }
    Add-List 'gpu.board_serial_uniqueid_info' ('values=' + $script:gpuVendorCount + ' sha8=' + (Sha8 ((@($script:gpuVendorHashes | Sort-Object)) -join '|')) +
        ' residual=nvidia_board_serial_nvml_and_amd_unique_id_hardware')
} else {
    Add-Info 'gpu.name_driver_info' 'physical_pci_gpu=False'
    Add-Info 'gpu.pnp_path_residual' 'physical_pci_gpu=False'
    Add-Info 'gpu.pci_ids_residual' 'physical_pci_gpu=False'
    Add-Info 'gpu.registry_consistency' 'physical_pci_gpu=False'
    Add-Info 'gpu.vbios_registry_info' 'physical_pci_gpu=False'
    Add-Info 'gpu.uuid_copies' 'physical_pci_gpu=False'
    Add-Info 'gpu.uuid_canonical' 'physical_pci_gpu=False'
    Add-Info 'gpu.uuid_vendor_caches' 'physical_pci_gpu=False'
    Add-Info 'gpu.live_uuid_residual' 'physical_pci_gpu=False residual=live_kernel_driver_uuid'
    Add-List 'gpu.board_serial_uniqueid_info' 'physical_pci_gpu=False residual=nvidia_board_serial_nvml_and_amd_unique_id_hardware'
}

# ---------------------------------------------------------------------------
# Monitors / EDID
# ---------------------------------------------------------------------------
$monIndex = 0
$binaryEdidCount = 0
$monKeyNames = @()
try {
    $dispRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY'
    foreach ($dk in @(Get-ChildItem -LiteralPath $dispRoot -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
        foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
            $dpKey = Join-Path $ik.PSPath 'Device Parameters'
            $edid = $null
            try { $edid = (Get-ItemProperty -LiteralPath $dpKey -Name EDID -ErrorAction Stop).EDID } catch { }
            if (-not ($edid -is [byte[]]) -or $edid.Length -lt 128) {
                # Count binary EDID copies elsewhere in the instance tree.
                try {
                    $up = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction Stop
                    foreach ($prop in $up.PSObject.Properties) {
                        if ($prop.Name -eq 'EDID' -and $prop.Value -is [byte[]]) { $binaryEdidCount++ }
                    }
                } catch { }
                continue
            }
            $monIndex++
            $monKeyNames += ([string]$dk.PSChildName + '\' + [string]$ik.PSChildName)
            $hdrOk = $true
            $hdr = @(0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x00)
            for ($i = 0; $i -lt 8; $i++) { if ($edid[$i] -ne $hdr[$i]) { $hdrOk = $false; break } }
            $sum = 0; for ($i = 0; $i -lt 128; $i++) { $sum += [int]$edid[$i] }
            $chkOk = (($sum % 256) -eq 0)
            $v = ([int]$edid[8] -shl 8) -bor [int]$edid[9]
            $mfg = '' + [char](64 + (($v -shr 10) -band 0x1F)) + [char](64 + (($v -shr 5) -band 0x1F)) + [char](64 + ($v -band 0x1F))
            $mfgOk = ($mfg -match '^[A-Z]{3}$')
            $prod = [int]$edid[10] -bor ([int]$edid[11] -shl 8)
            $expHwid = $mfg + ('{0:X4}' -f $prod)
            $week = [int]$edid[16]; $year = 1990 + [int]$edid[17]
            $dateOk = ($week -le 54 -and $year -ge 2000 -and $year -le 2100)
            Res 'monitor.edid_header' $hdrOk ('idx=' + $monIndex + ' header_ok=' + $hdrOk)
            Res 'monitor.edid_checksum' $chkOk ('idx=' + $monIndex + ' checksum_ok=' + $chkOk)
            Res 'monitor.edid_mfg_date' ($mfgOk -and $dateOk) ('idx=' + $monIndex + ' mfg_valid=' + $mfgOk + ' date_valid=' + $dateOk)
            $pnpIds = @()
            foreach ($vn in @('HardwareID', 'CompatibleIDs')) {
                try {
                    $pv = (Get-ItemProperty -LiteralPath $ik.PSPath -Name $vn -ErrorAction Stop).$vn
                    if ($null -ne $pv) { foreach ($x in @($pv)) { if ($null -ne $x) { $pnpIds += [string]$x } } }
                } catch { }
            }
            if ($pnpIds.Count -gt 0) {
                $hwidOk = $false
                $hwidRx = '(?i)^(MONITOR|DISPLAY)\\' + [regex]::Escape($expHwid) + '$'
                foreach ($p in $pnpIds) { if ($p -match $hwidRx) { $hwidOk = $true } }
                Res 'monitor.edid_hwid_matches_pnp' $hwidOk ('idx=' + $monIndex + ' hwid_match=' + $hwidOk)
            } else {
                Add-Info 'monitor.edid_hwid_matches_pnp' ('idx=' + $monIndex + ' pnp_ids=0')
            }
            $ov = $null
            $ovPaths = @((Join-Path $ik.PSPath 'EDID_OVERRIDE'))
            $drv = ''
            try { $drv = [string](Get-ItemProperty -LiteralPath $ik.PSPath -Name Driver -ErrorAction Stop).Driver } catch { }
            if ($drv) {
                $ovPaths += (Join-Path ('HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $drv) 'EDID_OVERRIDE')
                try {
                    $matchingId = [string](Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $drv) -Name 'MatchingDeviceId' -ErrorAction Stop).MatchingDeviceId
                    if ($matchingId -match '(?i)^monitor\\([A-Z0-9]{7})$') {
                        Res 'monitor.edid_hwid_matches_pnp' (($Matches[1].ToUpperInvariant()) -ceq $expHwid) ('idx=' + $monIndex + ' class_matching_hwid_match=' + (($Matches[1].ToUpperInvariant()) -ceq $expHwid))
                    }
                } catch { }
            }
            foreach ($ovp in $ovPaths) {
                try {
                    $cand = (Get-ItemProperty -LiteralPath $ovp -Name 0 -ErrorAction Stop).'0'
                    if ($cand -is [byte[]] -and $cand.Length -eq 128) { $ov = $cand; break }
                } catch { }
            }
            if ($null -ne $ov) {
                $ovSum = 0; for ($i = 0; $i -lt 128; $i++) { $ovSum += [int]$ov[$i] }
                $same = ([Convert]::ToBase64String($ov) -eq [Convert]::ToBase64String([byte[]]$edid[0..127]))
                Res 'monitor.override_matches_edid' ($same -and (($ovSum % 256) -eq 0)) ('idx=' + $monIndex + ' override_matches_edid=' + $same + ' override_checksum_ok=' + (($ovSum % 256) -eq 0))
            } elseif ($edidActive) {
                Res 'monitor.override_matches_edid' $false ('idx=' + $monIndex + ' override_present=False edid_journal_active=True')
            } else {
                Add-Info 'monitor.override_matches_edid' ('idx=' + $monIndex + ' override_present=False edid_journal_active=False')
            }
            Add-Info 'monitor.edid_extension_residual' ('idx=' + $monIndex + ' ext_blocks=' + [int]$edid[126] + ' residual=extension_descriptors_untouched')
            # EDID identity fields: numeric serial (offset 12..15), text
            # descriptors 0xFC (model name) / 0xFF (serial), manufacturer/
            # product code/week/year (hashes only).
            $numSerial = [BitConverter]::ToUInt32([byte[]]$edid, 12)
            $textSerials = @()
            $modelNames = @()
            foreach ($off in @(54, 72, 90, 108)) {
                if ($off + 18 -gt 128) { continue }
                if ([int]$edid[$off] -eq 0 -and [int]$edid[$off + 1] -eq 0 -and [int]$edid[$off + 2] -eq 0) {
                    $tag = [int]$edid[$off + 3]
                    $sb = New-Object System.Text.StringBuilder
                    for ($k = 5; $k -lt 18; $k++) {
                        $c = [int]$edid[$off + $k]
                        if ($c -eq 0 -or $c -eq 0x0A) { break }
                        if ($c -ge 0x20 -and $c -lt 0x7F) { [void]$sb.Append([char]$c) }
                    }
                    $txt = $sb.ToString().Trim()
                    if ($tag -eq 0xFC -and $txt) { $modelNames += $txt }
                    elseif ($tag -eq 0xFF -and $txt) { $textSerials += $txt }
                }
            }
            Add-List 'monitor.edid_serial_info' ('idx=' + $monIndex + ' numeric_serial_sha8=' + (Sha8 ($numSerial.ToString('X8'))) +
                ' product_code_sha8=' + (Sha8 $expHwid) + ' mfg_sha8=' + (Sha8 $mfg) +
                ' model_name_count=' + $modelNames.Count + ' model_name_sha8=' + (Sha8 ((@($modelNames | Sort-Object)) -join '|')) +
                ' text_serial_count=' + $textSerials.Count + ' text_serial_sha8=' + (Sha8 ((@($textSerials | Sort-Object)) -join '|')) +
                ' week=' + $week + ' year=' + $year + ' coverage=edid_block0_serial_and_model_text')
        }
    }
    # Count binary EDID copies in Device Parameters and class keys.
    foreach ($dk in @(Get-ChildItem -LiteralPath $dispRoot -ErrorAction SilentlyContinue)) {
        foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue)) {
            $dpKey = Join-Path $ik.PSPath 'Device Parameters'
            foreach ($kp in @($ik.PSPath, $dpKey)) {
                try {
                    $up = Get-ItemProperty -LiteralPath $kp -ErrorAction Stop
                    foreach ($prop in $up.PSObject.Properties) {
                        if ($prop.Name -eq 'EDID' -and $prop.Value -is [byte[]] -and $prop.Value.Length -ge 128) { $binaryEdidCount++ }
                    }
                } catch { }
            }
        }
    }
    Add-Info 'monitor.binary_edid_copies_residual' ('binary_edid_values=' + $binaryEdidCount + ' keys=' + $monKeyNames.Count + ' residual=properties_and_binary_copies_untouched')
    if ($monKeyNames.Count -gt 0) {
        $mk = (@($monKeyNames | Sort-Object) -join '|')
        Add-Info 'monitor.pnp_path_residual' ('instances=' + $monKeyNames.Count + ' keypath_sha8=' + (Sha8 $mk) + ' residual=edid_keyed_active_path')
    } else {
        Add-Info 'monitor.pnp_path_residual' 'instances=0'
    }
} catch {
    Add-Info 'monitor.edid_header' 'error=inspect_failed'
    Add-Info 'monitor.edid_checksum' 'error=inspect_failed'
    Add-Info 'monitor.edid_mfg_date' 'error=inspect_failed'
    Add-Info 'monitor.edid_hwid_matches_pnp' 'error=inspect_failed'
    Add-Info 'monitor.override_matches_edid' 'error=inspect_failed'
    Add-Info 'monitor.edid_extension_residual' 'error=inspect_failed'
    Add-List 'monitor.edid_serial_info' 'error=inspect_failed'
    Add-Info 'monitor.binary_edid_copies_residual' 'error=inspect_failed'
    Add-Info 'monitor.pnp_path_residual' 'error=inspect_failed'
}

# ---------------------------------------------------------------------------
# Network / adapters / ARP / profiles / cache
# ---------------------------------------------------------------------------
$netClassRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
$netClassByGuid = @{}
try {
    foreach ($ckp in @(Get-ChildItem -LiteralPath $netClassRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
        try {
            $pp = Get-ItemProperty -LiteralPath $ckp.PSPath -ErrorAction Stop
            $ckGuid = Normalize-NetGuid ([string]$pp.NetCfgInstanceId)
            if ($ckGuid) { $netClassByGuid[$ckGuid] = @{ Path = $ckp.PSPath; Props = $pp } }
        } catch { }
    }
} catch { }
$cimAdapterPerm = @{}
try {
    foreach ($cna in @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetAdapter -ErrorAction SilentlyContinue)) {
        $gkey = Normalize-NetGuid ([string]$cna.InterfaceGuid)
        if ($gkey) { $cimAdapterPerm[$gkey] = [string]$cna.PermanentAddress }
    }
} catch { }

$adapters = @()
try { $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' } | Sort-Object Name) } catch { }
$permAdapters = 0; $permPresent = 0; $permDiff = 0; $permSpoof = 0; $permCimChecked = 0; $permCimMatch = 0
$ndisOidChecked = 0; $ndisOidCurrentChecked = 0; $ndisOidCurrentMatch = 0; $ndisOidPermChecked = 0; $ndisOidPermMatch = 0
$adapterIdx = 0
$pnpPathHashes = @()
$guidPresent = 0; $guidMatch = 0
$nicHwValues = @()
foreach ($na in $adapters) {
    $adapterIdx++
    $nameHash = Sha8 ([string]$na.Name)
    $mac = (([string]$na.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $naGuid = Normalize-NetGuid ([string]$na.InterfaceGuid)
    if ($naGuid) { $guidPresent++ }
    $ckInfo = $null
    if ($naGuid -and $netClassByGuid.ContainsKey($naGuid)) {
        $ckInfo = $netClassByGuid[$naGuid]
        $guidMatch++
    }
    $wifi = Test-WirelessNetAdapter $na
    $bt = Test-BluetoothNetAdapter $na
    $virt = Test-VirtualNetAdapter $na
    $laaClass = Test-LaaClassNetAdapter $na
    $naddr = ''
    if ($null -ne $ckInfo) { $naddr = [string]$ckInfo.Props.NetworkAddress }
    if ($naddr) {
        $naddrNorm = (($naddr -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())
        $liveMatches = ($mac.Length -eq 12 -and $mac -ceq $naddrNorm)
        $bits = Get-MacBits $mac
        $nbits = Get-MacBits $naddrNorm
        $classOk = if ($laaClass) { [bool]$bits.laa } else { [bool]$bits.global }
        $naddrClassOk = if ($laaClass) { [bool]$nbits.laa } else { [bool]$nbits.global }
        if (-not $liveMatches -and ($bt -or $virt)) {
            Add-Info 'net.adapter.mac_policy' ('idx=' + $adapterIdx + ' name_sha8=' + $nameHash + ' driver_ignored_keyword=1 bluetooth=' + $bt + ' virtual=' + $virt + ' wireless=' + $wifi + ' residual=documented')
        } else {
            Res 'net.adapter.mac_policy' ($liveMatches -and $classOk -and $naddrClassOk) ('idx=' + $adapterIdx + ' name_sha8=' + $nameHash + ' mac_eq_networkaddress=' + $liveMatches +
                ' class_bits_ok=' + $classOk + ' networkaddress_class_ok=' + $naddrClassOk + ' wireless=' + $wifi + ' bluetooth=' + $bt + ' virtual=' + $virt)
        }
        $ndiDefault = ''
        if ($null -ne $ckInfo) {
            try {
                $ndiPath = ($ckInfo.Path.TrimEnd([char]'\') + '\Ndi\Params\NetworkAddress')
                $ndi = Get-ItemProperty -LiteralPath $ndiPath -ErrorAction SilentlyContinue
                if ($ndi -and $ndi.default) { $ndiDefault = [string]$ndi.default }
            } catch { }
        }
        if ($ndiDefault) {
            Res 'net.adapter.ndi_default_matches' ((TrimVal $ndiDefault) -ceq (TrimVal $naddr)) ('idx=' + $adapterIdx + ' ndi_default_matches_networkaddress=' + ((TrimVal $ndiDefault) -ceq (TrimVal $naddr)))
        } else {
            Add-Info 'net.adapter.ndi_default_matches' ('idx=' + $adapterIdx + ' ndi_default_present=False')
        }
    } else {
        Add-Info 'net.adapter.mac_policy' ('idx=' + $adapterIdx + ' name_sha8=' + $nameHash + ' networkaddress_absent=1 wireless=' + $wifi + ' bluetooth=' + $bt + ' virtual=' + $virt + ' residual=original_or_unsupported')
        Add-Info 'net.adapter.ndi_default_matches' ('idx=' + $adapterIdx + ' networkaddress_absent=1')
    }

    # NDIS PermanentAddress / CIM / native MIB_IF_ROW2 evidence (hashes/booleans only).
    $permAdapters++
    $cur = $mac
    $perm = (([string]$na.PermanentAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    $permOk = ($perm.Length -eq 12)
    if ($permOk) { $permPresent++ }
    $spoofTarget = $naddr
    if (-not $spoofTarget -and $permOk) { $spoofTarget = $cur }
    $permMatchesSpoof = [bool]($permOk -and $spoofTarget.Length -eq 12 -and $perm -eq (($spoofTarget -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()))
    if ($permMatchesSpoof) { $permSpoof++ }
    $cimPerm = ''
    $permCimOk = $false
    if ($naGuid -and $cimAdapterPerm.ContainsKey($naGuid)) {
        $permCimChecked++
        $cimPerm = (([string]$cimAdapterPerm[$naGuid]) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        if ($permOk -and $cimPerm.Length -eq 12 -and $cimPerm -eq $perm) { $permCimMatch++; $permCimOk = $true }
    }
    if ($permOk -and $perm -ne $cur) { $permDiff++ }
    $row2 = ''
    try { $row2 = [FullAuditNative]::IfRow2Info([int]$na.ifIndex) } catch { $row2 = 'ok=0 err=exception' }
    $r2 = Parse-Tokens $row2
    $r2Ok = Get-BoolToken $r2 'ok'
    $r2CurrentMatch = $false; $r2PermMatch = $false
    $r2CurSha = '-'; $r2PermSha = '-'
    if ($r2Ok) {
        $ndisOidChecked++
        if ($r2.ContainsKey('current_sha8')) { $r2CurSha = $r2['current_sha8'] }
        if ($r2.ContainsKey('permanent_sha8')) { $r2PermSha = $r2['permanent_sha8'] }
        if ($mac.Length -eq 12) {
            $ndisOidCurrentChecked++
            $curHash = Sha8Bytes (Get-HexBytes $mac)
            $r2CurrentMatch = ($r2CurSha -ceq $curHash)
            if ($r2CurrentMatch) { $ndisOidCurrentMatch++ }
        }
        if ($permOk) {
            $ndisOidPermChecked++
            $permHash = Sha8Bytes (Get-HexBytes $perm)
            $r2PermMatch = ($r2PermSha -ceq $permHash)
            if ($r2PermMatch) { $ndisOidPermMatch++ }
        }
    }
    Add-Info 'net.permanent_address_residual' ('idx=' + $adapterIdx + ' name_sha8=' + $nameHash + ' present=' + $permOk + ' differs=' + [bool]($permOk -and $perm -ne $cur) +
        ' matches_spoof=' + $permMatchesSpoof + ' matches_cim=' + $permCimOk +
        ' ndis_oid_ok=' + $r2Ok + ' ndis_oid_current_sha8=' + $r2CurSha + ' ndis_oid_permanent_sha8=' + $r2PermSha +
        ' source=ndis_miniport_cache writable=False residual=documented')

    $pnpPathHash = Sha8 ([string]$na.PNPDeviceID)
    $pnpPathHashes += $pnpPathHash

    if ($null -ne $ckInfo) {
        foreach ($vn in @('ComponentId', 'MatchingDeviceId', 'DriverDesc', 'ProviderName')) {
            $val = [string]$ckInfo.Props.$vn
            if ($val) { $nicHwValues += $val }
        }
    }
    Add-Info 'net.pnp_path_residual' ('idx=' + $adapterIdx + ' pnp_sha8=' + $pnpPathHash + ' pnp_len=' + ([string]$na.PNPDeviceID).Length + ' residual=kernel_enumerated')
}
Add-Info 'net.permanent_summary' ('adapters=' + $permAdapters + ' present=' + $permPresent + ' differs=' + $permDiff +
    ' matches_spoof=' + $permSpoof + ' cim_checked=' + $permCimChecked + ' cim_matches=' + $permCimMatch +
    ' ndis_oid_checked=' + $ndisOidChecked + ' ndis_oid_current_checked=' + $ndisOidCurrentChecked + ' ndis_oid_current_matches=' + $ndisOidCurrentMatch +
    ' ndis_oid_permanent_checked=' + $ndisOidPermChecked + ' ndis_oid_permanent_matches=' + $ndisOidPermMatch +
    ' source=ndis_miniport_cache writable=False')
if ($ndisOidChecked -gt 0) {
    $curOkAll = ($ndisOidCurrentChecked -eq 0) -or ($ndisOidCurrentMatch -eq $ndisOidCurrentChecked)
    $permOkAll = ($ndisOidPermChecked -eq 0) -or ($ndisOidPermMatch -eq $ndisOidPermChecked)
    Res 'net.ndis_oid_corroboration' ($curOkAll -and $permOkAll) ('checked=' + $ndisOidChecked +
        ' current_checked=' + $ndisOidCurrentChecked + ' current_matches=' + $ndisOidCurrentMatch +
        ' permanent_checked=' + $ndisOidPermChecked + ' permanent_matches=' + $ndisOidPermMatch + ' source=GetIfEntry2_MIB_IF_ROW2')
} else {
    Add-Info 'net.ndis_oid_corroboration' 'checked=0 native_probe=unavailable residual=documented'
}

# Registry override flags (class NetworkAddress + NDI default + bogus PermanentAddress values).
$netClassCount = 0; $netOverrideKeys = 0; $netNdiDefaults = 0; $netBogusPermanent = 0
try {
    foreach ($ckp in @(Get-ChildItem -LiteralPath $netClassRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
        $netClassCount++
        $pp = Get-ItemProperty -LiteralPath $ckp.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $pp) { continue }
        $naVal = [string]$pp.NetworkAddress
        if ($naVal) { $netOverrideKeys++ }
        if ($null -ne $pp.PSObject.Properties['PermanentAddress'] -and $pp.PermanentAddress) { $netBogusPermanent++ }
        $ndiP = ($ckp.PSPath.ToString().TrimEnd([char]'\') + '\Ndi\Params\NetworkAddress')
        try {
            $np = Get-ItemProperty -LiteralPath $ndiP -ErrorAction SilentlyContinue
            if ($null -ne $np -and $np.default) { $netNdiDefaults++ }
        } catch { }
    }
} catch { }
Add-List 'net.registry_override_flags_info' ('class_keys=' + $netClassCount + ' networkaddress_values=' + $netOverrideKeys +
    ' ndi_defaults=' + $netNdiDefaults + ' bogus_permanentaddress_values=' + $netBogusPermanent +
    ' residual=registry_overrides_scrubbed_ndis_cache_unchanged')

$pnpHashAll = if ($pnpPathHashes.Count -gt 0) { Sha8 ((@($pnpPathHashes | Sort-Object)) -join '|') } else { '-' }
Add-Info 'net.pnp_path_residual' ('adapters=' + $adapters.Count + ' pnp_paths=' + $pnpPathHashes.Count + ' sha8=' + $pnpHashAll + ' residual=kernel_enumerated')
Add-Info 'net.hardware_ids_residual' ('values=' + $nicHwValues.Count + ' sha8=' + (Sha8 ((@($nicHwValues | Sort-Object)) -join '|')) + ' residual=pci_usb_config_ids')

$containerCount = 0
$containerHashes = @()
foreach ($root in @('HKLM:\SYSTEM\CurrentControlSet\Enum\PCI', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USB', 'HKLM:\SYSTEM\CurrentControlSet\Enum\BTHLE', 'HKLM:\SYSTEM\CurrentControlSet\Enum\BTHENUM')) {
    try {
        foreach ($dk in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue)) {
                try {
                    $p = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
                    if ($null -ne $p -and $null -ne $p.PSObject.Properties['ContainerID'] -and $p.ContainerID) {
                        $containerCount++
                        $containerHashes += (Sha8 ([string]$p.ContainerID))
                    }
                } catch { }
            }
        }
    } catch { }
}
Add-Info 'net.container_id_residual' ('values=' + $containerCount + ' sha8=' + (Sha8 ((@($containerHashes | Sort-Object)) -join '|')) + ' residual=container_ids_not_rewritten')

$classGuidInfo = @()
foreach ($na in $adapters) {
    $ng = Normalize-NetGuid ([string]$na.InterfaceGuid)
    if ($ng) { $classGuidInfo += $ng }
}
$guidHash = Sha8 ((@($classGuidInfo | Sort-Object)) -join '|')
Add-Info 'net.interface_guid_residual' ('adapters=' + $adapters.Count + ' guid_present=' + $guidPresent +
    ' class_guid_matches=' + $guidMatch + ' guid_sha8=' + $guidHash + ' residual=renaming_breaks_ndis_miniport_add')

$btAddressValues = @()
$btAddressSources = 0
try {
    $btParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters' -ErrorAction SilentlyContinue
    if ($null -ne $btParams) {
        foreach ($prop in $btParams.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            if ($prop.Name -match '(?i)address|bd_?addr|local') {
                $btAddressSources++
                $v = $prop.Value
                if ($v -is [byte[]]) { $btAddressValues += (Sha8Bytes $v) }
                elseif ($null -ne $v) { $btAddressValues += (Sha8 ([string]$v)) }
            }
        }
    }
} catch { }
foreach ($na in @($adapters | Where-Object { Test-BluetoothNetAdapter $_ })) {
    $p = (([string]$na.PermanentAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($p.Length -eq 12) { $btAddressSources++; $btAddressValues += (Sha8 $p) }
}
Add-Info 'net.bluetooth_bd_addr_residual' ('sources=' + $btAddressSources + ' sha8=' + (Sha8 ((@($btAddressValues | Sort-Object)) -join '|')) +
    ' present=' + ($btAddressSources -gt 0) + ' residual=bluetooth_radio_firmware_bd_addr')

# ARP / neighbor cache.
$arpCount = 0
try { $arpCount = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count } catch { }
Add-Info 'net.arp_cache_count' ('ipv4_neighbors=' + $arpCount)
if ($cfgInfo.arpRoute) {
    Add-Info 'net.arp_gateway' ('route_found=True neighbor_found=' + $cfgInfo.arpNeighbor +
        ' static=' + $cfgInfo.arpStatic + ' state=' + $cfgInfo.arpState + ' mac_sha8=' + $(if ($cfgInfo.arpMacSha) { $cfgInfo.arpMacSha } else { '-' }) +
        ' residual=arp_spoof_per_boot_and_volatile_cache')
} else {
    $routeFound = $false; $neighborFound = $false; $nState = 'none'; $nMacSha = '-'
    try {
        $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
        if ($null -ne $route) {
            $routeFound = $true
            $n = Get-NetNeighbor -InterfaceIndex $route.ifIndex -IPAddress $route.NextHop -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $n) {
                $neighborFound = $true; $nState = [string]$n.State
                $nMacSha = Sha8 (([string]$n.LinkLayerAddress -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())
            }
        }
    } catch { }
    Add-Info 'net.arp_gateway' ('route_found=' + $routeFound + ' neighbor_found=' + $neighborFound + ' state=' + $nState + ' mac_sha8=' + $nMacSha + ' residual=arp_spoof_per_boot_and_volatile_cache')
}

# NetworkList signatures vs DHCP cache.
$sigGateMacs = @(); $sigSuffixes = @(); $nlProfiles = @{}
$profileCount = 0; $sigCount = 0; $profileMismatch = 0
try {
    $nlBase = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList'
    foreach ($pk in @(Get-ChildItem (Join-Path $nlBase 'Profiles') -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
        $profileCount++
        $p = Get-ItemProperty -LiteralPath $pk.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $p) { continue }
        $key = [string]$pk.PSChildName
        $nlProfiles[$key.ToLowerInvariant()] = $p
        if ($key -notmatch '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$') { $profileMismatch++ }
        if ($null -ne $p.Description -and ([string]$p.Description) -cne ([string]$p.ProfileName)) { $profileMismatch++ }
        $createdOk = $false; $lastOk = $false; $orderOk = $false
        if ($p.DateCreated -is [byte[]] -and $p.DateCreated.Length -eq 16) {
            $cy = [BitConverter]::ToUInt16($p.DateCreated, 0); $cm = [BitConverter]::ToUInt16($p.DateCreated, 2); $cd = [BitConverter]::ToUInt16($p.DateCreated, 6)
            $createdOk = ($cy -ge 2000 -and $cy -le 2100 -and $cm -ge 1 -and $cm -le 12 -and $cd -ge 1 -and $cd -le 31)
            if ($p.DateLastConnected -is [byte[]] -and $p.DateLastConnected.Length -eq 16) {
                $ly = [BitConverter]::ToUInt16($p.DateLastConnected, 0); $lm = [BitConverter]::ToUInt16($p.DateLastConnected, 2); $ld = [BitConverter]::ToUInt16($p.DateLastConnected, 6)
                $lastOk = ($ly -ge 2000 -and $ly -le 2100 -and $lm -ge 1 -and $lm -le 12 -and $ld -ge 1 -and $ld -le 31)
                $orderOk = (($ly * 10000 + $lm * 100 + $ld) -ge ($cy * 10000 + $cm * 100 + $cd))
            }
        }
        if (-not ($createdOk -and $lastOk -and $orderOk)) { $profileMismatch++ }
    }
    foreach ($kind in @('Unmanaged', 'Managed')) {
        foreach ($sk in @(Get-ChildItem (Join-Path $nlBase ('Signatures\' + $kind)) -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
            $sigCount++
            $sp = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $sp) { continue }
            $pg = [string]$sp.ProfileGuid
            if (-not ($pg -and $nlProfiles.ContainsKey($pg.ToLowerInvariant()))) { $profileMismatch++ }
            if ($sp.DefaultGatewayMac -is [byte[]] -and $sp.DefaultGatewayMac.Length -eq 6) {
                $sigGateMacs += (($sp.DefaultGatewayMac | ForEach-Object { $_.ToString('x2') }) -join '')
            }
            if ($null -ne $sp.DnsSuffix -and ([string]$sp.DnsSuffix).Length -gt 0) { $sigSuffixes += ([string]$sp.DnsSuffix).ToLowerInvariant() }
        }
    }
} catch { }
Res 'net.profiles_valid' ($profileMismatch -eq 0) ('profiles=' + $profileCount + ' signatures=' + $sigCount + ' mismatches=' + $profileMismatch)

$dhcpCheckedGw = 0; $dhcpBadGw = 0; $dhcpCheckedSuffix = 0; $dhcpBadSuffix = 0
$dhcpGatewayMacs = @()
try {
    $tcpIfRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
    foreach ($ik in @(Get-ChildItem -LiteralPath $tcpIfRoot -ErrorAction SilentlyContinue)) {
        $ip = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $ip) { continue }
        if ($ip.DhcpGatewayHardware -is [byte[]] -and $ip.DhcpGatewayHardware.Length -ge 6) {
            $gwHex = (($ip.DhcpGatewayHardware[($ip.DhcpGatewayHardware.Length - 6)..($ip.DhcpGatewayHardware.Length - 1)] | ForEach-Object { $_.ToString('x2') }) -join '')
            $dhcpCheckedGw++
            $dhcpGatewayMacs += $gwHex
            if (-not ($sigGateMacs -contains $gwHex)) { $dhcpBadGw++ }
        }
        foreach ($dn in @('DhcpDomain', 'DhcpDomainSearchList')) {
            $dv = $ip.PSObject.Properties[$dn]
            if ($null -eq $dv -or $null -eq $dv.Value) { continue }
            $items = @()
            if ($dv.Value -is [string[]]) { $items = @($dv.Value) } elseif ($dv.Value -is [string]) { $items = @([string]$dv.Value) }
            foreach ($item in $items) {
                $t = TrimVal ([string]$item)
                if ($t.Length -eq 0) { continue }
                $dhcpCheckedSuffix++
                if (-not ($sigSuffixes -contains $t.ToLowerInvariant())) { $dhcpBadSuffix++ }
            }
        }
    }
} catch { }
if ($dhcpCheckedGw -eq 0 -and $dhcpCheckedSuffix -eq 0) {
    Add-Info 'net.dhcp_cache_matches_signatures' 'checked=0 signatures=' + $sigCount
} else {
    Res 'net.dhcp_cache_matches_signatures' (($dhcpBadGw -eq 0) -and ($dhcpBadSuffix -eq 0)) ('gw_checked=' + $dhcpCheckedGw + ' gw_mismatch=' + $dhcpBadGw +
        ' suffix_checked=' + $dhcpCheckedSuffix + ' suffix_mismatch=' + $dhcpBadSuffix + ' active=' + $anyJournal)
}

Add-List 'net.saved_profile_gateway_macs_info' ('signatures=' + $sigCount + ' signature_gateway_macs=' + $sigGateMacs.Count +
    ' signature_gateway_sha8=' + (Sha8 ((@($sigGateMacs | Sort-Object -Unique)) -join '|')) +
    ' dhcp_gateway_cache=' + $dhcpGatewayMacs.Count + ' dhcp_gateway_sha8=' + (Sha8 ((@($dhcpGatewayMacs | Sort-Object -Unique)) -join '|')) +
    ' residual=saved_profile_gateway_macs_rewritten_only_for_networklist')

# IPv6 neighbor inventory (gateway/neighbors) with hashes only.
$ipv6Count = 0; $ipv6Route = $false; $ipv6Neighbor = $false; $ipv6State = 'none'; $ipv6MacSha = '-'
try { $ipv6Count = @(Get-NetNeighbor -AddressFamily IPv6 -ErrorAction SilentlyContinue).Count } catch { }
try {
    $r6 = Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
    if ($null -ne $r6) {
        $ipv6Route = $true
        $n6 = Get-NetNeighbor -InterfaceIndex $r6.ifIndex -IPAddress $r6.NextHop -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $n6) {
            $ipv6Neighbor = $true; $ipv6State = [string]$n6.State
            $ipv6MacSha = Sha8 (([string]$n6.LinkLayerAddress -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())
        }
    }
} catch { }
Add-List 'net.ipv6_neighbors_info' ('ipv6_neighbors=' + $ipv6Count + ' route_found=' + $ipv6Route + ' gateway_neighbor=' + $ipv6Neighbor +
    ' gateway_state=' + $ipv6State + ' gateway_mac_sha8=' + $ipv6MacSha + ' residual=ipv6_neighbor_cache_volatile')

# Scheduled scrub task state / race window.
$taskPresent = $false; $taskState = 'absent'; $taskActions = 0; $taskTriggers = 0; $taskLast = -1
try {
    $tsk = Get-ScheduledTask -TaskName 'OemCfgNetScrub' -ErrorAction SilentlyContinue
    if ($null -ne $tsk) {
        $taskPresent = $true
        $taskState = [string]$tsk.State
        $taskActions = @($tsk.Actions).Count
        $taskTriggers = @($tsk.Triggers).Count
    }
    if ($taskPresent) {
        $ti = Get-ScheduledTaskInfo -TaskName 'OemCfgNetScrub' -ErrorAction SilentlyContinue
        if ($null -ne $ti) { $taskLast = [int]$ti.LastTaskResult }
    }
} catch { }
Add-Info 'net.cache_task_state' ('present=' + $taskPresent + ' state=' + $taskState + ' actions=' + $taskActions +
    ' triggers=' + $taskTriggers + ' last_result=' + $taskLast + ' residual=cache_race_window_between_dhcp_and_task_tick')

$duidValues = @()
try {
    $tcpIfRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
    foreach ($ik in @(Get-ChildItem -LiteralPath $tcpIfRoot -ErrorAction SilentlyContinue)) {
        $ip = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $ip) { continue }
        $dv = $ip.PSObject.Properties['Dhcpv6DUID']
        if ($null -ne $dv -and $null -ne $dv.Value) {
            if ($dv.Value -is [byte[]]) { $duidValues += (Sha8Bytes $dv.Value) }
            else { $duidValues += (Sha8 ([string]$dv.Value)) }
        }
    }
} catch { }
Add-Info 'net.dhcpv6_duid_info' ('values=' + $duidValues.Count + ' sha8=' + (Sha8 ((@($duidValues | Sort-Object)) -join '|')))

# ---------------------------------------------------------------------------
# Disks / volumes / MountedDevices / storage / USB
# ---------------------------------------------------------------------------
$wmiDisks = @(); $gDisks = @(); $pDisks = @()
try { $wmiDisks = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | Sort-Object Index) } catch { }
try { $gDisks = @(Get-Disk -ErrorAction SilentlyContinue) } catch { }
try { $pDisks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue) } catch { }

foreach ($w in $wmiDisks) {
    $idx = [int]$w.Index
    $gd = @($gDisks | Where-Object { [int]$_.Number -eq $idx } | Select-Object -First 1)
    if ($gd.Count -eq 0) { $gd = $null } else { $gd = $gd[0] }
    $pd = @($pDisks | Where-Object { [string]$_.DeviceId -eq [string]$idx } | Select-Object -First 1)
    if ($pd.Count -eq 0) { $pd = $null } else { $pd = $pd[0] }
    if ($null -ne $gd -and $null -ne $pd) {
        MultiEq 'disk.model_matches_views' @([string]$w.Model, [string]$gd.Model, [string]$pd.Model, [string]$pd.FriendlyName) ('idx=' + $idx)
        MultiEq 'disk.serial_matches_views' @([string]$w.SerialNumber, [string]$gd.SerialNumber, [string]$pd.SerialNumber) ('idx=' + $idx)
        MultiEq 'disk.firmware_matches_views' @([string]$w.FirmwareRevision, [string]$gd.FirmwareVersion, [string]$pd.FirmwareVersion) ('idx=' + $idx)
        EqRes 'disk.uniqueid_matches_views' ([string]$gd.UniqueId) ([string]$pd.UniqueId) ('idx=' + $idx + ' source=Get-Disk_vs_Get-PhysicalDisk')
    } else {
        Add-Info 'disk.model_matches_views' ('idx=' + $idx + ' views_missing=True')
        Add-Info 'disk.serial_matches_views' ('idx=' + $idx + ' views_missing=True')
        Add-Info 'disk.firmware_matches_views' ('idx=' + $idx + ' views_missing=True')
        Add-Info 'disk.uniqueid_matches_views' ('idx=' + $idx + ' views_missing=True')
    }
    $devPath = '\\.\PhysicalDrive' + $idx
    $desc = ''
    try { $desc = [FullAuditNative]::DiskDescriptorInfo($devPath) } catch { $desc = 'ok=0 err=exception' }
    $dt = Parse-Tokens $desc
    if ((Get-BoolToken $dt 'ok')) {
        $prodMatch = ($dt['product'] -ceq (Sha8 (TrimVal ([string]$w.Model))))
        $serMatch = ($dt['serial'] -ceq (Sha8 (TrimVal ([string]$w.SerialNumber))))
        $revMatch = ($dt['rev'] -ceq (Sha8 (TrimVal ([string]$w.FirmwareRevision))))
        Res 'disk.raw_descriptor_matches' ($prodMatch -and $serMatch -and $revMatch) ('idx=' + $idx + ' product_match=' + $prodMatch +
            ' serial_match=' + $serMatch + ' revision_match=' + $revMatch + ' raw_sha8s=' + $dt['product'] + '/' + $dt['serial'] + '/' + $dt['rev'])
    } else {
        Add-Info 'disk.raw_descriptor_matches' ('idx=' + $idx + ' ok=0 err=' + $(if ($dt.ContainsKey('err')) { $dt['err'] } else { 'unknown' }))
    }
    $uid = ''; try { $uid = [FullAuditNative]::DiskUniqueIdInfo($devPath) } catch { $uid = 'ok=0 err=exception' }
    Add-Info 'disk.raw_uniqueid_property' ('idx=' + $idx + ' ' + $uid)
    foreach ($propId in @(50, 49)) {
        $prot = ''; try { $prot = [FullAuditNative]::DiskProtocolInfo($devPath, $propId) } catch { $prot = 'ok=0 err=exception' }
        Add-Info 'disk.protocol_info' ('idx=' + $idx + ' prop=' + $propId + ' ' + $prot + ' residual=protocol_reply_optional')
    }
    $lay = ''; try { $lay = [FullAuditNative]::RawDiskLayoutInfo($devPath) } catch { $lay = 'ok=0 err=exception' }
    $lt = Parse-Tokens $lay
    # Parse nested primary/backup tokens directly.
    $primPresent = $false; $primHdr = $false; $primEntries = $false; $primDiskGuid = '-'; $primPartCount = 0; $primPartHash = '-'
    $backPresent = $false; $backHdr = $false; $backEntries = $false; $backDiskGuid = '-'; $backPartHash = '-'
    if ($lay -match 'primary\{([^}]*)\}') {
        $pt = Parse-Tokens $Matches[1]
        $primPresent = Get-BoolToken $pt 'present'; $primHdr = Get-BoolToken $pt 'hdr_crc'; $primEntries = Get-BoolToken $pt 'entries_crc'
        if ($pt.ContainsKey('disk_guid_sha8')) { $primDiskGuid = $pt['disk_guid_sha8'] }
        if ($pt.ContainsKey('part_count')) { [void][int]::TryParse($pt['part_count'], [ref]$primPartCount) }
        if ($pt.ContainsKey('part_guids_sha8')) { $primPartHash = $pt['part_guids_sha8'] }
    }
    if ($lay -match 'backup\{([^}]*)\}') {
        $btk = Parse-Tokens $Matches[1]
        $backPresent = Get-BoolToken $btk 'present'; $backHdr = Get-BoolToken $btk 'hdr_crc'; $backEntries = Get-BoolToken $btk 'entries_crc'
        if ($btk.ContainsKey('disk_guid_sha8')) { $backDiskGuid = $btk['disk_guid_sha8'] }
        if ($btk.ContainsKey('part_count')) { $backPartHash = $btk['part_guids_sha8'] } else { $backPartHash = '-' }
    }
    if (Get-BoolToken $lt 'ok') {
        $mbrSig = Get-BoolToken $lt 'mbr_sig'
        $protective = Get-BoolToken $lt 'protective'
        if ($primPresent) {
            $layoutOk = $primHdr -and $primEntries -and $backPresent -and $backHdr -and $backEntries -and ($primDiskGuid -ceq $backDiskGuid) -and ($primPartHash -ceq $backPartHash)
        } else {
            $layoutOk = $mbrSig -and (-not $protective)
        }
        Res 'disk.raw_layout_valid' $layoutOk ('idx=' + $idx + ' mbr_sig=' + $mbrSig + ' protective=' + $protective +
            ' gpt_present=' + $primPresent + ' primary_crc=' + ($primHdr -and $primEntries) +
            ' backup_present=' + $backPresent + ' backup_crc=' + ($backHdr -and $backEntries) +
            ' primary_guid_sha8=' + $primDiskGuid + ' backup_guid_sha8=' + $backDiskGuid +
            ' part_count=' + $primPartCount + ' part_sha8=' + $primPartHash)
        if ($primPresent -and $null -ne $gd) {
            $gdGuid = NormUuid ([string]$gd.Guid)
            $gdGuidHash = Sha8 $gdGuid
            $partitionGuids = @()
            try { $partitionGuids = @(Get-Partition -DiskNumber $idx -ErrorAction SilentlyContinue | ForEach-Object { NormUuid ([string]$_.Guid) } | Where-Object { $_ -ne '' } | Sort-Object -Unique) } catch { }
            $viewPartHash = Sha8 (($partitionGuids -join '|'))
            $guidMatch = ($primDiskGuid -ceq $gdGuidHash)
            $partMatch = ($primPartHash -ceq $viewPartHash)
            Res 'disk.raw_layout_matches_views' ($guidMatch -and $partMatch) ('idx=' + $idx + ' disk_guid_match=' + $guidMatch +
                ' partition_guids_match=' + $partMatch + ' raw_part_count=' + $primPartCount + ' view_part_count=' + $partitionGuids.Count +
                ' raw_part_sha8=' + $primPartHash + ' view_part_sha8=' + $viewPartHash)
        } elseif (-not $primPresent -and $null -ne $gd) {
            $sigVal = ''
            try {
                $sigProp = $gd.PSObject.Properties['Signature']
                if ($null -ne $sigProp -and $null -ne $sigProp.Value) { $sigVal = ('{0:X8}' -f [uint32]$sigProp.Value) }
            } catch { }
            $sigHash = Sha8 $sigVal
            $rawSig = if ($lt.ContainsKey('mbr_sig_sha8')) { $lt['mbr_sig_sha8'] } else { '-' }
            if ($sigVal) {
                Res 'disk.raw_layout_matches_views' ($rawSig -ceq $sigHash) ('idx=' + $idx + ' mbr_signature_match=' + ($rawSig -ceq $sigHash) + ' raw_sig_sha8=' + $rawSig + ' view_sig_sha8=' + $sigHash)
            } else {
                Add-Info 'disk.raw_layout_matches_views' ('idx=' + $idx + ' mbr_disk_signature_unavailable=True')
            }
        } else {
            Add-Info 'disk.raw_layout_matches_views' ('idx=' + $idx + ' view_unavailable=True')
        }
    } else {
        Add-Info 'disk.raw_layout_valid' ('idx=' + $idx + ' ok=0 err=' + $(if ($lt.ContainsKey('err')) { $lt['err'] } else { 'unknown' }))
        Add-Info 'disk.raw_layout_matches_views' ('idx=' + $idx + ' raw_unavailable=True')
    }
    $diskPnp = [string]$w.PNPDeviceID
    Add-Info 'disk.pnp_path_residual' ('idx=' + $idx + ' pnp_sha8=' + (Sha8 $diskPnp) + ' pnp_len=' + $diskPnp.Length + ' residual=kernel_bus_enumerated')
}

# Enum\SCSI value surfaces and Services Enum residuals.
$scsiKeys = 0; $scsiValues = @(); $svcEnumCount = 0
try {
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI' -ErrorAction SilentlyContinue)) {
        foreach ($i in @(Get-ChildItem -LiteralPath $k.PSPath -ErrorAction SilentlyContinue)) {
            $scsiKeys++
            $p = Get-ItemProperty -LiteralPath $i.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $p) { continue }
            foreach ($vn in @('FriendlyName', 'DeviceDesc', 'HardwareID', 'CompatibleIDs', 'Mfg')) {
                $prop = $p.PSObject.Properties[$vn]
                if ($null -ne $prop -and $null -ne $prop.Value) {
                    foreach ($x in @($prop.Value)) { if ($null -ne $x -and ([string]$x).Length -gt 0) { $scsiValues += [string]$x } }
                }
            }
        }
    }
    foreach ($svc in @('disk', 'partmgr', 'EhStorClass')) {
        $ep = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $svc + '\Enum'
        if (Test-Path -LiteralPath $ep) { $svcEnumCount += @(Get-ChildItem -LiteralPath $ep -ErrorAction SilentlyContinue).Count }
    }
} catch { }
Add-Info 'disk.enum_scsi_values' ('instances=' + $scsiKeys + ' values=' + $scsiValues.Count + ' sha8=' + (Sha8 ((@($scsiValues | Sort-Object)) -join '|')) + ' residual=value_surface_only_key_path_original')
Add-Info 'disk.services_enum_residual' ('instances=' + $svcEnumCount + ' residual=services_enum_paths_not_renamed')

$partTotal = 0; $partGuidHashes = @(); $partGuidSet = @{}
try {
    $parts = @(Get-Partition -ErrorAction SilentlyContinue)
    $partTotal = $parts.Count
    foreach ($p in $parts) {
        $g = NormUuid ([string]$p.Guid)
        if ($g) { $partGuidSet[$g] = $true; $partGuidHashes += (Sha8 $g) }
    }
} catch { }
Add-Info 'disk.partition_info' ('partitions=' + $partTotal + ' distinct_guids=' + $partGuidSet.Count + ' sha8=' + (Sha8 ((@($partGuidSet.Keys | Sort-Object)) -join '|')))

# Volumes (primary/backup VBR serial vs mounted serial).
$volumeIdx = 0
$fixedVols = @()
try { $fixedVols = @(Get-CimInstance Win32_LogicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -eq 3 } | Sort-Object DeviceID) } catch { }
foreach ($v in $fixedVols) {
    $volumeIdx++
    $letter = ([string]$v.DeviceID).TrimEnd(':')
    $vpath = '\\.\' + $letter + ':'
    $vbr = ''; try { $vbr = [FullAuditNative]::VolumeVbrInfo($vpath) } catch { $vbr = 'ok=0 err=exception' }
    $vt = Parse-Tokens $vbr
    if ((Get-BoolToken $vt 'ok')) {
        $mountedSerial = ''
        try { $mountedSerial = ([string]$v.VolumeSerialNumber).Trim().ToUpperInvariant() } catch { }
        $mountedHash = Sha8 $mountedSerial
        $vbrHash = if ($vt.ContainsKey('serial_sha8')) { $vt['serial_sha8'] } else { '-' }
        $vbr64Hash = if ($vt.ContainsKey('serial64_sha8')) { $vt['serial64_sha8'] } else { '-' }
        if ($vt['fs'] -eq 'NTFS') {
            Res 'volume.vbr_primary_matches_mounted' ($vbrHash -ceq $mountedHash) ('idx=' + $volumeIdx + ' match=' + ($vbrHash -ceq $mountedHash) +
                ' vbr_sha8=' + $vbrHash + ' mounted_sha8=' + $mountedHash + ' active=' + $anyJournal)
            $backPresent = ($vt['backup_present'] -eq '1')
            $backMatch = ($vt['backup_matches'] -eq '1')
            $backMatch64 = if ($vt.ContainsKey('backup_matches64')) { ($vt['backup_matches64'] -eq '1') } else { $backMatch }
            $back64Hash = if ($vt.ContainsKey('backup_serial64_sha8')) { $vt['backup_serial64_sha8'] } else { '-' }
            if ($backPresent) {
                Res 'volume.vbr_backup_matches_primary' $backMatch64 ('idx=' + $volumeIdx + ' backup_matches_primary64=' + $backMatch64 +
                    ' backup_matches_low32=' + $backMatch + ' backup_sha8=' + $vt['backup_serial_sha8'] + ' backup_serial64_sha8=' + $back64Hash)
                $cfgMatch64 = $true
                if ($cfgInfo.volumeVbrSha) { $cfgMatch64 = ($cfgInfo.volumeVbrSha -ceq $vbr64Hash) }
                Res 'volume.vbr_serial64_valid' (($vbr64Hash -ceq $back64Hash) -and $cfgMatch64) ('idx=' + $volumeIdx +
                    ' primary64_sha8=' + $vbr64Hash + ' backup64_sha8=' + $back64Hash + ' cfgctl_sha8=' + $(if ($cfgInfo.volumeVbrSha) { $cfgInfo.volumeVbrSha } else { '-' }) +
                    ' cfgctl_match=' + $cfgMatch64)
                Add-List 'volume.vbr_serial64_info' ('idx=' + $volumeIdx + ' primary64_sha8=' + $vbr64Hash + ' backup64_sha8=' + $back64Hash +
                    ' mounted_low32_sha8=' + $mountedHash + ' cfgctl_sha8=' + $(if ($cfgInfo.volumeVbrSha) { $cfgInfo.volumeVbrSha } else { '-' }) +
                    ' full64_match=' + ($vbr64Hash -ceq $back64Hash))
            } else {
                Add-Info 'volume.vbr_backup_matches_primary' ('idx=' + $volumeIdx + ' backup_present=False residual=backup_read_unavailable_or_locked')
                Add-Info 'volume.vbr_serial64_valid' ('idx=' + $volumeIdx + ' backup_present=False residual=backup_read_unavailable_or_locked')
                Add-List 'volume.vbr_serial64_info' ('idx=' + $volumeIdx + ' primary64_sha8=' + $vbr64Hash + ' backup_present=False')
            }
            Add-Info 'volume.vbr_info' ('idx=' + $volumeIdx + ' fs=NTFS bps=' + $vt['bps'] + ' serial_sha8=' + $vbrHash +
                ' serial64_sha8=' + $vbr64Hash + ' backup_present=' + $backPresent + ' backup_sha8=' + $vt['backup_serial_sha8'] +
                ' backup_serial64_sha8=' + $back64Hash)
        } else {
            Add-Info 'volume.vbr_primary_matches_mounted' ('idx=' + $volumeIdx + ' fs=' + $vt['fs'] + ' residual=non_ntfs_volume')
            Add-Info 'volume.vbr_backup_matches_primary' ('idx=' + $volumeIdx + ' fs=' + $vt['fs'])
            Add-Info 'volume.vbr_serial64_valid' ('idx=' + $volumeIdx + ' fs=' + $vt['fs'] + ' residual=non_ntfs_volume')
            Add-List 'volume.vbr_serial64_info' ('idx=' + $volumeIdx + ' fs=' + $vt['fs'])
            Add-Info 'volume.vbr_info' ('idx=' + $volumeIdx + ' fs=' + $vt['fs'])
        }
    } else {
        Add-Info 'volume.vbr_primary_matches_mounted' ('idx=' + $volumeIdx + ' ok=0 err=' + $(if ($vt.ContainsKey('err')) { $vt['err'] } else { 'unknown' }))
        Add-Info 'volume.vbr_backup_matches_primary' ('idx=' + $volumeIdx + ' ok=0')
        Add-Info 'volume.vbr_serial64_valid' ('idx=' + $volumeIdx + ' ok=0')
        Add-List 'volume.vbr_serial64_info' ('idx=' + $volumeIdx + ' ok=0')
        Add-Info 'volume.vbr_info' ('idx=' + $volumeIdx + ' ok=0')
    }
}
if ($cfgInfo.volumeVbrSha) {
    Add-Info 'volume.vbr_info' ('cfgctl_vbr_sha8=' + $cfgInfo.volumeVbrSha + ' cfgctl_backup_sha8=' + $cfgInfo.volumeVbrBackupSha +
        ' cfgctl_backup_matches=' + $cfgInfo.volumeVbrBackupMatches + ' coverage=CfgCtl_journal_status')
}

# MountedDevices.
$mountedAliases = 0; $mountedDos = 0; $mountedDmio = 0; $mountedTotal = 0; $mountedNames = @(); $aliasValid = 0
try {
    $md = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\MountedDevices' -ErrorAction SilentlyContinue
    if ($null -ne $md) {
        foreach ($prop in $md.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            $mountedTotal++
            $nm = [string]$prop.Name
            $mountedNames += $nm
            if ($nm -match '^\\\?\?\\Volume\{([0-9A-Fa-f\-]{36})\}$') {
                $mountedAliases++
                if ([FullAuditNative]::IsCanonicalUuidText($Matches[1], $false)) { $aliasValid++ }
            } elseif ($nm -match '^\\DosDevices\\[A-Z]:$') { $mountedDos++ }
            if ($prop.Value -is [byte[]]) {
                try {
                    $s = [Text.Encoding]::Unicode.GetString($prop.Value)
                    if ($s -match 'DMIO:ID:') { $mountedDmio++ }
                    else {
                        $a = [Text.Encoding]::ASCII.GetString($prop.Value)
                        if ($a -match 'DMIO:ID:') { $mountedDmio++ }
                    }
                } catch { }
            }
        }
    }
} catch { }
Add-Info 'mounted.devices_info' ('values=' + $mountedTotal + ' volume_aliases=' + $mountedAliases + ' dos_devices=' + $mountedDos +
    ' dmio_binary=' + $mountedDmio + ' names_sha8=' + (Sha8 ((@($mountedNames | Sort-Object)) -join '|')) +
    ' residual=dmio_binary_and_enum_paths_original')
if ($mountedAliases -gt 0) {
    Res 'mounted.alias_guids_valid' ($aliasValid -eq $mountedAliases) ('aliases=' + $mountedAliases + ' valid_guids=' + $aliasValid)
} else {
    Add-Info 'mounted.alias_guids_valid' 'aliases=0'
}

# Storage controllers.
$ctrlKeys = 0; $ctrlValues = @()
foreach ($guid in @('{4d36e97b-e325-11ce-bfc1-08002be10318}', '{4d36e96a-e325-11ce-bfc1-08002be10318}')) {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $guid
    try {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
            $ctrlKeys++
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $p) { continue }
            foreach ($prop in $p.PSObject.Properties) {
                if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                if ($prop.Value -is [string] -or $prop.Value -is [string[]]) {
                    foreach ($x in @($prop.Value)) { if ($null -ne $x -and ([string]$x).Length -gt 0) { $ctrlValues += ([string]$prop.Name + '=' + [string]$x) } }
                }
            }
        }
    } catch { }
}
Add-Info 'storage.controller_info' ('class_keys=' + $ctrlKeys + ' string_values=' + $ctrlValues.Count + ' sha8=' + (Sha8 ((@($ctrlValues | Sort-Object)) -join '|')) +
    ' residual=pci_ids_and_non_ascii_or_checksummed_fru_original')
Add-Info 'storage.raw_partial_read_residual' 'partial_entry_array_only=left_unchanged buffered_non_mdl=left_unchanged chained_mdl=left_unchanged residual=documented'

# USB / USBSTOR.
$usbKeys = 0; $usbstorKeys = 0; $usbNames = @(); $usbContainerCount = 0
try {
    foreach ($root in @('HKLM:\SYSTEM\CurrentControlSet\Enum\USB', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR')) {
        $top = @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)
        $cnt = 0; $names = @()
        foreach ($dk in $top) {
            foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue)) {
                $cnt++
                $names += [string]$dk.PSChildName + '\' + [string]$ik.PSChildName
                try {
                    $p = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
                    if ($null -ne $p -and $null -ne $p.PSObject.Properties['ContainerID'] -and $p.ContainerID) { $usbContainerCount++ }
                } catch { }
            }
        }
        if ($root -like '*USBSTOR') { $usbstorKeys = $cnt } else { $usbKeys = $cnt }
        $usbNames += $names
    }
} catch { }
Add-Info 'usb.devices_residual' ('usb_instances=' + $usbKeys + ' usbstor_instances=' + $usbstorKeys +
    ' ids_sha8=' + (Sha8 ((@($usbNames | Sort-Object)) -join '|')) + ' residual=bus_enumeration_serials_and_instance_ids')
Add-Info 'usb.container_ids_residual' ('usb_container_ids=' + $usbContainerCount + ' residual=container_ids_not_rewritten')

$usbProps = @(); $usbPropKeys = 0; $usbInstances = @(); $usbParentIds = @()
foreach ($root in @('HKLM:\SYSTEM\CurrentControlSet\Enum\USB', 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR')) {
    try {
        foreach ($dk in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $usbParentIds += ([string]$dk.PSChildName + '|' + $root)
            foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue)) {
                $usbInstances += [string]$ik.PSChildName
                try {
                    $p = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
                    if ($null -eq $p) { continue }
                    foreach ($vn in @('Mfg', 'DeviceDesc', 'FriendlyName', 'HardwareID', 'CompatibleIDs', 'ContainerID', 'ParentIdPrefix', 'LocationInformation', 'Service')) {
                        $prop = $p.PSObject.Properties[$vn]
                        if ($null -ne $prop -and $null -ne $prop.Value) {
                            foreach ($x in @($prop.Value)) {
                                if ($null -ne $x -and ([string]$x).Length -gt 0) {
                                    $usbPropKeys++
                                    $usbProps += ($vn + '=' + (Sha8 ([string]$x)))
                                }
                            }
                        }
                    }
                } catch { }
            }
        }
    } catch { }
}
$usbPnpIds = @()
try {
    $usbPnpIds = @(Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.PNPDeviceID -match '^(USB|USBSTOR)\\' } | ForEach-Object { $_.PNPDeviceID } | Sort-Object)
} catch { }
Add-List 'usb.device_properties_info' ('instances=' + $usbInstances.Count + ' parent_ids=' + $usbParentIds.Count +
    ' instance_sha8=' + (Sha8 ((@($usbInstances | Sort-Object)) -join '|')) +
    ' parent_sha8=' + (Sha8 ((@($usbParentIds | Sort-Object)) -join '|')) +
    ' property_values=' + $usbPropKeys + ' properties_sha8=' + (Sha8 ((@($usbProps | Sort-Object)) -join '|')) +
    ' wmi_pnp_ids=' + $usbPnpIds.Count + ' wmi_pnp_sha8=' + (Sha8 ((@($usbPnpIds | Sort-Object)) -join '|')) +
    ' note=device_reported_serial_is_instance_name_and_mfg_product_hashed residual=usb_serial_device_reported_strings_not_rewritten')

$servicePresent = $false
try { $servicePresent = [bool](Get-Service -Name OemCfgFilter -ErrorAction SilentlyContinue) } catch { }
$loaderPresent = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\drvldr.exe'
Add-Info 'disk.active_filter_state' ('loader_present=' + $loaderPresent + ' service_present=' + $servicePresent +
    ' mode=manual_byovd_two_phase residual=phase2_required_after_each_boot')

# ---------------------------------------------------------------------------
# Activation / SPP / tokens / MSLicensing / MSA local caches
# ---------------------------------------------------------------------------
$cvKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$currentProductId = ''
try {
    $cv = Get-ItemProperty -LiteralPath $cvKey -ErrorAction Stop
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $prodChecks = 0; $prodMatch = 0
    $currentProductId = TrimVal ([string]$cv.ProductId)
    if ($currentProductId) {
        $prodChecks++
        if ($currentProductId -ceq (TrimVal ([string]$os.SerialNumber))) { $prodMatch++ }
    }
    foreach ($copyPath in @(
        (Join-Path $cvKey 'DefaultProductKey2'),
        'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Registration')) {
        try {
            $cp = Get-ItemProperty -LiteralPath $copyPath -Name ProductId -ErrorAction Stop
            if ($cp.ProductId) {
                $prodChecks++
                if ((TrimVal ([string]$cp.ProductId)) -ceq $currentProductId) { $prodMatch++ }
            }
        } catch { }
    }
    Res 'activation.product_id_matches' ($prodChecks -gt 0 -and $prodMatch -eq $prodChecks) ('checks=' + $prodChecks + ' matched=' + $prodMatch)
} catch {
    Add-Info 'activation.product_id_matches' 'available=False'
}

$dpid2Count = 0; $dpid2Hashes = @(); $dpid2Sizes = @()
$dpid3Count = 0; $dpid3CrcOk = 0; $dpid3PidOk = 0; $dpid3PidChecked = 0; $dpid3HwStatic = @(); $dpid3HwDynamic = @(); $dpid3BadShape = 0
$dpid4Count = 0; $dpid4HashOk = 0; $dpid4ActShapeOk = 0; $dpid4AdvShapeOk = 0; $dpid4ActHashes = @(); $dpid4AdvMatches = 0
$productId = $currentProductId
foreach ($base in @($cvKey, (Join-Path $cvKey 'DefaultProductKey2'), 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\DefaultProductKey2')) {
    try {
        $props = Get-ItemProperty -LiteralPath $base -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        foreach ($vn in @('DigitalProductId', 'DigitalProductId4')) {
            $prop = $props.PSObject.Properties[$vn]
            if ($null -eq $prop -or -not ($prop.Value -is [byte[]])) { continue }
            $b = [byte[]]$prop.Value
            if ($vn -eq 'DigitalProductId') {
                $sz = 0
                if ($b.Length -ge 4) { $sz = [BitConverter]::ToUInt32($b, 0) }
                if ($b.Length -eq 50 -or $sz -eq 50) {
                    $dpid2Count++
                    $dpid2Sizes += $b.Length
                    $dpid2Hashes += (Sha8Bytes $b)
                } elseif ($b.Length -ge 164 -and $sz -eq 164) {
                    $dpid3Count++
                    $crcStored = [BitConverter]::ToUInt32($b, 160)
                    $crcCalc = [FullAuditNative]::Crc32Check($b, 160)
                    if ($crcStored -eq $crcCalc) { $dpid3CrcOk++ }
                    $p = ''
                    if ($b.Length -ge 32) { $p = [Text.Encoding]::ASCII.GetString($b, 8, 24).Split([char]0)[0].Trim() }
                    $static = ''
                    if ($b.Length -ge 112) { $static = [Text.Encoding]::ASCII.GetString($b, 104, 8).Split([char]0)[0] }
                    $dynamic = ''
                    if ($b.Length -ge 140) { $dynamic = [Text.Encoding]::ASCII.GetString($b, 132, 8).Split([char]0)[0] }
                    if ($static.Length -eq 0 -and $dynamic.Length -eq 0) { $dpid3BadShape++ }
                    $dpid3HwStatic += (Sha8 $static)
                    $dpid3HwDynamic += (Sha8 $dynamic)
                    if ($anyJournal -and $productId) {
                        $dpid3PidChecked++
                        if ($p -ceq $productId) { $dpid3PidOk++ }
                    }
                }
            } else {
                if ($b.Length -ge 1272 -and [BitConverter]::ToUInt32($b, 0) -eq 1272) {
                    $dpid4Count++
                    # Hash256 self-zero check expected by V5 contract.
                    $sha = [System.Security.Cryptography.SHA256]::Create()
                    try {
                        $copy = New-Object byte[] 1272
                        [Array]::Copy($b, 0, $copy, 0, 1272)
                        for ($k = 0; $k -lt 32; $k++) { $copy[856 + $k] = 0 }
                        $h = $sha.ComputeHash($copy)
                        $ok = $true
                        for ($k = 0; $k -lt 32; $k++) { if ($h[$k] -ne $b[856 + $k]) { $ok = $false; break } }
                        if ($ok) { $dpid4HashOk++ }
                    } finally { $sha.Dispose() }
                    $act = [FullAuditNative]::Utf16Z($b, 136, 128)
                    $adv = [FullAuditNative]::Utf16Z($b, 8, 128)
                    if ($act.Length -gt 0 -and [FullAuditNative]::IsCanonicalUuidText($act, $true)) { $dpid4ActShapeOk++ }
                    if ($adv.Length -gt 0 -and $adv -match '^[\x20-\x7E]+$') { $dpid4AdvShapeOk++ }
                    if ($act.Length -gt 0) { $dpid4ActHashes += (Sha8 $act) }
                    if ($adv.Length -gt 0 -and $productId -and $adv -ceq $productId) { $dpid4AdvMatches++ }
                }
            }
        }
    } catch { }
}
if ($dpid2Count -gt 0) {
    Add-Info 'activation.dpid2_info' ('entries=' + $dpid2Count + ' sizes=' + (($dpid2Sizes | Sort-Object -Unique) -join ',') + ' sha8=' + (Sha8 ((@($dpid2Hashes | Sort-Object)) -join '|')))
} else {
    Add-Info 'activation.dpid2_info' 'entries=0'
}
if ($dpid3Count -gt 0) {
    $pidOkAll = (-not $anyJournal) -or ($dpid3PidChecked -eq 0) -or ($dpid3PidOk -eq $dpid3PidChecked)
    Res 'activation.dpid3_valid' (($dpid3CrcOk -eq $dpid3Count) -and ($dpid3BadShape -eq 0) -and $pidOkAll) ('entries=' + $dpid3Count +
        ' crc_valid=' + $dpid3CrcOk + ' shape_ok=' + ($dpid3BadShape -eq 0) +
        ' pid_checked=' + $dpid3PidChecked + ' pid_matched=' + $dpid3PidOk +
        ' hw_static_sha8=' + (Sha8 ((@($dpid3HwStatic | Sort-Object -Unique)) -join '|')) +
        ' hw_dynamic_sha8=' + (Sha8 ((@($dpid3HwDynamic | Sort-Object -Unique)) -join '|')))
} else {
    Add-Info 'activation.dpid3_valid' 'entries=0'
}
if ($dpid4Count -gt 0) {
    Res 'activation.dpid4_valid' (($dpid4HashOk -eq $dpid4Count) -and ($dpid4ActShapeOk -eq $dpid4Count) -and ($dpid4AdvShapeOk -eq $dpid4Count)) ('entries=' + $dpid4Count +
        ' hash256_valid=' + $dpid4HashOk + ' activation_shape_ok=' + $dpid4ActShapeOk +
        ' advancedpid_shape_ok=' + $dpid4AdvShapeOk + ' advancedpid_matches_productId=' + $dpid4AdvMatches +
        ' activation_sha8=' + (Sha8 ((@($dpid4ActHashes | Sort-Object -Unique)) -join '|')))
} else {
    Add-Info 'activation.dpid4_valid' 'entries=0'
}

$sppLiveActHash = ''
try {
    $slp = Get-CimInstance SoftwareLicensingProduct -ErrorAction Stop | Where-Object { $_.PartialProductKey -and $_.Name -like 'Windows*' } | Select-Object -First 1
    if ($null -ne $slp) { $sppLiveActHash = Sha8 ([string]$slp.ActivationID) }
    $liveMatches = [bool]($sppLiveActHash -and $dpid4ActHashes.Count -gt 0 -and ($dpid4ActHashes -contains $sppLiveActHash))
    Add-Info 'activation.spp_live_residual' ('live_activation_sha8=' + $sppLiveActHash + ' matches_dpid4=' + $liveMatches +
        ' residual=live_wmi_activation_state_and_spp_token_store_untouched')
} catch {
    Add-Info 'activation.spp_live_residual' 'probe=unavailable residual=live_wmi_activation_state_and_spp_token_store_untouched'
}

$sppVals = @(); $sppPresent = 0; $sppNames = @('HardwareHash', 'HardwareID', 'ActivationID', 'InstallationID')
foreach ($sppKeyPath in @(
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform')) {
    try {
        $sp = Get-ItemProperty -LiteralPath $sppKeyPath -ErrorAction SilentlyContinue
        if ($null -eq $sp) { continue }
        foreach ($vn in $sppNames) {
            $prop = $sp.PSObject.Properties[$vn]
            if ($null -ne $prop -and $null -ne $prop.Value) {
                $sppPresent++
                if ($prop.Value -is [byte[]]) { $sppVals += (Sha8Bytes $prop.Value) }
                else { $sppVals += (Sha8 ([string]$prop.Value)) }
            }
        }
    } catch { }
}
Add-Info 'activation.spp_identifiers_residual' ('values_present=' + $sppPresent + ' sha8=' + (Sha8 ((@($sppVals | Sort-Object)) -join '|')) +
    ' residual=default_safe_skipped_or_opt_in_spp_identifiers')

$tokenFiles = 0; $tokenHashes = @(); $tokensPresent = $false
foreach ($dir in @('C:\Windows\System32\spp\store\2.0', 'C:\Windows\System32\spp\store')) {
    if (-not (Test-Path -LiteralPath $dir)) { continue }
    foreach ($fn in @('tokens.dat', 'data.dat', 'cache\cache.dat')) {
        $fp = Join-Path $dir $fn
        if (Test-Path -LiteralPath $fp) {
            $tokenFiles++
            if ($fn -eq 'tokens.dat') { $tokensPresent = $true }
            $tokenHashes += (Get-FileSha8 $fp)
        }
    }
}
Add-Info 'activation.token_store_residual' ('files=' + $tokenFiles + ' tokens_present=' + $tokensPresent + ' sha8=' + (Sha8 ((@($tokenHashes | Sort-Object)) -join '|')) +
    ' residual=spp_tokens_untouched')

$backupKeyPresent = $false; $backupKeyLen = 0
try {
    $spp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform' -ErrorAction SilentlyContinue
    if ($null -ne $spp) {
        $bk = $spp.PSObject.Properties['BackupProductKeyDefault']
        if ($null -ne $bk -and $null -ne $bk.Value) { $backupKeyPresent = $true; $backupKeyLen = ([string]$bk.Value).Length }
    }
} catch { }
Add-Info 'activation.product_key_residual' ('backup_key_present=' + $backupKeyPresent + ' len=' + $backupKeyLen + ' residual=installed_product_key_bytes_untouched')

try {
    $msHwid = $null
    try { $msHwid = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\MSLicensing\HardwareID' -Name 'ClientHWID' -ErrorAction Stop).ClientHWID } catch { }
    if ($msHwid -is [byte[]]) {
        Add-Info 'activation.mslicensing_residual' ('present=True len=' + $msHwid.Length + ' sha8=' + (Sha8Bytes $msHwid) + ' coverage=cfgctl_derived_prefix_preserved')
    } else {
        Add-Info 'activation.mslicensing_residual' 'present=False coverage=cfgctl_derived_prefix_preserved'
    }
} catch {
    Add-Info 'activation.mslicensing_residual' 'present=False coverage=cfgctl_derived_prefix_preserved'
}

# MSA / telemetry local caches.
$msaRoots = @()
try {
    $msaRoots += @('C:\ProgramData\Microsoft\IdentityCRL')
    $msaRoots += @('C:\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\WLID')
    $msaRoots += @('C:\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\TokenBroker')
    foreach ($u in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
        foreach ($rel in @('AppData\Local\Microsoft\IdentityCache', 'AppData\Local\Microsoft\IdentityCRL', 'AppData\Local\Microsoft\TokenBroker\Cache')) {
            $p = Join-Path $u.FullName $rel
            if (Test-Path -LiteralPath $p) { $msaRoots += $p }
        }
    }
} catch { }
$msaRootCount = 0; $msaFiles = 0; $msaBytes = [long]0
foreach ($root in $msaRoots) {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    $msaRootCount++
    try {
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)
        $msaFiles += $files.Count
        foreach ($f in $files) { $msaBytes += [long]$f.Length }
    } catch { }
}
Add-Info 'msa.local_caches_residual' ('roots_present=' + $msaRootCount + ' files=' + $msaFiles + ' bytes=' + $msaBytes +
    ' residual=msa_identity_tokenbroker_caches_not_cleared')

$sqmId = ''
try { $sqmId = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\SQMClient' -Name 'MachineId' -ErrorAction SilentlyContinue).MachineId } catch { }
$oneId = ''
try { $oneId = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OneSettings\WSD\SetupPlatform\QueryParameters' -Name 'deviceid' -ErrorAction SilentlyContinue).deviceid } catch { }
$advId = ''
try { $advId = [string](Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name 'Id' -ErrorAction SilentlyContinue).Id } catch { }
if ($sqmId -and $oneId) {
    Res 'msa.telemetry_ids' ((TrimVal $sqmId) -ceq (TrimVal $oneId)) ('sqm_present=True onesettings_present=True equal=' + ((TrimVal $sqmId) -ceq (TrimVal $oneId)) +
        ' sqm_sha8=' + (Sha8 (NormUuid $sqmId)) + ' onesettings_sha8=' + (Sha8 (NormUuid $oneId)) +
        ' advertising_present=' + [bool]$advId + ' advertising_sha8=' + (Sha8 $advId))
} else {
    Add-Info 'msa.telemetry_ids' ('sqm_present=' + [bool]$sqmId + ' onesettings_present=' + [bool]$oneId +
        ' advertising_present=' + [bool]$advId + ' advertising_sha8=' + (Sha8 $advId) + ' sqm_sha8=' + (Sha8 (NormUuid $sqmId)))
}

$wuSus = $null; $wpGuid = ''
try { $wuSus = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -Name 'SusClientIdValidation' -ErrorAction SilentlyContinue).SusClientIdValidation } catch { }
try { $wpGuid = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger\WppRecorder' -ErrorAction SilentlyContinue).TraceGuid } catch { }
$susPresent = ($wuSus -is [byte[]])
$susSha = if ($susPresent) { Sha8Bytes $wuSus } else { '-' }
Add-Info 'msa.wu_ids_residual' ('susclient_validation_present=' + $susPresent + ' susclient_validation_sha8=' + $susSha +
    ' advertising_present=' + [bool]$advId + ' traceguid_present=' + [bool]$wpGuid + ' residual=wu_validation_reissued_and_user_ids_partial')

# Identity registry keys.
$idVals = @(); $idKeys = 0
foreach ($rp in @('HKLM:\SOFTWARE\Microsoft\IdentityStore', 'HKLM:\SOFTWARE\Microsoft\IdentityCRL', 'HKLM:\SOFTWARE\Microsoft\Windows Live', 'HKCU:\Software\Microsoft\IdentityCRL')) {
    if (-not (Test-Path -LiteralPath $rp)) { continue }
    $idKeys++
    try {
        $p = Get-ItemProperty -LiteralPath $rp -ErrorAction SilentlyContinue
        if ($null -ne $p) {
            foreach ($prop in $p.PSObject.Properties) {
                if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                if ($null -ne $prop.Value) {
                    if ($prop.Value -is [byte[]]) { $idVals += (Sha8Bytes $prop.Value) } else { $idVals += (Sha8 ([string]$prop.Value)) }
                }
            }
        }
    } catch { }
}
Add-Info 'msa.identity_registry_residual' ('keys_present=' + $idKeys + ' values=' + $idVals.Count + ' sha8=' + (Sha8 ((@($idVals | Sort-Object)) -join '|')) +
    ' residual=identity_registry_caches_not_cleared')

# ---------------------------------------------------------------------------
# Footprints / seed / tasks / files / event logs
# ---------------------------------------------------------------------------
$seedRegRaw = ''
try { $seedRegRaw = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name 'LastProfileUpdate' -ErrorAction SilentlyContinue).LastProfileUpdate } catch { }
$seedReg = if ($seedRegRaw -match '^s2:') { Decode-SeedToken $seedRegRaw } else { '' }
$seedRegKind = if (-not $seedRegRaw) { 'absent' } elseif ($seedReg) { 'encoded_v2' } elseif ($seedRegRaw -match '\A[\x20-\x7E]{1,63}\z') { 'plaintext_legacy' } else { 'other_invalid' }
$legacySeedKey = Test-Path -LiteralPath 'HKLM:\SOFTWARE\OemCfg'
Add-Info 'seed.registry_storage' ('systemprofile_present=' + [bool]$seedRegRaw + ' seed_kind=' + $seedRegKind + ' seed_sha8=' + $(if ($seedReg) { Sha8 $seedReg } elseif ($seedRegRaw) { Sha8 $seedRegRaw } else { '-' }) +
    ' seed_len=' + $(if ($seedReg) { $seedReg.Length } else { $seedRegRaw.Length }) + ' legacy_oemcfg_key=' + $legacySeedKey + ' residual=machine_local_obfuscated_seed_token')
Res 'seed.legacy_key_absent' (-not $legacySeedKey) ('legacy_oemcfg_key=' + $legacySeedKey)

$journalInfo = @()
foreach ($jf in @(
    @{ Name = 'cfg'; Path = $script:CfgJournal },
    @{ Name = 'mac'; Path = $script:MacJournal },
    @{ Name = 'edid'; Path = $script:EdidJournal },
    @{ Name = 'proc'; Path = $script:ProcJournal },
    @{ Name = 'config_original'; Path = 'C:\ProgramData\Microsoft\Windows\CacheData\config.orig' },
    @{ Name = 'last_verify'; Path = 'C:\ProgramData\Microsoft\Windows\CacheData\verify.cache' })) {
    $exists = Test-Path -LiteralPath $jf.Path
    if ($exists) { $journalInfo += ($jf.Name + ':present:' + (Get-FileSha8 $jf.Path)) }
    else { $journalInfo += ($jf.Name + ':absent') }
}
Add-Info 'seed.journals_info' ('journals=' + ($journalInfo -join ',') + ' cfg_records=' + $cfgInfo.records + ' journal_cfg_sha8=' + $(if ($cfgInfo.journalSeedSha) { $cfgInfo.journalSeedSha } else { '-' }))
$seedHashes = @()
if ($esp.seedSha) { $seedHashes += $esp.seedSha }
if ($seedReg) { $seedHashes += (Sha8 $seedReg) }
if ($cfgInfo.journalSeedSha) { $seedHashes += $cfgInfo.journalSeedSha }
$uniqueSeedHashes = @($seedHashes | Sort-Object -Unique)
if ($uniqueSeedHashes.Count -ge 2) {
    Res 'seed.sources_consistent' ($uniqueSeedHashes.Count -eq 1) ('sources=' + $seedHashes.Count + ' distinct_sha8=' + $uniqueSeedHashes.Count +
        ' seed_sha8=' + ($uniqueSeedHashes -join ','))
} else {
    Add-Info 'seed.sources_consistent' ('sources=' + $seedHashes.Count + ' note=insufficient_sources')
}

$baselinePath = 'C:\ProgramData\Microsoft\Windows\CacheData\env.json'
$baselinePresent = Test-Path -LiteralPath $baselinePath
$baselineLen = 0; $baselineSha = 'absent'
if ($baselinePresent) {
    try { $baselineLen = [int](Get-Item -LiteralPath $baselinePath).Length } catch { }
    $baselineSha = Get-FileSha8 $baselinePath
}
Add-Info 'seed.security_baseline_info' ('present=' + $baselinePresent + ' len=' + $baselineLen + ' sha8=' + $baselineSha + ' note=security_baseline_not_identifier')

$legacyTaskPresent = $false
try { $legacyTaskPresent = [bool](Get-ScheduledTask -TaskName 'OemCfgPhase2Load' -ErrorAction SilentlyContinue) } catch { }
$legacyLog = Test-Path -LiteralPath 'C:\ProgramData\OemCfg\phase2-autoload.log'
Res 'task.legacy_phase2_absent' ((-not $legacyTaskPresent) -and (-not $legacyLog)) ('legacy_task_present=' + $legacyTaskPresent + ' legacy_log_present=' + $legacyLog)

$taskExpected = $anyJournal -or ($esp.mode -eq 'patch')
$taskOk = ($taskPresent -eq $taskExpected)
Res 'task.net_scrub_present' $taskOk ('present=' + $taskPresent + ' expected=' + $taskExpected + ' state=' + $taskState +
    ' actions=' + $taskActions + ' triggers=' + $taskTriggers + ' last_result=' + $taskLast)

$loaderLogPresent = Test-Path -LiteralPath 'C:\ProgramData\OemCfg\loader.log'
Res 'footprint.loader_log_absent' (-not $loaderLogPresent) ('present=' + $loaderLogPresent)

$plainDriverHits = 0
foreach ($p in @(
    'C:\ProgramData\OemCfg\driver\OemCfgFilter.sys',
    'C:\ProgramData\OemCfg\driver\iqvw64e.sys',
    'C:\Windows\System32\drivers\OemCfgFilter.sys')) {
    if (Test-Path -LiteralPath $p) { $plainDriverHits++ }
}
Res 'footprint.plain_driver_files_absent' ($plainDriverHits -eq 0) ('present_files=' + $plainDriverHits)

$tempCount = 0; $tempBytes = [long]0; $tempNames = @()
foreach ($tdir in @($env:TEMP, 'C:\Windows\Temp')) {
    if (-not $tdir -or -not (Test-Path -LiteralPath $tdir)) { continue }
    try {
        foreach ($f in @(Get-ChildItem -LiteralPath $tdir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)oemcfg|kaspoof|iqvw|cfgctl|procctl' })) {
            $tempCount++; $tempBytes += [long]$f.Length; $tempNames += $f.Name
        }
    } catch { }
}
Res 'footprint.temp_artifacts' ($tempCount -eq 0) ('files=' + $tempCount + ' bytes=' + $tempBytes + ' names_sha8=' + (Sha8 ((@($tempNames | Sort-Object)) -join '|')))

$pdFileCount = 0; $pdDirCount = 0; $pdBytes = [long]0; $pdPaths = @()
if (Test-Path -LiteralPath $script:ProgramData) {
    try {
        $pdItems = @(Get-ChildItem -LiteralPath $script:ProgramData -Recurse -ErrorAction SilentlyContinue)
        foreach ($it in $pdItems) {
            if ($it.PSIsContainer) { $pdDirCount++ }
            else { $pdFileCount++; $pdBytes += [long]$it.Length; $pdPaths += ($it.FullName.Substring($script:ProgramData.Length) + ':' + $it.Length) }
        }
    } catch { }
}
Add-Info 'footprint.programdata_tree' ('dirs=' + $pdDirCount + ' files=' + $pdFileCount + ' bytes=' + $pdBytes +
    ' tree_sha8=' + (Sha8 ((@($pdPaths | Sort-Object)) -join '|')) + ' residual=installed_runtime_files_and_journals_present')

$svcFilter = $false; $svcByovd = $false
try { $svcFilter = [bool](Get-Service -Name OemCfgFilter -ErrorAction SilentlyContinue) } catch { }
try { $svcByovd = [bool](Get-Service -Name OemCfgByovd -ErrorAction SilentlyContinue) } catch { }
Res 'footprint.service_absent' ((-not $svcFilter) -and (-not $svcByovd)) ('oemcfgfilter_present=' + $svcFilter + ' oemcfgbyovd_present=' + $svcByovd)

$evTrace = ''
$evCompareOk = $false; $evHasValue = $false
try {
    $evp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\State' -ErrorAction SilentlyContinue
    if ($null -ne $evp -and $null -ne $evp.PSObject.Properties['LastComputerName'] -and $null -ne $evp.LastComputerName) {
        $evHasValue = $true
        $evTrace = [string]$evp.LastComputerName
        $cn = ''
        try { $cn = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -Name ComputerName -ErrorAction SilentlyContinue).ComputerName } catch { }
        $evCompareOk = ((TrimVal $evTrace) -ceq (TrimVal ([string]$cn)))
    }
} catch { }
if ($evHasValue) {
    Res 'footprint.eventlog_trace' $evCompareOk ('present=True matches_computername=' + $evCompareOk + ' value_sha8=' + (Sha8 $evTrace) + ' residual=eventlog_state_value_optional')
} else {
    Add-Info 'footprint.eventlog_trace' 'present=False residual=value_absent_or_protected'
}

$artifactRoots = @(
    @{ Name = 'prefetch'; Path = 'C:\Windows\Prefetch' },
    @{ Name = 'cbs_logs'; Path = 'C:\Windows\Logs\CBS' },
    @{ Name = 'setupapi'; Path = 'C:\Windows\INF\setupapi.dev.log' },
    @{ Name = 'setupapi_app'; Path = 'C:\Windows\INF\setupapi.app.log' },
    @{ Name = 'wbem_repo'; Path = 'C:\Windows\System32\wbem\Repository' },
    @{ Name = 'wu_datastore'; Path = 'C:\Windows\SoftwareDistribution\DataStore' },
    @{ Name = 'minidump'; Path = 'C:\Windows\Minidump' },
    @{ Name = 'wer'; Path = 'C:\ProgramData\Microsoft\Windows\WER' },
    @{ Name = 'temp'; Path = 'C:\Windows\Temp' })
$artPresent = 0; $artFiles = 0; $artBytes = [long]0; $artNames = @()
foreach ($ar in $artifactRoots) {
    if (-not (Test-Path -LiteralPath $ar.Path)) { continue }
    $artPresent++
    $artNames += $ar.Name
    try {
        if ((Get-Item -LiteralPath $ar.Path).PSIsContainer) {
            $fs = @(Get-ChildItem -LiteralPath $ar.Path -Recurse -File -ErrorAction SilentlyContinue)
            $artFiles += $fs.Count
            foreach ($f in $fs) { $artBytes += [long]$f.Length }
        } else {
            $artFiles++; $artBytes += [long](Get-Item -LiteralPath $ar.Path).Length
        }
    } catch { }
}
Add-Info 'footprint.eventlog_artifacts' ('paths_present=' + $artPresent + ' files=' + $artFiles + ' bytes=' + $artBytes +
    ' roots=' + ($artNames -join ',') + ' residual=logs_prefetch_wmi_repo_and_event_history_not_fully_erased')

$needlesPath = 'C:\ProgramData\Microsoft\Windows\CacheData\needles.dat'
$needlesPresent = Test-Path -LiteralPath $needlesPath
$needleLines = 0
if ($needlesPresent) {
    try { $needleLines = @(Get-Content -LiteralPath $needlesPath -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }).Count } catch { }
}
Add-Info 'footprint.needles_status' ('present=' + $needlesPresent + ' entries=' + $needleLines + ' note=needles_are_local_and_never_printed')

function Get-ReportField([string]$path, [string]$name) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    try {
        $m = Select-String -LiteralPath $path -Pattern ('^' + [regex]::Escape($name) + '=') -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($m) { return (($m.Line -replace ('^' + [regex]::Escape($name) + '='), '')).Trim() }
    } catch { }
    return ''
}
$regReport = 'C:\ProgramData\Microsoft\Windows\CacheData\audit-r.dat'
if (Test-Path -LiteralPath $regReport) {
    $hits = Get-ReportField $regReport 'total_hits'
    $needles = Get-ReportField $regReport 'needles'
    $keys = Get-ReportField $regReport 'keys_scanned'
    $vals = Get-ReportField $regReport 'values_scanned'
    $hitsN = -1
    [void][int]::TryParse($hits, [ref]$hitsN)
    $ok = if ($anyJournal) { ($hitsN -eq 0) } else { $hitsN -ge 0 }
    Res 'footprint.leak_audit_registry' $ok ('total_hits=' + $hits + ' needles=' + $needles + ' keys_scanned=' + $keys + ' values_scanned=' + $vals + ' active=' + $anyJournal)
} else {
    Add-Info 'footprint.leak_audit_registry' 'report_present=False note=run_lab_leak_audit_ps1_with_local_needles'
}
$fsReport = 'C:\ProgramData\Microsoft\Windows\CacheData\audit-f.dat'
if (Test-Path -LiteralPath $fsReport) {
    $hits = Get-ReportField $fsReport 'total_hits'
    $needles = Get-ReportField $fsReport 'needles'
    $files = Get-ReportField $fsReport 'files_scanned'
    $bytes = Get-ReportField $fsReport 'bytes_scanned'
    $hitsN = -1
    [void][int]::TryParse($hits, [ref]$hitsN)
    $ok = if ($anyJournal) { ($hitsN -eq 0) } else { $hitsN -ge 0 }
    Res 'footprint.leak_audit_fs' $ok ('total_hits=' + $hits + ' needles=' + $needles + ' files_scanned=' + $files + ' bytes_scanned=' + $bytes + ' active=' + $anyJournal)
} else {
    Add-Info 'footprint.leak_audit_fs' 'report_present=False note=run_lab_fs_leak_audit_ps1_with_local_needles'
}

# ---------------------------------------------------------------------------
# System information, WU/WAT/identity, EAC registry, SharedUserData, CHID
# ---------------------------------------------------------------------------
$machineGuid = ''; $hwProfileGuid = ''; $installDateRaw = ''; $computerNameReg = ''
try { $machineGuid = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction SilentlyContinue).MachineGuid } catch { }
try { $hwProfileGuid = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\Current' -Name 'HwProfileGuid' -ErrorAction SilentlyContinue).HwProfileGuid } catch { }
try { $installDateRaw = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'InstallDate' -ErrorAction SilentlyContinue).InstallDate } catch { }
try { $computerNameReg = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -Name 'ComputerName' -ErrorAction SilentlyContinue).ComputerName } catch { }
$activeComputerName = ''
try { $activeComputerName = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -Name 'ComputerName' -ErrorAction SilentlyContinue).ComputerName } catch { }
$tcpHostName = ''
try { $tcpHostName = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'Hostname' -ErrorAction SilentlyContinue).Hostname } catch { }
$wmiComputerName = ''
try { $wmiComputerName = [string](Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).Name } catch { }
$nameVals = @($activeComputerName, $computerNameReg, $env:COMPUTERNAME, $wmiComputerName, $tcpHostName)
$nameMatched = 0
foreach ($nv in $nameVals) { if ((TrimVal ([string]$nv)) -ceq (TrimVal $computerNameReg)) { $nameMatched++ } }
if ($computerNameReg) {
    Res 'system.computer_name_consistent' ($nameMatched -eq $nameVals.Count) ('fields=' + $nameVals.Count + ' matched=' + $nameMatched + ' name_sha8=' + (Sha8 $computerNameReg))
} else {
    Add-Info 'system.computer_name_consistent' 'available=False'
}
$productIdForInfo = ''
try { $productIdForInfo = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'ProductId' -ErrorAction SilentlyContinue).ProductId } catch { }
$sqmForInfo = ''; $duidForInfo = @()
try { $sqmForInfo = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\SQMClient' -Name 'MachineId' -ErrorAction SilentlyContinue).MachineId } catch { }
try {
    foreach ($ik in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' -ErrorAction SilentlyContinue)) {
        $ip = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $ip -or $null -eq $ip.Dhcpv6DUID) { continue }
        if ($ip.Dhcpv6DUID -is [byte[]]) { $duidForInfo += (Sha8Bytes $ip.Dhcpv6DUID) }
        else { $duidForInfo += (Sha8 ([string]$ip.Dhcpv6DUID)) }
    }
} catch { }
Add-List 'system.identity_info' ('machineguid_present=' + [bool]$machineGuid + ' machineguid_sha8=' + (Sha8 $machineGuid) +
    ' hwprofileguid_present=' + [bool]$hwProfileGuid + ' hwprofileguid_sha8=' + (Sha8 $hwProfileGuid) +
    ' productid_sha8=' + (Sha8 $productIdForInfo) + ' installdate_present=' + [bool]$installDateRaw +
    ' installdate_sha8=' + (Sha8 $installDateRaw) + ' computer_name_sha8=' + (Sha8 $computerNameReg) +
    ' sqm_sha8=' + (Sha8 $sqmForInfo) + ' duid_count=' + $duidForInfo.Count + ' duid_sha8=' + (Sha8 ((@($duidForInfo | Sort-Object)) -join '|')))

$machineSid = ''
try {
    $who = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    if ($null -ne $who -and $null -ne $who.User) { $machineSid = ($who.User.Value -replace '-\d+$', '') }
} catch { }
$profileSids = @(); $profilePaths = @()
try {
    $proot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($pk in @(Get-ChildItem -LiteralPath $proot -ErrorAction SilentlyContinue)) {
        $sid = [string]$pk.PSChildName
        if ($sid -match '^S-1-5-21-\d+-\d+-\d+-\d+$') {
            $profileSids += (Sha8 $sid)
            try {
                $pp = Get-ItemProperty -LiteralPath $pk.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue
                if ($pp -and $pp.ProfileImagePath) { $profilePaths += (Sha8 ([string]$pp.ProfileImagePath)) }
            } catch { }
        }
    }
} catch { }
Add-List 'system.machine_sid_info' ('machine_sid_present=' + [bool]$machineSid + ' machine_sid_sha8=' + (Sha8 $machineSid) +
    ' profile_entries=' + $profileSids.Count + ' profile_sids_sha8=' + (Sha8 ((@($profileSids | Sort-Object)) -join '|')) +
    ' profile_paths_sha8=' + (Sha8 ((@($profilePaths | Sort-Object)) -join '|')) + ' residual=machine_and_profile_sids_not_rewritten')

$wuSusId = ''; $wuSusValidation = $null
try { $wuSusId = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -Name 'SusClientId' -ErrorAction SilentlyContinue).SusClientId } catch { }
try { $wuSusValidation = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -Name 'SusClientIdValidation' -ErrorAction SilentlyContinue).SusClientIdValidation } catch { }
$wuValHash = '-'
if ($wuSusValidation -is [byte[]]) { $wuValHash = Sha8Bytes $wuSusValidation } elseif ($null -ne $wuSusValidation) { $wuValHash = Sha8 ([string]$wuSusValidation) }
Add-List 'system.wu_client_ids_info' ('sus_client_id_present=' + [bool]$wuSusId + ' sus_client_id_sha8=' + (Sha8 $wuSusId) +
    ' sus_validation_present=' + [bool]$wuSusValidation + ' sus_validation_sha8=' + $wuValHash +
    ' residual=windows_update_client_id_cache_reissued_by_wu')

$watVals = @(); $watKeys = 0
try {
    foreach ($wk in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform')) {
        if (-not (Test-Path -LiteralPath $wk)) { continue }
        $watItems = @(Get-Item -LiteralPath $wk -ErrorAction SilentlyContinue) + @(Get-ChildItem -LiteralPath $wk -Recurse -ErrorAction SilentlyContinue)
        foreach ($k in $watItems) {
            if ($null -eq $k) { continue }
            $watKeys++
            $kp = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $kp) { continue }
            foreach ($prop in $kp.PSObject.Properties) {
                if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                if ($prop.Name -match '(?i)machineid|adminobject|hardwarehash|hardwareid|installationid') {
                    if ($prop.Value -is [byte[]]) { $watVals += ($prop.Name + '=' + (Sha8Bytes $prop.Value)) }
                    elseif ($null -ne $prop.Value) { $watVals += ($prop.Name + '=' + (Sha8 ([string]$prop.Value))) }
                }
            }
        }
    }
} catch { }
Add-List 'system.wat_store_info' ('spp_subkeys=' + $watKeys + ' machine_related_values=' + $watVals.Count +
    ' sha8=' + (Sha8 ((@($watVals | Sort-Object)) -join '|')) +
    ' data_dat_present=' + (Test-Path -LiteralPath 'C:\Windows\System32\spp\store\2.0\data.dat') +
    ' residual=wat_adminobject_store_machineid_tokens_untouched')

# EAC kernel/ring0-observed registry surface inventory (counts/hashes only).
$eacRoots = @(
    'HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB',
    'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation',
    'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName',
    'HKLM:\SOFTWARE\Microsoft\Cryptography',
    'HKLM:\HARDWARE\DESCRIPTION\System\BIOS',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\USB',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\ACPI',
    'HKLM:\SYSTEM\CurrentControlSet\Services\Disk\Enum',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e97b-e325-11ce-bfc1-08002be10318}',
    'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters',
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList',
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform',
    'HKLM:\SYSTEM\CurrentControlSet\Services\TPM',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate',
    'HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT',
    'HKLM:\SOFTWARE\Microsoft\MSLicensing',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\BTHLE',
    'HKLM:\SYSTEM\CurrentControlSet\Enum\BTHENUM')
$eacRootsChecked = 0; $eacKeys = 0; $eacValues = 0; $eacNameHashes = @()
foreach ($er in $eacRoots) {
    if (-not (Test-Path -LiteralPath $er)) { continue }
    $eacRootsChecked++
    try {
        $eacNameHashes += (Sha8 $er)
        $eacKeys++
        $objs = @(Get-ChildItem -LiteralPath $er -Recurse -ErrorAction SilentlyContinue)
        foreach ($o in $objs) {
            $eacKeys++
            try {
                $op = Get-ItemProperty -LiteralPath $o.PSPath -ErrorAction SilentlyContinue
                if ($null -ne $op) {
                    foreach ($prop in $op.PSObject.Properties) {
                        if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                        $eacValues++
                        $eacNameHashes += (Sha8 ([string]$o.PSChildName + '\' + [string]$prop.Name))
                    }
                }
            } catch { }
        }
    } catch { }
}
Add-List 'eac.kernel_registry_surfaces_info' ('roots_checked=' + $eacRootsChecked + '/' + $eacRoots.Count + ' keys=' + $eacKeys +
    ' values=' + $eacValues + ' names_sha8=' + (Sha8 ((@($eacNameHashes | Sort-Object)) -join '|')) +
    ' residual=eac_kernel_also_reads_live_smbios_cpuid_pci_tpm_disk_ioctls')

$sud = ''
try { $sud = [FullAuditNative]::SharedUserDataFeatures() } catch { $sud = 'ok=0 err=exception' }
Add-List 'eac.shared_userdata_features_info' ($sud + ' address=KUSER_SHARED_DATA offset=0x274 residual=hardware_cpu_processor_features')

Add-Info 'eac.kernel_queries_residual' ('surface=IoWmi_kernel_queries shared_userdata=measured_above hardware_ioctls=residual note=user_mode_audit_cannot_introspect_kernel_ring0_queries')

# CHID / ComputerHardwareIds recomputation from SMBIOS (hashes/counts only).
$chidExe = ''
foreach ($cand in @('C:\ProgramData\Microsoft\Windows\CacheData\computerhardwareids.exe')) {
    if (-not $chidExe -and (Test-Path -LiteralPath $cand)) { $chidExe = $cand }
}
if (-not $chidExe) {
    try {
        $hit = @(Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter 'ComputerHardwareIds.exe' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -First 1)
        if ($hit.Count -gt 0) { $chidExe = $hit[0].FullName }
    } catch { }
}
$chidCount = 0; $chidSha = '-'
if ($chidExe) {
    try {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $chOut = (& $chidExe 2>$null | Out-String) } finally { $ErrorActionPreference = $prev }
        $chGuids = @([regex]::Matches($chOut, '\{[0-9a-fA-F-]{36}\}') | ForEach-Object { $_.Value.ToLowerInvariant() } | Sort-Object -Unique)
        $chidCount = $chGuids.Count
        $chidSha = Sha8 (($chGuids | Sort-Object) -join '|')
    } catch { }
}
$smbiosSourceHash = Sha8 ((@($t0) + @($sm[0..4]) + @($bbSm) + @($chSm) + @($t4)) -join '|')
Add-List 'chid.recompute_info' ('tool_present=' + [bool]$chidExe + ' chid_count=' + $chidCount + ' chid_sha8=' + $chidSha +
    ' smbios_source_sha8=' + $smbiosSourceHash + ' residual=chid_is_deterministic_from_smbios_and_cannot_diverge_without_smbios_spoof')

# ---------------------------------------------------------------------------
# Existing consistency-check suite (aggregate summary only)
# ---------------------------------------------------------------------------
if (-not $SkipConsistency) {
    $checkScript = Join-Path $PSScriptRoot 'consistency-check.ps1'
    if (-not (Test-Path -LiteralPath $checkScript)) { $checkScript = Join-Path $script:Repo 'sys\diag.ps1' }
    if (-not (Test-Path -LiteralPath $checkScript)) { $checkScript = 'C:\OemCfgLab\lab\consistency-check.ps1' }
    if (Test-Path -LiteralPath $checkScript) {
        try {
            $prev = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try { $co = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $checkScript 2>$null | Out-String) } finally { $ErrorActionPreference = $prev }
            $crc = $LASTEXITCODE
            $m = [regex]::Match($co, 'SUMMARY pass=(\d+) fail=(\d+)')
            if ($m.Success) {
                $cp = [int]$m.Groups[1].Value; $cf = [int]$m.Groups[2].Value
                Res 'audit.consistency' (($crc -eq 0) -and ($cf -eq 0)) ('pass=' + $cp + ' fail=' + $cf + ' exit=' + $crc)
            } else {
                Add-Info 'audit.consistency' ('summary_missing=True exit=' + $crc)
            }
        } catch {
            Add-Info 'audit.consistency' 'probe=error'
        }
    } else {
        Add-Info 'audit.consistency' 'script_missing=True'
    }
} else {
    Add-Info 'audit.consistency' 'skipped=True'
}

Add-Info 'audit.summary' ('pass=' + $script:pass + ' fail=' + $script:fail + ' info=' + $script:info + ' list=' + $script:list +
    ' active_journals=' + $anyJournal + ' no_raw_identifiers=True')
Out-Line ('SUMMARY pass=' + $script:pass + ' fail=' + $script:fail + ' info=' + $script:info + ' list=' + $script:list)
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
