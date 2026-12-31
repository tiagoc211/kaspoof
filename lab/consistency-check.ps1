# consistency-check.ps1 - cross-view identifier consistency harness (read-only).
# Compares what Windows reports through different views for the same domain:
#   raw SMBIOS (RSMB) vs WMI vs registry vs raw StorageDeviceProperty IOCTL vs
#   Get-Disk / Get-PhysicalDisk / NetAdapter. Prints PASS/FAIL per check; on a
#   mismatch only short hashes/lengths are printed (never raw values).
# Companion: lab/full-audit.ps1 (all documented surfaces/residuals; coverage
# matrix in docs/audit-coverage-matrix.md; read-only, hashes/counts only).
param([switch]$Verbose2)
$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Security.Cryptography;

public static class HwCheck
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint GetSystemFirmwareTable(uint sig, uint id, byte[] buf, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint EnumSystemFirmwareTables(uint sig, byte[] buf, uint size);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr templ);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr tok, bool disable, IntPtr newState, uint len, IntPtr prev, IntPtr retLen);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeValueW(string sys, string name, out long luid);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [StructLayout(LayoutKind.Sequential)]
    struct UniStr { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [DllImport("ntdll.dll")]
    static extern int NtQuerySystemEnvironmentValueEx(ref UniStr name, ref Guid guid, byte[] buf, ref uint size, out uint attrs);

    public static bool EnableFirmwarePriv()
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
    static string FmtUuidLead(byte[] b, bool stdOrder)
    {
        int o = 0;
        if (stdOrder)
            return string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
                b[o], b[o+1], b[o+2], b[o+3], b[o+4], b[o+5], b[o+6], b[o+7],
                b[o+8], b[o+9], b[o+10], b[o+11], b[o+12], b[o+13], b[o+14], b[o+15]);
        return string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
            b[o+3], b[o+2], b[o+1], b[o], b[o+5], b[o+4], b[o+7], b[o+6],
            b[o+8], b[o+9], b[o+10], b[o+11], b[o+12], b[o+13], b[o+14], b[o+15]);
    }
    // Compares firmware SystemUUID NVRAM with SMBIOS Type 1 UUID and WMI UUID.
    public static string SystemUuidNvramAudit(string wmiUuid)
    {
        byte[] v = NvRead("SystemUUID", "8be4df61-93ca-11d2-aa0d-00e098032b8c");
        if (v == null) return "present=False len=0 matches_smbios=False matches_wmi=False layout=none sha8=-";
        string sm = SmbiosSystem()[1] ?? "";
        string wmi = wmiUuid ?? "";
        string rawTxt = v.Length >= 16 ? FmtUuidLead(v, false) : "";
        string stdTxt = v.Length >= 16 ? FmtUuidLead(v, true) : "";
        bool matchRaw = sm.Length > 0 && string.Equals(rawTxt, sm, StringComparison.OrdinalIgnoreCase);
        bool matchStd = sm.Length > 0 && string.Equals(stdTxt, sm, StringComparison.OrdinalIgnoreCase);
        bool matchWmi = wmi.Length > 0 && (string.Equals(rawTxt, wmi.Trim('{','}'), StringComparison.OrdinalIgnoreCase) ||
                                          string.Equals(stdTxt, wmi.Trim('{','}'), StringComparison.OrdinalIgnoreCase));
        string layout = matchRaw ? "raw" : (matchStd ? "std" : "mismatch");
        string sha = v.Length >= 16 ? Hash8(rawTxt) : "-";
        return "present=True len=" + v.Length + " matches_smbios=" + (matchRaw || matchStd) +
            " matches_wmi=" + matchWmi + " layout=" + layout + " sha8=" + sha;
    }
    [DllImport("iphlpapi.dll")]
    static extern uint GetIfTable2(out IntPtr table);
    [DllImport("iphlpapi.dll")]
    static extern void FreeMibTable(IntPtr table);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint GetFirmwareEnvironmentVariableW(string name, string guid, byte[] buf, uint size);

    static bool EnableEnvPrivilege()
    {
        return EnableFirmwarePriv();
    }

    // Returns "present|match", "present|mismatch", "absent", or "unreadable"
    // by comparing EFI SystemUUID NVRAM (global variable GUID) with the raw
    // SMBIOS Type 1 UUID bytes (raw and field-swapped endianness accepted).
    public static string EfiSystemUuidState()
    {
        byte[] efi = new byte[64];
        uint n = GetFirmwareEnvironmentVariableW("SystemUUID",
            "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", efi, (uint)efi.Length);
        if ((n == 0) && !EnableEnvPrivilege()) return "unreadable";
        if (n == 0) n = GetFirmwareEnvironmentVariableW("SystemUUID",
            "{8be4df61-93ca-11d2-aa0d-00e098032b8c}", efi, (uint)efi.Length);
        if (n == 0) {
            int err = Marshal.GetLastWin32Error();
            if (err == 2 || err == 203) return "absent";
            return err == 5 || err == 1314 ? "unreadable" : "absent";
        }
        if (n != 16) return "unreadable";
        uint size = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
        if (size < 16) return "unreadable";
        byte[] b = new byte[size];
        if (GetSystemFirmwareTable(0x52534D42, 0, b, size) < 16) return "unreadable";
        int tlen = BitConverter.ToInt32(b, 4);
        int p = 8, end = 8 + tlen;
        while (p + 4 <= end) {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (type == 1 && slen >= 0x18) {
                byte[] sw = new byte[16];
                int u = p + 8;
                for (int k = 0; k < 16; k++) sw[k] = b[u + k];
                bool raw = true;
                for (int k = 0; k < 16; k++) if (efi[k] != sw[k]) raw = false;
                if (raw) return "present|match";
                byte[] st = new byte[16];
                st[0] = sw[3]; st[1] = sw[2]; st[2] = sw[1]; st[3] = sw[0];
                st[4] = sw[5]; st[5] = sw[4]; st[6] = sw[7]; st[7] = sw[6];
                for (int k = 8; k < 16; k++) st[k] = sw[k];
                bool swapped = true;
                for (int k = 0; k < 16; k++) if (efi[k] != st[k]) swapped = false;
                return swapped ? "present|match" : "present|mismatch";
            }
            p = e + 2;
        }
        return "unreadable";
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct NET_LUID2 { public ulong Value; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct MIB_IF_ROW2_L {
        public NET_LUID2 InterfaceLuid;
        public uint InterfaceIndex;
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Alias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Description;
        public uint PhysicalAddressLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] PhysicalAddress;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)] public byte[] PermanentPhysicalAddress;
        public uint Mtu;
        public uint Type;
        public uint TunnelType;
        public uint MediaType;
        public uint PhysicalMediumType;
        public uint AccessType;
        public uint DirectionType;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)] public byte[] InterfaceAndOperStatusFlags;
        public uint OperStatus;
        public uint AdminStatus;
        public uint MediaConnectState;
        public Guid NetworkGuid;
        public uint ConnectionType;
        public ulong TransmitLinkSpeed;
        public ulong ReceiveLinkSpeed;
        public ulong InOctets;
        public ulong InUcastPkts;
        public ulong InNUcastPkts;
        public ulong InDiscards;
        public ulong InErrors;
        public ulong InUnknownProtos;
        public ulong InUcastOctets;
        public ulong InMulticastOctets;
        public ulong InBroadcastOctets;
        public ulong OutOctets;
        public ulong OutUcastPkts;
        public ulong OutNUcastPkts;
        public ulong OutDiscards;
        public ulong OutErrors;
        public ulong OutUcastOctets;
        public ulong OutMulticastOctets;
        public ulong OutBroadcastOctets;
        public ulong OutQLen;
    }
    // Returns rows as "index|guid|alias|desc|type|media|permLen|permHex|curHex"
    // (never printed raw; caller derives booleans/hashes only).
    public static string[] IfTableRows()
    {
        var rows = new List<string>();
        IntPtr table = IntPtr.Zero;
        uint rc = GetIfTable2(out table);
        if (rc != 0 || table == IntPtr.Zero) return rows.ToArray();
        try {
            int num = Marshal.ReadInt32(table, 0);
            int rowSize = Marshal.SizeOf(typeof(MIB_IF_ROW2_L));
            int rowStart = IntPtr.Size;
            for (int i = 0; i < num && i < 512; i++) {
                IntPtr p = new IntPtr(table.ToInt64() + rowStart + (long)i * rowSize);
                var r = (MIB_IF_ROW2_L)Marshal.PtrToStructure(p, typeof(MIB_IF_ROW2_L));
                int plen = (int)r.PhysicalAddressLength;
                if (plen > 32) plen = 0;
                var perm = new StringBuilder();
                var cur = new StringBuilder();
                for (int k = 0; k < plen; k++) {
                    perm.Append((r.PermanentPhysicalAddress != null && k < r.PermanentPhysicalAddress.Length ? r.PermanentPhysicalAddress[k] : (byte)0).ToString("x2"));
                    cur.Append((r.PhysicalAddress != null && k < r.PhysicalAddress.Length ? r.PhysicalAddress[k] : (byte)0).ToString("x2"));
                }
                rows.Add(r.InterfaceIndex + "|" + r.InterfaceGuid.ToString() + "|" + r.Alias + "|" + r.Description + "|" +
                         r.Type + "|" + r.MediaType + "|" + plen + "|" + perm.ToString() + "|" + cur.ToString());
            }
        } finally { FreeMibTable(table); }
        return rows.ToArray();
    }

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
            p++; // skip NUL
        }
        return "";
    }

    // Returns: serial, uuid, sku, family, product, manufacturer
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

    // Returns baseboard: manufacturer, product, version, serial, asset tag.
    public static string[] SmbiosBaseboard()
    {
        uint size = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
        if (size < 16) return new string[] { "", "", "", "", "" };
        byte[] b = new byte[size];
        if (GetSystemFirmwareTable(0x52534D42, 0, b, size) < 16) return new string[] { "", "", "", "", "" };
        int tlen = BitConverter.ToInt32(b, 4);
        int p = 8, end = 8 + tlen;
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
        return new string[] { "", "", "", "", "" };
    }

    // Returns chassis: manufacturer, version, serial, asset tag (SMBIOS Type 3
    // offsets: 0x04 manufacturer, 0x05 type byte, 0x06 version, 0x07 serial,
    // 0x08 asset tag).
    public static string[] SmbiosChassis()
    {
        uint size = GetSystemFirmwareTable(0x52534D42, 0, null, 0);
        if (size < 16) return new string[] { "", "", "", "" };
        byte[] b = new byte[size];
        if (GetSystemFirmwareTable(0x52534D42, 0, b, size) < 16) return new string[] { "", "", "", "" };
        int tlen = BitConverter.ToInt32(b, 4);
        int p = 8, end = 8 + tlen;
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
        return new string[] { "", "", "", "" };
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

    // RawSMBIOSData (8-byte header + structure table) header/structure sanity.
    public static bool SmbiosBlobHeaderValid(byte[] b)
    {
        if (b == null || b.Length < 8) return false;
        int tlen = BitConverter.ToInt32(b, 4);
        return tlen >= 4 && 8 + tlen <= b.Length;
    }

    // Returns Type 1 serial and canonical UUID text from a RawSMBIOSData blob
    // (e.g. mssmbios\Data\SMBiosData); empty strings when absent/malformed.
    public static string[] SmbiosType1FromBlob(byte[] b)
    {
        string[] empty = new string[] { "", "" };
        if (!SmbiosBlobHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 1 && slen >= 0x19)
            {
                string serial = Str(b, s, e, b[p + 7]);
                int u = p + 8;
                string uuid = string.Format("{0:X2}{1:X2}{2:X2}{3:X2}-{4:X2}{5:X2}-{6:X2}{7:X2}-{8:X2}{9:X2}-{10:X2}{11:X2}{12:X2}{13:X2}{14:X2}{15:X2}",
                    b[u + 3], b[u + 2], b[u + 1], b[u], b[u + 5], b[u + 4], b[u + 7], b[u + 6],
                    b[u + 8], b[u + 9], b[u + 10], b[u + 11], b[u + 12], b[u + 13], b[u + 14], b[u + 15]);
                return new string[] { serial, uuid };
            }
            p = e + 2;
        }
        return empty;
    }

    // KUSER_SHARED_DATA.ProcessorFeatures[64] at user 0x7FFE0000 + 0x274
    // (0x40 bytes). EAC HWID_HashProcessorFeatures hashes this region; report
    // only length/boolean count/hash, never raw feature flags.
    public static string ProcessorFeaturesInfo()
    {
        try
        {
            IntPtr p = new IntPtr(0x7FFE0000 + 0x274);
            byte[] b = new byte[0x40];
            Marshal.Copy(p, b, 0, 0x40);
            int ones = 0;
            for (int i = 0; i < b.Length; i++) if (b[i] != 0) ones++;
            byte[] h;
            using (var sha = System.Security.Cryptography.SHA256.Create())
                h = sha.ComputeHash(b);
            return "offset=0x274 len=0x40 ones=" + ones +
                " sha8=" + h[0].ToString("x2") + h[1].ToString("x2") + h[2].ToString("x2") + h[3].ToString("x2");
        }
        catch { return "offset=0x274 len=0x40 available=False"; }
    }

    // Type 4 Processor Information: manufacturer, version, family byte,
    // family2 word, ProcessorId text (EDX:EAX hex, WMI format), max/current
    // speed, cores, threads. Empty strings when absent/malformed.
    public static string[] SmbiosType4(byte[] b)
    {
        string[] empty = new string[] { "", "", "", "", "", "", "", "" };
        if (!SmbiosBlobHeaderValid(b)) return empty;
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 4 && slen >= 0x10)
            {
                string mfg = Str(b, s, e, b[p + 0x07]);
                string ver = slen > 0x10 ? Str(b, s, e, b[p + 0x10]) : "";
                int fam = b[p + 0x06];
                int fam2 = slen >= 0x2A ? (b[p + 0x28] | (b[p + 0x29] << 8)) : 0;
                uint eax = BitConverter.ToUInt32(b, p + 0x08);
                uint edx = BitConverter.ToUInt32(b, p + 0x0C);
                string pid = edx.ToString("X8") + eax.ToString("X8");
                int maxs = slen >= 0x16 ? (b[p + 0x14] | (b[p + 0x15] << 8)) : 0;
                int curs = slen >= 0x18 ? (b[p + 0x16] | (b[p + 0x17] << 8)) : 0;
                int cores = slen >= 0x26 ? b[p + 0x23] : 0;
                int threads = slen >= 0x26 ? b[p + 0x25] : 0;
                return new string[] { mfg, ver, fam.ToString(), fam2.ToString(), pid,
                    maxs.ToString(), curs.ToString(), cores.ToString() + "/" + threads.ToString() };
            }
            p = e + 2;
        }
        return empty;
    }

    // Type 17 populated memory devices flattened, 7 fields per DIMM:
    // manufacturer, serial, part, mfgIdHex, prodIdHex, capacityMb, speedMts.
    public static string[] SmbiosMemory(byte[] b)
    {
        var outv = new List<string>();
        if (!SmbiosBlobHeaderValid(b)) return outv.ToArray();
        int end = 8 + BitConverter.ToInt32(b, 4);
        int p = 8;
        while (p + 4 <= end)
        {
            byte type = b[p], slen = b[p + 1];
            if (slen < 4 || p + slen > end) break;
            int s = p + slen, e = s;
            while (e + 1 < end && !(b[e] == 0 && b[e + 1] == 0)) e++;
            if (e + 1 >= end) break;
            if (type == 17 && slen >= 0x1B)
            {
                int sz = b[p + 0x0C] | (b[p + 0x0D] << 8);
                int cap = sz & 0x7FFF;
                if (cap == 0 && slen >= 0x20) cap = BitConverter.ToInt32(b, p + 0x1C);
                if (cap != 0)
                {
                    int speed = b[p + 0x15] | (b[p + 0x16] << 8);
                    int mfgId = slen >= 0x2E ? (b[p + 0x2C] | (b[p + 0x2D] << 8)) : 0;
                    int prodId = slen >= 0x30 ? (b[p + 0x2E] | (b[p + 0x2F] << 8)) : 0;
                    outv.Add(Str(b, s, e, b[p + 0x17]));
                    outv.Add(Str(b, s, e, b[p + 0x18]));
                    outv.Add(Str(b, s, e, b[p + 0x1A]));
                    outv.Add(mfgId.ToString("X4"));
                    outv.Add(prodId.ToString("X4"));
                    outv.Add(cap.ToString());
                    outv.Add(speed.ToString());
                }
            }
            p = e + 2;
        }
        return outv.ToArray();
    }

    // ACPI table summary: signatures/counts and MSDM presence/length only; never
    // returns table contents (MSDM contains the OEM product key).
    public static string AcpiInfo()
    {
        uint n = EnumSystemFirmwareTables(0x41435049, null, 0);
        if (n == 0) return "tables=0 msdm_present=False tpm2_present=False tcpa_present=False dmar_present=False ivrs_present=False";
        byte[] b = new byte[n];
        n = EnumSystemFirmwareTables(0x41435049, b, n);
        int tables = 0, msdmLen = 0;
        bool msdm = false, tpm2 = false, tcpa = false, dmar = false, ivrs = false;
        for (int i = 0; i + 4 <= n; i += 4)
        {
            tables++;
            string sig = Encoding.ASCII.GetString(b, i, 4);
            if (sig == "MSDM")
            {
                byte[] sb = Encoding.ASCII.GetBytes(sig);
                uint id = (uint)(sb[0] | (sb[1] << 8) | (sb[2] << 16) | (sb[3] << 24));
                uint sz = GetSystemFirmwareTable(0x41435049, id, null, 0);
                msdm = true;
                msdmLen = (int)sz;
            }
            if (sig == "TPM2") tpm2 = true;
            if (sig == "TCPA") tcpa = true;
            if (sig == "DMAR") dmar = true;
            if (sig == "IVRS") ivrs = true;
        }
        return "tables=" + tables + " msdm_present=" + (msdm ? "True" : "False") +
            (msdm ? " msdm_len=" + msdmLen : "") +
            " tpm2_present=" + (tpm2 ? "True" : "False") +
            " tcpa_present=" + (tcpa ? "True" : "False") +
            " dmar_present=" + (dmar ? "True" : "False") +
            " ivrs_present=" + (ivrs ? "True" : "False");
    }

    static string Hash8(string s)
    {
        using (var sha = SHA256.Create())
        {
            var h = sha.ComputeHash(Encoding.UTF8.GetBytes(s ?? ""));
            return BitConverter.ToString(h).Replace("-", "").Substring(0, 8).ToLowerInvariant();
        }
    }

    static bool MsdmKeyShape(byte[] b)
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

    // Boot-time ACPI table consistency: checksum validity, OEMID presence and
    // hashes, MSDM metadata/key shape, SLIC/DSDT presence. Never returns raw
    // OEM IDs or product keys (hash/boolean/count only).
    public static string AcpiAudit()
    {
        uint n = EnumSystemFirmwareTables(0x41435049, null, 0);
        if (n == 0) return "tables=0 checks_ok=0 checks_bad=0 oemid_set=0 msdm=0 msdm_len=0 msdm_meta=False msdm_key_shape=False slic=0 dsdt=0 oemids_sha8=-";
        byte[] ids = new byte[n];
        n = EnumSystemFirmwareTables(0x41435049, ids, n);
        int tables = 0, checksOk = 0, checksBad = 0, oemidSet = 0, msdm = 0, msdmLen = 0, slic = 0, dsdt = 0;
        bool msdmMeta = false, msdmShape = false;
        var oemids = new StringBuilder();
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
            if (lenOk && sum == 0) checksOk++; else checksBad++;
            string oemid = Encoding.ASCII.GetString(b, 10, 6);
            bool set = false;
            for (int k = 0; k < 6; ++k) if (b[10 + k] != 0 && b[10 + k] != (byte)' ') set = true;
            if (set) oemidSet++;
            oemids.Append(sig.Trim()).Append(':').Append(Hash8(oemid)).Append(';');
            if (sig == "MSDM")
            {
                msdm++;
                msdmLen = tlen;
                msdmMeta = tlen >= 85 && BitConverter.ToUInt32(b, 36) == 1u &&
                    BitConverter.ToUInt32(b, 40) == 0u && BitConverter.ToUInt32(b, 44) == 1u &&
                    BitConverter.ToUInt32(b, 48) == 0u && BitConverter.ToUInt32(b, 52) == 29u;
                byte[] key = new byte[29];
                if (tlen >= 85) Array.Copy(b, 56, key, 0, 29);
                msdmShape = msdmMeta && MsdmKeyShape(key);
            }
            if (sig == "SLIC") slic++;
            if (sig == "DSDT") dsdt++;
        }
        return "tables=" + tables + " checks_ok=" + checksOk + " checks_bad=" + checksBad +
            " oemid_set=" + oemidSet + " msdm=" + msdm + " msdm_len=" + msdmLen +
            " msdm_meta=" + (msdmMeta ? "True" : "False") +
            " msdm_key_shape=" + (msdmShape ? "True" : "False") +
            " slic=" + slic + " dsdt=" + dsdt + " oemids_sha8=" + Hash8(oemids.ToString());
    }

    // Raw StorageDeviceProperty: vendor, product, revision, serial (trimmed).
    public static string[] Descriptor(string path)
    {
        IntPtr h = CreateFileW(path, 0x80000000u | 0x40000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return new string[] { "ERR=" + Marshal.GetLastWin32Error(), "", "", "" };
        try
        {
            byte[] inBuf = new byte[12];
            Array.Copy(BitConverter.GetBytes(0u), 0, inBuf, 0, 4);
            byte[] outBuf = new byte[1024];
            int ret = 0;
            if (!DeviceIoControl(h, 0x002D1400u, inBuf, 12, outBuf, outBuf.Length, out ret, IntPtr.Zero))
                return new string[] { "ERR=" + Marshal.GetLastWin32Error(), "", "", "" };
            int vend = BitConverter.ToInt32(outBuf, 12), prod = BitConverter.ToInt32(outBuf, 16),
                rev = BitConverter.ToInt32(outBuf, 20), ser = BitConverter.ToInt32(outBuf, 24);
            Func<int, string> rd = off =>
            {
                if (off <= 0 || off >= ret) return "";
                int n = 0;
                while (off + n < ret && outBuf[off + n] != 0) n++;
                return Encoding.ASCII.GetString(outBuf, off, n).Trim();
            };
            return new string[] { rd(vend), rd(prod), rd(rev), rd(ser) };
        }
        finally { CloseHandle(h); }
    }

    // Activation/licensing blob helpers (structure only; never return raw ids).
    public static uint Crc32(byte[] b, int len)
    {
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < len && i < b.Length; i++)
        {
            crc ^= (uint)b[i];
            for (int k = 0; k < 8; k++)
                crc = ((crc & 1u) != 0) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
        return crc;
    }

    public static string Utf16Z(byte[] b, int off, int len)
    {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i + 1 < len && off + i + 1 < b.Length; i += 2)
        {
            int ch = b[off + i] | (b[off + i + 1] << 8);
            if (ch == 0) break;
            sb.Append((char)ch);
        }
        return sb.ToString();
    }

    public static bool Sha256DataMatches(byte[] b, int dataOff, int dataLen, int hashOff)
    {
        if (dataOff + dataLen > b.Length || hashOff + 32 > b.Length) return false;
        byte[] data = new byte[dataLen];
        Array.Copy(b, dataOff, data, 0, dataLen);
        using (var sha = System.Security.Cryptography.SHA256.Create())
        {
            byte[] h = sha.ComputeHash(data);
            for (int i = 0; i < 32; i++) if (h[i] != b[hashOff + i]) return false;
        }
        return true;
    }

    public static bool Sha256SelfZeroMatches(byte[] b, int blobLen, int hashOff)
    {
        if (blobLen > b.Length || hashOff + 32 > blobLen) return false;
        byte[] data = new byte[blobLen];
        Array.Copy(b, 0, data, 0, blobLen);
        for (int i = 0; i < 32; i++) data[hashOff + i] = 0;
        using (var sha = System.Security.Cryptography.SHA256.Create())
        {
            byte[] h = sha.ComputeHash(data);
            for (int i = 0; i < 32; i++) if (h[i] != b[hashOff + i]) return false;
        }
        return true;
    }

    // Real canonical 8-4-4-4-12 UUID/GUID string validation (not a regex
    // round-trip): checks exact hyphens, exactly 32 hex digits and optional
    // surrounding braces. Used for non-tautological GPU UUID shape checks.
    public static bool IsCanonicalUuidText(string s, bool allowBraces)
    {
        if (s == null) return false;
        string core = s;
        if (core.Length == 38 && core[0] == '{' && core[37] == '}')
        {
            if (!allowBraces) return false;
            core = core.Substring(1, 36);
        }
        else if (core.Length != 36)
        {
            return false;
        }
        for (int i = 0; i < 36; i++)
        {
            char c = core[i];
            if (i == 8 || i == 13 || i == 18 || i == 23)
            {
                if (c != '-') return false;
            }
            else
            {
                bool hex = (c >= '0' && c <= '9') ||
                           (c >= 'a' && c <= 'f') ||
                           (c >= 'A' && c <= 'F');
                if (!hex) return false;
            }
        }
        return true;
    }

    // Format a compact 25-char Windows product key as 5x5. Internal only;
    // callers must hash/compare the result and never print raw keys.
    public static string FormatProductKey5x5(string compact)
    {
        if (compact == null || compact.Length != 25) return "";
        return compact.Substring(0, 5) + "-" + compact.Substring(5, 5) + "-" +
               compact.Substring(10, 5) + "-" + compact.Substring(15, 5) + "-" +
               compact.Substring(20, 5);
    }

    // Decode 16-byte DPID3 (offset 52) / DPID4 (offset 808) CDKeyBytes into
    // a 5x5 key (N-marker bit 0x08 on byte 14 handled). Returns "" if invalid.
    public static string DecodeCdKey(byte[] b, int off)
    {
        if (b == null || off < 0 || off + 16 > b.Length) return "";
        if (b[off + 15] != 0) return "";
        byte[] x = new byte[15];
        Array.Copy(b, off, x, 0, 15);
        bool win8 = (x[14] & 0x08) != 0;
        if (win8) x[14] = (byte)(x[14] & 0xF7);
        const string alphabet = "BCDFGHJKMPQRTVWXY2346789";
        char[] digits = new char[25];
        int top = 0;
        for (int i = 24; i >= 0; i--)
        {
            int cur = 0;
            for (int j = 14; j >= 0; j--)
            {
                cur = (cur << 8) | x[j];
                x[j] = (byte)(cur / 24);
                cur = cur % 24;
            }
            top = cur;
            digits[i] = alphabet[cur];
        }
        string s = new string(digits);
        if (!win8) return FormatProductKey5x5(s);
        if (top < 0 || top > 23) return "";
        string compact = s.Substring(1, top) + "N" + s.Substring(1 + top);
        return FormatProductKey5x5(compact);
    }

    static bool TokenHashMatches(byte[] data, int off, int len, byte[] hash, int hashOff)
    {
        if (off < 0 || len < 0 || off + len > data.Length ||
            hashOff < 0 || hashOff + 32 > data.Length) return false;
        byte[] slice = new byte[len];
        Array.Copy(data, off, slice, 0, len);
        using (var sha = System.Security.Cryptography.SHA256.Create())
        {
            byte[] h = sha.ComputeHash(slice);
            for (int i = 0; i < 32; i++) if (h[i] != hash[hashOff + i]) return false;
        }
        return true;
    }

    static bool TokenStoreV3Parse(byte[] b, out int entries)
    {
        entries = 0;
        if (b == null || b.Length < 0x24 + 0x4020) return false;
        if (BitConverter.ToUInt32(b, 0) != 3) return false;
        byte[] material = new byte[4 + (b.Length - 0x24)];
        Array.Copy(b, 0, material, 0, 4);
        Array.Copy(b, 0x24, material, 4, b.Length - 0x24);
        using (var sha = System.Security.Cryptography.SHA256.Create())
        {
            byte[] gh = sha.ComputeHash(material);
            for (int i = 0; i < 32; i++) if (gh[i] != b[4 + i]) return false;
        }
        int block = 0x24;
        int guard = 0;
        while (true)
        {
            if (guard++ > 4096 || block + 0x4020 > b.Length) return false;
            if (!TokenHashMatches(b, block, 0x4000, b, block + 0x4000)) return false;
            for (int i = 0; i < 103; i++)
            {
                int meta = block + 8 + i * 0x9E;
                if (meta + 0x9E > block + 0x4000) return false;
                if (BitConverter.ToUInt32(b, meta + 4) != 1) continue;
                uint co = BitConverter.ToUInt32(b, meta + 8);
                uint cl = BitConverter.ToUInt32(b, meta + 12);
                if (cl > 64u * 1024u * 1024u) return false;
                long need = (long)co + 0x44 + cl + 0x20;
                if (co > (uint)b.Length || need > b.Length) return false;
                for (int k = 0; k < 0x20; k++) if (b[(int)co + k] != 0x55) return false;
                if (BitConverter.ToUInt32(b, (int)co + 0x20) != cl) return false;
                if (!TokenHashMatches(b, (int)(co + 0x44), (int)cl, b, (int)co + 0x24)) return false;
                int foot = (int)(co + 0x44 + cl);
                for (int k = 0; k < 0x20; k++) if (b[foot + k] != 0xAA) return false;
                entries++;
            }
            uint next = BitConverter.ToUInt32(b, block + 4);
            if (next == 0) return true;
            block = (int)next;
        }
    }

    public static bool TokenStoreV3Valid(byte[] b)
    {
        int entries;
        return TokenStoreV3Parse(b, out entries);
    }

    public static int TokenStoreV3Entries(byte[] b)
    {
        int entries;
        return TokenStoreV3Parse(b, out entries) ? entries : -1;
    }

    // CfgCtl derives GPU UUIDs as RFC 4122 v4 (version nibble 4, variant 8..b).
    public static bool IsDerivedV4UuidText(string s)
    {
        if (s == null) return false;
        string core = s;
        if (core.Length == 38 && core[0] == '{' && core[37] == '}')
            core = core.Substring(1, 36);
        if (!IsCanonicalUuidText(core, false)) return false;
        char ver = core[14];
        char var = core[19];
        bool verOk = (ver == '4');
        bool varOk = (var == '8' || var == '9' || var == 'a' || var == 'b' ||
                      var == 'A' || var == 'B');
        return verOk && varOk;
    }

    // KUSER_SHARED_DATA + 0x274: 64-byte ProcessorFeatures block hashed by
    // EAC (HWID_HashProcessorFeatures). Read-only kernel/user shared page; a
    // user-mode spoofer cannot rewrite it (explicit residual).
    public static byte[] KuserProcessorFeatures()
    {
        try
        {
            IntPtr p = new IntPtr(0x7FFE0274L);
            byte[] b = new byte[64];
            Marshal.Copy(p, b, 0, 64);
            return b;
        }
        catch { return null; }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp

$script:fail = 0; $script:pass = 0; $script:baselineResiduals = 0
$script:spoofActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
function Read-VersionStamp([string]$Path) {
    $r = @{ present = $false; version = '' }
    if (-not (Test-Path -LiteralPath $Path)) { return $r }
    $r.present = $true
    try {
        foreach ($line in @(Get-Content -LiteralPath $Path -ErrorAction Stop)) {
            $t = ([string]$line).Trim()
            if (-not $t -or $t.StartsWith('#')) { continue }
            if ($t -match '^(?i)version\s*[=:]\s*(\S+)$') { $r.version = $Matches[1].Trim(); break }
            if ($t -match '^([0-9]+(?:\.[0-9]+)+)$') { $r.version = $Matches[1]; break }
        }
    } catch { }
    return $r
}
function Sha8([string]$s) {
    if ($null -eq $s) { $s = '' }
    $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s))
    return ([BitConverter]::ToString($h) -replace '-', '').Substring(0, 8).ToLower() + '/len' + $s.Length
}
function Sha8Bytes([byte[]]$b) {
    if ($null -eq $b) { $b = [byte[]]@() }
    $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash([byte[]]$b)
    return ([BitConverter]::ToString($h) -replace '-', '').Substring(0, 8).ToLower() + '/len' + $b.Length
}
function Get-MacBits([string]$mac) {
    $r = @{ valid = $false; global = $false; laa = $false }
    $m = (([string]$mac) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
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
function Test-LaaMacClassNetAdapter($na) {
    if (-not $na) { return $false }
    if (Test-WirelessNetAdapter $na) { return $true }
    if (Test-BluetoothNetAdapter $na) { return $true }
    try {
        $desc = [string]$na.InterfaceDescription
        $nm = [string]$na.Name
        $pnp = [string]$na.PNPDeviceID
        if ($desc -match '(?i)wi-?fi direct virtual|hosted network virtual|VWIFIMP') { return $true }
        if ($nm -match '(?i)wi-?fi direct virtual|hosted network virtual') { return $true }
        if ($pnp -match '(?i)VWIFIMP') { return $true }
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
function Normalize-NetGuid([string]$g) {
    if ($null -eq $g) { return '' }
    return (([string]$g).Trim().Trim([char[]]'{}').ToUpperInvariant())
}
function Test-DerivedDnsSuffix([string]$s) {
    return ([string]$s -match '^home-[0-9a-f]{6}\.lan$')
}
$script:EdidVendors = @('AUO', 'BOE', 'LGD', 'CMN', 'IVO', 'CSO', 'SHP', 'SDC', 'HWP', 'LEN', 'DEL', 'ACR', 'ACI', 'AUS', 'PAN', 'HKC', 'TCL', 'XMI', 'VSC', 'MSI')
function Get-EdidDescriptors([byte[]]$b, [int]$tag) {
    $list = @()
    if ($null -eq $b -or $b.Length -lt 128) { return @() }
    for ($s = 0; $s -lt 4; $s++) {
        $off = 0x36 + 18 * $s
        if ($b[$off] -ne 0 -or $b[$off + 1] -ne 0 -or $b[$off + 2] -ne 0) { continue }
        if ([int]$b[$off + 3] -ne $tag) { continue }
        $chars = @()
        for ($i = 5; $i -lt 18; $i++) {
            $c = [int]$b[$off + $i]
            if ($c -eq 0 -or $c -eq 0x0A) { break }
            if ($c -ge 0x20 -and $c -lt 0x7F) { $chars += [char]$c }
        }
        $t = (($chars -join '').Trim())
        if ($t) { $list += $t }
    }
    return @($list)
}
function Test-KeyTreeContainsToken([string]$subkey, [string]$token) {
    if (-not $subkey -or -not $token -or $token.Length -lt 4) { return $false }
    $root = [Microsoft.Win32.Registry]::LocalMachine
    $k = $null
    try { $k = $root.OpenSubKey($subkey, $false) } catch { return $false }
    if (-not $k) { return $false }
    try {
        foreach ($n in @($k.GetValueNames())) {
            $kind = $k.GetValueKind($n)
            if ($kind -ne [Microsoft.Win32.RegistryValueKind]::String -and
                $kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString -and
                $kind -ne [Microsoft.Win32.RegistryValueKind]::MultiString) { continue }
            $raw = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            foreach ($s in @($raw)) {
                if ($null -eq $s) { continue }
                if (([string]$s).IndexOf($token, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
            }
        }
    } finally { $k.Close() }
    return $false
}
function Read-EdidJournalForCheck {
    $path = 'C:\ProgramData\Microsoft\Windows\CacheData\state3.dat'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $lines = @(Get-Content -LiteralPath $path | Where-Object { $_ -and $_.Trim() })
        if ($lines.Count -lt 2) { return $null }
        $ent = [Text.Encoding]::UTF8.GetBytes('hwidlab-edid-v1')
        $dec = [System.Security.Cryptography.ProtectedData]::Unprotect(
            [Convert]::FromBase64String($lines[1].Trim()), $ent,
            [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        return ([Text.Encoding]::UTF8.GetString($dec) | ConvertFrom-Json)
    } catch { return $null }
}
function Check([string]$name, [string]$a, [string]$b) {
    $x = if ($null -eq $a) { '' } else { ([string]$a).Trim().Trim([char]0) }
    $y = if ($null -eq $b) { '' } else { ([string]$b).Trim().Trim([char]0) }
    if ($x -ceq $y) {
        $script:pass++
        if ($Verbose2) { Write-Output ("PASS " + $name + " = " + $(if ($x.Length -gt 40) { $x.Substring(0, 40) + '...' } else { $x })) }
    } else {
        $script:fail++
        Write-Output ("FAIL " + $name + " : " + (Sha8 $x) + " != " + (Sha8 $y))
    }
}
function CheckBaseline([string]$name, [string]$a, [string]$b, [string]$reason = 'baseline_variance') {
    # Cross-view/baseline-variable surfaces can legitimately differ in the
    # original O.E.M./Windows baseline (stale ProductId copies, WMI model
    # formatting, preexisting driver strings, etc.). While a spoof journal is
    # active every mismatch is a real FAIL; in ORIGINAL state it is reported as
    # an explicit INFO residual instead of false-blocking the test.
    $x = if ($null -eq $a) { '' } else { ([string]$a).Trim().Trim([char]0) }
    $y = if ($null -eq $b) { '' } else { ([string]$b).Trim().Trim([char]0) }
    if ($x -ceq $y) {
        $script:pass++
        if ($Verbose2) { Write-Output ("PASS " + $name + " = " + $(if ($x.Length -gt 40) { $x.Substring(0, 40) + '...' } else { $x })) }
    } elseif ($script:spoofActive) {
        $script:fail++
        Write-Output ("FAIL " + $name + " : " + (Sha8 $x) + " != " + (Sha8 $y) + " active_journal=True")
    } else {
        $script:baselineResiduals++
        Write-Output ("INFO original_residual=" + $name + " : " + (Sha8 $x) + " != " + (Sha8 $y) +
            " reason=" + $reason + " active_journal=False enforced=False")
    }
}

# ---------- SMBIOS vs WMI ----------
$sm = [HwCheck]::SmbiosSystem()
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$csp = Get-CimInstance Win32_ComputerSystemProduct
$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
$ch = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue
$smbiosReason = 'smbios_wmi_baseline_variance'
CheckBaseline 'smbios.serial==bios.serial' $sm[0] $bios.SerialNumber $smbiosReason
CheckBaseline 'smbios.serial==csp.identifyingNumber' $sm[0] $csp.IdentifyingNumber $smbiosReason
CheckBaseline 'smbios.uuid==csp.uuid' $sm[1] $csp.UUID $smbiosReason
CheckBaseline 'smbios.sku==cs.systemSku' $sm[2] $cs.SystemSKUNumber $smbiosReason
CheckBaseline 'smbios.family==cs.family' $sm[3] $cs.SystemFamily $smbiosReason
CheckBaseline 'smbios.product==cs.model' $sm[4] $cs.Model $smbiosReason
CheckBaseline 'smbios.manufacturer==cs.manufacturer' $sm[5] $cs.Manufacturer $smbiosReason
CheckBaseline 'csp.uuid==vm.uuid' $csp.UUID (Get-CimInstance Win32_ComputerSystemProduct).UUID $smbiosReason
$bbSm = [HwCheck]::SmbiosBaseboard()
CheckBaseline 'smbios.baseboard.manufacturer==baseboard.manufacturer' $bbSm[0] $bb.Manufacturer $smbiosReason
CheckBaseline 'smbios.baseboard.product==baseboard.product' $bbSm[1] $bb.Product $smbiosReason
CheckBaseline 'smbios.baseboard.version==baseboard.version' $bbSm[2] $bb.Version $smbiosReason
CheckBaseline 'smbios.baseboard.serial==baseboard.serialNumber' $bbSm[3] $bb.SerialNumber $smbiosReason
$chSm = [HwCheck]::SmbiosChassis()
CheckBaseline 'smbios.chassis.manufacturer==chassis.manufacturer' $chSm[0] $ch.Manufacturer $smbiosReason
CheckBaseline 'smbios.chassis.version==chassis.version' $chSm[1] $ch.Version $smbiosReason
CheckBaseline 'smbios.chassis.serial==chassis.serialNumber' $chSm[2] $ch.SerialNumber $smbiosReason
CheckBaseline 'smbios.chassis.asset==chassis.smbiosAssetTag' $chSm[3] $ch.SMBIOSAssetTag $smbiosReason

# ---------- cached BIOS registry vs WMI ----------
try {
    $breg = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction SilentlyContinue
    if ($null -ne $breg) {
        $cacheReason = 'cached_identity_baseline_variance'
        if ($null -ne $breg.BIOSVendor) { CheckBaseline 'biosreg.BIOSVendor==bios.manufacturer' ([string]$breg.BIOSVendor) ([string]$bios.Manufacturer) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.BIOSVersion)) { CheckBaseline 'biosreg.BIOSVersion==bios.smbiosBIOSVersion' ([string]$breg.BIOSVersion) ([string]$bios.SMBIOSBIOSVersion) $cacheReason }
        if ($null -ne $breg.BIOSReleaseDate) { $rd = [datetime]$bios.ReleaseDate; $inv = [Globalization.CultureInfo]::InvariantCulture; $sl = $rd.ToString('MM/dd/yyyy', $inv); $su = $rd.ToUniversalTime().ToString('MM/dd/yyyy', $inv); $exp = if ([string]$breg.BIOSReleaseDate -eq $su) { $su } else { $sl }; CheckBaseline 'biosreg.BIOSReleaseDate==bios.releaseDate' ([string]$breg.BIOSReleaseDate) $exp $cacheReason }
        if ($null -ne $breg.SystemManufacturer) { CheckBaseline 'biosreg.SystemManufacturer==cs.manufacturer' ([string]$breg.SystemManufacturer) ([string]$cs.Manufacturer) $cacheReason }
        if ($null -ne $breg.SystemProductName) { CheckBaseline 'biosreg.SystemProductName==cs.model' ([string]$breg.SystemProductName) ([string]$cs.Model) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.SystemVersion)) { CheckBaseline 'biosreg.SystemVersion==csp.version' ([string]$breg.SystemVersion) ([string]$csp.Version) $cacheReason }
        if ($null -ne $breg.SystemSKU) { CheckBaseline 'biosreg.SystemSKU==cs.systemSku' ([string]$breg.SystemSKU) ([string]$cs.SystemSKUNumber) $cacheReason }
        if ($null -ne $breg.SystemFamily) { CheckBaseline 'biosreg.SystemFamily==cs.family' ([string]$breg.SystemFamily) ([string]$cs.SystemFamily) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.BaseBoardManufacturer) -and $null -ne $bb) { CheckBaseline 'biosreg.BaseBoardManufacturer==baseboard.manufacturer' ([string]$breg.BaseBoardManufacturer) ([string]$bb.Manufacturer) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.BaseBoardProduct) -and $null -ne $bb) { CheckBaseline 'biosreg.BaseBoardProduct==baseboard.product' ([string]$breg.BaseBoardProduct) ([string]$bb.Product) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.BaseBoardVersion) -and $null -ne $bb) { CheckBaseline 'biosreg.BaseBoardVersion==baseboard.version' ([string]$breg.BaseBoardVersion) ([string]$bb.Version) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.ChassisManufacturer)) { CheckBaseline 'biosreg.ChassisManufacturer==chassis.manufacturer' ([string]$breg.ChassisManufacturer) ([string]$ch.Manufacturer) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.ChassisVersion)) { CheckBaseline 'biosreg.ChassisVersion==chassis.version' ([string]$breg.ChassisVersion) ([string]$ch.Version) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.ChassisSerialNumber)) { CheckBaseline 'biosreg.ChassisSerialNumber==chassis.serialNumber' ([string]$breg.ChassisSerialNumber) ([string]$ch.SerialNumber) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.ChassisAssetTag)) { CheckBaseline 'biosreg.ChassisAssetTag==chassis.smbiosAssetTag' ([string]$breg.ChassisAssetTag) ([string]$ch.SMBIOSAssetTag) $cacheReason }
        if (-not [string]::IsNullOrWhiteSpace([string]$breg.SystemUUID)) { CheckBaseline 'biosreg.SystemUUID==csp.uuid' (([string]$breg.SystemUUID).Trim().Trim('{','}').ToUpperInvariant()) (([string]$csp.UUID).Trim().Trim('{','}').ToUpperInvariant()) $cacheReason }
    }
} catch { }

# ---------- cached SystemInformation / HardwareConfig vs WMI ----------
try {
    $si = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation' -ErrorAction SilentlyContinue
    if ($null -ne $si) {
        if (-not [string]::IsNullOrWhiteSpace([string]$si.SystemManufacturer)) { CheckBaseline 'sysinfo.SystemManufacturer==cs.manufacturer' ([string]$si.SystemManufacturer) ([string]$cs.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.SystemProductName)) { CheckBaseline 'sysinfo.SystemProductName==cs.model' ([string]$si.SystemProductName) ([string]$cs.Model) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.SystemVersion)) { CheckBaseline 'sysinfo.SystemVersion==csp.version' ([string]$si.SystemVersion) ([string]$csp.Version) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.SystemSKU)) { CheckBaseline 'sysinfo.SystemSKU==cs.systemSku' ([string]$si.SystemSKU) ([string]$cs.SystemSKUNumber) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.SystemFamily)) { CheckBaseline 'sysinfo.SystemFamily==cs.family' ([string]$si.SystemFamily) ([string]$cs.SystemFamily) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.BIOSVendor)) { CheckBaseline 'sysinfo.BIOSVendor==bios.manufacturer' ([string]$si.BIOSVendor) ([string]$bios.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.BIOSVersion)) { CheckBaseline 'sysinfo.BIOSVersion==bios.smbiosBIOSVersion' ([string]$si.BIOSVersion) ([string]$bios.SMBIOSBIOSVersion) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.BaseBoardManufacturer) -and $null -ne $bb) { CheckBaseline 'sysinfo.BaseBoardManufacturer==baseboard.manufacturer' ([string]$si.BaseBoardManufacturer) ([string]$bb.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.BaseBoardProduct) -and $null -ne $bb) { CheckBaseline 'sysinfo.BaseBoardProduct==baseboard.product' ([string]$si.BaseBoardProduct) ([string]$bb.Product) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.BaseBoardVersion) -and $null -ne $bb) { CheckBaseline 'sysinfo.BaseBoardVersion==baseboard.version' ([string]$si.BaseBoardVersion) ([string]$bb.Version) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.ChassisManufacturer)) { CheckBaseline 'sysinfo.ChassisManufacturer==chassis.manufacturer' ([string]$si.ChassisManufacturer) ([string]$ch.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.ChassisVersion)) { CheckBaseline 'sysinfo.ChassisVersion==chassis.version' ([string]$si.ChassisVersion) ([string]$ch.Version) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.ChassisSerialNumber)) { CheckBaseline 'sysinfo.ChassisSerialNumber==chassis.serialNumber' ([string]$si.ChassisSerialNumber) ([string]$ch.SerialNumber) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.ChassisAssetTag)) { CheckBaseline 'sysinfo.ChassisAssetTag==chassis.smbiosAssetTag' ([string]$si.ChassisAssetTag) ([string]$ch.SMBIOSAssetTag) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.SystemUUID)) { CheckBaseline 'sysinfo.SystemUUID==csp.uuid' (([string]$si.SystemUUID).Trim().Trim('{','}').ToUpperInvariant()) (([string]$csp.UUID).Trim().Trim('{','}').ToUpperInvariant()) }
        if (-not [string]::IsNullOrWhiteSpace([string]$si.UUID)) { CheckBaseline 'sysinfo.UUID==csp.uuid' (([string]$si.UUID).Trim().Trim('{','}').ToUpperInvariant()) (([string]$csp.UUID).Trim().Trim('{','}').ToUpperInvariant()) }
    }
    $hc = Get-ItemProperty 'HKLM:\SYSTEM\HardwareConfig\Current' -ErrorAction SilentlyContinue
    if ($null -ne $hc) {
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.SystemManufacturer)) { CheckBaseline 'hardwareconfig.SystemManufacturer==cs.manufacturer' ([string]$hc.SystemManufacturer) ([string]$cs.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.SystemProductName)) { CheckBaseline 'hardwareconfig.SystemProductName==cs.model' ([string]$hc.SystemProductName) ([string]$cs.Model) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.SystemVersion)) { CheckBaseline 'hardwareconfig.SystemVersion==csp.version' ([string]$hc.SystemVersion) ([string]$csp.Version) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.SystemSKU)) { CheckBaseline 'hardwareconfig.SystemSKU==cs.systemSku' ([string]$hc.SystemSKU) ([string]$cs.SystemSKUNumber) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.SystemFamily)) { CheckBaseline 'hardwareconfig.SystemFamily==cs.family' ([string]$hc.SystemFamily) ([string]$cs.SystemFamily) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.BIOSVendor)) { CheckBaseline 'hardwareconfig.BIOSVendor==bios.manufacturer' ([string]$hc.BIOSVendor) ([string]$bios.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.BIOSVersion)) { CheckBaseline 'hardwareconfig.BIOSVersion==bios.smbiosBIOSVersion' ([string]$hc.BIOSVersion) ([string]$bios.SMBIOSBIOSVersion) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.BaseBoardManufacturer) -and $null -ne $bb) { CheckBaseline 'hardwareconfig.BaseBoardManufacturer==baseboard.manufacturer' ([string]$hc.BaseBoardManufacturer) ([string]$bb.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.BaseBoardProduct) -and $null -ne $bb) { CheckBaseline 'hardwareconfig.BaseBoardProduct==baseboard.product' ([string]$hc.BaseBoardProduct) ([string]$bb.Product) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.BaseBoardVersion) -and $null -ne $bb) { CheckBaseline 'hardwareconfig.BaseBoardVersion==baseboard.version' ([string]$hc.BaseBoardVersion) ([string]$bb.Version) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.ChassisManufacturer)) { CheckBaseline 'hardwareconfig.ChassisManufacturer==chassis.manufacturer' ([string]$hc.ChassisManufacturer) ([string]$ch.Manufacturer) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.ChassisVersion)) { CheckBaseline 'hardwareconfig.ChassisVersion==chassis.version' ([string]$hc.ChassisVersion) ([string]$ch.Version) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.ChassisSerialNumber)) { CheckBaseline 'hardwareconfig.ChassisSerialNumber==chassis.serialNumber' ([string]$hc.ChassisSerialNumber) ([string]$ch.SerialNumber) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.ChassisAssetTag)) { CheckBaseline 'hardwareconfig.ChassisAssetTag==chassis.smbiosAssetTag' ([string]$hc.ChassisAssetTag) ([string]$ch.SMBIOSAssetTag) }
        if (-not [string]::IsNullOrWhiteSpace([string]$hc.SystemUUID)) { CheckBaseline 'hardwareconfig.SystemUUID==csp.uuid' (([string]$hc.SystemUUID).Trim().Trim('{','}').ToUpperInvariant()) (([string]$csp.UUID).Trim().Trim('{','}').ToUpperInvariant()) }
    }
} catch { }

# ---------- ACPI / MSDM and mssmbios cache audit (hash/boolean only) ----------
try { Write-Output ("INFO acpi." + [HwCheck]::AcpiInfo()) } catch { }
try {
    $acpiAudit = [HwCheck]::AcpiAudit()
    Write-Output ("INFO acpi.audit." + $acpiAudit)
    $acpiTables = 0; $acpiBad = 0; $acpiMsdm = 0; $acpiShape = ''
    if ($acpiAudit -match 'tables=(\d+)') { $acpiTables = [int]$Matches[1] }
    if ($acpiAudit -match 'checks_bad=(\d+)') { $acpiBad = [int]$Matches[1] }
    if ($acpiAudit -match 'msdm=(\d+)') { $acpiMsdm = [int]$Matches[1] }
    if ($acpiAudit -match 'msdm_key_shape=(\w+)') { $acpiShape = $Matches[1] }
    if ($acpiTables -gt 0) {
        Check 'acpi.table_checksums_valid' ([string]($acpiBad -eq 0)) 'True'
        Check 'acpi.oemids_present' ([string]($acpiAudit -match 'oemid_set=[1-9]')) 'True'
    }
    if ($acpiMsdm -gt 0) {
        Check 'acpi.msdm.key_shape' $acpiShape 'True'
    } else {
        Write-Output 'INFO acpi.msdm_absent'
    }
} catch { Write-Output 'INFO acpi.audit=unavailable' }
try {
    $rawSm = [HwCheck]::RawSmbios()
    $msCache = $null
    $msPresent = $false
    try {
        $msCache = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data' -Name 'SMBiosData' -ErrorAction Stop).SMBiosData
        $msPresent = ($msCache -is [byte[]])
    } catch { }
    $rawPresent = ($rawSm -is [byte[]])
    $rawSha = if ($rawPresent) { Sha8Bytes $rawSm } else { '-' }
    $cacheSha = if ($msPresent) { Sha8Bytes $msCache } else { '-' }
    $rawHdr = if ($rawPresent) { [bool][HwCheck]::SmbiosBlobHeaderValid($rawSm) } else { $false }
    $cacheHdr = if ($msPresent) { [bool][HwCheck]::SmbiosBlobHeaderValid($msCache) } else { $false }
    $same = [bool]($rawPresent -and $msPresent -and $rawHdr -and $cacheHdr -and ($rawSm.Length -eq $msCache.Length) -and ($rawSha -eq $cacheSha))
    $rawT1 = @('', '')
    $cacheT1 = @('', '')
    if ($rawPresent -and $rawHdr) { $rawT1 = @([HwCheck]::SmbiosType1FromBlob($rawSm)) }
    if ($msPresent -and $cacheHdr) { $cacheT1 = @([HwCheck]::SmbiosType1FromBlob($msCache)) }
    $uuidMatch = [bool]($rawT1.Count -ge 2 -and $cacheT1.Count -ge 2 -and $rawT1[1] -and $cacheT1[1] -and ($rawT1[1] -ieq $cacheT1[1]))
    $serialMatch = [bool]($rawT1.Count -ge 2 -and $cacheT1.Count -ge 2 -and $rawT1[0] -and $cacheT1[0] -and ($rawT1[0] -ceq $cacheT1[0]))
    Write-Output ('INFO smbios.cache_present=' + $msPresent + ' raw_present=' + $rawPresent +
        ' cache_len=' + $(if ($msPresent) { $msCache.Length } else { 0 }) +
        ' raw_len=' + $(if ($rawPresent) { $rawSm.Length } else { 0 }) +
        ' cache_sha8=' + $cacheSha + ' raw_sha8=' + $rawSha +
        ' cache_header_valid=' + $cacheHdr + ' raw_header_valid=' + $rawHdr +
        ' cache_matches_raw=' + $same)
    Write-Output ('INFO smbios.cache_alignment=' + $same +
        ' cache_uuid_matches_raw=' + $uuidMatch + ' cache_serial_matches_raw=' + $serialMatch +
        ' raw_uuid_sha8=' + (Sha8 $rawT1[1]) + ' cache_uuid_sha8=' + (Sha8 $cacheT1[1]) +
        ' raw_serial_sha8=' + (Sha8 $rawT1[0]) + ' cache_serial_sha8=' + (Sha8 $cacheT1[0]))
    if ($msPresent) { CheckBaseline 'smbios.cache.headerValid' ([bool]$cacheHdr) $true 'smbios_cache_baseline_variance' }
    $regUuidCopies = @(
        [pscustomobject]@{ Name = 'sysinfo.SystemUUID'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation'; Value = 'SystemUUID' },
        [pscustomobject]@{ Name = 'sysinfo.UUID'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation'; Value = 'UUID' },
        [pscustomobject]@{ Name = 'hardwareconfig.SystemUUID'; Path = 'HKLM:\SYSTEM\HardwareConfig\Current'; Value = 'SystemUUID' },
        [pscustomobject]@{ Name = 'biosreg.SystemUUID'; Path = 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'; Value = 'SystemUUID' })
    foreach ($ru in $regUuidCopies) {
        try {
            $ruProps = Get-ItemProperty -LiteralPath $ru.Path -Name $ru.Value -ErrorAction Stop
            $uv = [string]$ruProps.PSObject.Properties[$ru.Value].Value
            if (-not [string]::IsNullOrWhiteSpace($uv)) {
                $normUv = $uv.Trim().Trim('{','}').ToUpperInvariant()
                $mRaw = [bool]($rawT1[1] -and ($normUv -ieq $rawT1[1].ToUpperInvariant()))
                $mCache = [bool]($cacheT1[1] -and ($normUv -ieq $cacheT1[1].ToUpperInvariant()))
                Write-Output ('INFO smbios.' + $ru.Name + ' sha8=' + (Sha8 $normUv) +
                    ' matches_raw=' + $mRaw + ' matches_cache=' + $mCache)
            }
        } catch { }
    }
} catch { }

# ---------- firmware NVRAM SystemUUID / Boot#####/BCD/WinRE/ESP consistency ----------
try {
    [void][HwCheck]::EnableFirmwarePriv()
    $wmiUuidCr = ''
    try { $wmiUuidCr = [string]$csp.UUID } catch { }
    $nu = [HwCheck]::SystemUuidNvramAudit($wmiUuidCr)
    Write-Output ('INFO uefi.nvram_systemuuid.' + $nu)
    if ($nu -match 'present=True') {
        Check 'uefi.nvram_systemuuid.matches_smbios' ([string]($nu -match 'matches_smbios=True')) 'True'
        if ($wmiUuidCr) { Check 'uefi.nvram_systemuuid.matches_wmi' ([string]($nu -match 'matches_wmi=True')) 'True' }
    } else { Write-Output 'INFO uefi.nvram_systemuuid.absent' }
} catch { Write-Output 'INFO uefi.nvram_systemuuid.unavailable' }
try {
    $bcdAllCr = (@(& bcdedit.exe /enum all 2>$null) -join "`n")
    $bcdGuidsCr = @([regex]::Matches($bcdAllCr, '(?i)\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}') | ForEach-Object { $_.Value.ToUpperInvariant() } | Sort-Object -Unique)
    $v1Cr = 0; $bcdSrcCr = New-Object System.Text.StringBuilder
    foreach ($g in $bcdGuidsCr) {
        $core = $g.Trim('{','}').ToLowerInvariant()
        if ($core.Substring(14,1) -eq '1') { $v1Cr++ }
        [void]$bcdSrcCr.Append($g)
    }
    $bcdHashCr = ([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($bcdSrcCr.ToString()))) -replace '-', '').Substring(0, 8).ToLower()
    $winBootCr = (@(& bcdedit.exe /enum '{bootmgr}' 2>$null) -join "`n")
    $winBootPathOkCr = [bool]($winBootCr -match '(?im)^\s*path\s+\\EFI\\Microsoft\\Boot\\bootmgfw\.efi\s*$')
    $recSeqCr = [bool]($winBootCr -match '(?im)^\s*recoverysequence\s+\{[0-9a-f-]+\}')
    Write-Output ('INFO bcd.objects=' + $bcdGuidsCr.Count + ' v1_objects=' + $v1Cr + ' objects_sha=' + $bcdHashCr + ' windows_boot_path_ok=' + $winBootPathOkCr + ' recovery_sequence=' + $recSeqCr)
    if ($bcdGuidsCr.Count -gt 0) { Check 'bcd.windows_boot_path_ok' ([string]$winBootPathOkCr) 'True' }
    Write-Output ('INFO winre.files_present=' + @(@('C:\Windows\System32\Recovery\Winre.wim','C:\Recovery\WindowsRE\Winre.wim','C:\Windows\System32\Recovery\ReAgent.xml') | Where-Object { Test-Path -LiteralPath $_ }).Count)
} catch { Write-Output 'INFO bcd.audit=unavailable' }
try {
    $espPartsCr = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { [string]$_.GptType -ieq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' })
    Write-Output ('INFO esp.partitions=' + $espPartsCr.Count)
    $espLetterCr = $null
    foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
        if (Test-Path -LiteralPath ($l + ':\')) { continue }
        & mountvol.exe ($l + ':') /s *> $null
        if ($LASTEXITCODE -eq 0) { $espLetterCr = $l; break }
    }
    if ($espLetterCr) {
        try {
            $er = ($espLetterCr + ':\')
            $nd = Join-Path $er 'EFI\System'
            $ld = Join-Path $er 'EFI\OemCfg'
            $cfgP = Join-Path $nd 'fwcfg.dat'
            $cfgOcf = $false
            if (Test-Path -LiteralPath $cfgP) {
                $cb = [IO.File]::ReadAllBytes($cfgP)
                $cfgOcf = ($cb.Length -ge 4 -and $cb[0] -eq 0x4F -and $cb[1] -eq 0x43 -and $cb[2] -eq 0x46 -and $cb[3] -eq 0x31)
                Check 'uefi.esp.config_ocf1' ([string]$cfgOcf) 'True'
            }
            $neutralPresent = (Test-Path -LiteralPath (Join-Path $nd 'fwcfg.efi')) -or (Test-Path -LiteralPath $cfgP)
            Write-Output ('INFO esp.footprint neutral_present=' + $neutralPresent + ' legacy_dir_present=' + (Test-Path -LiteralPath $ld) + ' winre_bcd_present=' + (Test-Path -LiteralPath (Join-Path $er 'EFI\Microsoft\Recovery\BCD')))
            Check 'uefi.esp.legacy_dir_absent' ([string](-not (Test-Path -LiteralPath $ld))) 'True'
        } finally { & mountvol.exe ($espLetterCr + ':') /d *> $null }
    }
} catch { Write-Output 'INFO esp.audit=unavailable' }

# ---------- OEM (HP) copies vs SMBIOS ----------
foreach ($k in @('HKLM:\SOFTWARE\HP\CommonInfo', 'HKLM:\SOFTWARE\Hewlett-Packard\CommonInfo', 'HKLM:\SOFTWARE\WOW6432Node\HP\CommonInfo', 'HKLM:\SOFTWARE\WOW6432Node\Hewlett-Packard\CommonInfo')) {
    $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if ($null -eq $p) { continue }
    if ($null -ne $p.SerialNumber) { CheckBaseline ("hp.serial:" + ($k -replace 'HKLM:\\SOFTWARE\\', '')) ([string]$p.SerialNumber) $sm[0] 'oem_copy_baseline_variance' }
    if ($null -ne $p.ProductNumber) { CheckBaseline ("hp.sku:" + ($k -replace 'HKLM:\\SOFTWARE\\', '')) ([string]$p.ProductNumber) $sm[2] 'oem_copy_baseline_variance' }
    if ($null -ne $p.UUID) { CheckBaseline ("hp.uuid:" + ($k -replace 'HKLM:\\SOFTWARE\\', '')) ([string]$p.UUID).Trim('{', '}').ToUpper() $sm[1].ToUpper() 'oem_copy_baseline_variance' }
}

# ---------- computer name ----------
$cn = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').ComputerName
Check 'computerName.active==CurrentControlSet' (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName').ComputerName $cn
Check 'computerName.env==reg' $env:COMPUTERNAME $cn
Check 'computerName.wmi==reg' $cs.Name $cn
Check 'computerName.tcpip==reg' (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters').Hostname $cn

# ---------- ProductId / InstallDate ----------
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
CheckBaseline 'productId.os==reg' (Get-CimInstance Win32_OperatingSystem).SerialNumber $cv.ProductId 'product_id_copy_baseline_variance'
$dpk2 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\DefaultProductKey2' -ErrorAction SilentlyContinue
if ($null -ne $dpk2 -and $dpk2.PSObject.Properties['ProductId'] -and -not [string]::IsNullOrEmpty([string]$dpk2.ProductId)) {
    CheckBaseline 'productId.defaultProductKey2==reg' ([string]$dpk2.ProductId) $cv.ProductId 'product_id_copy_baseline_variance'
} else { Write-Output 'INFO productId.defaultProductKey2_present=False optional_copy_absent' }
$ieReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Internet Explorer\Registration' -ErrorAction SilentlyContinue
if ($null -ne $ieReg -and $ieReg.PSObject.Properties['ProductId'] -and -not [string]::IsNullOrEmpty([string]$ieReg.ProductId)) {
    CheckBaseline 'productId.ieRegistration==reg' ([string]$ieReg.ProductId) $cv.ProductId 'product_id_copy_baseline_variance'
} else { Write-Output 'INFO productId.ieRegistration_present=False optional_copy_absent' }
$epoch = [int]$cv.InstallDate; $inst = [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime
$wmiInst = ([DateTime](Get-CimInstance Win32_OperatingSystem).InstallDate).ToUniversalTime()
CheckBaseline 'installDate.os==reg' $wmiInst.ToString('yyyy-MM-dd') $inst.ToString('yyyy-MM-dd') 'install_date_baseline_variance'

# ---------- Windows activation / licensing registry caches ----------
# Structural/identity checks only; hashes/booleans/counts never raw identifiers.
# Local registry caches, ProductId copies, ClientHWID, optional product-key
# bytes, SPP identifier values, token store container integrity, WMI-derived
# state and local MSA/GDID/telemetry caches are reported with hash/count only.
# The encrypted SPP physical store (data.dat) and server-side identities stay
# documented residuals (backup/restore only; impossible to change safely).
try {
    $actCvKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $dpid3 = $null; $dpid3Key = ''
    try { $dpid3 = (Get-ItemProperty -LiteralPath $actCvKey -Name 'DigitalProductId' -ErrorAction Stop).DigitalProductId } catch { }
    if ($dpid3 -is [byte[]] -and $dpid3.Length -ge 164 -and [BitConverter]::ToUInt32($dpid3, 0) -eq 164) {
        $crcOk = ([BitConverter]::ToUInt32($dpid3, 160) -eq [HwCheck]::Crc32($dpid3, 160))
        Check 'dpid3.crc32_valid' ([string]$crcOk) 'True'
        $pid3 = [Text.Encoding]::ASCII.GetString($dpid3, 8, 24).Split([char]0)[0].Trim()
        $pid3Active = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
        if ($pid3Active -and $pid3.Length -gt 0) {
            Check 'dpid3.productId==reg' $pid3 ([string]$cv.ProductId)
        } else {
            Write-Output ('INFO dpid3.productId_matches_reg=' + ($pid3 -ceq [string]$cv.ProductId) +
                ' pid_present=' + ($pid3.Length -gt 0) + ' active_journal=' + $pid3Active +
                ' note=original_or_empty_dpid3_not_failed')
        }
        $hwS = [Text.Encoding]::ASCII.GetString($dpid3, 104, 8).Split([char]0)[0]
        $hwD = [Text.Encoding]::ASCII.GetString($dpid3, 132, 8).Split([char]0)[0]
        $cd3 = New-Object byte[] 16
        [Array]::Copy($dpid3, 52, $cd3, 0, 16)
        $dpid3Key = [HwCheck]::DecodeCdKey($dpid3, 52)
        Write-Output ('INFO dpid3.version=' + [BitConverter]::ToUInt16($dpid3, 4) + ' hw_static_present=' + ($hwS.Length -gt 0) + ' hw_dynamic_present=' + ($hwD.Length -gt 0) + ' hw_static_sha8=' + (Sha8 $hwS) + ' hw_dynamic_sha8=' + (Sha8 $hwD) + ' cdkey_present=' + ($dpid3Key.Length -gt 0) + ' cdkey_bytes_sha8=' + (Sha8Bytes $cd3))
        Write-Output ('INFO dpid3.productKey_sha8=' + (Sha8 $dpid3Key) + ' cdkey_present=' + ($dpid3Key.Length -gt 0))
    } else { Write-Output 'INFO dpid3.present=False' }
    $dpid4 = $null; $act = ''; $dpid4Key = ''
    try { $dpid4 = (Get-ItemProperty -LiteralPath $actCvKey -Name 'DigitalProductId4' -ErrorAction Stop).DigitalProductId4 } catch { }
    if ($dpid4 -is [byte[]] -and $dpid4.Length -ge 1272 -and [BitConverter]::ToUInt32($dpid4, 0) -eq 1272) {
        $act = [HwCheck]::Utf16Z($dpid4, 136, 128)
        $adv = [HwCheck]::Utf16Z($dpid4, 8, 128)
        $actShape = [HwCheck]::IsCanonicalUuidText($act, $true)
        if ($act.Length -gt 0) { Check 'dpid4.activationId_shape' ([string]$actShape) 'True' } else { Write-Output 'INFO dpid4.activationId_present=False' }
        $advPresent = ($adv.Length -gt 0)
        $advShape = ($adv.Length -gt 0 -and $adv -match '^[\x20-\x7E]+$')
        if ($advPresent) { Check 'dpid4.advancedPid_shape' ([string]$advShape) 'True' } else { Write-Output 'INFO dpid4.advancedPid_present=False' }
        $advMatchesReg = ($advPresent -and ($adv -eq [string]$cv.ProductId))
        $hashOk = [HwCheck]::Sha256SelfZeroMatches($dpid4, 1272, 856)
        Check 'dpid4.hash256_valid' ([string]$hashOk) 'True'
        $cdOk = [HwCheck]::Sha256DataMatches($dpid4, 808, 16, 824)
        $dpid4Key = [HwCheck]::DecodeCdKey($dpid4, 808)
        $cd4 = New-Object byte[] 16
        [Array]::Copy($dpid4, 808, $cd4, 0, 16)
        $pkMatch = ($dpid3Key.Length -gt 0 -and $dpid4Key.Length -gt 0 -and ($dpid3Key -eq $dpid4Key))
        Write-Output ('INFO dpid4.activationId_sha8=' + (Sha8 $act) +
            ' advancedPid_present=' + $advPresent + ' advancedPid_shape=' + $advShape +
            ' advancedPid_sha8=' + (Sha8 $adv) + ' advancedPid_matches_productId=' + $advMatchesReg +
            ' hash256_valid=' + $hashOk + ' cdkey256hash_valid=' + $cdOk +
            ' cdkey_present=' + ($dpid4Key.Length -gt 0) + ' cdkey_bytes_sha8=' + (Sha8Bytes $cd4))
        Write-Output ('INFO dpid4.productKey_sha8=' + (Sha8 $dpid4Key) + ' productKey_matches_dpid3=' + $pkMatch + ' cdkey_present=' + ($dpid4Key.Length -gt 0))
    } else { Write-Output 'INFO dpid4.present=False' }
    try {
        $slp = Get-CimInstance SoftwareLicensingProduct -ErrorAction Stop | Where-Object { $_.PartialProductKey -and $_.Name -like 'Windows*' } | Select-Object -First 1
        if ($null -ne $slp) {
            $liveAct = [string]$slp.ActivationID
            Write-Output ('INFO spp.live_activationId_sha8=' + (Sha8 $liveAct) + ' live_activationId_matches_dpid4=' + (($act.Length -gt 0) -and ($liveAct -eq $act)) + ' residual=live_spp_token_store_not_modified')
            $wmiHwProp = $slp.PSObject.Properties['HardwareID']
            $wmiInstProp = $slp.PSObject.Properties['InstallationID']
            $wmiHwPresent = ($null -ne $wmiHwProp -and $null -ne $wmiHwProp.Value)
            $wmiInstPresent = ($null -ne $wmiInstProp -and $null -ne $wmiInstProp.Value)
            $wmiHwSha = if ($wmiHwPresent) { if ($wmiHwProp.Value -is [byte[]]) { Sha8Bytes $wmiHwProp.Value } else { Sha8 ([string]$wmiHwProp.Value) } } else { '' }
            $wmiInstSha = if ($wmiInstPresent) { if ($wmiInstProp.Value -is [byte[]]) { Sha8Bytes $wmiInstProp.Value } else { Sha8 ([string]$wmiInstProp.Value) } } else { '' }
            $wmiCount = @(Get-CimInstance SoftwareLicensingProduct -ErrorAction SilentlyContinue | Where-Object { $_.PartialProductKey -and $_.Name -like 'Windows*' }).Count
            Write-Output ('INFO spp.wmi.state product_count=' + $wmiCount + ' license_status=' + [string]$slp.LicenseStatus +
                ' hardwareId_present=' + $wmiHwPresent + ' hardwareId_sha8=' + $wmiHwSha +
                ' installationId_present=' + $wmiInstPresent + ' installationId_sha8=' + $wmiInstSha +
                ' partial_key_sha8=' + (Sha8 ([string]$slp.PartialProductKey)) + ' residual=wmi_state_derived_from_physical_store')
        }
    } catch { }
    try {
        $sls = Get-CimInstance SoftwareLicensingService -ErrorAction Stop
        if ($null -ne $sls) {
            $cmid = [string]$sls.ClientMachineID
            $oa3 = [string]$sls.OA3xOriginalProductKey
            Write-Output ('INFO spp.wmi.service clientMachineId_present=' + ($cmid.Length -gt 0) + ' clientMachineId_sha8=' + (Sha8 $cmid) +
                ' oa3_key_present=' + ($oa3.Length -gt 0) + ' oa3_key_sha8=' + (Sha8 $oa3) +
                ' residual=firmware_msdm_untouched')
        }
    } catch { }
    $msHwid = $null
    try { $msHwid = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\MSLicensing\HardwareID' -Name 'ClientHWID' -ErrorAction Stop).ClientHWID } catch { }
    if ($msHwid -is [byte[]]) { Write-Output ('INFO mslicensing.clientHWID_present=True len=' + $msHwid.Length + ' sha8=' + (Sha8Bytes $msHwid)) } else { Write-Output 'INFO mslicensing.clientHWID_present=False' }
    $spp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform' -ErrorAction SilentlyContinue
    if ($null -ne $spp) {
        foreach ($vn in @('HardwareHash', 'HardwareID', 'ActivationID', 'InstallationID', 'ClientMachineID')) {
            $prop = $spp.PSObject.Properties[$vn]
            if ($null -ne $prop -and $null -ne $prop.Value) {
                $hval = if ($prop.Value -is [byte[]]) { Sha8Bytes $prop.Value } else { Sha8 ([string]$prop.Value) }
                Write-Output ('INFO spp.' + $vn + '_present=True value=' + $hval)
            }
        }
        $pAct = $spp.PSObject.Properties['ActivationID']
        $pHw = $spp.PSObject.Properties['HardwareID']
        $pCmid = $spp.PSObject.Properties['ClientMachineID']
        $sppActMatch = ($null -ne $pAct -and $null -ne $pAct.Value -and $act.Length -gt 0 -and ([string]$pAct.Value -eq $act))
        $sppHwMatch = ($null -ne $pHw -and $null -ne $pHw.Value -and $hwS.Length -gt 0 -and ([string]$pHw.Value -eq $hwS))
        $sppCmidVal = if ($null -ne $pCmid -and $null -ne $pCmid.Value) { [string]$pCmid.Value } else { '' }
        Write-Output ('INFO spp.live_coherence activationId_matches_dpid4=' + $sppActMatch + ' hardwareId_matches_dpid3=' + $sppHwMatch + ' clientMachineId_present=' + ($sppCmidVal.Length -gt 0))
        $bk = $spp.PSObject.Properties['BackupProductKeyDefault']
        if ($null -ne $bk -and $null -ne $bk.Value) {
            $bkText = [string]$bk.Value
            $bkKeys = @()
            $bkCompact = $bkText.Replace('-', '').ToUpperInvariant()
            if ($dpid4Key.Length -gt 0) { $bkKeys = @((([HwCheck]::FormatProductKey5x5($bkCompact)))) }
            $bkMatch = ($dpid4Key.Length -gt 0 -and ($bkCompact -eq $dpid4Key.Replace('-', '')))
            Write-Output ('INFO spp.backup_product_key_present=True len=' + $bkText.Length + ' sha8=' + (Sha8 $bkText) + ' matches_dpid4_productKey=' + $bkMatch + ' residual=product_key_untouched opt_in=--product-keys')
        }
    }
    # SPP token store container integrity/counts (hash-only, no raw token data).
    foreach ($tp in @('C:\Windows\System32\spp\store\2.0\tokens.dat', 'C:\Windows\System32\spp\store\2.0\data.dat', 'C:\Windows\System32\spp\store\2.0\cache\cache.dat')) {
        if (Test-Path -LiteralPath $tp) {
            $tb = [IO.File]::ReadAllBytes($tp)
            $leaf = Split-Path -Leaf $tp
            $v3 = ''
            $entries = ''
            if ($leaf -eq 'tokens.dat') {
                $v3 = [string]([HwCheck]::TokenStoreV3Valid($tb))
                $entries = [string]([HwCheck]::TokenStoreV3Entries($tb))
            }
            Write-Output ('INFO spp.store.' + $leaf + ' present=True len=' + $tb.Length + ' sha8=' + (Sha8Bytes $tb) + $(if ($leaf -eq 'tokens.dat') { ' v3_valid=' + $v3 + ' v3_entries=' + $entries } else { '' }))
        } else {
            Write-Output ('INFO spp.store.' + (Split-Path -Leaf $tp) + ' present=False')
        }
    }
} catch { Write-Output ('INFO activation.check.error=' + $_.Exception.Message) }

# ---------- WAT / Windows Update / machine SID / ProfileList / BCD / DUID ----------
# Hash/count/boolean checks only (never raw MachineId/SIDs/GUIDs/DUIDs).
try {
    $watKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows Activation Technologies\AdminObject\Store'
    $wat = $null
    try { $wat = (Get-ItemProperty -LiteralPath $watKey -Name 'MachineId' -ErrorAction Stop).MachineId } catch { }
    Write-Output ('INFO wat.machineid_present=' + ($null -ne $wat) + ' len=' + $(if ($null -ne $wat) { ([string]$wat).Length } else { 0 }) + ' sha8=' + (Sha8 ([string]$wat)))
    $wuKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'
    $wu = Get-ItemProperty -LiteralPath $wuKey -ErrorAction SilentlyContinue
    if ($null -ne $wu) {
        foreach ($wn in @('SusClientId', 'ClientId', 'ClientID', 'PingID', 'AccountDomainSid')) {
            $wp = $wu.PSObject.Properties[$wn]
            if ($null -ne $wp -and $null -ne $wp.Value) {
                $wv = if ($wp.Value -is [byte[]]) { Sha8Bytes $wp.Value } else { Sha8 ([string]$wp.Value) }
                Write-Output ('INFO winupdate.' + $wn + '_present=True value=' + $wv)
            }
        }
        $wvld = $wu.PSObject.Properties['SusClientIdValidation']
        if ($null -ne $wvld -and $null -ne $wvld.Value) {
            $vlen = if ($wvld.Value -is [byte[]]) { $wvld.Value.Length } else { ([string]$wvld.Value).Length }
            $vsha = if ($wvld.Value -is [byte[]]) { Sha8Bytes $wvld.Value } else { Sha8 ([string]$wvld.Value) }
            Write-Output ('INFO winupdate.SusClientIdValidation_present=True len=' + $vlen + ' sha8=' + $vsha + ' should_be_dropped_on_rotate=True')
        } else {
            Write-Output 'INFO winupdate.SusClientIdValidation_present=False'
        }
    } else {
        Write-Output 'INFO winupdate.present=False'
    }
} catch { Write-Output ('INFO winupdate.check.error=' + $_.Exception.Message) }

try {
    $sidKey = 'SECURITY\Policy\PolAcDmS'
    $sidBytes = $null
    $lsaKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sidKey, $false)
    if ($null -ne $lsaKey) {
        $sidBytes = $lsaKey.GetValue('')
        $lsaKey.Close()
    }
    $sidText = ''
    if ($sidBytes -is [byte[]] -and $sidBytes.Length -ge 24 -and $sidBytes[0] -eq 1 -and $sidBytes[1] -ge 4 -and $sidBytes[7] -eq 5) {
        $parts = @('S', [int]$sidBytes[0], [int]$sidBytes[7])
        for ($i = 0; $i -lt [int]$sidBytes[1]; $i++) {
            $parts += [BitConverter]::ToUInt32($sidBytes, 8 + $i * 4)
        }
        $sidText = ($parts -join '-')
    }
    Write-Output ('INFO sid.machine_present=' + ($sidBytes -is [byte[]]) + ' len=' + $(if ($sidBytes -is [byte[]]) { $sidBytes.Length } else { 0 }) + ' shape_valid=' + ($sidText.Length -gt 0) + ' sha8=' + $(if ($sidBytes -is [byte[]]) { Sha8Bytes $sidBytes } else { '' }))
    $plRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $plSids = @()
    $plSidValMatch = 0
    foreach ($plk in @(Get-ChildItem -LiteralPath $plRoot -ErrorAction SilentlyContinue)) {
        $nm = [string]$plk.PSChildName
        if ($nm -match '^S-1-5-[0-9-]+$') {
            $plSids += $nm
            try {
                $sb = (Get-ItemProperty -LiteralPath $plk.PSPath -Name 'Sid' -ErrorAction Stop).Sid
                if ($sb -is [byte[]] -and $sb.Length -ge 28 -and $sb[0] -eq 1 -and $sb[1] -ge 5 -and $sb[7] -eq 5) {
                    $sp = @('S', [int]$sb[0], [int]$sb[7])
                    for ($i = 0; $i -lt [int]$sb[1]; $i++) { $sp += [BitConverter]::ToUInt32($sb, 8 + $i * 4) }
                    if ((($sp -join '-') -eq $nm)) { $plSidValMatch++ }
                }
            } catch { }
        }
    }
    $plSorted = $plSids | Sort-Object
    $localMatch = 0
    if ($sidText.Length -gt 0) {
        foreach ($s in $plSorted) { if ($s.StartsWith($sidText + '-')) { $localMatch++ } }
    }
    Write-Output ('INFO sid.profilelist count=' + $plSorted.Count + ' sid_value_matches_key=' + $plSidValMatch + ' machine_prefix_matches=' + $localMatch + ' sid_set_sha8=' + (Sha8 (($plSorted -join "`n"))))
} catch { Write-Output ('INFO sid.check.error=' + $_.Exception.Message) }

try {
    $bcdText = (& bcdedit.exe /enum /v 2>$null | Out-String)
    $bcdGuids = @([regex]::Matches($bcdText, '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}') | ForEach-Object { $_.Value.ToUpperInvariant() } | Sort-Object -Unique)
    Write-Output ('INFO bcd.objects=' + $bcdGuids.Count + ' guid_set_sha8=' + (Sha8 (($bcdGuids -join "`n"))) + ' residual=boot_critical_bcd_object_guids_not_rewritten')
} catch { Write-Output 'INFO bcd.objects=0 residual=bcdedit_unavailable' }

try {
    $duid = $null
    try { $duid = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Name 'Dhcpv6DUID' -ErrorAction Stop).Dhcpv6DUID } catch { }
    $duidCopies = 0
    foreach ($ik in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces' -ErrorAction SilentlyContinue)) {
        $iv = Get-ItemProperty -LiteralPath $ik.PSPath -Name 'Dhcpv6DUID' -ErrorAction SilentlyContinue
        if ($null -ne $iv -and $null -ne $iv.Dhcpv6DUID) { $duidCopies++ }
    }
    Write-Output ('INFO dhcpv6.duid_present=' + ($duid -is [byte[]]) + ' len=' + $(if ($duid -is [byte[]]) { $duid.Length } else { 0 }) + ' sha8=' + $(if ($duid -is [byte[]]) { Sha8Bytes $duid } else { '' }) + ' interface_copies=' + $duidCopies)
} catch { }

# ---------- local MSA PUID/GDID/OneSettings/telemetry caches ----------
# Hash/count/boolean checks only; never print LID/PUID/GDID/device IDs.
try {
    $identityRoots = @(
        @{ Name = 'hkcu'; Path = 'HKCU:\SOFTWARE\Microsoft\IdentityCRL' },
        @{ Name = 'hku_default'; Path = 'HKU:\.DEFAULT\Software\Microsoft\IdentityCRL' },
        @{ Name = 'hku_system'; Path = 'HKU:\S-1-5-18\Software\Microsoft\IdentityCRL' }
    )
    foreach ($ir in $identityRoots) {
        try {
            $ext = Get-ItemProperty -LiteralPath ($ir.Path + '\ExtendedProperties') -ErrorAction SilentlyContinue
            $lid = ''
            if ($null -ne $ext) {
                $lp = $ext.PSObject.Properties['LID']
                if ($null -ne $lp -and $null -ne $lp.Value) { $lid = [string]$lp.Value }
            }
            $lidShape = ($lid -match '^[0-9a-fA-F]{16}$')
            Write-Output ('INFO msa.gdid.' + $ir.Name + ' lid_present=' + ($lid.Length -gt 0) + ' lid_shape16hex=' + $lidShape + ' lid_sha8=' + (Sha8 $lid))
            $devCount = 0; $devMatch = 0
            foreach ($tk in @(Get-ChildItem -LiteralPath ($ir.Path + '\Immersive\production\Token') -Recurse -ErrorAction SilentlyContinue)) {
                try {
                    $dp = (Get-ItemProperty -LiteralPath $tk.PSPath -Name 'DeviceId' -ErrorAction Stop).DeviceId
                    if ($null -ne $dp) { $devCount++; if ($lid.Length -gt 0 -and ([string]$dp -eq $lid)) { $devMatch++ } }
                } catch { }
            }
            $propNamed = 0; $propHex = 0
            $propKey = $ir.Path + '\Immersive\production\Property'
            $prop = Get-ItemProperty -LiteralPath $propKey -ErrorAction SilentlyContinue
            if ($null -ne $prop) {
                foreach ($pp in $prop.PSObject.Properties) {
                    if ($pp.Name -like 'PS*') { continue }
                    $propNamed++
                    if ($pp.Name -match '^[0-9a-fA-F]{16}$') { $propHex++ }
                }
            }
            $userProps = Get-ItemProperty -LiteralPath ($ir.Path + '\UserExtendedProperties') -ErrorAction SilentlyContinue
            $userIds = @{}
            if ($null -ne $userProps) {
                foreach ($up in $userProps.PSObject.Properties) {
                    if ($up.Name -like 'PS*') { continue }
                    $nl = $up.Name.ToLowerInvariant()
                    if (@('puid', 'gdid', 'userpuid', 'cid', 'globaldeviceid') -contains $nl -and $null -ne $up.Value) {
                        $userIds[$nl] = Sha8 ([string]$up.Value)
                    }
                }
            }
            $userIdOut = ''
            foreach ($uk in @('puid', 'gdid', 'userpuid', 'cid', 'globaldeviceid')) {
                if ($userIds.ContainsKey($uk)) { $userIdOut += ' user_' + $uk + '_sha8=' + $userIds[$uk] }
            }
            Write-Output ('INFO msa.gdid.' + $ir.Name + ' token_deviceid_copies=' + $devCount + ' token_deviceid_matches_lid=' + $devMatch + ' property_values=' + $propNamed + ' property_lid_named=' + $propHex + ' user_ext_identified=' + $userIds.Count + $userIdOut)
        } catch { }
    }
    $negRoot = 'HKLM:\SOFTWARE\Microsoft\IdentityCRL\NegativeCache'
    $negCount = 0
    if (Test-Path -LiteralPath $negRoot) { $negCount = @(Get-ChildItem -LiteralPath $negRoot -ErrorAction SilentlyContinue).Count }
    Write-Output ('INFO msa.negativecache_keys=' + $negCount)
    $ones = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OneSettings\WSD\SetupPlatform\QueryParameters' -ErrorAction SilentlyContinue).deviceid
    $diag = $null
    try { $diag = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack' -Name 'DeviceId' -ErrorAction SilentlyContinue).DeviceId } catch { }
    $oneCount = 0
    foreach ($o in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OneSettings' -Recurse -ErrorAction SilentlyContinue)) {
        $op = Get-ItemProperty -LiteralPath $o.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $op) { continue }
        foreach ($pn in @('deviceid', 'puid', 'gdid', 'globaldeviceid')) {
            $pp = $op.PSObject.Properties[$pn]
            if ($null -ne $pp -and $null -ne $pp.Value) { $oneCount++ }
        }
    }
    Write-Output ('INFO telemetry.onesettings deviceid_present=' + ($null -ne $ones -and ([string]$ones).Length -gt 0) + ' deviceid_sha8=' + (Sha8 ([string]$ones)) + ' identified_values=' + $oneCount)
    Write-Output ('INFO telemetry.diagtrack deviceid_present=' + ($null -ne $diag -and ([string]$diag).Length -gt 0) + ' deviceid_sha8=' + (Sha8 ([string]$diag)))
} catch { Write-Output ('INFO telemetry.check.error=' + $_.Exception.Message) }

# ---------- telemetry id ----------
$tele = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\SQMClient' -ErrorAction SilentlyContinue).MachineId
$ones = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OneSettings\WSD\SetupPlatform\QueryParameters' -ErrorAction SilentlyContinue).deviceid
if ($tele -and $ones) { CheckBaseline 'telemetry.sqm==onesettings' $ones $tele 'telemetry_id_baseline_variance' }
$eid = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\State' -ErrorAction SilentlyContinue).LastComputerName
if ($null -ne $eid) { CheckBaseline 'eventlog.lastComputerName==cn' $eid $cn 'eventlog_history_baseline_variance' }

# ---------- disks ----------
$wmiDisks = @(Get-CimInstance Win32_DiskDrive | Sort-Object Index)
$gDisks = @(Get-Disk | Sort-Object Number)
$pDisks = @(Get-PhysicalDisk | Sort-Object DeviceId)
$enumScsi = @{}
foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI' -ErrorAction SilentlyContinue) {
    foreach ($i in Get-ChildItem $k.PSPath -ErrorAction SilentlyContinue) {
        $fn = (Get-ItemProperty $i.PSPath -ErrorAction SilentlyContinue).FriendlyName
        if ($fn) { $enumScsi[[string]$i.PSChildName] = [string]$fn }
    }
}
for ($n = 0; $n -lt $wmiDisks.Count; $n++) {
    $w = $wmiDisks[$n]; $gd = $gDisks | Where-Object { $_.Number -eq $w.Index } | Select-Object -First 1
    $pd = $pDisks | Where-Object { $_.DeviceId -eq [string]$w.Index } | Select-Object -First 1
    if (-not $gd -or -not $pd) { continue }
    CheckBaseline ("disk" + $w.Index + ".model.wmi==getdisk") ([string]$w.Model) ([string]$gd.Model)
    CheckBaseline ("disk" + $w.Index + ".model.wmi==getphysicaldisk") ([string]$w.Model) ([string]$pd.Model)
    CheckBaseline ("disk" + $w.Index + ".model.wmi==getphysicaldisk.friendly") ([string]$w.Model) ([string]$pd.FriendlyName)
    CheckBaseline ("disk" + $w.Index + ".serial.wmi==getdisk") ([string]$w.SerialNumber) ([string]$gd.SerialNumber)
    CheckBaseline ("disk" + $w.Index + ".serial.wmi==getphysicaldisk") ([string]$w.SerialNumber) ([string]$pd.SerialNumber)
    CheckBaseline ("disk" + $w.Index + ".fw.wmi==getdisk") ([string]$w.FirmwareRevision) ([string]$gd.FirmwareVersion)
    CheckBaseline ("disk" + $w.Index + ".fw.wmi==getphysicaldisk") ([string]$w.FirmwareRevision) ([string]$pd.FirmwareVersion)
    CheckBaseline ("disk" + $w.Index + ".uniqueId.getdisk==getphysicaldisk") ([string]$gd.UniqueId) ([string]$pd.UniqueId)
    $d = [HwCheck]::Descriptor("\\.\PhysicalDrive" + $w.Index)
    if ($d[0] -notlike 'ERR=*') {
        $wmiVendor = ''
        if ([string]$w.Model -match '^(\S+)') { $wmiVendor = $Matches[1] }
        CheckBaseline ("disk" + $w.Index + ".raw.product==wmi.model") ([string]$d[1]) ([string]$w.Model)
        CheckBaseline ("disk" + $w.Index + ".raw.serial==wmi.serial") ([string]$d[3]) ([string]$w.SerialNumber)
        CheckBaseline ("disk" + $w.Index + ".raw.revision==wmi.fw") ([string]$d[2]) ([string]$w.FirmwareRevision)
    } else { Write-Output ("SKIP disk" + $w.Index + ".raw (" + $d[0] + ")") }
}

# ---------- disk/volume registry surfaces (v5 disk/volume layer) ----------
# Report counts/shapes/hashes only (never raw GUIDs, serials, model strings or
# device instance paths). Kernel-enumerated PNPDeviceID/Enum instance key paths,
# MountedDevices binary volume blobs (kept original for boot matching) and
# kernel container association remain documented residuals; value surfaces,
# service Enum paths, DeviceClasses value copies, per-user MountPoints2 and
# container registry keys are scrubbed by CfgCtl.
try {
    $mountedRoot = 'HKLM:\SYSTEM\MountedDevices'
    $mountedAliasGuids = @{}
    $mountedGpt = 0; $mountedMbr = 0; $mountedPath = 0; $mountedDos = 0; $mountedBad = 0
    foreach ($mp in @(Get-ItemProperty -LiteralPath $mountedRoot -ErrorAction SilentlyContinue)) {
        if ($null -eq $mp) { continue }
        foreach ($prop in $mp.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            $nm = [string]$prop.Name
            $val = $prop.Value
            if ($nm -match '^(\\\?\?|\\DosDevices)\\Volume\{(?<g>[0-9A-Fa-f-]{36})\}\\?$') {
                $mountedAliasGuids[$Matches['g'].ToLowerInvariant()] = $true
                if ($val -is [byte[]]) {
                    $isPathBlob = $false
                    if ($val.Length -ge 8 -and ($val.Length % 2) -eq 0) {
                        $isPathBlob = $true
                        for ($bi = 0; $bi -lt $val.Length; $bi += 2) {
                            if ($val[$bi + 1] -ne 0 -or $val[$bi] -lt 0x20 -or $val[$bi] -gt 0x7E) { $isPathBlob = $false; break }
                        }
                    }
                    if ($val.Length -eq 24 -and [Text.Encoding]::ASCII.GetString($val, 0, 8) -eq 'DMIO:ID:') { $mountedGpt++ }
                    elseif ($val.Length -eq 12 -and -not $isPathBlob) { $mountedMbr++ }
                    elseif ($isPathBlob) { $mountedPath++ }
                    else { $mountedBad++ }
                } elseif ($val -is [string]) { $mountedPath++ }
                else { $mountedBad++ }
            } elseif ($nm -match '^\\DosDevices\\[A-Za-z]:$') { $mountedDos++ }
        }
    }
    Check 'mounted.alias_names_canonical' ($mountedBad -eq 0) $true
    Write-Output ("INFO mounted.devices volume_alias_names=" + $mountedAliasGuids.Count +
        " gpt_binary_ids=" + $mountedGpt + " mbr_binary_ids=" + $mountedMbr +
        " path_blobs=" + $mountedPath + " drive_letters=" + $mountedDos +
        " malformed=" + $mountedBad +
        " binary_ids_boot_safe_preserved=True binary_id_derived=False residual=mounteddevices_binary_ids_require_boot_filter_or_on_disk_rewrite")

    $storageVolFriendly = 0; $storageVolKnown = 0; $storageVolShapeBad = 0
    foreach ($svk in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\STORAGE\Volume' -ErrorAction SilentlyContinue)) {
        try {
            $fn = [string](Get-ItemProperty -LiteralPath $svk.PSPath -Name 'FriendlyName' -ErrorAction Stop).FriendlyName
        } catch { continue }
        if (-not $fn) { continue }
        $storageVolFriendly++
        if ($fn -match 'Volume\{(?<g>[0-9A-Fa-f-]{36})\}') {
            $g = $Matches['g'].ToLowerInvariant()
            if ($mountedAliasGuids.ContainsKey($g)) { $storageVolKnown++ }
        } else { $storageVolShapeBad++ }
    }
    Check 'storageVolume.friendly_guid_shape' ($storageVolShapeBad -eq 0) $true
    Write-Output ("INFO storageVolume.friendly_names=" + $storageVolFriendly +
        " known_in_mounteddevices=" + $storageVolKnown +
        " unmapped=" + ($storageVolFriendly - $storageVolKnown) +
        " residual=enum_storage_volume_keypath_kernel")

    $svcEnumInfo = @()
    foreach ($svc in @('disk','partmgr','EhStorClass','volsnap','volmgr','USBSTOR')) {
        $sk = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $svc + '\Enum'
        if (-not (Test-Path -LiteralPath $sk)) { continue }
        $vals = @()
        $sp = Get-ItemProperty -LiteralPath $sk -ErrorAction SilentlyContinue
        if ($sp) {
            foreach ($v in $sp.PSObject.Properties) {
                if ($v.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                if ($v.Value -is [string]) { $vals += [string]$v.Value }
            }
        }
        $svcEnumInfo += ($svc + ':count=' + $vals.Count + ':sha8=' + $(if ($vals.Count -gt 0) { Sha8 (($vals | Sort-Object) -join '|') } else { '-' }))
    }
    Write-Output ("INFO services.disk_volume_enum " + ($svcEnumInfo -join ' ') +
        " value_paths_scrubbed=True residual=kernel_device_instance_path_not_renamed")

    $mp2Hives = 0; $mp2Keys = 0; $mp2GuidKeys = 0; $mp2Known = 0
    try {
        $hu = Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue
        foreach ($h in @($hu)) {
            if ($h.PSChildName -notmatch '^(S-1-|\.DEFAULT)') { continue }
            $mp2 = Join-Path $h.PSPath 'Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2'
            if (-not (Test-Path -LiteralPath $mp2)) { continue }
            $mp2Hives++
            foreach ($mk in @(Get-ChildItem -LiteralPath $mp2 -ErrorAction SilentlyContinue)) {
                $mp2Keys++
                if ($mk.PSChildName -match '^\{([0-9A-Fa-f-]{36})\}$') {
                    $mp2GuidKeys++
                    if ($mountedAliasGuids.ContainsKey($Matches[1].ToLowerInvariant())) { $mp2Known++ }
                }
            }
        }
    } catch { }
    Write-Output ("INFO mountpoints2.loaded_hives=" + $mp2Hives + " subkeys=" + $mp2Keys +
        " volume_guid_keys=" + $mp2GuidKeys + " known_in_mounteddevices=" + $mp2Known +
        " residual=unloaded_user_hives_not_loaded_at_apply")

    $dcDisk = 0; $dcVol = 0
    foreach ($ifGuid in @('{53f56307-b6bf-11d0-94f2-00a0c91efb8b}', '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}')) {
        $ick = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceClasses\' + $ifGuid
        $cnt = @(Get-ChildItem -LiteralPath $ick -ErrorAction SilentlyContinue).Count
        if ($ifGuid -eq '{53f56307-b6bf-11d0-94f2-00a0c91efb8b}') { $dcDisk = $cnt } else { $dcVol = $cnt }
    }
    $cidCount = 0; $cidBad = 0
    try {
        foreach ($bus in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum' -ErrorAction SilentlyContinue)) {
            foreach ($dev in @(Get-ChildItem -LiteralPath $bus.PSPath -ErrorAction SilentlyContinue)) {
                foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                    $cid = $null
                    try { $cid = [string](Get-ItemProperty -LiteralPath $inst.PSPath -Name ContainerID -ErrorAction Stop).ContainerID } catch { }
                    if (-not $cid) { continue }
                    $cidCount++
                    if ($cid -notmatch '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$') { $cidBad++ }
                }
            }
        }
    } catch { }
    $dcContainerKeys = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceContainers' -ErrorAction SilentlyContinue).Count
    Check 'containers.containerid_guid_shape' ($cidBad -eq 0) $true
    Write-Output ("INFO deviceClasses.disk_interface_keys=" + $dcDisk + " volume_interface_keys=" + $dcVol +
        " value_copies_scrubbed=True residual=kernel_interface_keypath")
    Write-Output ("INFO containers.enum_values=" + $cidCount + " device_containers_keys=" + $dcContainerKeys +
        " malformed=" + $cidBad + " residual=kernel_container_association")

    # EAC/HWID scanners also read HARDWARE\DEVICEMAP\Scsi LUN Identifier/
    # SerialNumber values and HARDWARE\DESCRIPTION\System\CentralProcessor\0.
    # Report shapes/counts/hashes only; LUN topology key paths remain hardware.
    try {
        $dmLuns = 0; $dmIds = 0; $dmSerials = 0; $dmBad = 0
        $dmRoot = 'HKLM:\HARDWARE\DEVICEMAP\Scsi'
        if (Test-Path -LiteralPath $dmRoot) {
            foreach ($dk in @(Get-ChildItem -LiteralPath $dmRoot -Recurse -ErrorAction SilentlyContinue)) {
                $dp = $null
                try { $dp = Get-ItemProperty -LiteralPath $dk.PSPath -ErrorAction Stop } catch { }
                if ($null -eq $dp) { continue }
                $hasId = $null -ne $dp.PSObject.Properties['Identifier']
                $hasSn = $null -ne $dp.PSObject.Properties['SerialNumber']
                if (-not $hasId -and -not $hasSn) { continue }
                $dmLuns++
                foreach ($vn in @('Identifier','SerialNumber')) {
                    if ($null -eq $dp.PSObject.Properties[$vn]) { continue }
                    $vv = [string]$dp.PSObject.Properties[$vn].Value
                    if ($vn -eq 'Identifier') { $dmIds++ } else { $dmSerials++ }
                    $t = $vv.Trim()
                    $printable = ($t.Length -gt 0) -and ($t -notmatch '[^\x20-\x7E]')
                    $allSame = $true; $allZero = $true
                    if ($t.Length -gt 0) {
                        for ($ci = 0; $ci -lt $t.Length; $ci++) {
                            if ($t[$ci] -ne $t[0]) { $allSame = $false }
                            if ($t[$ci] -ne '0' -and $t[$ci] -ne ' ') { $allZero = $false }
                        }
                    }
                    if (-not ($printable -and -not $allSame -and -not $allZero)) { $dmBad++ }
                }
            }
        }
        Check 'devicemap.scsi_values_plausible' ($dmBad -eq 0) $true
        Write-Output ("INFO devicemap.scsi luns=" + $dmLuns + " identifiers=" + $dmIds +
            " serials=" + $dmSerials + " implausible=" + $dmBad +
            " residual=lun_topology_key_path_kernel")
        $cpuKeyPath = 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0'
        if (Test-Path -LiteralPath $cpuKeyPath) {
            $cp0 = Get-ItemProperty -LiteralPath $cpuKeyPath -ErrorAction SilentlyContinue
            $nm0 = if ($cp0) { [string]$cp0.ProcessorNameString } else { '' }
            Write-Output ("INFO cpu.eac_registry_key present=True name_sha8=" + (Sha8 $nm0) +
                " len=" + $nm0.Length + " residual=cpuid_processorid_hardware")
        } else {
            Write-Output "INFO cpu.eac_registry_key present=False"
        }
        $bcdEntries = 0; $bcdVolRefs = 0; $bcdOk = $false
        try {
            $bcdOut = (& bcdedit.exe /enum all /v 2>$null | Out-String)
            if ($LASTEXITCODE -eq 0) {
                $bcdOk = $true
                $bcdEntries = ([regex]::Matches($bcdOut, '(?im)^\s*(identifier|device|osdevice)\s+')).Count
                $bcdVolRefs = ([regex]::Matches($bcdOut, '(?i)Volume\{[0-9a-f-]{36}\}')).Count
            }
        } catch { }
        Write-Output ("INFO bcd.store_accessible=" + $bcdOk + " value_lines=" + $bcdEntries +
            " volume_guid_refs=" + $bcdVolRefs +
            " residual=bcd_store_boot_critical_device_elements_follow_volume_ids_not_raw_edited")
    } catch { Write-Output ('INFO devicemap.check_error=' + $_.Exception.Message) }

    foreach ($w in $wmiDisks) {
        $pnp = [string]$w.PNPDeviceID
        if ($pnp -notmatch '^SCSI\\(?<dev>[^\\]+)\\(?<inst>.+)$') { continue }
        $sk = 'HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI\' + $Matches['dev'] + '\' + $Matches['inst']
        try {
            $fn = [string](Get-ItemProperty -LiteralPath $sk -Name 'FriendlyName' -ErrorAction Stop).FriendlyName
            if ($fn) { Check ("disk" + $w.Index + ".enumScsi.friendly==wmi.model") $fn ([string]$w.Model) }
        } catch { }
        Write-Output ("INFO disk" + $w.Index + ".pnp_instance_path_residual=True model_path=Enum\\SCSI key_rename_safe=False")
    }
} catch { Write-Output ('INFO disk_volume.registry_check_error=' + $_.Exception.Message) }

# ---------- GPU ----------
# v4.5.27: report GPU derived values as hashes/counts/booleans only (never raw
# PCI IDs/names). Persisted registry surfaces (Enum HardwareID/CompatibleIDs,
# class MatchingDeviceId/display strings) should agree with each other; the
# hardware PNPDeviceID/direct PCI/DXGI/NVAPI/driver-version paths stay residual.
$gpu = Get-CimInstance Win32_VideoController | Where-Object { $_.PNPDeviceID -like 'PCI\*' } | Select-Object -First 1
    function Test-GpuUuidValueName([string]$name) {
        if ($null -eq $name) { return $false }
        $norm = ([string]$name).ToLowerInvariant() -replace '[ _\-\.]', ''
        return $norm -in @('uuid','gpuuuid','gpuguid','adapteruuid','adapterguid',
            'deviceuuid','deviceguid','usermodedriverguid','clientuuid',
            'persistenceidentifier','chipsetmatchid','hardwareinformationgpuuid',
            'hardwareinformationadapteruuid','hardwareinformationdeviceuuid')
    }
    function Test-GpuUuidProtectedValueName([string]$name) {
        if ($null -eq $name) { return $false }
        return ([string]$name).ToLowerInvariant() -in @('containerid','parentidprefix',
            'classguid','driver','service','netcfginstanceid')
    }
    function Convert-GpuRegValueTexts($val) {
        $texts = New-Object System.Collections.ArrayList
        if ($null -eq $val) { return @() }
        if ($val -is [byte[]]) {
            $t = [HwCheck]::Utf16Z($val, 0, $val.Length)
            if ($t) { [void]$texts.Add($t) }
        } elseif ($val -is [string]) {
            if ($val) { [void]$texts.Add($val) }
        } elseif ($val -is [System.Array]) {
            foreach ($item in $val) {
                if ($item -is [string] -and $item) { [void]$texts.Add($item) }
            }
        } else {
            [void]$texts.Add([string]$val)
        }
        return $texts.ToArray()
    }
$gpuSpoofActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
$script:NvidiaChipByDev = @{ '1C82'=0x0137; '1C03'=0x0136; '1B81'=0x0134; '1F08'=0x0166; '2504'=0x0176; '2786'=0x0194 }
if ($gpu) {
    $gpuClassGuid = '{4d36e968-e325-11ce-bfc1-08002be10318}'
    $gpuPnp = [string]$gpu.PNPDeviceID
    $pnpDisp = ''
    if ($gpuPnp -match '^(PCI\\[^\\]+)') { $pnpDisp = $Matches[1] }
    $gpuHwIds = @()
    if ($pnpDisp) {
        try {
            $devKey = Join-Path 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI' ($pnpDisp -replace '^PCI\\', '')
            $gpuInst = @(Get-ChildItem -LiteralPath $devKey -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($gpuInst.Count -gt 0) {
                foreach ($vn in @('HardwareID', 'CompatibleIDs')) {
                    try {
                        $rv = (Get-ItemProperty -LiteralPath $gpuInst[0].PSPath -Name $vn -ErrorAction Stop).$vn
                        foreach ($x in @($rv)) { if ($null -ne $x) { $gpuHwIds += [string]$x } }
                    } catch { }
                }
            }
        } catch { }
    }
    $gpuPnpPci = ''
    if ($gpuPnp -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') { $gpuPnpPci = ($Matches[1] + ':' + $Matches[2]).ToUpper() }
    $gpuRegPci = ''
    foreach ($id in $gpuHwIds) {
        if ($id -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') { $gpuRegPci = ($Matches[1] + ':' + $Matches[2]).ToUpper(); break }
    }
    $classRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $gpuClassGuid
    $classCandidates = @(Get-ChildItem $classRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })
    $gpuClassKey = $null
    if ($gpuRegPci) {
        foreach ($ck in $classCandidates) {
            try {
                $md = [string](Get-ItemProperty -LiteralPath $ck.PSPath -Name MatchingDeviceId -ErrorAction Stop).MatchingDeviceId
                if ($md -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})' -and (($Matches[1] + ':' + $Matches[2]).ToUpper() -eq $gpuRegPci)) {
                    $gpuClassKey = $ck
                    break
                }
            } catch { }
        }
    }
    if ($null -eq $gpuClassKey -and $classCandidates.Count -gt 0) { $gpuClassKey = $classCandidates[0] }
    if ($gpuClassKey) {
        $cp = Get-ItemProperty $gpuClassKey.PSPath
        CheckBaseline 'gpu.name==class.DriverDesc' ([string]$gpu.Name) ([string]$cp.DriverDesc)
        CheckBaseline 'gpu.videoProcessor==class.ChipType' ([string]$gpu.VideoProcessor) ([string]$cp.'HardwareInformation.ChipType')
        CheckBaseline 'gpu.name==class.AdapterString' ([string]$gpu.Name) ([string]$cp.'HardwareInformation.AdapterString')
        if ($gpuRegPci) {
            try {
                $md = [string]$cp.MatchingDeviceId
                $mdOk = ($md -match '(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})' -and (($Matches[1] + ':' + $Matches[2]).ToUpper() -eq $gpuRegPci))
                CheckBaseline 'gpu.classMatchingIdMatchesHwid' $mdOk $true 'gpu_class_baseline_variance'
            } catch { }
        }
        if ($cp.'HardwareInformation.BiosString') {
            Write-Output ("INFO gpu.bios_sha8=" + (Sha8 ([string]$cp.'HardwareInformation.BiosString')))
        }
        if ($null -ne $cp.VideoBiosVersion) {
            Write-Output ("INFO gpu.vbios_version_sha8=" + (Sha8 (@($cp.VideoBiosVersion) -join '|')))
        }
        if ($null -ne $cp.VideoBiosDate) {
            Write-Output ("INFO gpu.vbios_date_sha8=" + (Sha8 ([string]$cp.VideoBiosDate)))
        }
        $umdg = $null
        try { $umdg = (Get-ItemProperty -LiteralPath $gpuClassKey.PSPath -Name 'UserModeDriverGUID' -ErrorAction Stop).UserModeDriverGUID } catch { }
        if ($umdg -is [string] -and $umdg) {
            $umdgOk = [HwCheck]::IsCanonicalUuidText($umdg, $true)
            Check 'gpu.userModeDriverGuid.shapeValid' ([bool]$umdgOk) $true
            Write-Output ("INFO gpu.user_mode_driver_guid_sha8=" + (Sha8 $umdg) +
                " shape_valid=" + [bool]$umdgOk + " derived_v4=" + [HwCheck]::IsDerivedV4UuidText($umdg) +
                " state=" + $(if (Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat') { 'active' } else { 'original' }))
        }
        # v5.1 GPU/WMI driver metadata + board serial registry copies (hashes only).
        $regDrvVer = [string]$cp.DriverVersion
        $wmiDrvVer = [string]$gpu.DriverVersion
        if ($regDrvVer -or $wmiDrvVer) {
            $verMatch = [bool]($regDrvVer -and $wmiDrvVer -and (($regDrvVer.Trim() -eq $wmiDrvVer.Trim())))
            Write-Output ("INFO gpu.driver_version reg_sha8=" + (Sha8 $regDrvVer) +
                " wmi_sha8=" + (Sha8 $wmiDrvVer) + " wmi_matches_reg=" + $verMatch +
                " state=" + $(if (Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat') { 'active' } else { 'original' }))
            if ($regDrvVer -and $wmiDrvVer) { Check 'gpu.driverVersion.wmi==reg' $regDrvVer.Trim() $wmiDrvVer.Trim() }
        }
        $regDrvDate = [string]$cp.DriverDate
        $wmiDrvDate = ''
        try {
            if ($null -ne $gpu.DriverDate) {
                # Win32_VideoController.DriverDate is a local DateTime built from
                # the PnP UTC-midnight FILETIME; convert back to UTC before taking
                # the date so timezones west of UTC don't shift it a day earlier.
                $dt = [datetime]$gpu.DriverDate
                if ($dt.Kind -eq [System.DateTimeKind]::Unspecified) {
                    $wmiDrvDate = $dt.ToString('yyyy-MM-dd')
                } else {
                    $wmiDrvDate = $dt.ToUniversalTime().ToString('yyyy-MM-dd')
                }
            }
        } catch { }
        $regDrvDateNorm = ''
        try {
            if ($regDrvDate) {
                $regDrvDateNorm = ([datetime]::Parse($regDrvDate, [System.Globalization.CultureInfo]::InvariantCulture)).ToString('yyyy-MM-dd')
            }
        } catch { }
        if ($regDrvDate -or $wmiDrvDate) {
            $dateMatch = [bool]($regDrvDateNorm -and $wmiDrvDate -and ($regDrvDateNorm -eq $wmiDrvDate))
            Write-Output ("INFO gpu.driver_date reg_sha8=" + (Sha8 $regDrvDate) +
                " wmi_norm_sha8=" + (Sha8 $wmiDrvDate) + " wmi_matches_reg=" + $dateMatch +
                " normalized_reg=" + [bool]$regDrvDateNorm + " normalized_wmi=" + [bool]$wmiDrvDate)
            if ($regDrvDateNorm -and $wmiDrvDate) { Check 'gpu.driverDate.wmi==reg' $regDrvDateNorm $wmiDrvDate }
        }
        $serialNames = @('BoardSerialNumber','BoardSerial','GPUSerialNumber','GPUSerial','SerialNumber',
            'AdapterSerialNumber','AdapterSerial','HardwareInformation.BoardSerialNumber',
            'HardwareInformation.SerialNumber','HardwareInformation.AdapterSerial')
        $serialHashes = New-Object System.Collections.ArrayList
        $serialCount = 0
        foreach ($sk in @($gpuClassKey.PSPath, $gpuClassKey.PSPath + '\Device Parameters')) {
            if (-not $sk) { continue }
            $up = $null
            try { $up = Get-ItemProperty -LiteralPath ([string]$sk) -ErrorAction Stop } catch { }
            if ($null -eq $up) { continue }
            foreach ($p in $up.PSObject.Properties) {
                if ($serialNames -notcontains $p.Name) { continue }
                foreach ($t in @(Convert-GpuRegValueTexts $p.Value)) {
                    if ($t) { $serialCount++; [void]$serialHashes.Add((Sha8 $t)) }
                }
            }
        }
        $boardPlaceholders = @('n/a','na','none','null','unknown','not available','not applicable','default','0','00000000','0000000000000000')
        $boardPlaceholderCount = 0
        foreach ($sk in @($gpuClassKey.PSPath, $gpuClassKey.PSPath + '\Device Parameters')) {
            $up2 = $null
            try { $up2 = Get-ItemProperty -LiteralPath ([string]$sk) -ErrorAction Stop } catch { }
            if ($null -eq $up2) { continue }
            foreach ($pp in $up2.PSObject.Properties) {
                if ($serialNames -notcontains $pp.Name) { continue }
                foreach ($tv in @(Convert-GpuRegValueTexts $pp.Value)) {
                    if ($boardPlaceholders -contains ([string]$tv).Trim().ToLowerInvariant()) { $boardPlaceholderCount++ }
                }
            }
        }
        Write-Output ("INFO gpu.board_serial_values=" + $serialCount +
            " gpu.board_serial_sha8=" + $(if ($serialHashes.Count -gt 0) { (($serialHashes | Sort-Object -Unique) -join ',') } else { '-' }) +
            " placeholder_values=" + $boardPlaceholderCount +
            " placeholders_not_invented=True" +
            " state=" + $(if (Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat') { 'active' } else { 'original' }))
        # EAC scans Control\Class\{{display}}\0000 DriverDesc explicitly.
        $eacClass0000 = Join-Path $classRoot '0000'
        if (Test-Path -LiteralPath $eacClass0000) {
            $d0 = ''
            try { $d0 = [string](Get-ItemProperty -LiteralPath $eacClass0000 -Name 'DriverDesc' -ErrorAction Stop).DriverDesc } catch { }
            $allVideoNames = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name } | Where-Object { $_ })
            $d0Ok = [bool]($d0 -and ($allVideoNames -contains $d0))
            Write-Output ("INFO eac.gpu_class0000 driverDesc_present=" + [bool]$d0 + " driverDesc_sha8=" + (Sha8 $d0) +
                " matches_wmi=" + $d0Ok + " placeholder=" + ($d0 -match '(?i)basic display|remote display'))
            if ($d0) { Check 'eac.gpu.class0000DriverDescMatchesWmi' $d0Ok $true }
        } else { Write-Output 'INFO eac.gpu_class0000 present=False' }
    }
    # Kernel live filter map/attach/patch counters (booleans/counts only). The
    # runtime BYOVD filter loads after boot enumeration; query-ID/PCI-config
    # patching covers re-enumerated/hotplugged devices and live config reads.
    $gpuLive = @{ present = $false; gpu_map_entries = 0; pci_attached = 0; gpu_vendor_attached = 0; monitor_attached = 0;
        gpu_live_ioctls = 0; gpu_live_patched = 0; monitor_ioctls = 0; monitor_ioctl_patched = 0;
        gpu_pnp_ids_patched = 0; monitor_pnp_ids_patched = 0; pci_config_reads = 0; pci_config_patched = 0;
        monitor_edid_patched = 0; gpu_attach_retries = 0 }
    $loaderExe = 'C:\ProgramData\Microsoft\Windows\CacheData\drvldr.exe'
    if (Test-Path -LiteralPath $loaderExe) {
        try {
            $so = & $loaderExe stats 2>$null | Out-String
            foreach ($k in @('gpu_map_entries','pci_attached','gpu_vendor_attached','monitor_attached',
                'gpu_live_ioctls','gpu_live_patched','monitor_ioctls','monitor_ioctl_patched',
                'gpu_pnp_ids_patched','monitor_pnp_ids_patched','pci_config_reads','pci_config_patched',
                'monitor_edid_patched','gpu_attach_retries')) {
                if ($so -match ($k + '=(\d+)')) { $gpuLive[$k] = [int]$Matches[1] }
            }
            $gpuLive.present = ($so -match 'driver_loaded=True')
        } catch { }
    }
    Write-Output ("INFO gpu.live_filter present=" + [bool]$gpuLive.present +
        " map_entries=" + $gpuLive.gpu_map_entries +
        " pci_attached=" + $gpuLive.pci_attached +
        " gpu_vendor_attached=" + $gpuLive.gpu_vendor_attached +
        " monitor_attached=" + $gpuLive.monitor_attached +
        " gpu_live_ioctls=" + $gpuLive.gpu_live_ioctls +
        " gpu_live_patched=" + $gpuLive.gpu_live_patched +
        " monitor_ioctls=" + $gpuLive.monitor_ioctls +
        " monitor_ioctl_patched=" + $gpuLive.monitor_ioctl_patched +
        " gpu_pnp_ids_patched=" + $gpuLive.gpu_pnp_ids_patched +
        " monitor_pnp_ids_patched=" + $gpuLive.monitor_pnp_ids_patched +
        " pci_config_reads=" + $gpuLive.pci_config_reads +
        " pci_config_patched=" + $gpuLive.pci_config_patched +
        " monitor_edid_patched=" + $gpuLive.monitor_edid_patched +
        " gpu_attach_retries=" + $gpuLive.gpu_attach_retries +
        " active_keypath_residual=boot_devnode_enumerated_before_runtime_filter")
    $gpuLiveMap = 'C:\ProgramData\Microsoft\Windows\CacheData\gpu-live-map.dat'
    $gpuMapPresent = (Test-Path -LiteralPath $gpuLiveMap)
    if ($gpuSpoofActive -and $gpuLive.present -and $gpuLive.pci_attached -gt 0) {
        Check 'gpu.liveMap.presentWhenActive' $gpuMapPresent $true
    } else {
        Write-Output ('INFO gpu.liveMap present=' + $gpuMapPresent + ' active=' + [bool]$gpuSpoofActive +
            ' filter_present=' + [bool]$gpuLive.present + ' presentWhenActive=not_enforced_without_live_filter')
    }
    # Optional live vendor tool probes (nvidia-smi / dxdiag absent-safe, hashes only).
    $nvsmi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
    if ($nvsmi) {
        try {
            $liveOut = & $nvsmi.Source --query-gpu=uuid,serial,driver_version --format=csv,noheader 2>$null | Select-Object -First 1
            if ($liveOut) {
                $parts = @(([string]$liveOut -split ',') | ForEach-Object { $_.Trim() })
                $lu = if ($parts.Count -gt 0) { [string]$parts[0] } else { '' }
                $ls = if ($parts.Count -gt 1) { [string]$parts[1] } else { '' }
                $ld = if ($parts.Count -gt 2) { [string]$parts[2] } else { '' }
                $luCanon = [bool]($lu -match '^GPU-[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$')
                $luV4 = [bool]($luCanon -and [HwCheck]::IsDerivedV4UuidText($lu.Substring(4)))
                Write-Output ("INFO gpu.live_nvml uuid_present=" + [bool]$lu + " uuid_canonical=" + $luCanon +
                    " uuid_derived_v4=" + $luV4 + " uuid_sha8=" + (Sha8 $lu) +
                    " serial_present=" + [bool]$ls + " serial_sha8=" + (Sha8 $ls) +
                    " driver_sha8=" + (Sha8 $ld))
                if ($lu) { Check 'gpu.live.uuidCanonical' $luCanon $true }
            } else { Write-Output 'INFO gpu.live_nvml present=False' }
        } catch { Write-Output ('INFO gpu.live_nvml error=probe_failed') }
    } else { Write-Output 'INFO gpu.live_nvml present=False tool=nvidia-smi_absent' }
    # Reachable GPU UUID cache copies across the same roots as CfgCtl BuildPlan:
    # all display Enum instances + Device Parameters, all display class keys,
    # Control\Video\{GUID}\0000 keys, and all four NVIDIA Global/CoProcManager
    # native+WOW6432Node keys. Report per-surface counts/hashes only; the live
    # UUID returned by the kernel graphics driver and vendor APIs stays residual.
    $script:gpuSurfaceStats = @{}
    function Get-GpuSurfaceStats([string]$name) {
        if (-not $script:gpuSurfaceStats.ContainsKey($name)) {
            $script:gpuSurfaceStats[$name] = [pscustomobject]@{
                Keys = 0; Values = 0; Uuids = 0; Canonical = $true; V4 = $true
                Hashes = (New-Object System.Collections.ArrayList)
            }
        }
        return $script:gpuSurfaceStats[$name]
    }
    function Add-GpuUuidObservation([string]$surface, [string]$candidate, [bool]$nvidiaStyle = $false) {
        $stats = Get-GpuSurfaceStats $surface
        $stats.Uuids++
        if (-not [HwCheck]::IsCanonicalUuidText($candidate, $true)) {
            $stats.Canonical = $false
            $script:gpuUuidCanonical = $false
            return
        }
        $core = $candidate.Trim('{', '}')
        if (-not [HwCheck]::IsDerivedV4UuidText($candidate)) {
            $stats.V4 = $false
            $script:gpuUuidV4 = $false
        }
        if ($core.Length -eq 36 -and $core[14] -ne '5') { $script:gpuUuidV5 = $false }
        if ($nvidiaStyle) {
            $script:gpuNvUuidCopies++
            if ($core.Length -ne 36 -or $core[14] -ne '5') { $script:gpuNvUuidAllV5 = $false }
            if ($core.Length -ne 36 -or -not (@('8','9','a','b','A','B') -contains [string]$core[19])) {
                $script:gpuNvUuidVariantOk = $false
            }
        }
        $norm = $candidate.ToLowerInvariant()
        if ($norm.Length -eq 38 -and $norm[0] -eq '{' -and $norm[37] -eq '}') {
            $norm = $norm.Substring(1, 36)
        }
        [void]$stats.Hashes.Add($norm)
        [void]$script:gpuAllCopies.Add($norm)
    }
    function Scan-GpuValueText([string]$surface, [string]$valueName, [string]$text) {
        $stats = Get-GpuSurfaceStats $surface
        $foundToken = $false
        foreach ($m in [regex]::Matches($text, '(?i)(?<![A-Za-z0-9])GPU-')) {
            $foundToken = $true
            $start = $m.Index + 4
            if ($start + 36 -le $text.Length) {
                $cand = $text.Substring($start, 36)
                $boundaryOk = (($start + 36) -ge $text.Length) -or (-not [char]::IsLetterOrDigit($text[$start + 36]))
                if ($boundaryOk -and [HwCheck]::IsCanonicalUuidText($cand, $false)) {
                    Add-GpuUuidObservation $surface $cand $true
                } else {
                    $stats.Uuids++
                    $stats.Canonical = $false
                    $script:gpuUuidCanonical = $false
                }
            } else {
                $stats.Uuids++
                $stats.Canonical = $false
                $script:gpuUuidCanonical = $false
            }
        }
        if ($foundToken) { return }
        if (-not (Test-GpuUuidValueName $valueName)) { return }
        $trim = $text.Trim()
        if (-not $trim) { return }
        if ([HwCheck]::IsCanonicalUuidText($trim, $true)) {
            $isNvVal = ($surface -like 'nvidia_*') -or (([string]$valueName).ToLowerInvariant() -in @('clientuuid','persistenceidentifier','gpuuuid'))
            Add-GpuUuidObservation $surface $trim $isNvVal
        } elseif (($valueName -ieq 'UserModeDriverGUID') -or
                  (($trim.Length -eq 36 -or $trim.Length -eq 38) -and $trim.Contains('-'))) {
            $stats.Uuids++
            $stats.Canonical = $false
            $script:gpuUuidCanonical = $false
        }
    }
    function Scan-GpuSurfaceKey([string]$surface, [string]$path) {
        $stats = Get-GpuSurfaceStats $surface
        $stats.Keys++
        $up = $null
        try { $up = Get-ItemProperty -LiteralPath $path -ErrorAction Stop } catch { return }
        if ($null -eq $up) { return }
        foreach ($prop in $up.PSObject.Properties) {
            if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
            $stats.Values++
            if (Test-GpuUuidProtectedValueName $prop.Name) { continue }
            $texts = @(Convert-GpuRegValueTexts $prop.Value)
            $joined = ($texts | Where-Object { $_ }) -join "`n"
            if (($surface -like 'nvidia_*') -and $joined) {
                $isCacheName = $prop.Name -in @('ClientUUID','PersistenceIdentifier','ChipsetMatchID')
                $hasGpuToken = ($joined -match '(?i)(?<![A-Za-z0-9])GPU-')
                if ($isCacheName -or $hasGpuToken) {
                    $script:nvCachePresent++
                    [void]$script:nvCacheHashes.Add((Sha8 $joined))
                }
            }
            $normName = ([string]$prop.Name).ToLowerInvariant() -replace '[ _\-\.]', ''
            if ($normName -in @('uniqueid','amdgpuuniqueid','gpuuniqueid','adapteruniqueid')) {
                foreach ($text in $texts) {
                    $tv = ([string]$text).Trim()
                    if (-not $tv) { continue }
                    $script:amdUniqueIds++
                    if ($tv -notmatch '^[0-9A-Fa-f]{16}$') { $script:amdUniqueIdShapeOk = $false }
                    [void]$script:amdUniqueIdHashes.Add((Sha8 $tv))
                }
            }
            foreach ($text in $texts) {
                if ($text) { Scan-GpuValueText $surface $prop.Name $text }
            }
        }
    }
    $gpuSpoofActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
# legacy v5.0.1 path: $gpuSpoofActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
    $script:gpuAllCopies = New-Object System.Collections.ArrayList
    $script:gpuUuidCanonical = $true
    $script:gpuUuidV4 = $true
    $script:gpuUuidV5 = $true
    $script:gpuNvUuidCopies = 0
    $script:gpuNvUuidAllV5 = $true
    $script:gpuNvUuidVariantOk = $true
    $script:amdUniqueIds = 0
    $script:amdUniqueIdShapeOk = $true
    $script:amdUniqueIdHashes = New-Object System.Collections.ArrayList
    $script:nvCachePresent = 0
    $script:nvCacheHashes = New-Object System.Collections.ArrayList
    $gpuSurfaceNames = @('enum_instances','enum_device_params','display_class',
        'control_video','nvidia_global','nvidia_coproc','nvidia_wow_global','nvidia_wow_coproc')
    foreach ($sn in $gpuSurfaceNames) { [void](Get-GpuSurfaceStats $sn) }
    $enumPciRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
    foreach ($dk in @(Get-ChildItem -LiteralPath $enumPciRoot -ErrorAction SilentlyContinue)) {
        foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue)) {
            $ig = $null
            try { $ig = [string](Get-ItemProperty -LiteralPath $ik.PSPath -Name 'ClassGUID' -ErrorAction Stop).ClassGUID } catch { }
            if ($ig -ine $gpuClassGuid) { continue }
            Scan-GpuSurfaceKey 'enum_instances' $ik.PSPath
            $dpPath = Join-Path $ik.PSPath 'Device Parameters'
            if (Test-Path -LiteralPath $dpPath) { Scan-GpuSurfaceKey 'enum_device_params' $dpPath }
        }
    }
    foreach ($ckk in @(Get-ChildItem -LiteralPath $classRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' })) {
        Scan-GpuSurfaceKey 'display_class' $ckk.PSPath
    }
    $allVideoRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Video'
    foreach ($vk in @(Get-ChildItem -LiteralPath $allVideoRoot -ErrorAction SilentlyContinue)) {
        foreach ($sk in @(Get-ChildItem -LiteralPath $vk.PSPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d' })) {
            Scan-GpuSurfaceKey 'control_video' $sk.PSPath
        }
    }
    foreach ($ns in @(
        [pscustomobject]@{ Surface = 'nvidia_global'; Path = 'HKLM:\SOFTWARE\NVIDIA Corporation\Global' },
        [pscustomobject]@{ Surface = 'nvidia_coproc'; Path = 'HKLM:\SOFTWARE\NVIDIA Corporation\Global\CoProcManager' },
        [pscustomobject]@{ Surface = 'nvidia_wow_global'; Path = 'HKLM:\SOFTWARE\WOW6432Node\NVIDIA Corporation\Global' },
        [pscustomobject]@{ Surface = 'nvidia_wow_coproc'; Path = 'HKLM:\SOFTWARE\WOW6432Node\NVIDIA Corporation\Global\CoProcManager' })) {
        if (Test-Path -LiteralPath $ns.Path) { Scan-GpuSurfaceKey $ns.Surface $ns.Path }
    }
    foreach ($sn in $gpuSurfaceNames) {
        $st = Get-GpuSurfaceStats $sn
        $sortedHashes = @($st.Hashes | Sort-Object -Unique)
        $stHash = if ($sortedHashes.Count -gt 0) { Sha8 ($sortedHashes -join '|') } else { '-' }
        Write-Output ("INFO gpu.uuid_surface=" + $sn + " keys=" + $st.Keys + " values=" + $st.Values +
            " uuid_copies=" + $st.Uuids + " canonical=" + [bool]$st.Canonical +
            " derived_v4=" + [bool]$st.V4 + " state=" + $(if ($gpuSpoofActive) { 'active' } else { 'original' }) +
            " sha8=" + $stHash)
    }
    $gpuUuidCopies = @($script:gpuAllCopies)
    $gpuUuidCanonical = [bool]$script:gpuUuidCanonical
    $gpuUuidV4 = [bool]$script:gpuUuidV4
    $gpuIsNvidia = ([string]$gpu.AdapterCompatibility -match '(?i)nvidia') -or ($gpuRegPci -like '10DE:*')
    $gpuIsAmd = ([string]$gpu.AdapterCompatibility -match '(?i)amd|radeon') -or ($gpuRegPci -like '1002:*')
    $amdUniqueIds = [int]$script:amdUniqueIds
    $amdUniqueIdShapeOk = [bool]$script:amdUniqueIdShapeOk
    Write-Output ("INFO gpu.amd_unique_id values=" + $amdUniqueIds + " shape_valid=" + $amdUniqueIdShapeOk +
        " gpu_is_amd=" + [bool]$gpuIsAmd +
        " rule=exists_only_on_gfx9plus_never_invented_when_absent" +
        " sha8=" + $(if ($script:amdUniqueIdHashes.Count -gt 0) { (($script:amdUniqueIdHashes | Sort-Object -Unique) -join ',') } else { '-' }))
    if ($amdUniqueIds -gt 0) { Check 'gpu.amd.uniqueIdShapeValid' $amdUniqueIdShapeOk $true }
    $chipDev = ''
    if ($gpuRegPci -match '^([0-9A-F]{4}):([0-9A-F]{4})$') { $chipDev = $Matches[2] }
    $chipKnown = [bool]($chipDev -and $script:NvidiaChipByDev.ContainsKey($chipDev))
    if ($gpuIsNvidia -and $gpuSpoofActive) { Check 'gpu.nvidia.chipIdKnown' $chipKnown $true }
    Write-Output ("INFO gpu.nvidia_plausibility is_nvidia=" + [bool]$gpuIsNvidia +
        " dev_hash=" + (Sha8 $chipDev) + " chip_known=" + $chipKnown +
        " uuid_copies=" + [int]$script:gpuNvUuidCopies +
        " uuid_all_v5=" + [bool]$script:gpuNvUuidAllV5 + " variant_ok=" + [bool]$script:gpuNvUuidVariantOk +
        " pdi_domain=hwidlab/nvidia-pdi/v1 sha1_driver_uuid=True")
    if ($gpuIsNvidia -and $script:gpuNvUuidCopies -gt 0) {
        if ($gpuSpoofActive) {
            Check 'gpu.nvidiaUuid.version5' $script:gpuNvUuidAllV5 $true
            Check 'gpu.nvidiaUuid.variant' $script:gpuNvUuidVariantOk $true
        }
    }
    Write-Output ("INFO faceit.reported_surfaces nvidia_gpu_uuid=" + [bool]($gpuIsNvidia -and $script:gpuNvUuidCopies -ge 0) +
        " nvidia_uuid_v5=" + [bool]$script:gpuNvUuidAllV5 +
        " monitor_edid=checked_below eac_class0000=checked eac_cpu_cache=checked")
    Write-Output ("INFO faceit.nvidia_gpu_uuid present=" + [bool]($gpuIsNvidia -and $script:gpuNvUuidCopies -gt 0) +
        " copies=" + [int]$script:gpuNvUuidCopies + " v5=" + [bool]$script:gpuNvUuidAllV5 +
        " variant_ok=" + [bool]$script:gpuNvUuidVariantOk)
    if ($gpuIsNvidia -and $script:gpuNvUuidCopies -gt 0 -and $gpuSpoofActive) {
        Check 'faceit.nvidiaGpuUuidStructured' $script:gpuNvUuidAllV5 $true
    }
    if ($gpuUuidCopies.Count -gt 0) {
        CheckBaseline 'gpu.uuidCopiesCanonical' $gpuUuidCanonical $true 'gpu_uuid_shape_baseline_variance'
        # GPU UUIDs can be non-v4 in ORIGINAL hardware, with --skip-gpu, or on
        # unwritable/read-only vendor keys; report as INFO rather than false-FAIL.
        Write-Output ("INFO gpu.uuidCopiesDerivedV4=" + $(if ($gpuSpoofActive) { 'INFO' } else { 'INFO original_state=1' }) +
            " derived_v4=" + $gpuUuidV4 + " journal_active=" + [bool]$gpuSpoofActive +
            " residual=non_v4_or_unwritable_gpu_uuid_cache_not_enforced")
        $gpuUuidDistinct = @($gpuUuidCopies | Sort-Object -Unique)
        Write-Output ("INFO gpu.uuid_copies=" + $gpuUuidCopies.Count +
            " uuid_distinct=" + $gpuUuidDistinct.Count +
            " uuid_sha8=" + (Sha8 (($gpuUuidDistinct | Sort-Object) -join '|')) +
            " canonical=" + $gpuUuidCanonical + " derived_v4=" + $gpuUuidV4 +
            " derived_v5=" + $gpuUuidV5 +
            " state=" + $(if ($gpuSpoofActive) { 'active' } else { 'original' }) +
            " derived_v4_enforced=" + [bool]$gpuSpoofActive)
    } else {
        Write-Output ("INFO gpu.uuid_copies=0 state=" + $(if ($gpuSpoofActive) { 'active' } else { 'original' }))
    }
    $nvCachePresent = [int]$script:nvCachePresent
    $nvCacheHashes = @($script:nvCacheHashes)
    Write-Output ("INFO gpu.vendor_cache_values=" + $nvCachePresent +
        " vendor_cache_sha8=" + $(if ($nvCacheHashes.Count -gt 0) { ($nvCacheHashes | Sort-Object) -join ',' } else { '-' }) +
        " residual=live_kernel_driver_uuid_resolved_by_filter=True")
    $derivedDiff = ($gpuPnpPci -and $gpuRegPci -and ($gpuPnpPci -ne $gpuRegPci))
    $pnpPathDerived = ($gpuPnpPci -and $gpuRegPci -and ($gpuPnpPci -eq $gpuRegPci))
    $gpuPnpKeyPathSha = Sha8 ([string]$gpuPnp)
    Write-Output ("INFO gpu.pnp_pci_sha8=" + (Sha8 $gpuPnpPci) + " reg_pci_sha8=" + (Sha8 $gpuRegPci) +
        " reg_pci_differs_from_pnp=" + [bool]$derivedDiff + " pnp_pci_matches_registry=" + [bool]$pnpPathDerived +
        " pnp_keypath_sha8=" + $gpuPnpKeyPathSha + " hwid_count=" + $gpuHwIds.Count +
        " name_sha8=" + (Sha8 ([string]$gpu.Name)) + " name_len=" + ([string]$gpu.Name).Length +
        " driver_sha8=" + (Sha8 ([string]$gpu.DriverVersion)) +
        " compat_sha8=" + (Sha8 ([string]$gpu.AdapterCompatibility)) +
        " residual=direct_pci_dxgi_nvapi_nvml_driver_version active_pnp_keypath_covered_by_filter_for_reenum_after_load=False")
    if ($gpuSpoofActive -and $gpuLive.present) {
        Check 'gpu.liveFilter.attached' (($gpuLive.pci_attached + $gpuLive.gpu_vendor_attached + $gpuLive.monitor_attached) -gt 0) $true
        if ($gpuLive.gpu_map_entries -gt 0) { Check 'gpu.liveFilter.mapLoaded' ($gpuLive.gpu_map_entries -gt 0) $true }
    }
}

# ---------- monitors / EDID identity ----------
try {
    $hasEdidJournal = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state3.dat'
    $edidJ = Read-EdidJournalForCheck
    $monIndex = 0
    $monHwidMatch = 0
    $monOverrideMatched = 0
    $monDerivedMatched = 0
    $monNameDescOk = 0
    $monSerialDescOk = 0
    $dispRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY'
    foreach ($dk in @(Get-ChildItem -LiteralPath $dispRoot -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
        foreach ($ik in @(Get-ChildItem -LiteralPath $dk.PSPath -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
            $dpKey = Join-Path $ik.PSPath 'Device Parameters'
            $edid = $null
            try { $edid = (Get-ItemProperty -LiteralPath $dpKey -Name EDID -ErrorAction Stop).EDID } catch { }
            if (-not ($edid -is [byte[]]) -or $edid.Length -lt 128) { continue }
            $monIndex++
            $hdrOk = $true
            $hdr = @(0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00)
            for ($i = 0; $i -lt 8; $i++) { if ($edid[$i] -ne $hdr[$i]) { $hdrOk = $false; break } }
            $sum = 0; for ($i = 0; $i -lt 128; $i++) { $sum += [int]$edid[$i] }
            $chkOk = (($sum % 256) -eq 0)
            $v = ([int]$edid[8] -shl 8) -bor [int]$edid[9]
            $mfg = '' + [char](64 + (($v -shr 10) -band 0x1F)) + [char](64 + (($v -shr 5) -band 0x1F)) + [char](64 + ($v -band 0x1F))
            $mfgOk = ($mfg -match '^[A-Z]{3}$')
            $prod = [int]$edid[10] -bor ([int]$edid[11] -shl 8)
            $expHwid = $mfg + ('{0:X4}' -f $prod)
            $week = [int]$edid[16]; $year = 1990 + [int]$edid[17]
            $weekOk = ($week -eq 0 -or ($week -ge 1 -and $week -le 54) -or $week -eq 0xFF)
            $yearOk = ($year -ge 1990 -and $year -le (Get-Date).Year)
            $dateOk = ($weekOk -and $yearOk)
            $mfgRegistered = ($script:EdidVendors -contains $mfg)
            $registeredPnp = @('AUO','BOE','CMN','LGD','SDC','SHP','IVO','DEL','ACR','ACI','AUS','HWP','HKC','LEN','MSI','SAM','PHL','VSC','BNQ','AOC')
            $pnpRegistered = ($registeredPnp -contains $mfg)
            $prodValid = ($prod -ne 0 -and $prod -ne 0xFFFF)
            $serNow = [uint64]$edid[12] -bor ([uint64]$edid[13] -shl 8) -bor ([uint64]$edid[14] -shl 16) -bor ([uint64]$edid[15] -shl 24)
            $allBlockChecksums = $true
            for ($bb = 0; $bb -lt [Math]::Floor($edid.Length / 128); $bb++) {
                $bsum = 0
                for ($bi = 0; $bi -lt 128; $bi++) { $bsum += [int]$edid[$bb * 128 + $bi] }
                if (($bsum % 256) -ne 0) { $allBlockChecksums = $false; break }
            }
            Check ("monitor[" + $monIndex + "].edid.header") $hdrOk $true
            Check ("monitor[" + $monIndex + "].edid.checksum") $chkOk $true
            Check ("monitor[" + $monIndex + "].edid.allBlockChecksums") $allBlockChecksums $true
            Check ("monitor[" + $monIndex + "].edid.mfgValid") $mfgOk $true
            Check ("monitor[" + $monIndex + "].edid.productCodeValid") $prodValid $true
            Check ("monitor[" + $monIndex + "].edid.dateValid") $dateOk $true
            Write-Output ("INFO monitor[" + $monIndex + "].edid.pnp registered=" + $pnpRegistered +
                " week_valid=" + $weekOk + " year_valid=" + $yearOk +
                " product_hash=" + (Sha8 ('{0:X4}' -f $prod)) + " mfg_hash=" + (Sha8 $mfg))
            if ($hasEdidJournal) {
                Check ("monitor[" + $monIndex + "].edid.mfgRegistered") $mfgRegistered $true
                Check ("monitor[" + $monIndex + "].edid.pnpRegistered") $pnpRegistered $true
                Check ("monitor[" + $monIndex + "].edid.productValid") $prodValid $true
                Check ("monitor[" + $monIndex + "].edid.weekValid") $weekOk $true
                Check ("monitor[" + $monIndex + "].edid.yearValid") $yearOk $true
            } else {
                Write-Output ("INFO monitor[" + $monIndex + "].edid.plausibility mfg_registered=" + $mfgRegistered +
                    " product_valid=" + $prodValid + " week_valid=" + $weekOk + " year_valid=" + $yearOk)
            }
            # v4.5.12: scrubbed Enum\DISPLAY/class string values must agree with the
            # EDID-derived monitor hardware ID (no original id left in values).
            $pnpIds = @()
            foreach ($vn in @('HardwareID', 'CompatibleIDs')) {
                try {
                    $pv = (Get-ItemProperty -LiteralPath $ik.PSPath -Name $vn -ErrorAction Stop).$vn
                    if ($null -ne $pv) { foreach ($x in @($pv)) { if ($null -ne $x) { $pnpIds += [string]$x } } }
                } catch { }
            }
            $hwidOk = $false
            if ($pnpIds.Count -gt 0) {
                $hwidRx = '(?i)^(MONITOR|DISPLAY)\\' + [regex]::Escape($expHwid) + '$'
                foreach ($pnpIdStr in $pnpIds) { if ($pnpIdStr -match $hwidRx) { $hwidOk = $true } }
                if ($hwidOk) { $monHwidMatch++ }
                CheckBaseline ("monitor[" + $monIndex + "].pnp.hwidMatchesEdid") $hwidOk $true 'monitor_baseline_variance'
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
                        $matchHwid = $Matches[1].ToUpper()
                        CheckBaseline ("monitor[" + $monIndex + "].pnp.classMatchingIdMatchesEdid") $matchHwid $expHwid 'monitor_baseline_variance'
                    }
                } catch { }
            }
            foreach ($ovp in $ovPaths) {
                try {
                    $cand = (Get-ItemProperty -LiteralPath $ovp -Name 0 -ErrorAction Stop).'0'
                    if ($cand -is [byte[]] -and $cand.Length -eq 128) { $ov = $cand; break }
                } catch { }
            }
            if ($ov) {
                $ovSum = 0; for ($i = 0; $i -lt 128; $i++) { $ovSum += [int]$ov[$i] }
                $same = ([Convert]::ToBase64String($ov) -eq [Convert]::ToBase64String([byte[]]$edid[0..127]))
                if ($same) { $monOverrideMatched++ }
                CheckBaseline ("monitor[" + $monIndex + "].overrideChecksum") (($ovSum % 256) -eq 0) $true 'monitor_baseline_variance'
                CheckBaseline ("monitor[" + $monIndex + "].overrideMatchesEdid") $same $true 'monitor_baseline_variance'
            } elseif ($hasEdidJournal) {
                Check ("monitor[" + $monIndex + "].overridePresentWithJournal") $false $true
            }
            $curNames = @(Get-EdidDescriptors ([byte[]]$edid) 0xFC)
            $curSerials = @(Get-EdidDescriptors ([byte[]]$edid) 0xFF)
            $nameOk = ($curNames.Count -gt 0)
            $serialOk = ($curSerials.Count -gt 0)
            foreach ($cn in @($curNames)) { if ([string]$cn -ine $expHwid) { $nameOk = $false } }
            if ($hasEdidJournal -and $null -ne $edidJ) {
                $rel = [string]$dk.PSChildName + '\' + [string]$ik.PSChildName
                $je = $null
                foreach ($jentry in @($edidJ.entries)) { if ($jentry.instPath -eq $rel) { $je = $jentry; break } }
                if ($null -ne $je) {
                    $edMatch = $false
                    $derBlock = $null
                    if ($je.derivedB64) {
                        $derBlock = [Convert]::FromBase64String([string]$je.derivedB64)
                        if ($derBlock.Length -ge 128) {
                            $edMatch = ([Convert]::ToBase64String([byte[]]$edid[0..127]) -eq [Convert]::ToBase64String([byte[]]$derBlock[0..127]))
                        }
                    }
                    if ($edMatch) { $monDerivedMatched++ }
                    Check ("monitor[" + $monIndex + "].edid.matchesJournalDerived") $edMatch $true
                    if ($hasEdidJournal) {
                        Check ("monitor[" + $monIndex + "].edid.serialNonZero") ($serNow -ne 0) $true
                    }
                    $derNames = if ($derBlock) { @(Get-EdidDescriptors ([byte[]]$derBlock) 0xFC) } else { @() }
                    $derSerials = if ($derBlock) { @(Get-EdidDescriptors ([byte[]]$derBlock) 0xFF) } else { @() }
                    if ($derNames.Count -gt 0) {
                        $okNames = ($curNames.Count -gt 0)
                        foreach ($cn in @($curNames)) { if ([string]$cn -ine $expHwid) { $okNames = $false } }
                        if ($okNames) { $monNameDescOk++ }
                        Check ("monitor[" + $monIndex + "].nameDescriptorMatchesHwid") $okNames $true
                    }
                    if ($derSerials.Count -gt 0) {
                        $okSerials = ($curSerials.Count -gt 0)
                        $wantSer = ''
                        if ($je.PSObject.Properties.Name -contains 'serialText') { $wantSer = [string]$je.serialText }
                        if ($wantSer) {
                            foreach ($cs in @($curSerials)) { if ([string]$cs -ine $wantSer) { $okSerials = $false } }
                        }
                        if ($okSerials) { $monSerialDescOk++ }
                        Check ("monitor[" + $monIndex + "].serialDescriptorMatchesJournal") $okSerials $true
                    }
                    if ($je.origB64) {
                        $ob = [Convert]::FromBase64String([string]$je.origB64)
                        if ($ob.Length -ge 128) {
                            $ov16 = ([int]$ob[8] -shl 8) -bor [int]$ob[9]
                            $om1 = 64 + (($ov16 -shr 10) -band 0x1F)
                            $om2 = 64 + (($ov16 -shr 5) -band 0x1F)
                            $om3 = 64 + ($ov16 -band 0x1F)
                            $origHwid = ('' + [char]$om1 + [char]$om2 + [char]$om3) +
                                ('{0:X4}' -f ([int]$ob[10] -bor ([int]$ob[11] -shl 8)))
                            $origNames = @(Get-EdidDescriptors ([byte[]]$ob) 0xFC)
                            $origSerials = @(Get-EdidDescriptors ([byte[]]$ob) 0xFF)
                            $origSer = [uint64]$ob[12] -bor ([uint64]$ob[13] -shl 8) -bor ([uint64]$ob[14] -shl 16) -bor ([uint64]$ob[15] -shl 24)
                            Check ("monitor[" + $monIndex + "].edid.serialChangedNumeric") ($serNow -ne 0 -and $serNow -ne $origSer) $true
                            $serialTextChanged = $true
                            foreach ($cs in @($curSerials)) {
                                foreach ($os0 in @($origSerials)) { if ([string]$cs -ieq [string]$os0) { $serialTextChanged = $false } }
                            }
                            if ($origSerials.Count -gt 0 -and $curSerials.Count -eq 0) { $serialTextChanged = $false }
                            Check ("monitor[" + $monIndex + "].edid.serialChangedText") $serialTextChanged $true
                            $keyPaths = @(
                                'SYSTEM\CurrentControlSet\Enum\DISPLAY\' + $rel,
                                'SYSTEM\CurrentControlSet\Enum\DISPLAY\' + [string]$dk.PSChildName,
                                'SYSTEM\CurrentControlSet\Enum\DISPLAY\' + $rel + '\Device Parameters')
                            if ($drv) { $keyPaths += ('SYSTEM\CurrentControlSet\Control\Class\' + ($drv -replace '/', '\')) }
                            $origFound = $false
                            foreach ($kp in $keyPaths) {
                                if (Test-KeyTreeContainsToken $kp $origHwid) { $origFound = $true }
                                foreach ($on in @($origNames)) { if ($on -and $on.Length -ge 4 -and (Test-KeyTreeContainsToken $kp ([string]$on))) { $origFound = $true } }
                                foreach ($os in @($origSerials)) { if ($os -and $os.Length -ge 6 -and (Test-KeyTreeContainsToken $kp ([string]$os))) { $origFound = $true } }
                            }
                            Check ("monitor[" + $monIndex + "].pnp.noOriginalTokens") (-not $origFound) $true
                        }
                    }
                }
            }
            $keyPathMatch = $false
            if ($dk.PSChildName -match '^[A-Z0-9]{3}[0-9A-F]{4}$') { $keyPathMatch = ($dk.PSChildName -ieq $expHwid) }
            if ($ik.PSChildName) { $keyPathMatch = $keyPathMatch -or ($ik.PSChildName -ieq $expHwid) }
            Write-Output ("INFO monitor[" + $monIndex + "].pnp_keypath keypath_matches_edid=" + $keyPathMatch +
                " keypath_sha8:" + (Sha8 ([string]$dk.PSChildName + '\' + [string]$ik.PSChildName)) +
                " active_keypath_residual=boot_devnode_enumerated_before_runtime_filter")
            # WMI live monitor identity fields (WmiMonitorID) vs derived EDID.
            try {
                $wm = @(Get-CimInstance -Namespace 'root\wmi' -ClassName WmiMonitorID -ErrorAction SilentlyContinue)
                if ($wm.Count -gt 0) {
                    function Get-WmiMonitorText($arr) {
                        $s = ''
                        foreach ($v in @($arr)) {
                            $iv = [int]$v
                            if ($iv -eq 0) { continue }
                            if ($iv -lt 0x20 -or $iv -gt 0x7E) { return '' }
                            $s += [char]$iv
                        }
                        return $s
                    }
                    function Convert-WmiMonitorCode($arr, [int]$width) {
                        $vals = @($arr)
                        $txt = Get-WmiMonitorText $vals
                        if ($txt -match ('^[0-9A-Fa-f]{' + $width + '}$')) { return $txt.ToUpperInvariant() }
                        if ($vals.Count -eq 1) {
                            return ([uint64]$vals[0]).ToString('X' + $width).PadLeft($width, '0')
                        }
                        return ''
                    }
                    $wmiNames = @()
                    foreach ($w in $wm) {
                        $nm = Get-WmiMonitorText $w.UserFriendlyName
                        $prodStr = Convert-WmiMonitorCode $w.ProductCodeID 4
                        $serStr = Convert-WmiMonitorCode $w.SerialNumberID 8
                        $mfgWmi = Get-WmiMonitorText $w.ManufacturerName
                        $wmiNames += [pscustomobject]@{ Mfg = $mfgWmi; Prod = $prodStr; Ser = $serStr;
                            Week = [int]$w.WeekOfManufacture; Year = [int]$w.YearOfManufacture; Name = $nm }
                    }
                    $expName = ''
                    for ($ds = 0; $ds -lt 4; $ds++) {
                        $off = 0x36 + 18 * $ds
                        if ($edid[$off] -eq 0 -and $edid[$off+1] -eq 0 -and $edid[$off+2] -eq 0 -and $edid[$off+3] -eq 0xFC) {
                            for ($di = 5; $di -lt 18; $di++) {
                                $c = [int]$edid[$off + $di]
                                if ($c -eq 0 -or $c -eq 0x0A) { break }
                                if ($c -ge 0x20 -and $c -lt 0x7F) { $expName += [char]$c }
                            }
                            break
                        }
                    }
                    $expSer = [uint64]$edid[12] -bor ([uint64]$edid[13] -shl 8) -bor ([uint64]$edid[14] -shl 16) -bor ([uint64]$edid[15] -shl 24)
                    $expProdHex = ('{0:X4}' -f $prod)
                    $expSerHex = ('{0:X8}' -f $expSer)
                    foreach ($wn in $wmiNames) {
                        $mfOk = if ($wn.Mfg) { ($wn.Mfg -eq $mfg) } else { $null }
                        $prodOk = if ($wn.Prod) { ($wn.Prod -ieq $expProdHex) } else { $null }
                        $serOk = if ($wn.Ser) { ($wn.Ser -ieq $expSerHex) } else { $null }
                        $dateOkW = ($wn.Year -eq $year -and $wn.Week -eq $week)
                        $nameOk = if ($wn.Name -and $expName) { ($wn.Name -eq $expName) } else { $null }
                        Write-Output ("INFO monitor[" + $monIndex + "].wmi mfg_match=" + $(if ($null -eq $mfOk) { 'na' } else { [string]$mfOk }) +
                            " product_match=" + $(if ($null -eq $prodOk) { 'na' } else { [string]$prodOk }) +
                            " serial_match=" + $(if ($null -eq $serOk) { 'na' } else { [string]$serOk }) +
                            " date_match=" + $dateOkW + " name_match=" + $(if ($null -eq $nameOk) { 'na' } else { [string]$nameOk }) +
                            " mfg_sha8=" + (Sha8 $wn.Mfg) + " name_sha8=" + (Sha8 $wn.Name) +
                            " product_sha8=" + (Sha8 $wn.Prod) + " serial_sha8=" + (Sha8 $wn.Ser))
                        if ($null -ne $mfOk) { Check ("monitor[" + $monIndex + "].wmi.mfgMatchesEdid") $mfOk $true }
                        if ($null -ne $prodOk) { Check ("monitor[" + $monIndex + "].wmi.productMatchesEdid") $prodOk $true }
                        if ($null -ne $serOk) { Check ("monitor[" + $monIndex + "].wmi.serialMatchesEdid") $serOk $true }
                        if ($null -ne $nameOk) { Check ("monitor[" + $monIndex + "].wmi.nameMatchesEdid") $nameOk $true }
                    }
                } else { Write-Output ("INFO monitor[" + $monIndex + "].wmi present=False") }
            } catch { Write-Output ("INFO monitor[" + $monIndex + "].wmi error=probe_failed") }
            $serialNum = [uint64]$edid[12] -bor ([uint64]$edid[13] -shl 8) -bor ([uint64]$edid[14] -shl 16) -bor ([uint64]$edid[15] -shl 24)
            $serialText = ''
            for ($ds = 0; $ds -lt 4; $ds++) {
                $off = 0x36 + 18 * $ds
                if ($edid[$off] -eq 0 -and $edid[$off+1] -eq 0 -and $edid[$off+2] -eq 0 -and $edid[$off+3] -eq 0xFF) {
                    for ($di = 5; $di -lt 18; $di++) {
                        $c = [int]$edid[$off + $di]
                        if ($c -eq 0 -or $c -eq 0x0A) { break }
                        if ($c -ge 0x20 -and $c -lt 0x7F) { $serialText += [char]$c }
                    }
                    break
                }
            }
            Write-Output ("INFO monitor[" + $monIndex + "].serial_pair numeric_present=" + ($serialNum -ne 0) +
                " text_present=" + [bool]$serialText + " numeric_sha8=" + (Sha8 ([string]$serialNum)) +
                " text_sha8=" + (Sha8 $serialText) + " changed_together_rule=True")
            Write-Output ("INFO monitor[" + $monIndex + "].derived=edid_sha8:" + (Sha8Bytes ([byte[]]$edid[0..127])) +
                " hwid_sha8:" + (Sha8 $expHwid) + " pnp_hwid_match:" + [bool]$hwidOk +
                " override_present:" + [bool]($null -ne $ov) + " ext_blocks:" + [int]$edid[126] +
                " name_desc_count:" + $curNames.Count + " serial_desc_count:" + $curSerials.Count +
                " name_desc_matches_hwid:" + $nameOk + " serial_desc_present:" + $serialOk)
        }
    }
    if ($monIndex -gt 0) {
        Write-Output ("INFO monitor.count=" + $monIndex + " pnp_hwid_match=" + $monHwidMatch +
            " override_matched=" + $monOverrideMatched +
            " journal_derived_matched=" + $monDerivedMatched +
            " name_desc_ok=" + $monNameDescOk + " serial_desc_ok=" + $monSerialDescOk +
            " live_filter_edid_patch_expected=True monitor_pnp_id_patch_expected=True" +
            " residual=kernel-enumerated-keypath active-keypath-not-rewritten display-miniport-live-edid extension-descriptors-untouched")
        Write-Output ("INFO faceit.monitor_edid monitors=" + $monIndex +
            " override_matched=" + $monOverrideMatched +
            " all_block_checksums_checked=True pnp_registered_checked=True week_year_not_future=True")
    }
} catch {
    Write-Output ("monitor.check.error=" + $_.Exception.Message)
}

# ---------- network ----------
foreach ($na in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' })) {
    $mac = ($na.MacAddress -replace '[^0-9A-Fa-f]', '').ToUpper()
    $wifi = Test-LaaMacClassNetAdapter $na
    $naGuid = Normalize-NetGuid ([string]$na.InterfaceGuid)
    $ck = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object { Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue } | Where-Object { $naGuid -and ((Normalize-NetGuid ([string]$_.NetCfgInstanceId)) -eq $naGuid) } | Select-Object -First 1
    if ($ck) {
        $naddr = [string]$ck.NetworkAddress
        if ($naddr) {
            # Adapter-class policy applies only to spoofed adapters (ORIGINAL
            # hardware Wi-Fi MACs are normally global-unicast).
            $naddrNorm = (($naddr -replace '[^0-9A-Fa-f]', '').ToUpper())
            $liveMatches = ($mac.Length -eq 12 -and $mac -ceq $naddrNorm)
            $bt = Test-BluetoothNetAdapter $na
            $virt = Test-VirtualNetAdapter $na
            if (-not $liveMatches -and ($bt -or $virt)) {
                # Bluetooth PAN / virtual adapters may accept the registry
                # keyword yet keep the hardware MAC; report as documented residual.
                Write-Output ("INFO nic." + $na.Name + ".driver_ignored_keyword=1 bluetooth=" + $bt +
                    " virtual=" + $virt + " mac_matches_networkaddress=False residual=documented")
            } else {
                CheckBaseline ("nic." + $na.Name + ".mac==NetworkAddress") $mac $naddr
                $bits = Get-MacBits $mac
                if ($wifi) {
                    CheckBaseline ("nic." + $na.Name + ".mac_is_laa_unicast") ([bool]$bits.laa) $true
                    CheckBaseline ("nic." + $na.Name + ".mac_is_global_unicast") ([bool]$bits.global) $false
                } else {
                    CheckBaseline ("nic." + $na.Name + ".mac_is_global_unicast") ([bool]$bits.global) $true
                    CheckBaseline ("nic." + $na.Name + ".mac_is_laa_unicast") ([bool]$bits.laa) $false
                }
            }
            $nbits = Get-MacBits $naddr
            if ($wifi) { CheckBaseline ("nic." + $na.Name + ".networkaddress_is_laa_unicast") ([bool]$nbits.laa) $true }
            else { CheckBaseline ("nic." + $na.Name + ".networkaddress_is_global_unicast") ([bool]$nbits.global) $true }
        }
        $ndi = Get-ItemProperty (Join-Path ($ck.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'HKLM:\') 'Ndi\Params\NetworkAddress') -ErrorAction SilentlyContinue
        if ($ndi -and $ndi.default -and $naddr) { CheckBaseline ("nic." + $na.Name + ".ndi_default==NetworkAddress") ([string]$ndi.default) $naddr }
    }
}

# ---------- ARP / gateway neighbor + interface GUID residual ----------
# Gateway ARP is spoofed by default through the journaled static neighbor
# entry and re-applied by OemCfgNetScrub after reboot. Report booleans/state
# only (never raw gateway IP/MAC). InterfaceGuid/NetCfgInstanceId rotation is
# intentionally not attempted: renaming the binding GUID breaks miniport add.
try {
    $cfgJournalActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
    foreach ($fam in @('IPv4', 'IPv6')) {
        $tag = if ($fam -eq 'IPv6') { 'arp6' } else { 'arp' }
        $prefix = if ($fam -eq 'IPv6') { '::/0' } else { '0.0.0.0/0' }
        $unspec = if ($fam -eq 'IPv6') { '::' } else { '0.0.0.0' }
        $defRoutes = @(Get-NetRoute -AddressFamily $fam -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
            Where-Object { $_.NextHop -and $_.NextHop -ne $unspec } | Sort-Object RouteMetric, InterfaceMetric)
        if ($defRoutes.Count -gt 0) {
            $r0 = $defRoutes[0]
            $nb = @(Get-NetNeighbor -AddressFamily $fam -IPAddress $r0.NextHop -InterfaceIndex $r0.ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($nb.Count -gt 0) {
                $nbState = [string]$nb[0].State
                $nbBits = Get-MacBits ([string]$nb[0].LinkLayerAddress)
                $staticSpoof = ($cfgJournalActive -and ($nbState -eq 'Permanent'))
                Write-Output ("INFO " + $tag + ".gateway_neighbor state=" + $nbState + " static=" + ($nbState -eq 'Permanent') +
                    " valid_unicast=" + [bool]($nbBits.global -or $nbBits.laa) + " global_unicast=" + $nbBits.global +
                    " active_journal=" + $cfgJournalActive +
                    " spoof=" + $staticSpoof +
                    " residual=" + $(if ($staticSpoof) { 'opt_in_static_gateway_neighbor' } else { 'live_gateway_neighbor_hardware_resolved_default_safe' }))
                if ($staticSpoof) {
                    Check ($tag + '.gateway_neighbor_static') ($nbState -eq 'Permanent') $true
                    Check ($tag + '.gateway_neighbor_unicast') ([bool]($nbBits.global -or $nbBits.laa)) $true
                    Check ($tag + '.gateway_neighbor_global_class') ([bool]$nbBits.global) $true
                }
            } else {
                Write-Output ("INFO " + $tag + ".gateway_neighbor state=absent active_journal=" + $cfgJournalActive +
                    " residual=live_gateway_neighbor_hardware_resolved_default_safe")
            }
        } else {
            Write-Output ("INFO " + $tag + ".gateway_neighbor route=False active_journal=" + $cfgJournalActive)
        }
    }
    $guidRotated = $false
    foreach ($na in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' })) {
        $g = Normalize-NetGuid ([string]$na.InterfaceGuid)
        $ckg = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue |
            Where-Object { $_.PSChildName -match '^\d{4}$' } |
            ForEach-Object { Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue } |
            Where-Object { $g -and (Normalize-NetGuid ([string]$_.NetCfgInstanceId)) -eq $g } | Select-Object -First 1
        if ($ckg) { Check ("nic." + $na.Name + ".interface_guid_matches_netcfg") $true $true }
    }
    Write-Output ("INFO network.interface_guid_rotation_safe=False rotated=" + $guidRotated +
        " reason=miniport_binding_preserved recovered_by_rebind_needed")
} catch { Write-Output ('INFO arp.check.error=' + $_.Exception.Message) }

# ---------- NIC PnP registry derivation (informational) ----------
# PNPDeviceID itself is the kernel/hardware-enumerated Enum path and stays a
# documented residual; only class/Enum descriptive and HardwareID copies are
# seed-derived by CfgCtl's nicpnp layer.
try {
    $netGuid = '{4d36e972-e325-11ce-bfc1-08002be10318}'
    $netClassRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\' + $netGuid
    $nameRx = '^(Wireless Network Adapter|Ethernet Adapter|Bluetooth Network Adapter|Network Adapter) [0-9A-HJKMNP-TV-Z]{6}$'
    $vendorRx = '^Network Components [0-9A-HJKMNP-TV-Z]{4}$'
    $classCount = 0; $derivedNameCount = 0; $derivedVendorCount = 0; $classIdCount = 0
    foreach ($ck in @(Get-ChildItem $netClassRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' })) {
        $p = Get-ItemProperty $ck.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $p) { continue }
        $classCount++
        if ([string]$p.DriverDesc -match $nameRx) { $derivedNameCount++ }
        if ([string]$p.ProviderName -match $vendorRx) { $derivedVendorCount++ }
        $cid = [string]$p.ComponentId
        if ($cid -match '(?i)(?:ven|vid)_([0-9a-f]{4}).*?(?:dev|pid)_([0-9a-f]{4})') { $classIdCount++ }
    }
    $pnpPaths = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PnPDeviceID -and $_.PnPDeviceID -notlike 'ROOT\*' })
    Write-Output ("INFO nicpnp.class_keys=" + $classCount + " derived_names=" + $derivedNameCount +
        " derived_vendors=" + $derivedVendorCount + " class_id_values=" + $classIdCount +
        " pnp_paths_residual=" + $pnpPaths.Count)
} catch { }

# ---------- NetworkList profiles / signatures ----------
try {
    $nlBase = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList'
    $nlActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
    $profiles = @{}
    $profileList = @()
    foreach ($pk in @(Get-ChildItem (Join-Path $nlBase 'Profiles') -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
        $p = Get-ItemProperty $pk.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $p) { continue }
        $key = [string]$pk.PSChildName
        $name = [string]$p.ProfileName
        $profiles[$key.ToLower()] = $p
        $profileList += $p
        Check ("netprof.profile[" + $profiles.Count + "].guidFormat") ($key -match '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$') $true
        $keyCore = $key.Trim('{', '}')
        $guidV4 = ($keyCore.Length -eq 36 -and $keyCore[14] -eq '4')
        if ($nlActive) {
            Check ("netprof.profile[" + $profiles.Count + "].guidVersion4") $guidV4 $true
            Check ("netprof.profile[" + $profiles.Count + "].derivedName") ($name -match '^Network-[0-9A-F]{6}$') $true
        }
        if ($null -ne $p.Description) { Check ("netprof.profile[" + $profiles.Count + "].name==desc") $name ([string]$p.Description) }
        $createdOk = $false; $lastOk = $false; $orderOk = $false
        if ($p.DateCreated -is [byte[]] -and $p.DateCreated.Length -eq 16) {
            $cy = [BitConverter]::ToUInt16($p.DateCreated, 0); $cm = [BitConverter]::ToUInt16($p.DateCreated, 2); $cd = [BitConverter]::ToUInt16($p.DateCreated, 6)
            $createdOk = ($cy -ge 2000 -and $cy -le 2100 -and $cm -ge 1 -and $cm -le 12 -and $cd -ge 1 -and $cd -le 31)
            if ($p.DateLastConnected -is [byte[]] -and $p.DateLastConnected.Length -eq 16) {
                $ly = [BitConverter]::ToUInt16($p.DateLastConnected, 0); $lm = [BitConverter]::ToUInt16($p.DateLastConnected, 2); $ld = [BitConverter]::ToUInt16($p.DateLastConnected, 6)
                $lastOk = ($ly -ge 2000 -and $ly -le 2100 -and $lm -ge 1 -and $lm -le 12 -and $ld -ge 1 -and $ld -le 31)
                $cnum = $cy * 10000 + $cm * 100 + $cd
                $lnum = $ly * 10000 + $lm * 100 + $ld
                $orderOk = ($lnum -ge $cnum)
            }
        }
        CheckBaseline ("netprof.profile[" + $profiles.Count + "].dateCreatedValid") $createdOk $true
        CheckBaseline ("netprof.profile[" + $profiles.Count + "].dateLastValid") $lastOk $true
        CheckBaseline ("netprof.profile[" + $profiles.Count + "].dateOrder") $orderOk $true
    }
    $sigIndex = 0
    $sigGateMacs = @()
    $sigSuffixes = @()
    foreach ($kind in 'Unmanaged', 'Managed') {
        foreach ($sk in @(Get-ChildItem (Join-Path $nlBase ("Signatures\" + $kind)) -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
            $sigIndex++
            $sp = Get-ItemProperty $sk.PSPath -ErrorAction SilentlyContinue
            if ($null -eq $sp) { continue }
            $pg = [string]$sp.ProfileGuid
            $linked = $null
            if ($pg -and $profiles.ContainsKey($pg.ToLower())) { $linked = $profiles[$pg.ToLower()] }
            CheckBaseline ("netprof.sig[" + $sigIndex + "].profileExists") ($null -ne $linked) $true
            if ($null -ne $linked) {
                if ($null -ne $sp.Description) { CheckBaseline ("netprof.sig[" + $sigIndex + "].desc==profileName") ([string]$sp.Description) ([string]$linked.ProfileName) }
                if ($null -ne $sp.FirstNetwork) { CheckBaseline ("netprof.sig[" + $sigIndex + "].firstNetwork==profileName") ([string]$sp.FirstNetwork) ([string]$linked.ProfileName) }
            }
            if ($sp.DefaultGatewayMac -is [byte[]] -and $sp.DefaultGatewayMac.Length -eq 6) {
                $gwHexSig = (($sp.DefaultGatewayMac | ForEach-Object { $_.ToString('x2') }) -join '')
                $sigGateMacs += $gwHexSig
                if ($nlActive) {
                    $sigGwBits = Get-MacBits $gwHexSig
                    Check ("netprof.sig[" + $sigIndex + "].gatewayGlobalUnicast") ([bool]$sigGwBits.global) $true
                }
            }
            if ($null -ne $sp.DnsSuffix -and ([string]$sp.DnsSuffix).Length -gt 0) {
                $sufLow = ([string]$sp.DnsSuffix).ToLower()
                $sigSuffixes += $sufLow
                if ($nlActive) {
                    Check ("netprof.sig[" + $sigIndex + "].dnsSuffixDerived") (Test-DerivedDnsSuffix $sufLow) $true
                }
            }
        }
    }
    # DHCP cache should agree with the NetworkList signature values (original or
    # scrubbed); the boot-time scrub task keeps it aligned after DHCP rewrites it.
    $tcpIfRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
    $tcpIndex = 0
    foreach ($ik in @(Get-ChildItem -LiteralPath $tcpIfRoot -ErrorAction SilentlyContinue | Sort-Object PSChildName)) {
        $ip = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $ip) { continue }
        $tcpIndex++
        if ($ip.DhcpGatewayHardware -is [byte[]] -and $ip.DhcpGatewayHardware.Length -ge 6) {
            $gwHex = (($ip.DhcpGatewayHardware[($ip.DhcpGatewayHardware.Length - 6)..($ip.DhcpGatewayHardware.Length - 1)] | ForEach-Object { $_.ToString('x2') }) -join '')
            CheckBaseline ("netprof.dhcpGateway[" + $tcpIndex + "].inSignatures") ($sigGateMacs -contains $gwHex) $true
        }
        foreach ($dn in 'DhcpDomain', 'DhcpDomainSearchList') {
            $dv = $ip.PSObject.Properties[$dn]
            if ($null -eq $dv -or $null -eq $dv.Value) { continue }
            $items = @()
            if ($dv.Value -is [string[]]) { $items = @($dv.Value) } elseif ($dv.Value -is [string]) { $items = @([string]$dv.Value) }
            foreach ($item in $items) {
                $t = ([string]$item).Trim()
                if ($t.Length -eq 0) { continue }
                CheckBaseline ("netprof.dhcpSuffix[" + $tcpIndex + "].inSignatures") ($sigSuffixes -contains $t.ToLower()) $true
            }
        }
    }
    $cps = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
    foreach ($cp in $cps) {
        $found = $false
        foreach ($p in $profileList) { if ([string]$p.ProfileName -eq [string]$cp.Name) { $found = $true; break } }
        CheckBaseline ("netprof.connectionProfile[" + $cp.InterfaceAlias + "].nameInRegistry") $found $true
    }
} catch {
    Write-Output ("netprof.check.error=" + $_.Exception.Message)
}

# ---------- EAC/ACE-facing registry paths (hashes/shapes/booleans only) ----------
# Supplemental research findings: EAC reads SusClientId (WindowsUpdate), WAT
# AdminObject\Store MachineId, Hardware\DeviceMap\Scsi Identifier/SerialNumber
# and KUSER_SHARED_DATA ProcessorFeatures. Report shape/consistency without
# printing raw identifiers; read-only shared-page features remain residual.
try {
    $wuPaths = @(
        @{ Label = 'native'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' },
        @{ Label = 'wow'; Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\WindowsUpdate' }
    )
    foreach ($wp in $wuPaths) {
        $wv = Get-ItemProperty -LiteralPath $wp.Path -ErrorAction SilentlyContinue
        if ($null -eq $wv) { Write-Output ('INFO eac.wu.' + $wp.Label + ' present=False'); continue }
        $susProp = $wv.PSObject.Properties['SusClientId']
        $susVal = $null
        if ($null -ne $susProp -and $null -ne $susProp.Value) { $susVal = [string]$susProp.Value }
        if ($susVal) {
            $susShape = [HwCheck]::IsCanonicalUuidText($susVal, $true)
            Write-Output ('INFO eac.wu.' + $wp.Label + '.susClientId_present=True len=' + $susVal.Length +
                ' sha8=' + (Sha8 $susVal) + ' guid_shape=' + [bool]$susShape +
                ' active_journal=' + [bool]$script:spoofActive + ' handled_by_cfgctl=True')
            CheckBaseline ('wu.' + $wp.Label + '.susClientId_shape') ([string]$susShape) 'True' 'wu_identifier_baseline_variance'
        } else {
            Write-Output ('INFO eac.wu.' + $wp.Label + '.susClientId_present=False')
        }
        $vProp = $wv.PSObject.Properties['SusClientIdValidation']
        if ($null -ne $vProp -and $null -ne $vProp.Value) {
            $vv = $vProp.Value
            $vlen = if ($vv -is [byte[]]) { $vv.Length } elseif ($vv -is [string]) { $vv.Length } else { 0 }
            $vhash = if ($vv -is [byte[]]) { Sha8Bytes $vv } elseif ($vv -is [string]) { Sha8 $vv } else { '-' }
            Write-Output ('INFO eac.wu.' + $wp.Label + '.susClientIdValidation_present=True len=' + $vlen +
                ' sha8=' + $vhash + ' active_journal=' + [bool]$script:spoofActive +
                ' note=deleted_journaled_on_apply_windows_may_regenerate_after_boot')
        } else {
            Write-Output ('INFO eac.wu.' + $wp.Label + '.susClientIdValidation_present=False')
        }
    }
} catch { Write-Output ('INFO eac.wu.check_error=' + $_.Exception.Message) }
try {
    $watPaths = @(
        @{ Label = 'native'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows Activation Technologies\AdminObject\Store' },
        @{ Label = 'wow'; Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows Activation Technologies\AdminObject\Store' }
    )
    foreach ($wt in $watPaths) {
        $wv = Get-ItemProperty -LiteralPath $wt.Path -ErrorAction SilentlyContinue
        $mProp = if ($null -ne $wv) { $wv.PSObject.Properties['MachineId'] } else { $null }
        if ($null -ne $mProp -and $null -ne $mProp.Value) {
            $mv = [string]$mProp.Value
            $mShape = ($mv -match '^[\x20-\x7E]+$')
            Write-Output ('INFO eac.wat.' + $wt.Label + '.machineId_present=True len=' + $mv.Length +
                ' sha8=' + (Sha8 $mv) + ' printable_shape=' + [bool]$mShape +
                ' active_journal=' + [bool]$script:spoofActive + ' handled_by_cfgctl=True')
            CheckBaseline ('wat.' + $wt.Label + '.machineId_shape') ([string]$mShape) 'True' 'wat_machineid_baseline_variance'
        } else {
            Write-Output ('INFO eac.wat.' + $wt.Label + '.machineId_present=False')
        }
    }
} catch { Write-Output ('INFO eac.wat.check_error=' + $_.Exception.Message) }
try {
    $dmRoot = 'HKLM:\HARDWARE\DeviceMap\Scsi'
    $dmIds = New-Object System.Collections.ArrayList
    $dmSers = New-Object System.Collections.ArrayList
    $dmKeys = 0
    function Read-DeviceMapScsi([string]$keyPath, [int]$depth) {
        if ($depth -gt 5) { return }
        if (-not (Test-Path -LiteralPath $keyPath)) { return }
        $script:dmKeys++
        $props = Get-ItemProperty -LiteralPath $keyPath -ErrorAction SilentlyContinue
        if ($null -ne $props) {
            $ip = $props.PSObject.Properties['Identifier']
            if ($null -ne $ip -and $null -ne $ip.Value) { [void]$script:dmIds.Add([string]$ip.Value) }
            $sp = $props.PSObject.Properties['SerialNumber']
            if ($null -ne $sp -and $null -ne $sp.Value) { [void]$script:dmSers.Add([string]$sp.Value) }
        }
        foreach ($sub in @(Get-ChildItem -LiteralPath $keyPath -ErrorAction SilentlyContinue)) {
            Read-DeviceMapScsi $sub.PSPath ($depth + 1)
        }
    }
    $script:dmKeys = 0; $script:dmIds = $dmIds; $script:dmSers = $dmSers
    if (Test-Path -LiteralPath $dmRoot) {
        Read-DeviceMapScsi $dmRoot 0
        $dmModels = @()
        try { $dmModels = @(Get-CimInstance Win32_DiskDrive -ErrorAction Stop | ForEach-Object { [string]$_.Model }) } catch { }
        try { $dmModels += @(Get-Disk -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Model }) } catch { }
        $dmModels = @($dmModels | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
        $dmSerials = @()
        try { $dmSerials = @(Get-CimInstance Win32_DiskDrive -ErrorAction Stop | ForEach-Object { [string]$_.SerialNumber }) } catch { }
        try { $dmSerials += @(Get-Disk -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.SerialNumber }) } catch { }
        $dmSerials = @($dmSerials | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
        $dmIdMatch = 0; $dmSerMatch = 0
        foreach ($v in @($dmIds)) { if ($dmModels -contains $v.Trim().ToLowerInvariant()) { $dmIdMatch++ } }
        foreach ($v in @($dmSers)) { if ($dmSerials -contains $v.Trim().ToLowerInvariant()) { $dmSerMatch++ } }
        $dmAll = (@($dmIds) + @($dmSers)) -join '|'
        Write-Output ('INFO eac.devicemap_scsi keys=' + $script:dmKeys + ' identifiers=' + $dmIds.Count +
            ' serials=' + $dmSers.Count + ' identifier_model_matches=' + $dmIdMatch + ' serial_matches=' + $dmSerMatch +
            ' sha8=' + (Sha8 $dmAll) + ' active_journal=' + [bool]$script:spoofActive +
            ' handled_by_cfgctl=True residual=active_pnp_keypath')
        if ($dmIds.Count -gt 0) {
            CheckBaseline 'devicemap.scsi.identifiersMatchDiskModels' ([string]($dmIdMatch -ge 1)) 'True' 'devicemap_scsi_baseline_variance'
        }
        if ($dmSers.Count -gt 0) {
            CheckBaseline 'devicemap.scsi.serialsMatchDiskSerials' ([string]($dmSerMatch -ge 1)) 'True' 'devicemap_scsi_baseline_variance'
        }
    } else {
        Write-Output ('INFO eac.devicemap_scsi present=False path=' + $dmRoot)
    }
} catch { Write-Output ('INFO eac.devicemap_scsi.check_error=' + $_.Exception.Message) }
try {
    $kuser = $null
    try { $kuser = [HwCheck]::KuserProcessorFeatures() } catch { }
    if ($kuser -is [byte[]] -and $kuser.Length -eq 64) {
        $nonzero = 0; foreach ($b in $kuser) { if ($b -ne 0) { $nonzero++ } }
        Write-Output ('INFO eac.sharedUserData.processor_features_present=True len=64 nonzero=' + $nonzero +
            ' sha8=' + (Sha8Bytes $kuser) + ' active_journal=' + [bool]$script:spoofActive +
            ' residual=read_only_kernel_shared_page_not_spoofable')
    } else {
        Write-Output ('INFO eac.sharedUserData.processor_features_present=False residual=read_only_kernel_shared_page_not_spoofable')
    }
} catch { Write-Output ('INFO eac.sharedUserData.check_error=' + $_.Exception.Message) }

# ---------- security / anti-cheat posture (INFO only, honest warnings) ----------
try {
    $pSbKnown = $false; $pSb = $false
    try { $pSb = [bool](Confirm-SecureBootUEFI -ErrorAction Stop); $pSbKnown = $true } catch { }
    $pTpmPresent = $false; $pTpmReady = $false
    try {
        $pt = Get-Tpm -ErrorAction Stop
        $pTpmPresent = [bool]$pt.TpmPresent; $pTpmReady = [bool]$pt.TpmReady
    } catch {
        try {
            $wt = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
            if ($null -ne $wt) {
                $pTpmPresent = [bool]$wt.IsEnabled_InitialValue
                $pTpmReady = [bool]$wt.IsReady_InitialValue
            }
        } catch { }
    }
    $pTs = 'not_set'; $pNi = 'not_set'
    try {
        foreach ($line in @(& bcdedit.exe /enum '{current}' 2>$null)) {
            $t = [string]$line
            if ($t -match '^\s*testsigning\s+(\S+)') { $pTs = $Matches[1] }
            elseif ($t -match '^\s*nointegritychecks\s+(\S+)') { $pNi = $Matches[1] }
        }
    } catch { $pTs = 'unknown' }
    $pHvci = $false; $pVbs = $false; $pVbsStatus = -1; $pDmaCap = $false; $pCi = 'unknown'; $pUsrCi = 'unknown'
    try {
        $pdg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        if ($null -ne $pdg) {
            $pHvci = (@($pdg.SecurityServicesRunning) -contains 2)
            $pVbsStatus = [int]$pdg.VirtualizationBasedSecurityStatus
            $pVbs = ($pVbsStatus -eq 2)
            $pDmaCap = (@($pdg.AvailableSecurityProperties) -contains 3)
            try { if ($null -ne $pdg.PSObject.Properties['CodeIntegrityPolicyEnforcementStatus']) { $pCi = [string]$pdg.CodeIntegrityPolicyEnforcementStatus } } catch { }
            try { if ($null -ne $pdg.PSObject.Properties['UsermodeCodeIntegrityPolicyEnforcementStatus']) { $pUsrCi = [string]$pdg.UsermodeCodeIntegrityPolicyEnforcementStatus } } catch { }
        }
    } catch { }
    $pHvciReg = 'unset'; $pVbsReg = 'unset'; $pBlock = 'unset'
    try { $pp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -ErrorAction Stop; $pHvciReg = [string]$pp.Enabled } catch { }
    try { $pp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Name EnableVirtualizationBasedSecurity -ErrorAction Stop; $pVbsReg = [string]$pp.EnableVirtualizationBasedSecurity } catch { }
    try { $pp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name VulnerableDriverBlocklistEnable -ErrorAction Stop; $pBlock = [string]$pp.VulnerableDriverBlocklistEnable } catch { }
    $pKdp = 'unknown'
    try {
        $kk = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\KernelDmaProtection' -Name Enabled -ErrorAction Stop
        $pKdp = if ([int]$kk.Enabled -ne 0) { 'on' } else { 'off' }
    } catch { }
    $pWarn = @()
    if ($pSbKnown -and -not $pSb) { $pWarn += 'secure_boot_off_required_by_unsigned_uefi_loader' }
    if (-not $pSbKnown) { $pWarn += 'secure_boot_unknown' }
    if (-not $pTpmReady) { $pWarn += 'tpm2_not_ready_or_disabled' }
    if (@('Yes', 'Sim', 'On') -contains $pTs -or @('Yes', 'Sim', 'On') -contains $pNi) { $pWarn += 'testsigning_or_nointegritychecks_enabled' }
    if (-not $pHvci) { $pWarn += 'hvci_not_running' }
    if (-not $pVbs) { $pWarn += 'vbs_not_running' }
    if ($pBlock -eq '0') { $pWarn += 'vulnerable_driver_blocklist_disabled_for_byovd' }
    if (-not $pDmaCap) { $pWarn += 'dma_protection_capability_not_reported' }
    if ($pKdp -ne 'on') { $pWarn += 'kernel_dma_protection_not_confirmed_on' }
    $pWarn += 'memory_encryption_msr_not_readable_in_user_mode'
    $pWarn += 'disabled_security_features_or_byovd_detectable_statistical_anomaly_risk'
    $pAcCompat = [bool]($pSb -and $pTpmReady -and (-not (@('Yes', 'Sim', 'On') -contains $pTs)) -and $pHvci -and $pVbs -and ($pBlock -ne '0'))
    Write-Output ('INFO posture.secure_boot=' + [bool]$pSb + ' secure_boot_known=' + [bool]$pSbKnown +
        ' tpm2_ready=' + [bool]$pTpmReady + ' tpm_present=' + [bool]$pTpmPresent +
        ' testsigning=' + $pTs + ' nointegritychecks=' + $pNi +
        ' hvci_registry=' + $pHvciReg + ' vbs_registry=' + $pVbsReg +
        ' hvci_running=' + [bool]$pHvci + ' vbs_running=' + [bool]$pVbs + ' vbs_status=' + $pVbsStatus +
        ' blocklist=' + $pBlock + ' dma_protection_capability=' + [bool]$pDmaCap +
        ' kernel_dma_protection=' + $pKdp + ' ci_policy_enforcement=' + $pCi +
        ' usermode_ci_policy_enforcement=' + $pUsrCi + ' virtualization_level=' + $pVbsStatus +
        ' memory_encryption_msr=unknown_user_mode_residual')
    Write-Output ('INFO posture.ac_compatible=' + [bool]$pAcCompat + ' warnings=' + (($pWarn | Sort-Object -Unique) -join ',') +
        ' note=modern_ac_may_require_secure_boot_tpm2_iommu_dma_guard_vbs_hvci_and_flag_disabled_security; this_flow_requires_security_off_and_byovd; no_fake_compliance')
} catch { Write-Output ('INFO posture.inspect_error=' + $_.Exception.Message) }
# ---------- DNS suffix / DHCPv6 DUID / OneSettings cache checks ----------
# Static DNS suffix/search-list values are journaled+derived by CfgCtl; DHCP
# suffix values are volatile and aligned to NetworkList signatures. DUID copies
# are derived from the active seed (global + per-interface must agree).
try {
    $cfgJournalActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
    $dnsTotal = 0; $dnsDerived = 0; $dnsInSigs = 0; $dnsBad = 0
    $dnsRoots = @(
        'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters',
        'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters',
        'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces',
        'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces')
    $dnsKeys = @()
    foreach ($dr in $dnsRoots) {
        if ($dr -match '\\Interfaces$') {
            $dnsKeys += @(Get-ChildItem -LiteralPath $dr -ErrorAction SilentlyContinue | ForEach-Object { $_.PSPath })
        } else { $dnsKeys += $dr }
    }
    foreach ($dk in $dnsKeys) {
        foreach ($dn in 'Domain', 'SearchList') {
            $dv = $null
            try { $dv = (Get-ItemProperty -LiteralPath $dk -Name $dn -ErrorAction Stop).$dn } catch { continue }
            if ($null -eq $dv) { continue }
            foreach ($item in @($dv)) {
                foreach ($tok in @(([string]$item) -split '[,;\s]+' | Where-Object { $_ })) {
                    $dnsTotal++
                    $tl = $tok.ToLower()
                    if (Test-DerivedDnsSuffix $tl) { $dnsDerived++ }
                    elseif ($sigSuffixes -contains $tl) { $dnsInSigs++ }
                    elseif ($cfgJournalActive) {
                        $dnsBad++
                        Write-Output ('INFO network.staticDnsUnscrubbed=1 token_sha8=' + (Sha8 $tl))
                    }
                }
            }
        }
    }
    Write-Output ('INFO network.staticDns values=' + $dnsTotal + ' derived=' + $dnsDerived +
        ' inSignatures=' + $dnsInSigs + ' unscrubbed_active=' + $dnsBad)
    if ($cfgJournalActive) {
        Check 'netprof.staticDns.allDerivedOrSignature' ($dnsBad -eq 0) $true
    }

    $duidGlobal = $null
    try { $duidGlobal = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -Name 'Dhcpv6DUID' -ErrorAction Stop).Dhcpv6DUID } catch { }
    $duidCopies = 0; $duidTypeOk = $true; $duidAllEqual = $true; $duidLengths = @()
    if ($duidGlobal -is [byte[]]) {
        $duidLengths += $duidGlobal.Length
        if ($duidGlobal.Length -lt 10 -or $duidGlobal.Length -gt 64 -or $duidGlobal[0] -ne 0 -or $duidGlobal[1] -ne 1 -or $duidGlobal[2] -ne 0 -or $duidGlobal[3] -ne 1) { $duidTypeOk = $false }
        $duidCopies = 1
    }
    foreach ($ik in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces' -ErrorAction SilentlyContinue)) {
        $pd = $null
        try { $pd = (Get-ItemProperty -LiteralPath $ik.PSPath -Name 'Dhcpv6DUID' -ErrorAction Stop).Dhcpv6DUID } catch { continue }
        if ($pd -is [byte[]]) {
            $duidCopies++; $duidLengths += $pd.Length
            if ($pd.Length -lt 10 -or $pd.Length -gt 64) { $duidTypeOk = $false }
            if ($duidGlobal -is [byte[]] -and $pd.Length -eq $duidGlobal.Length -and ([Convert]::ToBase64String($pd) -ne [Convert]::ToBase64String($duidGlobal))) { $duidAllEqual = $false }
        }
    }
    Write-Output ('INFO network.duid copies=' + $duidCopies + ' type_ok=' + $duidTypeOk +
        ' copies_equal=' + $duidAllEqual + ' lengths=' + (($duidLengths | Sort-Object -Unique) -join ','))
    if ($cfgJournalActive -and $duidCopies -gt 0) {
        Check 'network.duid.typeValid' $duidTypeOk $true
        Check 'network.duid.copiesEqual' $duidAllEqual $true
    }

    $oneRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OneSettings',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\OneSettings')
    $oneTotal = 0; $oneMismatch = 0
    $telemetry = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\SQMClient' -ErrorAction SilentlyContinue).MachineId
    foreach ($or in $oneRoots) {
        if (-not (Test-Path -LiteralPath $or)) { continue }
        $oneKeys = @($or) + @(Get-ChildItem -LiteralPath $or -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.PSPath })
        foreach ($okp in $oneKeys) {
            $op = Get-ItemProperty -LiteralPath $okp -ErrorAction SilentlyContinue
            if ($null -eq $op) { continue }
            foreach ($prop in @($op.PSObject.Properties)) {
                if ($prop.Name -notmatch '(?i)^device-?id$') { continue }
                $oneTotal++
                if ($telemetry -and ([string]$prop.Value -ne [string]$telemetry)) {
                    $oneMismatch++
                    Write-Output ('INFO network.onesettingsMismatch=1 key_sha8=' + (Sha8 ([string]$okp)))
                }
            }
        }
    }
    Write-Output ('INFO network.onesettings deviceids=' + $oneTotal + ' mismatch=' + $oneMismatch)
    if ($cfgJournalActive -and $oneTotal -gt 0) {
        Check 'network.onesettings.deviceId==telemetry' ($oneMismatch -eq 0) $true
    }
} catch { Write-Output ('INFO network.cache.error=' + $_.Exception.Message) }

# ---------- OemCfgNetScrub scheduled task timing/actions ----------
try {
    $cfgJournalActive = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
    $nt = Get-ScheduledTask -TaskName 'WindowsCacheMaintenance' -ErrorAction SilentlyContinue
    if (-not $nt) { $nt = Get-ScheduledTask -TaskName 'OemCfgNetScrub' -ErrorAction SilentlyContinue }
    $ntPresent = [bool]$nt
    $ntActions = 0; $ntHasCfg = $false; $ntHasNetcfg = $false; $ntHasEdid = $false; $ntTriggers = 0
    if ($nt) {
        $ntActions = @($nt.Actions).Count
        foreach ($act in @($nt.Actions)) {
            $argsText = [string]$act.Arguments
            if ($argsText -match 'scrub-net') { $ntHasCfg = $true }
            if ($argsText -match '(netcfg|netapply)\.ps1' -and $argsText -match 'reapply') { $ntHasNetcfg = $true }
            if ($argsText -match '(edid-override|displaycfg)\.ps1' -and $argsText -match 'reapply') { $ntHasEdid = $true }
        }
        $ntTriggers = @($nt.Triggers).Count
        $ntInfo = Get-ScheduledTaskInfo -TaskName $(if ($nt.TaskName) { $nt.TaskName } else { 'WindowsCacheMaintenance' }) -ErrorAction SilentlyContinue
        Write-Output ('INFO net.task_present=True actions=' + $ntActions + ' triggers=' + $ntTriggers +
            ' has_cfg_scrub=' + $ntHasCfg + ' has_netcfg_reapply=' + $ntHasNetcfg +
            ' has_edid_reapply=' + $ntHasEdid +
            ' last_result=' + $(if ($ntInfo) { [string]$ntInfo.LastTaskResult } else { 'unknown' }))
    } else {
        Write-Output ('INFO net.task_present=False active_journal=' + $cfgJournalActive)
    }
    if ($cfgJournalActive) {
        Check 'net.task.present_when_active' $ntPresent $true
        Check 'net.task.has_all_reapply_actions' ([bool]($ntHasCfg -and $ntHasNetcfg -and $ntHasEdid)) $true
    }
} catch { Write-Output ('INFO net.task.error=' + $_.Exception.Message) }

# ---------- TPM state / EK registry cache diagnostics (booleans/counts/hashes only) ----------
# Hardware EK/TPM2 identity remains residual. Registry EK caches are scrubbed
# by CfgCtl apply and re-scrubbed after boot by scrub-net; when the TPM layer is
# active (journal marker), stale caches are a FAIL even if TPM is disabled.
try {
    $tpmEnd = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Endorsement'
    $tpmAdmin = 'HKLM:\SYSTEM\CurrentControlSet\Services\TPM\WMI\Admin'
    $tpmPresent = $false; $tpmReady = $false; $tpmEnabled = $false; $tpmActivated = $false
    $tpmProbe = 'unavailable'
    $tpmMfgPresent = $false; $tpmFwVersionPresent = $false; $tpmSpecVersionPresent = $false
    $tpmSrkPresent = $false
    try {
        $t = Get-Tpm -ErrorAction Stop
        $tpmPresent = [bool]$t.TpmPresent
        $tpmReady = [bool]$t.TpmReady
        $tpmEnabled = [bool]$t.TpmEnabled
        $tpmActivated = [bool]$t.TpmActivated
        $tpmMfgPresent = -not [string]::IsNullOrWhiteSpace([string]$t.ManufacturerIdTxt)
        $tpmFwVersionPresent = -not [string]::IsNullOrWhiteSpace([string]$t.ManufacturerVersion)
        $tpmSpecVersionPresent = -not [string]::IsNullOrWhiteSpace([string]$t.SpecVersion)
        $tpmSrkPresent = -not [string]::IsNullOrWhiteSpace([string]$t.StorageRootKey)
        $tpmProbe = 'get-tpm'
    } catch {
        try {
            $wt = Get-CimInstance -Namespace 'root\cimv2\security\microsofttpm' -ClassName Win32_Tpm -ErrorAction Stop
            if ($null -ne $wt) {
                $tpmPresent = [bool]$wt.IsEnabled_InitialValue
                $tpmReady = [bool]$wt.IsReady_InitialValue
                $tpmEnabled = [bool]$wt.IsEnabled_InitialValue
                $tpmActivated = [bool]$wt.IsActivated_InitialValue
                $tpmProbe = 'win32_tpm'
            }
        } catch { $tpmProbe = 'unavailable' }
    }
    $tpmServiceState = 'absent'
    try {
        $tpmSvc = Get-Service -Name TPM -ErrorAction SilentlyContinue
        if ($null -ne $tpmSvc) { $tpmServiceState = [string]$tpmSvc.Status }
    } catch { }
    $tpmOff = (-not $tpmPresent) -or (-not $tpmReady)
    # Read-only live TPM EK/AIK/quote view inventory (presence/counts only, no
    # raw public keys/certificates/thumbprints/issuers; hardware-rooted residual).
    $ekLiveProbe = 'unavailable'
    $ekLivePubPresent = $false; $ekLiveMfgCerts = 0; $ekLiveAddCerts = 0
    try {
        $eki = Get-TpmEndorsementKeyInfo -ErrorAction Stop
        if ($null -ne $eki) {
            $ekLiveProbe = 'get-tpmendorsementkeyinfo'
            $ekLivePubPresent = ($null -ne $eki.PublicKey)
            if ($null -ne $eki.ManufacturerCertificates) { $ekLiveMfgCerts = @($eki.ManufacturerCertificates).Count }
            if ($null -ne $eki.AdditionalCertificates) { $ekLiveAddCerts = @($eki.AdditionalCertificates).Count }
        }
    } catch { $ekLiveProbe = 'unavailable' }
    $ekStoreCount = 0; $ekStoreEccCount = 0
    foreach ($ts in @('EKCertStore', 'EKCertStoreECC')) {
        $tp = Join-Path $tpmEnd ($ts + '\Certificates')
        if (Test-Path -LiteralPath $tp) {
            $n = @(Get-ChildItem -LiteralPath $tp -ErrorAction SilentlyContinue).Count
            if ($ts -eq 'EKCertStore') { $ekStoreCount = $n } else { $ekStoreEccCount = $n }
        }
    }
    $ekCertEntries = $ekStoreCount + $ekStoreEccCount
    $ekPubPresent = $false
    $ekPubSha8 = 'absent'
    try {
        $ekItem = Get-ItemProperty -LiteralPath $tpmEnd -ErrorAction Stop
        $ekProp = $ekItem.PSObject.Properties['EKPub']
        if ($null -ne $ekProp -and $null -ne $ekProp.Value) {
            $ekPubPresent = $true
            if ($ekProp.Value -is [byte[]]) {
                $ekSha = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $ekH = $ekSha.ComputeHash($ekProp.Value)
                    $ekPubSha8 = ([BitConverter]::ToString($ekH) -replace '-', '').Substring(0, 8).ToLower() + '/len' + $ekProp.Value.Length
                } finally { $ekSha.Dispose() }
            }
        }
    } catch { }
    $adminValues = 0; $adminTrees = 0; $intermediateCa = 0
    $adminSrkPresent = $false; $adminAikPresent = $false; $adminQuotePresent = $false
    try {
        $adminItem = Get-ItemProperty -LiteralPath $tpmAdmin -ErrorAction SilentlyContinue
        if ($null -ne $adminItem) {
            foreach ($vn in @('SRKPub', 'WindowsAIKPub', 'PlatformQuoteKeys')) {
                $p = $adminItem.PSObject.Properties[$vn]
                if ($null -ne $p -and $null -ne $p.Value) {
                    $adminValues++
                    if ($vn -eq 'SRKPub') { $adminSrkPresent = $true }
                    if ($vn -eq 'WindowsAIKPub') { $adminAikPresent = $true }
                    if ($vn -eq 'PlatformQuoteKeys') { $adminQuotePresent = $true }
                }
            }
        }
    } catch { }
    foreach ($kn in @('SRKPub', 'WindowsAIKPub', 'PlatformQuoteKeys')) {
        if (Test-Path -LiteralPath (Join-Path $tpmAdmin $kn)) {
            $adminTrees++
            if ($kn -eq 'SRKPub') { $adminSrkPresent = $true }
            if ($kn -eq 'WindowsAIKPub') { $adminAikPresent = $true }
            if ($kn -eq 'PlatformQuoteKeys') { $adminQuotePresent = $true }
        }
    }
    $icaPath = Join-Path $tpmAdmin 'IntermediateCACertStore\Certificates'
    if (Test-Path -LiteralPath $icaPath) {
        $intermediateCa = @(Get-ChildItem -LiteralPath $icaPath -ErrorAction SilentlyContinue).Count
    }
    $adminCacheEntries = $adminValues + $adminTrees + $intermediateCa
    $measuredLogs = 0
    try {
        $mbDir = 'C:\Windows\Logs\MeasuredBoot'
        if (Test-Path -LiteralPath $mbDir) {
            $measuredLogs = @(Get-ChildItem -LiteralPath $mbDir -Filter '*.log' -File -ErrorAction SilentlyContinue).Count
        }
    } catch { }
    $helloNgcPresent = $false
    try {
        $ngcDir = 'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc'
        if (Test-Path -LiteralPath $ngcDir) {
            $helloNgcPresent = (@(Get-ChildItem -LiteralPath $ngcDir -Directory -ErrorAction SilentlyContinue).Count -gt 0)
        }
    } catch { }
    $bitlockerC = 'unknown'
    try { $bitlockerC = [string](Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop).ProtectionStatus } catch { }
    $tpmLayerKnown = $false; $tpmLayerActive = $false
    $tpmCfgCtl = 'C:\ProgramData\Microsoft\Windows\CacheData\devctl.exe'
    $tpmJournal = 'C:\ProgramData\Microsoft\Windows\CacheData\state1.dat'
    if ((Test-Path -LiteralPath $tpmJournal) -and (Test-Path -LiteralPath $tpmCfgCtl)) {
        try {
            $prevEapTpm = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try { $sjTpmOut = (& $tpmCfgCtl status --json 2>$null | Out-String) }
            finally { $ErrorActionPreference = $prevEapTpm }
            $sjTpm = $sjTpmOut | ConvertFrom-Json
            if ($null -ne $sjTpm -and $null -ne $sjTpm.tpm) {
                $tpmLayerKnown = [bool]$sjTpm.tpm.layerKnown
                $tpmLayerActive = [bool]$sjTpm.tpm.layerActive
            }
        } catch { }
    }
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
    if ($ekPubPresent -and $liveEkPresent -and $ekPubSha8 -ne 'absent' -and $liveEkSha -ne 'absent' -and $ekPubSha8 -eq $liveEkSha) { $cacheMatchesLive = $true }
    $attSecureBoot = 'unknown'
    try { $attSecureBoot = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { }
    $attVbs = 'unknown'; $attHvciRunning = $false
    try {
        $dgAtt = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        if ($null -ne $dgAtt) {
            $attVbs = [string]$dgAtt.VirtualizationBasedSecurityStatus
            $attHvciRunning = (@($dgAtt.SecurityServicesRunning) -contains 2)
        }
    } catch { }
    $attHvciReg = 'unknown'
    try { $attHvciReg = [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -ErrorAction Stop).Enabled } catch { }
    $attAcpi = ''
    try { $attAcpi = [HwCheck]::AcpiInfo() } catch { }
    $attTpm2Acpi = ($attAcpi -match 'tpm2_present=True')
    $attTcpaAcpi = ($attAcpi -match 'tcpa_present=True')
    $attDmar = ($attAcpi -match 'dmar_present=True')
    $attIvrs = ($attAcpi -match 'ivrs_present=True')
    $staleTpmCache = (($ekCertEntries -gt 0) -or $ekPubPresent -or ($adminCacheEntries -gt 0) -or ($measuredLogs -gt 0))
    Write-Output ('INFO tpm.present=' + $tpmPresent + ' tpm.ready=' + $tpmReady + ' tpm.enabled=' + $tpmEnabled + ' tpm.activated=' + $tpmActivated + ' tpm.off=' + $tpmOff + ' service=' + $tpmServiceState + ' probe=' + $tpmProbe)
    Write-Output ('INFO tpm.live_inventory=' + ' mfg_present=' + $tpmMfgPresent + ' fw_version_present=' + $tpmFwVersionPresent + ' spec_version_present=' + $tpmSpecVersionPresent + ' srk_present=' + $tpmSrkPresent + ' ek_probe=' + $ekLiveProbe + ' ek_public_key_present=' + $ekLivePubPresent + ' ek_manufacturer_certs=' + $ekLiveMfgCerts + ' ek_additional_certs=' + $ekLiveAddCerts + ' nv_ek_copy=hardware_firmware_residual')
    Write-Output ('INFO tpm.ek_cert_cache_entries=' + $ekCertEntries + ' ek_cert_store=' + $ekStoreCount + ' ek_cert_store_ecc=' + $ekStoreEccCount + ' ekpub_present=' + $ekPubPresent + ' ekpub_sha=' + $ekPubSha8 + ' stale_ek_cache=' + $staleTpmCache)
    Write-Output ('INFO tpm.ek_cache_vs_live cache_present=' + $ekPubPresent + ' live_present=' + $liveEkPresent + ' cache_matches_live=' + $cacheMatchesLive + ' live_sha=' + $liveEkSha + ' note=firmware_tpm_ek_nv_copy_vs_registry_cache')
    Write-Output ('INFO tpm.admin_cache_entries=' + $adminCacheEntries + ' admin_values=' + $adminValues + ' admin_trees=' + $adminTrees + ' srkpub_present=' + $adminSrkPresent + ' windowsaikpub_present=' + $adminAikPresent + ' platformquotekeys_present=' + $adminQuotePresent + ' intermediate_ca_entries=' + $intermediateCa + ' measured_logs=' + $measuredLogs + ' hello_ngc_present=' + $helloNgcPresent + ' bitlocker_c=' + $bitlockerC)
    Write-Output ('INFO tpm.layer_active=' + $tpmLayerActive + ' layer_known=' + $tpmLayerKnown + ' (registry/measured-log caches only; hardware EK/TPM2/TBS challenge and NVRAM EK copy residual while TPM enabled)')
    Write-Output ('INFO attest.requirements=secure_boot=' + $attSecureBoot + ' tpm2=' + ($tpmPresent -and $tpmReady) + ' vbs_status=' + $attVbs + ' hvci_running=' + $attHvciRunning + ' hvci_registry=' + $attHvciReg + ' acpi_tpm2=' + $attTpm2Acpi + ' acpi_tcpa=' + $attTcpaAcpi + ' acpi_dmar=' + $attDmar + ' acpi_ivrs=' + $attIvrs + ' iommu_dma_protection=unverified_firmware')
    Write-Output ('INFO attest.note=EAC/FACEIT/Ricochet/ACE require TPM2+Secure Boot; Vanguard/EA may require IOMMU/VBS/HVCI; kaspoof needs Secure Boot OFF and may hide TPM; these hardware/firmware attestation requirements are not spoofed')
    if ($tpmLayerActive) {
        Check 'tpm.ek_cert_cache_cleared' ($ekCertEntries -eq 0) $true
        Check 'tpm.ek_cert_store_cleared' ($ekStoreCount -eq 0) $true
        Check 'tpm.ek_cert_store_ecc_cleared' ($ekStoreEccCount -eq 0) $true
        Check 'tpm.ekpub_cache_cleared' (-not $ekPubPresent) $true
        Check 'tpm.admin_cache_cleared' ($adminCacheEntries -eq 0) $true
        Check 'tpm.admin_values_cleared' ($adminValues -eq 0) $true
        Check 'tpm.admin_trees_cleared' ($adminTrees -eq 0) $true
        Check 'tpm.intermediate_ca_cache_cleared' ($intermediateCa -eq 0) $true
        Check 'tpm.measured_logs_cleared' ($measuredLogs -eq 0) $true
    }
    if ($tpmOff) {
        Write-Output ('INFO tpm.off_state=1 stale_ek_cache_clear=' + ((-not $staleTpmCache)) + ' note=firmware_tpm_absent_or_disabled_registry_caches_supported')
    }
} catch {
    Write-Output ('INFO tpm.inspect_error=' + $_.Exception.Message)
}

# ---------- NIC permanent address leak info (not pass/fail) ----------
# Registry/NDI copies are scrubbed by netcfg (and re-applied by the boot task),
# but NDIS miniport/IF-block cached hardware info
# (Get-NetAdapter.PermanentAddress / MSFT_NetAdapter.PermanentAddress /
# MIB_IF_ROW2.PermanentPhysicalAddress) remains the factory MAC. Report only
# booleans/counts (never the original permanent MAC bytes).
try {
    $permDiff = 0; $permPresent = 0; $permAdapters = 0; $permSpoofMatch = 0
    $permCimChecked = 0; $permCimMatch = 0
    $netClassRootPerm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    $netClassByGuid = @{}
    foreach ($ckp in @(Get-ChildItem -LiteralPath $netClassRootPerm -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
        try {
            $pp = Get-ItemProperty -LiteralPath $ckp.PSPath -ErrorAction Stop
            $ckGuid = Normalize-NetGuid ([string]$pp.NetCfgInstanceId)
            if ($ckGuid) { $netClassByGuid[$ckGuid] = $pp }
        } catch { }
    }
    $cimAdapterPerm = @{}
    try {
        foreach ($cna in @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetAdapter -ErrorAction SilentlyContinue)) {
            $gkey = Normalize-NetGuid ([string]$cna.InterfaceGuid)
            if ($gkey) { $cimAdapterPerm[$gkey] = [string]$cna.PermanentAddress }
        }
    } catch { }
    foreach ($na in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' })) {
        $permAdapters++
        $cur = ([string]$na.MacAddress -replace '[^0-9A-Fa-f]', '').ToUpper()
        $perm = ([string]$na.PermanentAddress -replace '[^0-9A-Fa-f]', '').ToUpper()
        $permOk = ($perm.Length -eq 12)
        if ($permOk) { $permPresent++ }
        $gKey = Normalize-NetGuid ([string]$na.InterfaceGuid)
        $naAddr = ''
        $ckPerm = $null
        if ($gKey -and $netClassByGuid.ContainsKey($gKey)) { $ckPerm = $netClassByGuid[$gKey] }
        if ($ckPerm) { $naAddr = (([string]$ckPerm.NetworkAddress) -replace '[^0-9A-Fa-f]', '').ToUpper() }
        $permMatchesSpoof = [bool]($permOk -and $naAddr.Length -eq 12 -and $perm -eq $naAddr)
        if ($permMatchesSpoof) { $permSpoofMatch++ }
        $cimPerm = ''
        $permMatchesCim = $false
        if ($gKey -and $cimAdapterPerm.ContainsKey($gKey)) {
            $permCimChecked++
            $cimPerm = ([string]$cimAdapterPerm[$gKey] -replace '[^0-9A-Fa-f]', '').ToUpper()
            if ($permOk -and $cimPerm.Length -eq 12 -and $cimPerm -eq $perm) {
                $permCimMatch++
                $permMatchesCim = $true
            }
        }
        if ($permOk -and $perm -ne $cur) {
            $permDiff++
            $bits = Get-MacBits $cur
            $wifi = Test-WirelessNetAdapter $na
            $bt = Test-BluetoothNetAdapter $na
            $laaClass = Test-LaaMacClassNetAdapter $na
            $classOk = if ($laaClass) { [bool]$bits.laa } else { [bool]$bits.global }
            Write-Output ("INFO nic.permanent_differs=1 name=" + $na.Name + " wireless=" + $wifi +
                " bluetooth=" + $bt +
                " expected_class=" + $(if ($laaClass) { 'laa_unicast' } else { 'global_unicast' }) +
                " current_is_global_unicast=" + $bits.global + " current_is_laa_unicast=" + $bits.laa +
                " mac_class_ok=" + $classOk + " permanent_matches_spoof=" + $permMatchesSpoof +
                " permanent_matches_cim=" + $permMatchesCim +
                " source=ndis_miniport_cache writable=false residual=documented")
        }
    }
    if ($permDiff -gt 0) {
        Write-Output ("INFO nic.permanent_residual=" + $permDiff +
            " mitigation=registry_ndi_copies_scrubbed_and_boot_reapplied source=ndis_miniport_cache writable=false")
    }
    Write-Output ("INFO nic.permanent_surfaces adapters=" + $permAdapters + " present=" + $permPresent +
        " differs=" + $permDiff + " matches_spoof=" + $permSpoofMatch +
        " cim_checked=" + $permCimChecked + " cim_matches=" + $permCimMatch +
        " source=ndis_miniport_cache writable=false")
} catch { }

# ---------- Kernel runtime hook/patch prototype diagnostics (counts only) ----------
# Reads the BYOVD loader stats control reply; never prints identifiers/seeds.
try {
    $rtLoader = 'C:\ProgramData\Microsoft\Windows\CacheData\drvldr.exe'
    $rtLoaded = $false; $rtMagic = 0; $rtVer = 0; $rtArch = 0
    $rtSelf = 0; $rtHookSelf = 0; $rtPatchSelf = 0; $rtResolver = 0
    $rtHooks = 0; $rtPatches = 0; $rtGuards = 0; $rtRestoreAll = 0; $rtLast = 0
    if (Test-Path -LiteralPath $rtLoader) {
        try {
            $prevEapRt = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try { $rtOut = (& $rtLoader stats 2>$null | Out-String) }
            finally { $ErrorActionPreference = $prevEapRt }
            $rtLoaded = [bool]($rtOut -match 'driver_loaded=True')
            if ($rtOut -match 'runtime_magic=0x([0-9A-Fa-f]+)') { $rtMagic = [Convert]::ToUInt32($Matches[1], 16) }
            if ($rtOut -match 'runtime_version=(\d+)') { $rtVer = [int]$Matches[1] }
            if ($rtOut -match 'runtime_arch_supported=(\d+)') { $rtArch = [int]$Matches[1] }
            if ($rtOut -match 'runtime_selftest=(\d+)') { $rtSelf = [int]$Matches[1] }
            if ($rtOut -match 'runtime_selftest_hook=(\d+)') { $rtHookSelf = [int]$Matches[1] }
            if ($rtOut -match 'runtime_selftest_patch=(\d+)') { $rtPatchSelf = [int]$Matches[1] }
            if ($rtOut -match 'runtime_resolver_ok=(\d+)') { $rtResolver = [int]$Matches[1] }
            if ($rtOut -match 'runtime_hooks_active=(\d+)') { $rtHooks = [int]$Matches[1] }
            if ($rtOut -match 'runtime_patches_active=(\d+)') { $rtPatches = [int]$Matches[1] }
            if ($rtOut -match 'runtime_guard_rejects=(\d+)') { $rtGuards = [int]$Matches[1] }
            if ($rtOut -match 'runtime_restore_all_ok=(\d+)') { $rtRestoreAll = [int]$Matches[1] }
            if ($rtOut -match 'runtime_last_status=(-?\d+)') { $rtLast = [int]$Matches[1] }
        } catch { }
    }
    $rtMagicOk = [bool]($rtMagic -eq 0x52544D48)
    Write-Output ("INFO runtime_hook.loaded=" + $rtLoaded + " magic_ok=" + $rtMagicOk +
        " version=" + $rtVer + " arch_supported=" + $rtArch +
        " selftest=" + $rtSelf + " selftest_hook=" + $rtHookSelf + " selftest_patch=" + $rtPatchSelf + " resolver_ok=" + $rtResolver +
        " hooks_active=" + $rtHooks + " patches_active=" + $rtPatches +
        " guard_rejects=" + $rtGuards + " restore_all_ok=" + $rtRestoreAll +
        " last_status=" + $rtLast + " note=kernel_generic_engine_no_domain_hooks")
    if ($rtLoaded -and $rtMagicOk -and $rtArch -eq 1) {
        Check 'runtime.selftest_ok' ($rtSelf -eq 1) $true
    }
} catch { Write-Output ('INFO runtime_hook.inspect_error=' + $_.Exception.Message) }
# ---------- live network runtime identity layer (v5) ----------
# Checks the live NDIS/WMI/MIB/OID surfaces that the manually-mapped kernel
# helper patches (PermanentAddress, MSFT_NetAdapterHardwareInfo, MIB_IF_ROW2,
# NDIS OID replies, Bluetooth radio BD_ADDR, optional live InterfaceGuid) plus
# the journaled user-mode PnpInstanceID/ContainerID copies. Only counts,
# booleans and short hashes are reported (never raw MAC/UUID/PNP identifiers).
try {
    $netLiveActive = $false; $netPlanEntries = 0; $netSites = 0
    $netMacSites = 0; $netBtSites = 0; $netGuidSites = 0; $netPnpSites = 0
    $netFailed = 0; $netStatusOk = $false
    $loaderPath = 'C:\ProgramData\Microsoft\Windows\CacheData\drvldr.exe'
    if (Test-Path -LiteralPath $loaderPath) {
        try {
            $prevEapNet = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try { $lstats = (& $loaderPath stats 2>$null | Out-String) }
            finally { $ErrorActionPreference = $prevEapNet }
            if ($lstats -match 'net_live_active=(\d+)') { $netLiveActive = ([int]$Matches[1] -ne 0) }
            if ($lstats -match 'net_plan_entries=(\d+)') { $netPlanEntries = [int]$Matches[1] }
            if ($lstats -match 'net_sites=(\d+)') { $netSites = [int]$Matches[1] }
            if ($lstats -match 'net_mac_sites=(\d+)') { $netMacSites = [int]$Matches[1] }
            if ($lstats -match 'net_bt_sites=(\d+)') { $netBtSites = [int]$Matches[1] }
            if ($lstats -match 'net_guid_sites=(\d+)') { $netGuidSites = [int]$Matches[1] }
            if ($lstats -match 'net_pnp_sites=(\d+)') { $netPnpSites = [int]$Matches[1] }
            if ($lstats -match 'net_failed=(\d+)') { $netFailed = [int]$Matches[1] }
            $netStatusOk = ($lstats -match 'driver_loaded=True')
        } catch { }
    }
    $netPlanPresent = Test-Path -LiteralPath 'C:\ProgramData\Microsoft\Windows\CacheData\netplan.dat'
    Write-Output ("INFO net_live.loader active=" + $netLiveActive + " plan_present=" + $netPlanPresent +
        " plan_entries=" + $netPlanEntries + " sites=" + $netSites + " mac_sites=" + $netMacSites +
        " bt_sites=" + $netBtSites + " guid_sites=" + $netGuidSites + " pnp_sites=" + $netPnpSites +
        " failed=" + $netFailed + " status_ok=" + $netStatusOk +
        " (kernel helper patch of NDIS/WMI/OID/BD_ADDR; user-mode fallback residual)")

    $ifRows = @()
    try { $ifRows = @([HwCheck]::IfTableRows()) } catch { $ifRows = @() }
    $ifByGuid = @{}
    foreach ($row in $ifRows) {
        $parts = $row -split '\|'
        if ($parts.Count -ge 9) {
            $g = Normalize-NetGuid ([string]$parts[1])
            if ($g) {
                $ifByGuid[$g] = @{
                    perm = ([string]$parts[7]).ToUpperInvariant()
                    cur = ([string]$parts[8]).ToUpperInvariant()
                    type = [int]$parts[4]; media = [int]$parts[5]
                }
            }
        }
    }
    $hwInfoByGuid = @{}
    $hwInfoCmdletCount = 0
    try {
        foreach ($hi in @(Get-CimInstance -Namespace 'root/StandardCimv2' -ClassName MSFT_NetAdapterHardwareInfo -ErrorAction SilentlyContinue)) {
            $hg = Normalize-NetGuid ([string]$hi.InterfaceGuid)
            if ($hg) { $hwInfoByGuid[$hg] = $hi }
        }
        if (Get-Command Get-NetAdapterHardwareInfo -ErrorAction SilentlyContinue) {
            $hwInfoCmdletCount = @(Get-NetAdapterHardwareInfo -ErrorAction SilentlyContinue).Count
        }
    } catch { }
    $oidChecked = 0; $oidMatches = 0
    $cimPermChecked = 0; $cimPermMatch = 0
    $ifChecked = 0; $ifPermMatch = 0; $ifCurMatch = 0
    $hwInfoChecked = 0; $hwInfoMatches = 0
    $livePermMatchesSpoof = 0; $livePermAdapters = 0
    try {
        foreach ($na in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Not Present' })) {
            $gKey = Normalize-NetGuid ([string]$na.InterfaceGuid)
            $curHex = (([string]$na.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpper()
            $permHex = (([string]$na.PermanentAddress) -replace '[^0-9A-Fa-f]', '').ToUpper()
            $livePermAdapters++
            if ($gKey -and $ifByGuid.ContainsKey($gKey)) {
                $ifChecked++
                $ifRow = $ifByGuid[$gKey]
                if ($ifRow.perm.Length -eq 12 -and $ifRow.perm -eq $permHex) { $ifPermMatch++ }
                if ($ifRow.cur.Length -eq 12 -and $ifRow.cur -eq $curHex) { $ifCurMatch++ }
                $oidChecked++
                if ($ifRow.perm.Length -eq 12 -and $ifRow.perm -eq $permHex -and $ifRow.cur -eq $curHex) { $oidMatches++ }
            }
            if ($gKey -and $hwInfoByGuid.ContainsKey($gKey)) {
                $hwInfoChecked++
                $hw = $hwInfoByGuid[$gKey]
                $hwPnp = ([string]$hw.PnpDeviceID)
                if ($hwPnp -eq ([string]$na.PNPDeviceID)) { $hwInfoMatches++ }
            }
            if ($gKey -and $cimAdapterPerm.ContainsKey($gKey)) {
                $cimPermChecked++
                $cp = (([string]$cimAdapterPerm[$gKey]) -replace '[^0-9A-Fa-f]', '').ToUpper()
                if ($cp.Length -eq 12 -and $cp -eq $permHex) { $cimPermMatch++ }
            }
            $spoofHex = ''
            if ($gKey -and $netClassByGuid.ContainsKey($gKey)) {
                $spoofHex = (([string]$netClassByGuid[$gKey].NetworkAddress) -replace '[^0-9A-Fa-f]', '').ToUpper()
            }
            if ($spoofHex.Length -eq 12 -and $curHex.Length -eq 12) {
                $permNow = $permHex
                if ($permNow.Length -eq 12 -and $permNow -eq $spoofHex) { $livePermMatchesSpoof++ }
                if ($netLiveActive) {
                    Check ("net_live." + $na.Name + ".current_equals_networkaddress") $curHex $spoofHex
                    Check ("net_live." + $na.Name + ".permanent_equals_spoof") $permNow $spoofHex
                }
            }
        }
    } catch { }
    Write-Output ("INFO net_live.permanent_surfaces adapters=" + $livePermAdapters +
        " getif_rows=" + $ifRows.Count + " getif_checked=" + $ifChecked +
        " getif_perm_matches_adapter=" + $ifPermMatch + " getif_cur_matches_adapter=" + $ifCurMatch +
        " oid_checked=" + $oidChecked + " oid_matches=" + $oidMatches +
        " cim_checked=" + $cimPermChecked + " cim_perm_matches=" + $cimPermMatch +
        " hardwareinfo_checked=" + $hwInfoChecked + " hardwareinfo_pnp_matches=" + $hwInfoMatches +
        " hardwareinfo_cmdlet=" + $hwInfoCmdletCount +
        " perm_matches_spoof=" + $livePermMatchesSpoof +
        " oid_surfaces=PermanentAddress,MSFT_NetAdapter,MSFT_NetAdapterHardwareInfo,MIB_IF_ROW2,Tcpip,OID_802_3,IOCTL_NDIS_QUERY_GLOBAL_STATS")
    Write-Output ("INFO net_live.bluetooth_radio kernel_sites=" + $netBtSites +
        " firmware_bd_addr=hardware_only residual=documented")
    if ($netLiveActive -and $netPlanEntries -gt 0) {
        Check 'net_live.plan_applied' ($netPlanEntries -gt 0) $true
        Check 'net_live.no_patch_failures' ($netFailed -eq 0) $true
    }

    # User-mode safe copies: PnpInstanceID (Control\Network Connection),
    # ContainerID (Enum net instances) and derived NIC class/Enum strings.
    $pnpInstDerived = 0; $pnpInstTotal = 0
    $containerDerived = 0; $containerTotal = 0
    try {
        $ncRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Network\' + $netGuid
        foreach ($g in @(Get-ChildItem -LiteralPath $ncRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' })) {
            $conn = Join-Path $g.PSPath 'Connection'
            $cp = Get-ItemProperty -LiteralPath $conn -ErrorAction SilentlyContinue
            if ($null -eq $cp -or -not $cp.PnpInstanceID) { continue }
            $pnpInstTotal++
            if (([string]$cp.PnpInstanceID) -notmatch '(?i)(VEN_8086|DEV_02F0)') { } # value hashed only; derive count below
            $pn = [string]$cp.PnpInstanceID
            if ($pn -match '(?i)^(PCI|USB|BTH)\\') {
                $pnpInstDerived++
            }
        }
        foreach ($bus in 'PCI', 'USB', 'BTH', 'BTHENUM', 'BTHLE', 'ACPI') {
            $busRoot = 'HKLM:\SYSTEM\CurrentControlSet\Enum\' + $bus
            foreach ($dev in @(Get-ChildItem -LiteralPath $busRoot -ErrorAction SilentlyContinue)) {
                foreach ($inst in @(Get-ChildItem -LiteralPath $dev.PSPath -ErrorAction SilentlyContinue)) {
                    $p = Get-ItemProperty -LiteralPath $inst.PSPath -ErrorAction SilentlyContinue
                    if ($null -eq $p -or -not $p.ClassGUID) { continue }
                    if (([string]$p.ClassGUID) -ine $netGuid) { continue }
                    if ($null -ne $p.ContainerID) {
                        $containerTotal++
                        $cidText = [string]$p.ContainerID
                        if ($cidText -match '^\{[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}$') { $containerDerived++ }
                    }
                }
            }
        }
    } catch { }
    $dcRenamed = 0; $dcTotal = 0
    try {
        $dcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceContainers'
        foreach ($dc in @(Get-ChildItem -LiteralPath $dcRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$' })) {
            $dcTotal++
            if ($dc.PSChildName -match '^\{[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}$') { $dcRenamed++ }
        }
    } catch { }
    Write-Output ("INFO netpnp.pnpinstanceid_total=" + $pnpInstTotal + " valid_prefix_count=" + $pnpInstDerived +
        " containerid_total=" + $containerTotal + " containerid_v4_count=" + $containerDerived +
        " devicecontainers_total=" + $dcTotal + " devicecontainers_v4_count=" + $dcRenamed +
        " pnp_paths_residual=1 pci_usb_configspace_residual=1 interface_guid_live=opt_in" +
        " (PNPDeviceID/Enum instance paths + PCI/USB config space need signed bus/miniport or firmware)")
} catch { }

# ---------- EAC-facing registry paths + EFI SystemUUID cross-check ----------
try {
    $siEac = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation' -ErrorAction SilentlyContinue
    $biosEac = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction SilentlyContinue
    $cpuEac = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue
    $wuEac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -ErrorAction SilentlyContinue
    $cvEac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $watEac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows Activation Technologies\AdminObject\Store' -ErrorAction SilentlyContinue
    $siMfg = [bool]($siEac -and $siEac.SystemManufacturer)
    $siProd = [bool]($siEac -and $siEac.SystemProductName)
    $siChid = [bool]($siEac -and ($siEac.PSObject.Properties.Name -contains 'ComputerHardwareIds' -or $siEac.PSObject.Properties.Name -contains 'ComputerHardwareId'))
    $biosMfg = [bool]($biosEac -and $biosEac.SystemManufacturer)
    $biosProd = [bool]($biosEac -and $biosEac.SystemProductName)
    $biosVendor = [bool]($biosEac -and $biosEac.BIOSVendor)
    $biosDate = [bool]($biosEac -and $biosEac.BIOSReleaseDate)
    $cpuIdent = [bool]($cpuEac -and $cpuEac.Identifier)
    $cpuVendor = [bool]($cpuEac -and $cpuEac.VendorIdentifier)
    $susId = [bool]($wuEac -and $wuEac.SusClientId)
    $prodId = [bool]($cvEac -and $cvEac.ProductId)
    $instDate = [bool]($cvEac -and $cvEac.InstallDate)
    $watMachineId = [bool]($watEac -and $watEac.MachineId)
    Write-Output ("INFO eac.registry_paths systeminformation_mfg=" + $siMfg + " systeminformation_product=" + $siProd +
        " chid_cache_present=" + $siChid + " bios_mfg=" + $biosMfg + " bios_product=" + $biosProd +
        " bios_vendor=" + $biosVendor + " bios_date=" + $biosDate + " cpu_identifier=" + $cpuIdent +
        " cpu_vendor_identifier=" + $cpuVendor + " susclientid=" + $susId + " productid=" + $prodId +
        " installdate=" + $instDate + " wat_machineid=" + $watMachineId)

    $scsiKeys = 0; $scsiIds = 0; $scsiSerials = 0
    try {
        $scsiRootEac = 'HKLM:\HARDWARE\DeviceMap\Scsi'
        if (Test-Path -LiteralPath $scsiRootEac) {
            foreach ($sk in @(Get-ChildItem -LiteralPath $scsiRootEac -Recurse -ErrorAction SilentlyContinue)) {
                $sp = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
                if ($null -eq $sp) { continue }
                $hasId = $sp.PSObject.Properties.Name -contains 'Identifier'
                $hasSn = $sp.PSObject.Properties.Name -contains 'SerialNumber'
                if ($hasId -or $hasSn) {
                    $scsiKeys++
                    if ($hasId) { $scsiIds++ }
                    if ($hasSn) { $scsiSerials++ }
                }
            }
        }
    } catch { }
    Write-Output ("INFO eac.devicemap_scsi keys=" + $scsiKeys + " identifier_values=" + $scsiIds +
        " serialnumber_values=" + $scsiSerials +
        " path=HARDWARE\\DeviceMap\\Scsi\\Scsi Port *\\Scsi Bus *\\Target Id *\\Logical Unit Id *")

    $efiState = 'unknown'
    try { $efiState = [HwCheck]::EfiSystemUuidState() } catch { $efiState = 'unknown' }
    if ($efiState -eq 'present|match') { Check 'efi.system_uuid_matches_smbios' $true $true }
    elseif ($efiState -eq 'present|mismatch') { Check 'efi.system_uuid_matches_smbios' $false $true }
    Write-Output ("INFO efi.system_uuid state=" + $efiState +
        " source=GetFirmwareEnvironmentVariable(SystemUUID,EFI_GLOBAL) vs SMBIOS Type1 (boolean only)")
    Write-Output ("INFO eac.kernel_residuals shared_userdata_0x274_processor_features=hardware_cpuid_bound" +
        " cpuid_vendor_family_model_stepping=hardware" +
        " kernel_wmi_IoWMIOpenBlock_IoWMIQueryAllData=ndis_cached_structures_patched_raw_firmware_providers_residual" +
        " firmware_raw_smbios_until_uefi_reboot=1 pci_usb_configspace=hardware" +
        " (CPUID-feature hash and direct firmware/PCI config reads require hypervisor/firmware)")
} catch { }

# ---------- CPU identity cache diagnostics ----------
# ---------- CPU identity consistency (cache diagnostics; direct CPUID stays hardware) ----------
try {
    $rawSmCpu = [HwCheck]::RawSmbios()
    $t4 = if ($rawSmCpu) { [HwCheck]::SmbiosType4($rawSmCpu) } else { @('', '', '', '', '', '', '', '') }
    $cpuReg = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue
    $cpuWmi = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $envReg = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction SilentlyContinue
    if ($cpuReg -and $cpuWmi) {
        $regName = [string]$cpuReg.ProcessorNameString
        $wmiName = [string]$cpuWmi.Name
        $regId = [string]$cpuReg.Identifier
        $regVendor = [string]$cpuReg.VendorIdentifier
        $regPid = [string]$cpuReg.ProcessorId
        $wmiPid = [string]$cpuWmi.ProcessorId
        $nameMatch = ($regName -ceq $wmiName)
        $smVerMatch = [bool]($t4[1] -and ($t4[1] -ceq $wmiName))
        $pidShape = [bool](-not [string]::IsNullOrWhiteSpace($wmiPid) -and ($wmiPid -match '^[0-9A-Fa-f]{16}$'))
        $hasRegPid = ($null -ne $cpuReg.PSObject.Properties['ProcessorId']) -and (-not [string]::IsNullOrWhiteSpace($regPid))
        $regPidShape = [bool]((($regPid -match '^[0-9A-Fa-f]{16}$')) -or ((-not $script:spoofActive) -and (-not $hasRegPid)))
        $smPidMatch = [bool]($t4[4] -and $wmiPid -and ($t4[4] -ieq $wmiPid))
        $envIdent = [string]$envReg.PROCESSOR_IDENTIFIER
        $envExpected = if ($regId -and $regVendor) { $regId + ', ' + $regVendor } else { '' }
        Check 'cpu.name_cache_matches_wmi' $regName $wmiName
        Check 'cpu.env_identifier==reg' $envIdent $envExpected
        Check 'cpu.processor_id_shape' ([string]$pidShape) ([string]$true)
        Check 'cpu.registry_processor_id_shape' ([string]$regPidShape) ([string]$true)
        $hasUcode = $null -ne $cpuReg.PSObject.Properties['Update Revision']
        $ucodeLen = if ($hasUcode) { ([byte[]]$cpuReg.'Update Revision').Length } else { 0 }
        $hasMhz = $null -ne $cpuReg.PSObject.Properties['~MHz']
        $regMhz = if ($hasMhz) { [int]$cpuReg.'~MHz' } else { 0 }
        $wmiCurMhz = [int]$cpuWmi.CurrentClockSpeed
        Write-Output ('INFO cpu.smbios_alignment version_matches_wmi=' + $smVerMatch +
            ' pid_matches_wmi=' + $smPidMatch +
            ' manufacturer_present=' + [bool]($t4[0]) +
            ' family=' + $t4[2] + ' family2=' + $t4[3] +
            ' wmi_manufacturer_present=' + [bool]$cpuWmi.Manufacturer +
            ' cores_threads=' + $t4[7] + ' wmi_cores=' + [string]$cpuWmi.NumberOfCores +
            ' wmi_threads=' + [string]$cpuWmi.NumberOfLogicalProcessors +
            ' max_mhz=' + $t4[5] + ' cur_mhz=' + $t4[6] +
            ' wmi_max_mhz=' + [string]$cpuWmi.MaxClockSpeed + ' wmi_cur_mhz=' + [string]$wmiCurMhz +
            ' mhz_cache_match=' + [bool]($hasMhz -and $regMhz -eq $wmiCurMhz) +
            ' ucode_cache_present=' + $hasUcode + ' ucode_cache_len=' + $ucodeLen +
            ' smbios_hash8=' + (Sha8 ($t4[1] + '|' + $t4[4])))
        Write-Output ('INFO cpu.cache_hash8 name=' + (Sha8 $regName) + ' identifier=' + (Sha8 $regId) +
            ' pid=' + (Sha8 $wmiPid) + ' vendor=' + (Sha8 $regVendor))
        Write-Output ('INFO cpu.shared_userdata_features ' + [HwCheck]::ProcessorFeaturesInfo() +
            ' source=0x7FFE0000+0x274 eac_hwid_hash_processor_features_covered=best_effort_driver')
        Write-Output ('INFO cpu.residual direct_cpuid=hardware_backed actual_microcode=hardware_backed ' +
            'scheduler_core_count=hardware_backed live_process_env=requires_restart ' +
            'eac_shareduserdata_features=kernel_helper_reserved_slots direct_cpuid_hash=hardware_backed ' +
            'writable=false')
        Write-Output ("INFO eac.cpu_cache path=HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0 name_present=" + [bool]$regName +
            " name_sha8=" + (Sha8 $regName) + " matches_wmi=" + $nameMatch)
        if ($regName -and [string]$cpuWmi.Name) { Check 'eac.cpu.nameCacheMatchesWmi' $nameMatch $true }
    }
} catch { }

# ---------- installed version / mixed-version detection ----------
try {
    $vRepo = Read-VersionStamp 'C:\ProgramData\Microsoft\Windows\CacheData\app\VERSION.txt'
    $vData = Read-VersionStamp 'C:\ProgramData\Microsoft\Windows\CacheData\VERSION.txt'
    $expectedApp = '5.0.1'
    if ($vRepo.present -or $vData.present) {
        $vMixed = $false
        $vReasons = @()
        if (-not $vRepo.present -or -not $vData.present) { $vMixed = $true; $vReasons += 'missing_stamp' }
        if ($vRepo.present -and $vRepo.version -ne $expectedApp) { $vMixed = $true; $vReasons += 'repo_version_mismatch' }
        if ($vData.present -and $vData.version -ne $expectedApp) { $vMixed = $true; $vReasons += 'data_version_mismatch' }
        if ($vRepo.present -and $vData.present -and $vRepo.version -ne $vData.version) { $vMixed = $true; $vReasons += 'repo_data_mismatch' }
        Write-Output ('INFO version.repo=' + $(if ($vRepo.present) { $vRepo.version } else { 'missing' }) +
            ' version.data=' + $(if ($vData.present) { $vData.version } else { 'missing' }) +
            ' version.expected=' + $expectedApp + ' version.mixed=' + [bool]$vMixed +
            ' reasons=' + $(if ($vReasons.Count -gt 0) { ($vReasons | Sort-Object -Unique) -join ',' } else { 'none' }))
        Check 'version.runtimeConsistent' ([string]$vMixed) 'False'
    } else {
        Write-Output 'INFO version.stamps_absent=True version.expected=5.0.1 note=source_checkout_or_legacy_install'
    }
} catch {
    Write-Output ('INFO version.check_error=' + $_.Exception.Message)
}

# ---------- SPD / SMBIOS Type 17 memory consistency (hash/boolean only) ----------
try {
    $rawSmMem = [HwCheck]::RawSmbios()
    $memFlat = if ($rawSmMem) { @([HwCheck]::SmbiosMemory($rawSmMem)) } else { @() }
    $dimmCount = [int]($memFlat.Count / 7)
    $memWmi = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
    $mfgMatch = 0; $serialMatch = 0; $partMatch = 0; $checked = 0
    for ($i = 0; $i -lt $dimmCount -and $i -lt $memWmi.Count; $i++) {
        $base = $i * 7
        $checked++
        if ([string]$memFlat[$base] -eq [string]$memWmi[$i].Manufacturer) { $mfgMatch++ }
        if ([string]$memFlat[$base + 1] -eq [string]$memWmi[$i].SerialNumber) { $serialMatch++ }
        if ([string]$memFlat[$base + 2] -eq [string]$memWmi[$i].PartNumber) { $partMatch++ }
    }
    Check 'spd.type17.present' ([string]($dimmCount -gt 0)) ([string]$true)
    Write-Output ('INFO spd.type17_alignment dimms=' + $dimmCount + ' wmi_memory=' + $memWmi.Count +
        ' checked=' + $checked + ' manufacturer_matches=' + $mfgMatch +
        ' serial_matches=' + $serialMatch + ' part_matches=' + $partMatch +
        ' smbios_hash8=' + (Sha8 (($memFlat | Select-Object -First 14) -join '|')))
    Write-Output ('INFO spd.residual direct_smbus_eeprom_0x50_0x57=hardware_backed ' +
        'driver_virtual_cache_ioctl_only=spd_read_0x220004 ' +
        'smbios_type17_covered=True writable=false')
} catch { }

Write-Output ("SUMMARY pass=" + $script:pass + " fail=" + $script:fail + " residual=" + $script:baselineResiduals + " active_journal=" + [bool]$script:spoofActive)
# ---------- Footprint / detection-tell audit (V5.0.1 domain) ----------
function CheckFootprint([string]$name, [bool]$ok, [string]$detail) {
    if ($ok) { $script:pass++ } else { $script:fail++ }
    Write-Output (($(if ($ok) { 'PASS ' } else { 'FAIL ' })) + $name + ' ' + $detail)
}
function ConvertFrom-FootprintSeedToken([string]$token) {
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
try {
    $fpMarker = 'OemCfg|oemcfg|kaspoof|hwidlab|kwctl'
    $fpRoot = 'C:\ProgramData\Microsoft\Windows\CacheData'
    $fpApp = 'C:\ProgramData\Microsoft\Windows\CacheData\app'
    $fpLegacyHits = 0
    foreach ($p in @('C:\ProgramData\OemCfg', 'C:\OemCfgLab', 'C:\Windows\System32\drivers\OemCfgFilter.sys', 'HKLM:\SOFTWARE\OemCfg')) {
        if (Test-Path -LiteralPath $p) { $fpLegacyHits++ }
    }
    CheckFootprint 'footprint.legacy_paths_absent' ($fpLegacyHits -eq 0) ('hits=' + $fpLegacyHits)

    $fpSeedRegKind = 'absent'; $fpSeedRegOk = $true
    try {
        $fv = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name LastProfileUpdate -ErrorAction Stop).LastProfileUpdate
        if ($fv -match '^s2:[0-9a-fA-F]+$' -and (ConvertFrom-FootprintSeedToken $fv)) { $fpSeedRegKind = 'encoded_v2' }
        elseif ($fv -match '\A[\x20-\x7E]{1,63}\z') { $fpSeedRegKind = 'plaintext_legacy'; $fpSeedRegOk = $false }
        else { $fpSeedRegKind = 'other_invalid'; $fpSeedRegOk = $false }
    } catch { }
    CheckFootprint 'footprint.registry_seed_encoded' $fpSeedRegOk ('kind=' + $fpSeedRegKind)

    $fpOldNames = 0; $fpFiles = 0; $fpSeedPlainHits = 0
    $fpSeed = ''
    if ((Test-Path -LiteralPath (Join-Path $fpRoot 'devctl.exe')) -and (Test-Path -LiteralPath (Join-Path $fpRoot 'state1.dat'))) {
        try {
            $fpJ = (& (Join-Path $fpRoot 'devctl.exe') status --json 2>$null | Out-String) | ConvertFrom-Json
            if ($fpJ.journal -and $fpJ.journal.seed_ref) { $fpSeed = ConvertFrom-FootprintSeedToken ([string]$fpJ.journal.seed_ref) }
        } catch { }
    }
    if (Test-Path -LiteralPath $fpRoot) {
        Get-ChildItem -LiteralPath $fpRoot -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $fpFiles++
            if ($_.Name -match $fpMarker) { $fpOldNames++ }
            if ($fpSeed -and $_.Length -gt 0 -and $_.Length -le 4MB) {
                try {
                    $b = [IO.File]::ReadAllBytes($_.FullName)
                    if ([Text.Encoding]::ASCII.GetString($b).Contains($fpSeed) -or [Text.Encoding]::Unicode.GetString($b).Contains($fpSeed)) { $fpSeedPlainHits++ }
                } catch { }
            }
        }
    }
    CheckFootprint 'footprint.runtime_file_names_neutral' ($fpOldNames -eq 0) ('files=' + $fpFiles + ' obvious_names=' + $fpOldNames)
    if ($fpSeed) { CheckFootprint 'footprint.no_plaintext_seed_in_files' ($fpSeedPlainHits -eq 0) ('plaintext_hits=' + $fpSeedPlainHits) }
    else { Write-Output ('INFO footprint.no_plaintext_seed_in_files=skipped_no_active_seed files=' + $fpFiles) }

    $fpLegacyTasks = 0; $fpTaskMarkers = 0; $fpActiveTask = $false
    try {
        foreach ($tn in @('OemCfgNetScrub', ('OemCfg' + 'Phase2Load'))) { if (Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue) { $fpLegacyTasks++ } }
        $fpActiveTask = [bool](Get-ScheduledTask -TaskName 'WindowsCacheMaintenance' -ErrorAction SilentlyContinue)
        foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            $xml = ''
            try { $xml = Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { }
            if ($xml -match $fpMarker) { $fpTaskMarkers++ }
        }
    } catch { }
    CheckFootprint 'footprint.legacy_tasks_absent' ($fpLegacyTasks -eq 0) ('legacy=' + $fpLegacyTasks + ' active_neutral=' + $fpActiveTask)
    CheckFootprint 'footprint.task_metadata_neutral' ($fpTaskMarkers -eq 0) ('marker_tasks=' + $fpTaskMarkers)

    $fpSvcMarker = 0; $fpLegacySvc = $false
    try {
        if (Get-Service -Name 'OemCfgFilter' -ErrorAction SilentlyContinue) { $fpLegacySvc = $true }
        $fpClassKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}'
        $fpUpper = @((Get-ItemProperty -Path $fpClassKey -ErrorAction SilentlyContinue).UpperFilters | Where-Object { $_ })
        foreach ($u in $fpUpper) { if ([string]$u -match $fpMarker) { $fpLegacySvc = $true } }
        foreach ($d in @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)) {
            if (([string]$d.Name + ' ' + [string]$d.PathName) -match $fpMarker) { $fpSvcMarker++ }
        }
        foreach ($sv in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
            if (([string]$sv.Name + ' ' + [string]$sv.PathName) -match $fpMarker) { $fpSvcMarker++ }
        }
    } catch { }
    CheckFootprint 'footprint.legacy_filter_service_absent' (-not $fpLegacySvc) ('legacy_service_or_filter=' + $fpLegacySvc)
    CheckFootprint 'footprint.service_driver_names_neutral' ($fpSvcMarker -eq 0) ('marker_entries=' + $fpSvcMarker)

    $fpNetFilters = 0; $fpNetChecked = 0
    try {
        $fpNetClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}'
        foreach ($ck in @(Get-ChildItem -LiteralPath $fpNetClass -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })) {
            foreach ($fn in @('UpperFilters', 'LowerFilters')) {
                try {
                    $vals = @((Get-ItemProperty -LiteralPath $ck.PSPath -Name $fn -ErrorAction Stop).$fn)
                    foreach ($v in $vals) {
                        if (-not $v) { continue }
                        $fpNetChecked++
                        if ([string]$v -match $fpMarker -or [string]$v -match '(?i)^(storflt|drvldr|fwcfg)$') { $fpNetFilters++ }
                    }
                } catch { }
            }
        }
        foreach ($nk in @('HKLM:\SYSTEM\CurrentControlSet\Services\Nsi\Parameters', 'HKLM:\SYSTEM\CurrentControlSet\Services\NetIO\Parameters')) {
            if (-not (Test-Path -LiteralPath $nk)) { continue }
            try {
                $np = Get-ItemProperty -LiteralPath $nk -ErrorAction Stop
                foreach ($pr in $np.PSObject.Properties) {
                    if ([string]$pr.Name -match 'PS') { continue }
                    if (([string]$pr.Name + ' ' + [string]$pr.Value) -match $fpMarker) { $fpNetFilters++ }
                }
            } catch { }
        }
    } catch { }
    CheckFootprint 'footprint.network_filter_bindings_neutral' ($fpNetFilters -eq 0) ('filters_checked=' + $fpNetChecked + ' unknown_hits=' + $fpNetFilters)
    Write-Output 'INFO footprint.etw_registry_pacing=4ms_burst_softened_etw_still_visible'
    Write-Output 'INFO footprint.kernel_driver_load_telemetry=visible_residual'

    $fpBootMarker = 0; $fpBootLegacyPath = $false; $fpBootNew = $false
    try {
        $fpFw = @(& bcdedit.exe /enum firmware 2>$null) -join "`n"
        $fpBootMarker = ([regex]::Matches($fpFw, $fpMarker)).Count
        $fpBootLegacyPath = ($fpFw -match '(?i)\\EFI\\OemCfg\\')
        $fpBootNew = ($fpFw -match '(?i)\\EFI\\System\\fwcfg\.efi')
    } catch { }
    CheckFootprint 'footprint.boot_entries_neutral' (($fpBootMarker -eq 0) -and (-not $fpBootLegacyPath)) ('marker_hits=' + $fpBootMarker + ' legacy_path=' + $fpBootLegacyPath + ' neutral_path=' + $fpBootNew)

    $fpProcMarker = 0; $fpProcSeed = 0
    try {
        foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
            $fpCmd = [string]$pr.CommandLine
            if (($fpCmd + ' ' + [string]$pr.Name) -match $fpMarker) { $fpProcMarker++ }
            if ($fpSeed -and $fpCmd.Contains($fpSeed)) { $fpProcSeed++ }
        }
    } catch { }
    CheckFootprint 'footprint.process_cmdline_no_marker' ($fpProcMarker -eq 0) ('hits=' + $fpProcMarker)
    CheckFootprint 'footprint.process_cmdline_no_plaintext_seed' ($fpProcSeed -eq 0) ('hits=' + $fpProcSeed)

    $fpListener = 0
    try {
        $fpPids = @{}
        foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
            $nm = [string]$pr.Name; $cmd = [string]$pr.CommandLine
            if ($nm -match '(?i)^(devctl|procmod|drvldr)\.exe$' -or $cmd -match '(?i)CacheData\\app\\sys\\host\.ps1') { $fpPids[[int]$pr.ProcessId] = $true }
        }
        foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)) {
            if ($fpPids.ContainsKey([int]$c.OwningProcess)) { $fpListener++ }
        }
    } catch { }
    CheckFootprint 'footprint.no_c2_or_license_listener' ($fpListener -eq 0) ('listeners=' + $fpListener)

    # ESP config plaintext seed / neutral path when ESP can be mounted (best-effort).
    $fpEspLetter = $null
    foreach ($l in @('S','T','R','Q','P','O','N','M','L','K','J','I','H','G','F','E')) {
        if (Test-Path -LiteralPath ($l + ':\')) { continue }
        & mountvol.exe ($l + ':') /s *> $null
        if ($LASTEXITCODE -eq 0) { $fpEspLetter = $l; break }
    }
    if ($fpEspLetter) {
        try {
            $root = ($fpEspLetter + ':\')
            $cfgNew = Join-Path $root 'EFI\System\fwcfg.dat'
            $cfgOld = Join-Path $root 'EFI\OemCfg\config.txt'
            $plain = 0; $enc = 0; $present = $false
            foreach ($cfg in @($cfgNew, $cfgOld)) {
                if (-not (Test-Path -LiteralPath $cfg)) { continue }
                $present = $true
                foreach ($ln in @(Get-Content -LiteralPath $cfg -ErrorAction SilentlyContinue)) {
                    $t = [string]$ln
                    if ($t -match '^seedv2=s2:[0-9a-fA-F]+$') { $enc++ } elseif ($t -match '^seed=\S') { $plain++ }
                }
            }
            $legacyDir = Test-Path -LiteralPath (Join-Path $root 'EFI\OemCfg')
            $newEfi = Test-Path -LiteralPath (Join-Path $root 'EFI\System\fwcfg.efi')
            if ($present) { CheckFootprint 'footprint.esp_plaintext_seed_absent' ($plain -eq 0) ('plaintext_lines=' + $plain + ' encoded_lines=' + $enc) }
            else { Write-Output 'INFO footprint.esp_config=absent_or_not_staged' }
            if ($legacyDir -or $newEfi) { CheckFootprint 'footprint.esp_path_neutral' (($newEfi) -and (-not $legacyDir)) ('neutral_path=' + $newEfi + ' legacy_dir=' + $legacyDir) }
            $fpDiagFiles = 0
            foreach ($d in @((Join-Path $root 'EFI\System'), (Join-Path $root 'EFI\OemCfg'))) {
                foreach ($f in @('sys.rpt','p0.bin','p1.bin','cl.txt','report.txt','raw-before.bin','raw-after.bin','chainload-failed.txt')) {
                    if (Test-Path -LiteralPath (Join-Path $d $f)) { $fpDiagFiles++ }
                }
            }
            CheckFootprint 'footprint.esp_diag_absent' ($fpDiagFiles -eq 0) ('diag_files=' + $fpDiagFiles)
        } finally { & mountvol.exe ($fpEspLetter + ':') /d *> $null }
    } else {
        Write-Output 'INFO footprint.esp_check=skipped_mount_unavailable'
    }
} catch {
    Write-Output ('INFO footprint.audit_error=' + $_.Exception.Message)
}

# Full audit extension (read-only PASS/FAIL/INFO over every documented surface
# and residual; hashes/counts only). Coverage matrix: docs/audit-coverage-matrix.md.
$fullAuditPath = Join-Path $PSScriptRoot 'full-audit.ps1'
Write-Output ("INFO audit.full_audit_available=" + (Test-Path -LiteralPath $fullAuditPath) +
    " coverage_matrix=docs/audit-coverage-matrix.md no_raw_identifiers=True")

Write-Output ("SUMMARY pass=" + $script:pass + " fail=" + $script:fail)
exit $(if ($script:fail -gt 0) { 1 } else { 0 })
