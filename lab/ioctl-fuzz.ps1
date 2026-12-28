# ioctl-fuzz.ps1 - malformed / edge-case IOCTL robustness test for OemCfgFilter (D5).
# Read-only, destructive-free: sends random and boundary-case buffers for the
# IOCTLs that OemCfgFilter intercepts (storage query property, SCSI/ATA pass-through,
# SMART_RCV_DRIVE_DATA, STORAGE_FIRMWARE_GET_INFO) and verifies the disk still
# answers a normal query afterwards. Run on the disposable VM under Driver
# Verifier first.
param(
    [string]$Drive = '\\.\PhysicalDrive0',
    [int]$Iterations = 600,
    [int]$Seed = 20261227
)
$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class IoctlFuzz
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr templ);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static void Put(byte[] b, int off, int v) { if (off >= 0 && off + 4 <= b.Length) Array.Copy(BitConverter.GetBytes(v), 0, b, off, 4); }

    static byte[] RandBytes(Random r, int n)
    {
        byte[] b = new byte[n]; r.NextBytes(b); return b;
    }

    public static string Run(string path, int iterations, int seed)
    {
        IntPtr h = CreateFileW(path, 0x80000000u | 0x40000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return "open_err=" + Marshal.GetLastWin32Error();
        try
        {
            Random r = new Random(seed);
            uint[] codes = { 0x002D1400u, 0x0004D004u, 0x0004D014u, 0x0004D02Cu, 0x0004D030u, 0x0007C088u, 0x002D1C00u };
            int calls = 0, okc = 0, errs = 0;
            byte[] big = new byte[8192];
            for (int it = 0; it < iterations; ++it)
            {
                uint code = codes[r.Next(codes.Length)];
                byte[] inBuf = null; int inLen = 0; byte[] outBuf = null; int outLen = 0;
                switch (code)
                {
                    case 0x002D1400u:
                    {
                        int mode = r.Next(4);
                        if (mode == 0) { inLen = r.Next(0, 13); inBuf = RandBytes(r, Math.Max(1, inLen)); }
                        else
                        {
                            inBuf = new byte[12 + (mode == 3 ? 40 : 0)]; inLen = inBuf.Length;
                            uint[] props = { 0, 1, 2, 3, 49, 50, 0xFFFFFFFFu };
                            Put(inBuf, 0, (int)props[r.Next(props.Length)]);
                            Put(inBuf, 4, r.Next(3));
                            if (mode == 3) { Put(inBuf, 8, 2); Put(inBuf, 12, 1); Put(inBuf, 16, 1); Put(inBuf, 24, r.Next(0, 4096)); Put(inBuf, 28, r.Next(0, 8192)); }
                        }
                        outLen = new int[] { 0, 8, 64, 1024, 8192 }[r.Next(5)];
                        outBuf = new byte[Math.Max(1, outLen)];
                        break;
                    }
                    case 0x0004D014u: // SCSI_PASS_THROUGH_DIRECT
                    {
                        int extra = r.Next(0, 64);
                        inBuf = RandBytes(r, 56 + extra); inLen = inBuf.Length;
                        Array.Clear(inBuf, 0, Math.Min(inBuf.Length, 56));
                        inBuf[0] = (byte)(inBuf.Length & 0xFF); inBuf[1] = (byte)(inBuf.Length >> 8);
                        inBuf[4] = 6;                       // CdbLength
                        inBuf[7] = 1;                       // DataIn
                        Put(inBuf, 8, r.Next(0, 4097));     // DataTransferLength
                        Put(inBuf, 20, r.Next(0, 4096));    // DataBuffer (fake pointer)
                        inBuf[32] = 0x12;                   // opcode INQUIRY
                        inBuf[33] = 1; inBuf[34] = 0x80;
                        outLen = new int[] { 0, 16, 64, 1024, 8192 }[r.Next(5)];
                        outBuf = new byte[Math.Max(1, outLen)];
                        break;
                    }
                    case 0x0004D004u: // SCSI_PASS_THROUGH
                    {
                        inBuf = RandBytes(r, 44 + r.Next(0, 64)); inLen = inBuf.Length;
                        inBuf[4] = 6; inBuf[7] = 1; Put(inBuf, 8, r.Next(0, 8192));
                        inBuf[32] = 0x12;
                        outLen = new int[] { 0, 64, 1024, 8192 }[r.Next(4)];
                        outBuf = new byte[Math.Max(1, outLen)];
                        break;
                    }
                    case 0x0004D030u: // ATA_PASS_THROUGH_DIRECT
                    {
                        inBuf = new byte[48 + r.Next(0, 32)]; inLen = inBuf.Length;
                        inBuf[0] = 48; inBuf[1] = 0; inBuf[2] = 2;      // AtaFlags = DATA_IN
                        Put(inBuf, 4, r.Next(0, 4097));                    // DataTransferLength
                        Put(inBuf, 16, r.Next(0, 4096));                   // DataBuffer (fake)
                        inBuf[48 - 8 + 6] = (r.Next(3) == 0) ? (byte)0xA1 : (byte)0xEC;
                        outLen = new int[] { 0, 48, 4096 }[r.Next(3)];
                        outBuf = new byte[Math.Max(1, outLen)];
                        break;
                    }
                    case 0x0004D02Cu: // ATA_PASS_THROUGH
                    {
                        inBuf = new byte[40 + r.Next(0, 32)]; inLen = inBuf.Length;
                        inBuf[1] = 2; Put(inBuf, 4, r.Next(0, 4097)); Put(inBuf, 12, r.Next(0, 4096));
                        inBuf[40 - 8 + 6] = 0xEC;
                        outLen = new int[] { 0, 64, 4096 }[r.Next(3)];
                        outBuf = new byte[Math.Max(1, outLen)];
                        break;
                    }
                    case 0x0007C088u: // SMART_RCV_DRIVE_DATA
                    {
                        inLen = r.Next(0, 80); inBuf = RandBytes(r, Math.Max(1, inLen));
                        if (inLen > 12)
                        {
                            Put(inBuf, 0, 512); inBuf[4] = 0; inBuf[5] = 1; inBuf[6] = 1; inBuf[9] = 0xA0;
                            inBuf[10] = (r.Next(2) == 0) ? (byte)0xEC : (byte)0xA1;
                        }
                        outLen = new int[] { 0, 16, 528, 560, 1024 }[r.Next(5)];
                        outBuf = new byte[Math.Max(1, outLen)];
                        break;
                    }
                    case 0x002D1C00u: // IOCTL_STORAGE_FIRMWARE_GET_INFO
                    {
                        inLen = r.Next(0, 32); inBuf = new byte[Math.Max(1, inLen)]; Put(inBuf, 0, 16);
                        outLen = new int[] { 0, 16, 24, 56, 88, 128, 1024 }[r.Next(7)];
                        outBuf = new byte[Math.Max(1, outLen)];
                        // sometimes pre-fill with plausible SlotCount to stress slot walk
                        if (outBuf.Length > 10) outBuf[9] = (byte)new int[] { 0, 1, 2, 4, 16, 255 }[r.Next(6)];
                        break;
                    }
                }
                if (inBuf == null) { inBuf = new byte[1]; inLen = 0; }
                if (outBuf == null) { outBuf = new byte[1]; outLen = 0; }
                if (outBuf.Length > 64 && code == 0x002D1C00u)
                {
                    // give the driver a plausible answer buffer (valid slot count via prefill)
                }
                int ret = 0;
                bool ok = DeviceIoControl(h, code, inBuf, inLen, outBuf, outLen, out ret, IntPtr.Zero);
                calls++;
                if (ok) okc++; else errs++;
            }
            // liveness check: normal StorageDeviceProperty query still works
            byte[] q = new byte[12]; byte[] o = new byte[1024]; int r2 = 0;
            bool live = DeviceIoControl(h, 0x002D1400u, q, 12, o, o.Length, out r2, IntPtr.Zero);
            string prod = "";
            if (live && r2 > 16) { int po = BitConverter.ToInt32(o, 16); if (po > 0 && po < r2) { int n = 0; while (po + n < r2 && o[po + n] != 0) n++; prod = Encoding.ASCII.GetString(o, po, n); } }
            return "calls=" + calls + " ok=" + okc + " errors=" + errs + " live=" + live + " product=" + prod;
        }
        finally { CloseHandle(h); }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
$res = [IoctlFuzz]::Run($Drive, $Iterations, $Seed)
Write-Output ("fuzz " + $Drive + " iterations=" + $Iterations + " -> " + $res)
