$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class NvmeCmdProbe
{
    const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, OPEN_EXISTING = 3;
    const uint IOCTL_STORAGE_PROTOCOL_COMMAND = 0x002D13C3; // CTL_CODE(0x2D, 0x4F0, METHOD_BUFFERED, READ|WRITE)
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr templ);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    public static string Run(string path, int cns)
    {
        IntPtr h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return "open_err=" + Marshal.GetLastWin32Error();
        try
        {
            int hdr = 80, cmd = 64, dataOff = 144, dataLen = 4096, total = dataOff + dataLen;
            byte[] buf = new byte[total];
            // STORAGE_PROTOCOL_COMMAND header
            Put(buf, 0, 1);            // Version = STORAGE_PROTOCOL_STRUCTURE_VERSION
            Put(buf, 4, hdr);          // Length
            Put(buf, 8, 2);            // ProtocolType = ProtocolTypeNvme
            Put(buf, 12, 0);           // Flags
            Put(buf, 28, cmd);         // CommandLength
            Put(buf, 36, dataLen);     // DataFromDeviceTransferLength
            Put(buf, 44, 10);          // TimeOutValue
            Put(buf, 56, dataOff); // DataFromDeviceBufferOffset
            // NVME Identify command (64 bytes) at offset 80
            buf[80] = (byte)0x06;            // OPC = Identify
            buf[80 + 40] = (byte)cns;  // CDW10 CNS (1 = controller)
            int ret = 0;
            bool ok = DeviceIoControl(h, IOCTL_STORAGE_PROTOCOL_COMMAND, buf, total, buf, total, out ret, IntPtr.Zero);
            int err = Marshal.GetLastWin32Error();
            var sb = new StringBuilder();
            sb.Append("ok=" + ok + " err=" + err + " ret=" + ret);
            sb.Append(" hdr{ver=" + Get(buf, 0) + " len=" + Get(buf, 4) + " proto=" + Get(buf, 8) + " retStatus=" + Get(buf, 16) + " errorCode=" + Get(buf, 20) + " info=" + Get(buf, 56) + "}");
            string sn = Encoding.ASCII.GetString(buf, dataOff + 4, 20).TrimEnd(' ', '\0');
            string mn = Encoding.ASCII.GetString(buf, dataOff + 24, 40).TrimEnd(' ', '\0');
            string fr = Encoding.ASCII.GetString(buf, dataOff + 64, 8).TrimEnd(' ', '\0');
            sb.Append(" sn=[" + sn + "] mn=[" + mn + "] fr=[" + fr + "]");
            return sb.ToString();
        }
        finally { CloseHandle(h); }
    }
    static void Put(byte[] b, int off, int v) { Array.Copy(BitConverter.GetBytes(v), 0, b, off, 4); }
    static uint Get(byte[] b, int off) { return BitConverter.ToUInt32(b, off); }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
foreach ($p in '\\.\PhysicalDrive0','\\.\PhysicalDrive1') {
  try { $p + ' cns1: ' + [NvmeCmdProbe]::Run($p, 1) } catch { $p + ' ex: ' + $_.Exception.Message }
  try { $p + ' cns0: ' + [NvmeCmdProbe]::Run($p, 0) } catch { $p + ' ex: ' + $_.Exception.Message }
}
