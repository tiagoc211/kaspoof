$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class SmartProbe2
{
    const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, OPEN_EXISTING = 3;
    const uint IOCTL_SMART_RCV_DRIVE_DATA = 0x0007C088;
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr templ);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr h);

    static string AtaStr(byte[] b, int off, int n)
    {
        var sb = new StringBuilder();
        for (int k = 0; k + 1 < n; k += 2) { sb.Append((char)b[off + k + 1]); sb.Append((char)b[off + k]); }
        return sb.ToString().Trim();
    }
    static string Sha(string s)
    {
        using (var sha = System.Security.Cryptography.SHA256.Create())
        {
            var h = sha.ComputeHash(Encoding.UTF8.GetBytes(s ?? ""));
            return BitConverter.ToString(h).Replace("-", "").Substring(0, 8).ToLowerInvariant();
        }
    }

    // Returns identify fields only as truncated SHA-256 fingerprints plus match booleans
    // against the values Windows reports (never prints the raw spoofed/original strings).
    public static string Identify(string path, string diskSerial, string diskModel, string diskFw)
    {
        IntPtr h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return "open_err=" + Marshal.GetLastWin32Error();
        try
        {
            byte[] inb = new byte[33];
            Array.Copy(BitConverter.GetBytes((uint)512), 0, inb, 0, 4);
            inb[4] = 0x00; inb[5] = 0x01; inb[6] = 0x01; inb[7] = 0x00; inb[8] = 0x00; inb[9] = 0xA0; inb[10] = 0xEC; inb[12] = 0x00;
            byte[] outb = new byte[16 + 512];
            int ret = 0;
            bool ok = DeviceIoControl(h, IOCTL_SMART_RCV_DRIVE_DATA, inb, inb.Length, outb, outb.Length, out ret, IntPtr.Zero);
            int err = Marshal.GetLastWin32Error();
            if (!ok) return "ok=False err=" + err + " ret=" + ret;
            string serial = AtaStr(outb, 16 + 20, 20);
            string fw = AtaStr(outb, 16 + 46, 8);
            string model = AtaStr(outb, 16 + 54, 40);
            return "ok=True drvErr=" + outb[4] + " ret=" + ret +
                   " serial_matches_win=" + (serial == (diskSerial ?? "").Trim()) +
                   " model_matches_win=" + (model == (diskModel ?? "").Trim()) +
                   " fw_matches_win=" + (fw == (diskFw ?? "").Trim()) +
                   " serial_sha=" + Sha(serial) + " model_sha=" + Sha(model) + " fw_sha=" + Sha(fw) +
                   " serial_len=" + serial.Length + " model_len=" + model.Length;
        }
        finally { CloseHandle(h); }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
for ($n = 0; $n -le 2; $n++) {
  $d = Get-Disk -Number $n -ErrorAction SilentlyContinue
  if (-not $d) { continue }
  $pd = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq [string]$n } | Select-Object -First 1
  "disk$n win_model_sha=$([BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($d.Model))).Replace('-','').Substring(0,8).ToLower()) win_serial_sha=$([BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($d.SerialNumber))).Replace('-','').Substring(0,8).ToLower())"
  try { "  smart_identify: " + [SmartProbe2]::Identify("\\.\PhysicalDrive$n", [string]$d.SerialNumber, [string]$d.Model, [string][string]$pd.FirmwareVersion) } catch { "  ex: " + $_.Exception.Message }
}
