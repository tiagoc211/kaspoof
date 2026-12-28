# wow64-probe.ps1 - 32-bit (WOW64) caller probe for OemCfgFilter (I4).
# Run under the 32-bit PowerShell (C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe)
# and compare output with the 64-bit run. Read-only: raw StorageDeviceProperty +
# IOCTL_STORAGE_FIRMWARE_GET_INFO on PhysicalDrive0/1.
param([string]$OutFile = '')
$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class Wow64Probe
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr templ);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int ret, IntPtr ov);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static string Rd(byte[] b, int baseOff, int ret, int offField)
    {
        if (baseOff + offField + 4 > ret) return "";
        int off = BitConverter.ToInt32(b, baseOff + offField);
        if (off <= 0 || baseOff + off >= ret) return "";
        int n = 0; while (baseOff + off + n < ret && b[baseOff + off + n] != 0) n++;
        return Encoding.ASCII.GetString(b, baseOff + off, n).Trim();
    }

    public static string Run(string path)
    {
        IntPtr h = CreateFileW(path, 0x80000000u | 0x40000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return "open_err=" + Marshal.GetLastWin32Error();
        try
        {
            var sb = new StringBuilder();
            byte[] q = new byte[12], o = new byte[1024]; int r = 0;
            if (DeviceIoControl(h, 0x002D1400u, q, q.Length, o, o.Length, out r, IntPtr.Zero) && r >= 28)
            {
                sb.Append("product=[" + Rd(o, 0, r, 16) + "] serial=[" + Rd(o, 0, r, 24) + "] revision=[" + Rd(o, 0, r, 20) + "]");
            }
            else sb.Append("desc_err=" + Marshal.GetLastWin32Error());
            // firmware info: input STORAGE_HW_FIRMWARE_INFO_QUERY (16 bytes), output STORAGE_HW_FIRMWARE_INFO
            byte[] fq = new byte[16]; byte[] fo = new byte[256]; int fr = 0;
            Array.Copy(BitConverter.GetBytes((uint)16), 0, fq, 0, 4);
            if (DeviceIoControl(h, 0x002D1C00u, fq, fq.Length, fo, fo.Length, out fr, IntPtr.Zero) && fr >= 24)
            {
                int revOff = 24 + 16;
                string rev = Encoding.ASCII.GetString(fo, revOff, 16).TrimEnd('\0', ' ');
                sb.Append(" fwinfo_enabled=[" + rev + "] slots=" + fo[9]);
            }
            else sb.Append(" fwinfo_err=" + Marshal.GetLastWin32Error());
            return sb.ToString();
        }
        finally { CloseHandle(h); }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
$is64 = [Environment]::Is64BitProcess
$lines = @()
foreach ($n in 0, 1) {
    $p = "\\.\PhysicalDrive" + $n
    try { $lines += ("disk" + $n + " [" + $(if ($is64) { '64-bit' } else { '32-bit' }) + "] " + [Wow64Probe]::Run($p)) } catch { $lines += ("disk" + $n + " ex: " + $_.Exception.Message) }
}
$text = ($lines -join "`n")
Write-Output $text
if ($OutFile) { Set-Content -LiteralPath $OutFile -Value $text -Encoding UTF8 }
