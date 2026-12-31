using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        bool noLaunch = false;
        bool quiet = false;
        foreach (string a in args)
        {
            if (a == "--no-launch" || a == "-NoLaunch") noLaunch = true;
            if (a == "--quiet" || a == "-Quiet") quiet = true;
        }
        string tempDir = Path.Combine(Path.GetTempPath(), "WinSetup-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            string zipPath = Path.Combine(tempDir, "payload.zip");
            using (Stream res = Assembly.GetExecutingAssembly().GetManifestResourceStream("Payload.zip"))
            {
                if (res == null) throw new InvalidOperationException("embedded payload missing");
                using (FileStream fs = File.Create(zipPath)) res.CopyTo(fs);
            }
            string extractDir = Path.Combine(tempDir, "pkg");
            Directory.CreateDirectory(extractDir);
            ZipFile.ExtractToDirectory(zipPath, extractDir);

            string installScript = null;
            foreach (string f in Directory.GetFiles(extractDir, "install-release.ps1", SearchOption.AllDirectories))
            {
                installScript = f;
                break;
            }
            if (installScript == null) throw new InvalidOperationException("install-release.ps1 not found in payload");

            var psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -ExecutionPolicy Bypass -File \"" + installScript + "\"")
            {
                UseShellExecute = false,
                CreateNoWindow = false
            };
            using (Process p = Process.Start(psi))
            {
                if (p == null) throw new InvalidOperationException("failed to start installer");
                p.WaitForExit();
                if (p.ExitCode != 0)
                {
                    if (!quiet) MessageBox.Show("Installation failed (exit code " + p.ExitCode + ").", "Setup",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return p.ExitCode;
                }
            }

            try { Directory.Delete(tempDir, true); } catch { }

            string exe = Path.Combine(@"C:\ProgramData\Microsoft\Windows\CacheData\app", "winapp.exe");
            if (noLaunch)
            {
                return 0;
            }
            if (File.Exists(exe))
            {
                Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true });
            }
            else if (!quiet)
            {
                MessageBox.Show("Installed. Launch C:\\ProgramData\\Microsoft\\Windows\\CacheData\\app\\winapp.exe", "Setup",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            return 0;
        }
        catch (Exception ex)
        {
            try { Directory.Delete(tempDir, true); } catch { }
            if (!quiet) MessageBox.Show("Setup failed:\n" + ex.Message, "Setup",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
