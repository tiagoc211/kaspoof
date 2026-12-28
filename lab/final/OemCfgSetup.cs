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
        string tempDir = Path.Combine(Path.GetTempPath(), "OemCfgSetup-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            string zipPath = Path.Combine(tempDir, "payload.zip");
            using (Stream res = Assembly.GetExecutingAssembly().GetManifestResourceStream("OemCfgPayload.zip"))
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
                    MessageBox.Show("Installation failed (exit code " + p.ExitCode + ").", "OEM Configuration Setup",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return p.ExitCode;
                }
            }

            try { Directory.Delete(tempDir, true); } catch { }

            string exe = Path.Combine(@"C:\OemCfgLab", "OemCfg.exe");
            if (File.Exists(exe))
            {
                Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true });
            }
            else
            {
                MessageBox.Show("Installed. Launch C:\\OemCfgLab\\OemCfg.exe", "OEM Configuration Setup",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            return 0;
        }
        catch (Exception ex)
        {
            try { Directory.Delete(tempDir, true); } catch { }
            MessageBox.Show("Setup failed:\n" + ex.Message, "OEM Configuration Setup",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
