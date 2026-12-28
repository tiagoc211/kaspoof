using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        try
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string script = Path.Combine(baseDir, "lab", "final", "OemCfg.ps1");
            if (!File.Exists(script))
            {
                script = Path.Combine(baseDir, "OemCfgLab", "lab", "final", "OemCfg.ps1");
            }
            if (!File.Exists(script))
            {
                MessageBox.Show("Could not find OemCfg.ps1 next to this launcher.", "OEM Configuration",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }

            string argumentLine = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + script + "\"";
            foreach (string arg in args)
            {
                string quoted = arg ?? "";
                if (quoted.Length == 0 || quoted.IndexOfAny(new[] { ' ', '\t', '"' }) >= 0)
                {
                    quoted = "\"" + quoted.Replace("\"", "\\\"") + "\"";
                }
                argumentLine += " " + quoted;
            }

            var psi = new ProcessStartInfo("powershell.exe", argumentLine)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            Process p = Process.Start(psi);
            if (p == null)
            {
                MessageBox.Show("Failed to start PowerShell.", "OEM Configuration",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
            p.WaitForExit();
            return p.ExitCode;
        }
        catch (Exception ex)
        {
            MessageBox.Show("Failed to launch OEM Configuration:\n" + ex.Message, "OEM Configuration",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
