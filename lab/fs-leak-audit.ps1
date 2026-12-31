# fs-leak-audit.ps1 - read-only filesystem / cache leak audit (C1).
# Walks selected OS artifact locations for the same original-identifier needles
# used by leak-audit.ps1 (ASCII and UTF-16LE, plus filenames). Writes a detailed
# report (paths are only in the report) and prints only aggregate counts; the
# report can be uploaded to the local lab relay.
param(
    [string]$Needles = 'C:\ProgramData\Microsoft\Windows\CacheData\needles.dat',
    [string]$Report = 'C:\ProgramData\Microsoft\Windows\CacheData\audit-f.dat',
    [string]$Upload = '',
    [string]$Token = '081ff81925a8adf4ee62a111',
    [int]$MaxFileMB = 48
)
$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

public static class FsLeakAudit
{
    class Needle { public string Label; public string Lower; }
    static bool IsHex(string s) { foreach (char c in s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false; return true; }
    static string RevPairs(string s) { var sb = new StringBuilder(s.Length); for (int i = s.Length - 2; i >= 0; i -= 2) sb.Append(s, i, 2); return sb.ToString(); }
    static bool ValidUtf8(byte[] b, int hints)
    {
        return true;
    }
    static List<Needle> BuildNeedles(string[] lines)
    {
        var list = new List<Needle>(); var seen = new HashSet<string>();
        foreach (var raw in lines)
        {
            var line = raw.Trim(); if (line.Length == 0 || line.StartsWith("#")) continue;
            int tab = line.IndexOf('\t'); if (tab <= 0) continue;
            string label = line.Substring(0, tab).Trim(), val = line.Substring(tab + 1).Trim();
            if (val.Length < 6) continue;
            var vs = new List<string>(); vs.Add(val.ToLowerInvariant());
            string nd = val.Replace("-", "").Replace("{", "").Replace("}", "");
            if (nd != val) { vs.Add(nd.ToLowerInvariant()); vs.Add("{" + nd.ToLowerInvariant() + "}"); }
            if (val.Length == 17 && val[2] == '-' && val[5] == '-') { vs.Add(val.Replace('-', ':').ToLowerInvariant()); vs.Add(val.Replace("-", "").ToLowerInvariant()); }
            foreach (var v in vs) if (v.Length >= 6 && seen.Add(label + "|" + v)) list.Add(new Needle { Label = label, Lower = v });
        }
        return list;
    }
    // Case-insensitive byte search for ASCII needle in buffer chunk.
    static int FindAscii(byte[] buf, int len, string needleLower)
    {
        int n = needleLower.Length;
        if (n == 0 || len < n) return -1;
        byte[] nbytes = Encoding.ASCII.GetBytes(needleLower);
        byte first = nbytes[0];
        for (int i = 0; i <= len - n; ++i)
        {
            if (buf[i] != first) continue;
            int k = 1;
            for (; k < n; ++k)
            {
                byte c = buf[i + k];
                if (c >= 'A' && c <= 'Z') c = (byte)(c - 'A' + 'a');
                if (c != nbytes[k]) break;
            }
            if (k == n) return i;
        }
        return -1;
    }
    static int FindUtf16(byte[] buf, int len, string needleLower)
    {
        int n = needleLower.Length;
        if (n == 0 || len < n * 2) return -1;
        for (int i = 0; i <= len - n * 2; i += 1)
        {
            int k = 0;
            for (; k < n; ++k)
            {
                byte lo = buf[i + k * 2], hi = buf[i + k * 2 + 1];
                if (hi != 0) break;
                if (lo >= 'A' && lo <= 'Z') lo = (byte)(lo - 'A' + 'a');
                if (lo != (byte)needleLower[k]) break;
            }
            if (k == n) return i;
        }
        return -1;
    }

    static IEnumerable<string> SafeFiles(string root)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            string d = stack.Pop();
            string[] files = null, dirs = null;
            try { files = Directory.GetFiles(d); } catch (Exception) { }
            if (files != null) foreach (var f in files) yield return f;
            try { dirs = Directory.GetDirectories(d); } catch (Exception) { }
            if (dirs != null) foreach (var s in dirs) stack.Push(s);
        }
    }

    public static string Run(string[] needleLines, string[] roots, int maxFileBytes, out string summary, string skipPath)
    {
        string skipFull = string.IsNullOrEmpty(skipPath) ? null : Path.GetFullPath(skipPath);
        var needles = BuildNeedles(needleLines);
        var hits = new List<string>();
        var labelCount = new Dictionary<string, int>();
        long files = 0, bytes = 0, skipped = 0;
        foreach (var root in roots)
        {
            if (!Directory.Exists(root) && !File.Exists(root)) continue;
            IEnumerable<string> enumFiles;
            try { enumFiles = Directory.Exists(root) ? SafeFiles(root) : new string[] { root }; }
            catch (Exception) { continue; }
            foreach (var f in enumFiles)
            {
                string fullPath = null;
                try { fullPath = Path.GetFullPath(f); } catch (Exception) { }
                if (skipFull != null && string.Equals(fullPath, skipFull, StringComparison.OrdinalIgnoreCase)) continue;
                // filename check
                string lowName = Path.GetFileName(f).ToLowerInvariant();
                foreach (var nd in needles)
                {
                    if (lowName.IndexOf(nd.Lower, StringComparison.Ordinal) >= 0)
                    {
                        hits.Add(nd.Label + "\t" + f + "\t(filename)");
                        if (!labelCount.ContainsKey(nd.Label)) labelCount[nd.Label] = 0; labelCount[nd.Label]++;
                    }
                }
                long flen = 0;
                try { flen = new FileInfo(f).Length; } catch (Exception) { continue; }
                if (flen > maxFileBytes) { skipped++; continue; }
                if (flen == 0) continue;
                byte[] buf = null;
                try { buf = File.ReadAllBytes(f); } catch (Exception) { continue; }
                files++; bytes += buf.Length;
                var matched = new Dictionary<string, string>();
                foreach (var nd in needles)
                {
                    if (matched.ContainsKey(nd.Label)) continue;
                    string kind = null;
                    if (FindAscii(buf, buf.Length, nd.Lower) >= 0) kind = "ascii";
                    else if (FindUtf16(buf, buf.Length, nd.Lower) >= 0) kind = "utf16";
                    if (kind != null)
                    {
                        matched[nd.Label] = kind;
                        hits.Add(nd.Label + "\t" + f + "\t" + kind);
                        if (!labelCount.ContainsKey(nd.Label)) labelCount[nd.Label] = 0; labelCount[nd.Label]++;
                    }
                }
            }
        }
        var sb = new StringBuilder();
        sb.Append("total_hits=" + hits.Count + "\n");
        sb.Append("files_scanned=" + files + "\n");
        sb.Append("bytes_scanned=" + bytes + "\n");
        sb.Append("skipped_large=" + skipped + "\n");
        sb.Append("needles=" + needles.Count + "\n");
        foreach (var kv in labelCount) sb.Append("label\t" + kv.Key + "\t" + kv.Value + "\n");
        summary = sb.ToString();
        return summary + "# hits\n" + string.Join("\n", hits) + "\n";
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
$roots = @(
    'C:\Windows\INF', 'C:\Windows\Logs', 'C:\Windows\Panther', 'C:\Windows\Prefetch',
    'C:\Windows\WER', 'C:\ProgramData\Microsoft\Windows\WER', 'C:\Windows\LiveKernelReports',
    'C:\Windows\Minidump', 'C:\Windows\MEMORY.DMP', 'C:\Windows\Temp', 'C:\ProgramData\Microsoft\Windows\CacheData',
    'C:\ProgramData\Microsoft\Windows\CacheData\app', 'C:\Windows\System32\LogFiles', 'C:\Windows\System32\wbem\Repository',
    'C:\Windows\SoftwareDistribution\DataStore', 'C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\Windows\WebCache',
    'C:\ProgramData\OemCfg', 'C:\OemCfgLab', 'C:\Windows\System32\winevt\Logs'
)
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $u = $_.FullName
    foreach ($rel in @('AppData\Local\Temp', 'AppData\Roaming\Microsoft\Windows\Recent', 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine', 'AppData\Local\Microsoft\Windows\WebCache', 'AppData\Local\Microsoft\Windows\Explorer', 'AppData\Local\CrashDumps')) {
        $p = Join-Path $u $rel
        if (Test-Path -LiteralPath $p) { $roots += $p }
    }
}
$lines = Get-Content -LiteralPath $Needles -Encoding UTF8
$summary = ''
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$text = [FsLeakAudit]::Run($lines, [string[]]$roots, $MaxFileMB * 1024 * 1024, [ref]$summary, $Needles)
$sw.Stop()
Set-Content -LiteralPath $Report -Value $text -Encoding UTF8
Write-Output ("fs_audit_seconds=" + [int]$sw.Elapsed.TotalSeconds)
Write-Output $summary
if ($Upload) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
    $r = Invoke-WebRequest -Uri $Upload -Method Post -Body $bytes -Headers @{ 'X-Hwid-Token' = $Token } -UseBasicParsing -TimeoutSec 90
    $respText = if ($r.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content }
    Write-Output ("upload_status=" + [int]$r.StatusCode + " " + $respText.Trim())
}
