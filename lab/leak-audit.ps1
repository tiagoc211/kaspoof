# leak-audit.ps1 - read-only registry leak audit (lab use).
# Scans HKLM\SYSTEM, HKLM\SOFTWARE and HKCU for a list of original identifiers
# ("needles", one "label<TAB>value" per line, supplied locally) in key names,
# value names and value data (strings, ASCII/Unicode runs in binary data, hex).
# Writes the detailed report to -Report and prints only aggregate counts
# (per-label / per-area), so raw identifiers never need to leave the machine
# through the console. The report can be uploaded to the local lab relay.
param(
    [string]$Needles = 'C:\ProgramData\Microsoft\Windows\CacheData\needles.dat',
    [string]$Report = 'C:\ProgramData\Microsoft\Windows\CacheData\audit-r.dat',
    [string]$Upload = '',
    [string]$Token = '081ff81925a8adf4ee62a111'
)
$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Collections.Generic;
using System.Text;
using Microsoft.Win32;

public static class LeakAudit
{
    class Needle { public string Label; public string Lower; }

    static bool IsHex(string s)
    {
        foreach (char c in s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        return true;
    }

    static string RevPairs(string s)
    {
        var sb = new StringBuilder(s.Length);
        for (int i = s.Length - 2; i >= 0; i -= 2) sb.Append(s, i, 2);
        return sb.ToString();
    }

    static List<Needle> BuildNeedles(string[] lines, out int count)
    {
        var list = new List<Needle>();
        var seen = new HashSet<string>();
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#")) continue;
            int tab = line.IndexOf('\t');
            if (tab <= 0) continue;
            string label = line.Substring(0, tab).Trim();
            string val = line.Substring(tab + 1).Trim();
            if (val.Length < 6) continue;
            var variants = new List<string>();
            variants.Add(val.ToLowerInvariant());
            string noDash = val.Replace("-", "").Replace("{", "").Replace("}", "");
            if (noDash != val)
            {
                variants.Add(noDash.ToLowerInvariant());
                variants.Add("{" + noDash.ToLowerInvariant() + "}");
            }
            if (val.Length == 17 && val[2] == '-' && val[5] == '-')
            {
                variants.Add(val.Replace('-', ':').ToLowerInvariant());
                variants.Add(val.Replace("-", "").ToLowerInvariant());
            }
            if (noDash.Length == 32 && IsHex(noDash))
            {
                string s = noDash.ToLowerInvariant();
                // GUID binary layout: first three fields little-endian.
                variants.Add(RevPairs(s.Substring(0, 8)) + RevPairs(s.Substring(8, 4)) + RevPairs(s.Substring(12, 4)) + s.Substring(16));
            }
            if (noDash.Length == 8 && IsHex(noDash))
            {
                // 32-bit volume serial stored little-endian in binary data.
                variants.Add(RevPairs(noDash.ToLowerInvariant()));
            }
            foreach (var v in variants)
            {
                if (v.Length < 6) continue;
                if (seen.Add(label + "|" + v)) list.Add(new Needle { Label = label, Lower = v });
            }
        }
        count = list.Count;
        return list;
    }

    static string HexOf(byte[] b, int max)
    {
        int n = Math.Min(b.Length, max);
        var sb = new StringBuilder(n * 2);
        for (int i = 0; i < n; i++) sb.Append(b[i].ToString("x2"));
        return sb.ToString();
    }

    static string AsciiOf(byte[] b, int max)
    {
        int n = Math.Min(b.Length, max);
        var chars = new char[n];
        for (int i = 0; i < n; i++) chars[i] = (b[i] >= 0x20 && b[i] < 0x7f) ? (char)b[i] : '\u0001';
        return new string(chars);
    }

    public static string Run(string[] lines, out string summary)
    {
        int needleCount;
        var needles = BuildNeedles(lines, out needleCount);
        var hits = new Dictionary<string, string>();
        long keys = 0, values = 0;
        const int MaxBlob = 4 * 1024 * 1024;

        var roots = new List<KeyValuePair<string, RegistryKey>>();
        RegistryKey sys = null, soft = null;
        try
        {
            sys = Registry.LocalMachine.OpenSubKey("SYSTEM");
            if (sys != null) roots.Add(new KeyValuePair<string, RegistryKey>("HKLM\\SYSTEM", sys));
            soft = Registry.LocalMachine.OpenSubKey("SOFTWARE");
            if (soft != null) roots.Add(new KeyValuePair<string, RegistryKey>("HKLM\\SOFTWARE", soft));
            roots.Add(new KeyValuePair<string, RegistryKey>("HKCU", Registry.CurrentUser));
        }
        catch (Exception) { }

        foreach (var root in roots)
        {
            var stack = new Stack<KeyValuePair<RegistryKey, string>>();
            stack.Push(new KeyValuePair<RegistryKey, string>(root.Value, root.Key));
            bool own = !ReferenceEquals(root.Value, Registry.CurrentUser);
            while (stack.Count > 0)
            {
                var cur = stack.Pop();
                RegistryKey k = cur.Key;
                string path = cur.Value;
                keys++;
                try
                {
                    string lowPath = path.ToLowerInvariant();
                    foreach (var nd in needles)
                    {
                        if (lowPath.IndexOf(nd.Lower, StringComparison.Ordinal) >= 0)
                        {
                            string hk = nd.Label + "|" + path + "|(key name)|key";
                            if (!hits.ContainsKey(hk)) hits[hk] = nd.Label + "\t" + path + "\t(key name)\tkey";
                        }
                    }
                    string[] names = k.GetValueNames();
                    foreach (var vn in names)
                    {
                        values++;
                        object data = null;
                        RegistryValueKind kind;
                        try
                        {
                            data = k.GetValue(vn, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                            kind = k.GetValueKind(vn);
                        }
                        catch (Exception) { continue; }
                        if (data == null) continue;
                        string lowName = vn.ToLowerInvariant();
                        foreach (var nd in needles)
                        {
                            if (lowName.IndexOf(nd.Lower, StringComparison.Ordinal) >= 0)
                            {
                                string hk = nd.Label + "|" + path + "|" + vn + "|valuename";
                                if (!hits.ContainsKey(hk)) hits[hk] = nd.Label + "\t" + path + "\t" + vn + "\tvaluename";
                            }
                        }
                        if (data is string)
                        {
                            Match(needles, hits, nd => ((string)data).IndexOf(nd.Lower, StringComparison.OrdinalIgnoreCase) >= 0, path, vn, "string");
                        }
                        else if (data is string[])
                        {
                            string joined = string.Join("\u0001", (string[])data);
                            Match(needles, hits, nd => joined.IndexOf(nd.Lower, StringComparison.OrdinalIgnoreCase) >= 0, path, vn, "string[]");
                        }
                        else if (data is byte[])
                        {
                            byte[] b = (byte[])data;
                            if (b.Length == 0 || b.Length > MaxBlob) continue;
                            string asc = AsciiOf(b, b.Length).ToLowerInvariant();
                            Match(needles, hits, nd => asc.IndexOf(nd.Lower, StringComparison.Ordinal) >= 0, path, vn, "binary-ascii");
                            if ((b.Length % 2) == 0)
                            {
                                string uni = Encoding.Unicode.GetString(b).ToLowerInvariant();
                                Match(needles, hits, nd => uni.IndexOf(nd.Lower, StringComparison.Ordinal) >= 0, path, vn, "binary-utf16");
                            }
                            string hex = HexOf(b, b.Length);
                            Match(needles, hits, nd => hex.IndexOf(nd.Lower, StringComparison.Ordinal) >= 0, path, vn, "binary-hex");
                        }
                        else
                        {
                            string s = Convert.ToString(data, System.Globalization.CultureInfo.InvariantCulture);
                            if (s != null)
                                Match(needles, hits, nd => s.IndexOf(nd.Lower, StringComparison.OrdinalIgnoreCase) >= 0, path, vn, "other");
                        }
                    }
                    string[] subs = null;
                    try { subs = k.GetSubKeyNames(); } catch (Exception) { }
                    if (subs != null)
                    {
                        foreach (var sub in subs)
                        {
                            RegistryKey child = null;
                            try { child = k.OpenSubKey(sub); } catch (Exception) { }
                            if (child != null) stack.Push(new KeyValuePair<RegistryKey, string>(child, path + "\\" + sub));
                        }
                    }
                }
                catch (Exception) { }
                finally
                {
                    if (own) { try { k.Close(); } catch (Exception) { } }
                }
            }
        }

        var labelCount = new Dictionary<string, int>();
        var areaCount = new Dictionary<string, int>();
        foreach (var line in hits.Values)
        {
            string[] parts = line.Split('\t');
            string label = parts[0];
            string path = parts[1];
            if (!labelCount.ContainsKey(label)) labelCount[label] = 0;
            labelCount[label]++;
            string[] seg = path.Split('\\');
            int take = Math.Min(seg.Length, 5);
            string area = string.Join("\\", seg, 0, take);
            if (!areaCount.ContainsKey(area)) areaCount[area] = 0;
            areaCount[area]++;
        }

        var sb = new StringBuilder();
        sb.Append("total_hits=" + hits.Count + "\n");
        sb.Append("needles=" + needleCount + "\n");
        sb.Append("keys_scanned=" + keys + "\n");
        sb.Append("values_scanned=" + values + "\n");
        sb.Append("labels_hit=" + labelCount.Count + "\n");
        var labels = new List<KeyValuePair<string, int>>(labelCount);
        labels.Sort((a, b) => b.Value.CompareTo(a.Value));
        foreach (var kv in labels) sb.Append("label\t" + kv.Key + "\t" + kv.Value + "\n");
        var areas = new List<KeyValuePair<string, int>>(areaCount);
        areas.Sort((a, b) => b.Value.CompareTo(a.Value));
        foreach (var kv in areas) sb.Append("area\t" + kv.Key + "\t" + kv.Value + "\n");
        summary = sb.ToString();
        return summary + "# hits\n" + string.Join("\n", hits.Values) + "\n";
    }

    static void Match(List<Needle> needles, Dictionary<string, string> hits, Predicate<Needle> test, string path, string vn, string kind)
    {
        foreach (var nd in needles)
        {
            if (test(nd))
            {
                string hk = nd.Label + "|" + path + "|" + vn + "|" + kind;
                if (!hits.ContainsKey(hk)) hits[hk] = nd.Label + "\t" + path + "\t" + vn + "\t" + kind;
            }
        }
    }
}
'@
Add-Type -TypeDefinition $src -Language CSharp
$lines = Get-Content -LiteralPath $Needles -Encoding UTF8
$summary = ''
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$auditText = [LeakAudit]::Run($lines, [ref]$summary)
$sw.Stop()
Set-Content -LiteralPath $Report -Value $auditText -Encoding UTF8
Write-Output ("audit_seconds=" + [int]$sw.Elapsed.TotalSeconds)
Write-Output $summary
if ($Upload) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($auditText)
    $r = Invoke-WebRequest -Uri $Upload -Method Post -Body $bytes -Headers @{ 'X-Hwid-Token' = $Token } -UseBasicParsing -TimeoutSec 60
    $respText = if ($r.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content }
    Write-Output ("upload_status=" + [int]$r.StatusCode + " " + $respText.Trim())
}
