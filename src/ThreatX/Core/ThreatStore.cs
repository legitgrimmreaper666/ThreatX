using System.Globalization;
using System.Text;
using System.Text.Json;

namespace ThreatX.Core;

/// <summary>
/// The threat log. Each day is one file (logs\threats-YYYY-MM-DD.jsonl) with one JSON event per line,
/// so it is easy to back up, read in Notepad, or import into Excel/Splunk.
/// </summary>
public sealed class ThreatStore
{
    private readonly object _gate = new();
    private readonly List<ThreatEvent> _events = new();

    public event Action<ThreatEvent>? Added;

    public IReadOnlyList<ThreatEvent> Snapshot()
    {
        lock (_gate) return _events.ToList();
    }

    public int Count { get { lock (_gate) return _events.Count; } }

    public void Load(int retentionDays)
    {
        Paths.Ensure();
        var cutoff = DateTime.Today.AddDays(-Math.Max(1, retentionDays));
        var loaded = new List<ThreatEvent>();
        foreach (var file in Directory.GetFiles(Paths.LogsDir, "threats-*.jsonl").OrderBy(f => f))
        {
            var date = ParseFileDate(file);
            if (date is null) continue;
            if (date < cutoff)
            {
                // Retention: old daily files are removed (they still exist in backups).
                TryDelete(file);
                continue;
            }
            foreach (var line in File.ReadLines(file))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    var e = JsonSerializer.Deserialize<ThreatEvent>(line, Json.Options);
                    if (e is not null) loaded.Add(e);
                }
                catch (JsonException) { /* skip corrupt line */ }
            }
        }
        lock (_gate)
        {
            _events.Clear();
            _events.AddRange(loaded.OrderBy(e => e.TimestampUtc));
        }
        AppLog.Info($"Loaded {loaded.Count} threat events from disk");
    }

    public void Add(ThreatEvent e)
    {
        lock (_gate)
        {
            _events.Add(e);
            var file = Path.Combine(Paths.LogsDir, $"threats-{e.LocalTime:yyyy-MM-dd}.jsonl");
            File.AppendAllText(file, JsonSerializer.Serialize(e, Json.Options) + "\n", Encoding.UTF8);
        }
        Added?.Invoke(e);
    }

    /// <summary>
    /// Permanently deletes events from the log (memory and the daily files). Returns how many were removed.
    /// Daily backups made earlier still contain them.
    /// </summary>
    public int Remove(IEnumerable<string> ids)
    {
        var set = new HashSet<string>(ids, StringComparer.Ordinal);
        if (set.Count == 0) return 0;
        int removed;
        lock (_gate)
        {
            removed = _events.RemoveAll(e => set.Contains(e.Id));
            if (removed == 0) return 0;
            foreach (var file in Directory.GetFiles(Paths.LogsDir, "threats-*.jsonl"))
            {
                try
                {
                    var lines = File.ReadAllLines(file);
                    var kept = lines.Where(l => !set.Contains(IdOf(l) ?? "")).ToList();
                    if (kept.Count == lines.Length) continue;
                    var tmp = file + ".tmp";
                    File.WriteAllText(tmp, kept.Count == 0 ? "" : string.Join("\n", kept) + "\n", Encoding.UTF8);
                    File.Move(tmp, file, true);
                }
                catch (Exception ex) { AppLog.Error($"Deleting events from {Path.GetFileName(file)}", ex); }
            }
        }
        AppLog.Info($"Deleted {removed} threat event(s) from the log");
        return removed;
    }

    private static string? IdOf(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.TryGetProperty("id", out var id) ? id.GetString() : null;
        }
        catch (JsonException) { return null; }
    }

    /// <summary>
    /// Groups near-identical alerts for "Delete all like this": same category and the same title once
    /// GUIDs, long hex IDs and numbers are taken out (so the dozens of SoftLanding/LoginAlertX task alerts match).
    /// </summary>
    public static string SimilarKey(ThreatEvent e)
    {
        var t = System.Text.RegularExpressions.Regex.Replace(e.Title ?? "", @"\{[^}]*\}|\b[0-9a-fA-F]{8,}\b|(?<=_)[0-9a-fA-F]{8,}|\d+", "#");
        t = System.Text.RegularExpressions.Regex.Replace(t, "#[#\\W]*#", "#");
        return $"{e.Category}|{t}";
    }

    public bool ContainsId(string id)
    {
        lock (_gate) return _events.Any(e => e.Id == id);
    }

    public void ExportCsv(string path, IEnumerable<ThreatEvent> events)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Time,Severity,Category,Title,SourceIp,Port,Country,City,ASN,Org,Domain,Url,Process,File,Hash,Malware,IntelSource,Action,Detector,Device,Description");
        foreach (var e in events)
        {
            sb.AppendLine(string.Join(",", new[]
            {
                e.LocalTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), e.Severity.ToString(), e.CategoryName, e.Title,
                e.SourceIp, e.SourcePort?.ToString(), e.Country, e.City, e.Asn?.ToString(), e.AsnOrg, e.Domain, e.Url,
                e.ProcessName, e.FilePath, e.FileHash, e.MalwareFamily, e.IntelSource, e.Action, e.Detector, e.Origin, e.Description,
            }.Select(Csv)));
        }
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
    }

    private static string Csv(string? s)
    {
        s ??= "";
        return s.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }

    private static DateTime? ParseFileDate(string file)
    {
        var name = Path.GetFileNameWithoutExtension(file); // threats-2026-11-30
        return DateTime.TryParseExact(name.Replace("threats-", ""), "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out var d) ? d : null;
    }

    private static void TryDelete(string f)
    {
        try { File.Delete(f); } catch { }
    }
}
