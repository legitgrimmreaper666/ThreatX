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
