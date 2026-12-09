using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Text.Json;
using ThreatX.Core;

namespace ThreatX.Intel;

public sealed record AbuseReport(int Score, int Reports, string? UsageType, string? Isp, string? Domain, bool IsTor, string? CountryCode);
public sealed record FileVerdict(string Source, string? MalwareName, int Positives, int Total, Severity Severity);

/// <summary>Live API lookups, used sparingly to stay inside the free daily limits.</summary>
public sealed class Lookups : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(20) };
    private readonly Func<Secrets> _secrets;
    private readonly ConcurrentDictionary<string, (DateTime At, AbuseReport? Report)> _abuseCache = new();
    private readonly SemaphoreSlim _vtGate = new(1, 1);
    private DateTime _vtLast = DateTime.MinValue;
    private int _abuseToday;
    private int _vtToday;
    private DateTime _day = DateTime.UtcNow.Date;

    public Lookups(Func<Secrets> secrets)
    {
        _secrets = secrets;
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("ThreatX/1.0");
    }

    private void ResetDaily()
    {
        if (DateTime.UtcNow.Date == _day) return;
        _day = DateTime.UtcNow.Date;
        _abuseToday = 0;
        _vtToday = 0;
    }

    /// <summary>AbuseIPDB /check (free: 1,000/day). Cached 24 h per IP; ThreatX stops at 900/day.</summary>
    public async Task<AbuseReport?> CheckIpAsync(string ip)
    {
        var key = _secrets().AbuseIpDbKey;
        if (key.Length == 0 || !NetUtil.IsPublic(ip)) return null;
        if (_abuseCache.TryGetValue(ip, out var c) && DateTime.UtcNow - c.At < TimeSpan.FromHours(24)) return c.Report;
        ResetDaily();
        if (Interlocked.Increment(ref _abuseToday) > 900) return null;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get,
                $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90");
            req.Headers.Add("Key", key);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var resp = await _http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) { AppLog.Warn($"AbuseIPDB check {ip}: HTTP {(int)resp.StatusCode}"); return null; }
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            var d = doc.RootElement.GetProperty("data");
            var r = new AbuseReport(
                Int(d, "abuseConfidenceScore"), Int(d, "totalReports"), Str(d, "usageType"), Str(d, "isp"),
                Str(d, "domain"), d.TryGetProperty("isTor", out var t) && t.ValueKind == JsonValueKind.True, Str(d, "countryCode"));
            _abuseCache[ip] = (DateTime.UtcNow, r);
            return r;
        }
        catch (Exception ex)
        {
            AppLog.Error($"AbuseIPDB check {ip} failed", ex);
            return null;
        }
    }

    /// <summary>MalwareBazaar get_info by hash (free with abuse.ch Auth-Key).</summary>
    public async Task<FileVerdict?> MalwareBazaarAsync(string sha256)
    {
        var key = _secrets().AbuseChKey;
        if (key.Length == 0) return null;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["query"] = "get_info", ["hash"] = sha256 }),
            };
            req.Headers.Add("Auth-Key", key);
            using var resp = await _http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            if (Str(doc.RootElement, "query_status") != "ok") return null;
            var first = doc.RootElement.GetProperty("data")[0];
            return new FileVerdict("MalwareBazaar (abuse.ch)", Str(first, "signature") ?? Str(first, "file_type"), 1, 1, Severity.Critical);
        }
        catch (Exception ex)
        {
            AppLog.Error("MalwareBazaar lookup failed", ex);
            return null;
        }
    }

    /// <summary>
    /// VirusTotal file report by hash. Free public API: 4 requests/minute, 500/day, personal use only.
    /// Calls are spaced 16 s apart automatically.
    /// </summary>
    public async Task<FileVerdict?> VirusTotalAsync(string sha256)
    {
        var key = _secrets().VirusTotalKey;
        if (key.Length == 0) return null;
        ResetDaily();
        if (_vtToday >= 480) return null;
        await _vtGate.WaitAsync();
        try
        {
            var wait = _vtLast.AddSeconds(16) - DateTime.UtcNow;
            if (wait > TimeSpan.Zero) await Task.Delay(wait);
            _vtLast = DateTime.UtcNow;
            _vtToday++;
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256}");
            req.Headers.Add("x-apikey", key);
            using var resp = await _http.SendAsync(req);
            if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return null; // never seen by VT
            if (!resp.IsSuccessStatusCode) { AppLog.Warn($"VirusTotal: HTTP {(int)resp.StatusCode}"); return null; }
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            var attr = doc.RootElement.GetProperty("data").GetProperty("attributes");
            var stats = attr.GetProperty("last_analysis_stats");
            var malicious = Int(stats, "malicious");
            var suspicious = Int(stats, "suspicious");
            var total = malicious + suspicious + Int(stats, "undetected") + Int(stats, "harmless");
            string? name = null;
            if (attr.TryGetProperty("popular_threat_classification", out var ptc))
                name = Str(ptc, "suggested_threat_label");
            var sev = malicious >= 10 ? Severity.Critical : malicious >= 3 ? Severity.High : malicious >= 1 || suspicious >= 2 ? Severity.Low : Severity.Info;
            return new FileVerdict("VirusTotal", name, malicious, total, sev);
        }
        catch (Exception ex)
        {
            AppLog.Error("VirusTotal lookup failed", ex);
            return null;
        }
        finally
        {
            _vtGate.Release();
        }
    }

    private static string? Str(JsonElement e, string n) =>
        e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int Int(JsonElement e, string n) =>
        e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;

    public void Dispose() => _http.Dispose();
}
