using System.Formats.Tar;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Text;
using ThreatX.Core;

namespace ThreatX.Intel;

public sealed class FeedStatus
{
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string Status { get; set; } = "Not downloaded";
    public int Indicators { get; set; }
    public DateTime? LastUpdated { get; set; }
    public string LastUpdatedText => LastUpdated?.ToLocalTime().ToString("g") ?? "never";
}

/// <summary>Downloads the free threat-intelligence feeds and builds the in-memory <see cref="IntelDb"/>.</summary>
public sealed class FeedManager : IDisposable
{
    private sealed record Feed(
        string Name, string Description, string FileName, TimeSpan Interval,
        Func<Secrets, bool> Available,
        Func<Secrets, HttpRequestMessage> Request,
        Func<string, IntelDbBuilder, int> Parse);

    private readonly HttpClient _http;
    private readonly Func<AppSettings> _settings;
    private readonly Func<Secrets> _secrets;
    private readonly GeoService _geo;
    private readonly List<Feed> _feeds;
    private readonly Dictionary<string, FeedStatus> _status = new();
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private Timer? _timer;

    public IntelDb Current { get; private set; } = IntelDb.Empty;
    public event Action? Updated;
    public IReadOnlyList<FeedStatus> Statuses => _status.Values.ToList();

    public FeedManager(Func<AppSettings> settings, Func<Secrets> secrets, GeoService geo)
    {
        _settings = settings;
        _secrets = secrets;
        _geo = geo;
        _http = new HttpClient(new HttpClientHandler { AutomaticDecompression = System.Net.DecompressionMethods.All })
        {
            Timeout = TimeSpan.FromMinutes(5),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("ThreatX/1.0 (+personal threat monitor)");

        _feeds = new()
        {
            new("Feodo Tracker", "Botnet command-and-control IPs (abuse.ch, no key)", "feodo-ipblocklist.txt", TimeSpan.FromHours(6),
                _ => true,
                _ => new HttpRequestMessage(HttpMethod.Get, "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
                FeedParsers.Feodo),
            new("Spamhaus DROP", "Hijacked and criminal IP ranges (no key)", "spamhaus-drop-v4.json", TimeSpan.FromHours(24),
                _ => true,
                _ => new HttpRequestMessage(HttpMethod.Get, "https://www.spamhaus.org/drop/drop_v4.json"),
                FeedParsers.SpamhausDrop),
            new("OpenPhish", "Phishing websites (no key)", "openphish.txt", TimeSpan.FromHours(12),
                _ => true,
                _ => new HttpRequestMessage(HttpMethod.Get, "https://openphish.com/feed.txt"),
                FeedParsers.OpenPhish),
            new("AbuseIPDB blacklist", "Top 10,000 abusive IPs (needs AbuseIPDB key)", "abuseipdb-blacklist.txt", TimeSpan.FromHours(24),
                s => s.AbuseIpDbKey.Length > 0,
                s =>
                {
                    var r = new HttpRequestMessage(HttpMethod.Get, "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&plaintext");
                    r.Headers.Add("Key", s.AbuseIpDbKey);
                    r.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/plain"));
                    return r;
                },
                FeedParsers.AbuseIpDbBlacklist),
            new("ThreatFox", "Malware IPs, domains, URLs and hashes from the last 3 days (needs abuse.ch Auth-Key)", "threatfox-iocs.json", TimeSpan.FromHours(6),
                s => s.AbuseChKey.Length > 0,
                s =>
                {
                    var r = new HttpRequestMessage(HttpMethod.Post, "https://threatfox-api.abuse.ch/api/v1/")
                    {
                        Content = new StringContent("{\"query\":\"get_iocs\",\"days\":3}", Encoding.UTF8, "application/json"),
                    };
                    r.Headers.Add("Auth-Key", s.AbuseChKey);
                    return r;
                },
                FeedParsers.ThreatFox),
            new("URLhaus", "Active malware download sites (needs abuse.ch Auth-Key)", "urlhaus-recent.csv", TimeSpan.FromHours(6),
                s => s.AbuseChKey.Length > 0,
                s => new HttpRequestMessage(HttpMethod.Get, $"https://urlhaus-api.abuse.ch/v2/files/exports/{Uri.EscapeDataString(s.AbuseChKey)}/recent.csv"),
                FeedParsers.Urlhaus),
            new("MalwareBazaar", "Known malware file hashes, kept for 90 days (needs abuse.ch Auth-Key)", "malwarebazaar-recent.csv", TimeSpan.FromHours(6),
                s => s.AbuseChKey.Length > 0,
                s => new HttpRequestMessage(HttpMethod.Get, $"https://mb-api.abuse.ch/v2/files/exports/{Uri.EscapeDataString(s.AbuseChKey)}/recent.csv"),
                (text, b) => FeedParsers.MalwareBazaar(text, b)),
        };
        foreach (var f in _feeds) _status[f.Name] = new FeedStatus { Name = f.Name, Description = f.Description };
        _status["Location database"] = new FeedStatus { Name = "Location database", Description = "IP → country/city/network owner (DB-IP Lite or MaxMind GeoLite2)" };
        _status["Your custom blocklist"] = new FeedStatus { Name = "Your custom blocklist", Description = "IPs and domains you added in Settings" };
    }

    private static string MbCumulativeFile => Path.Combine(Paths.FeedsDir, "malwarebazaar-cumulative.tsv");

    public void Start()
    {
        Paths.Ensure();
        _geo.Reload();
        Rebuild();
        _timer = new Timer(_ => _ = RefreshAsync(false), null, TimeSpan.FromSeconds(10), TimeSpan.FromHours(1));
    }

    /// <summary>Downloads any feed that is out of date (or all of them if force=true), then rebuilds the indicator set.</summary>
    public async Task RefreshAsync(bool force)
    {
        if (!await _refreshLock.WaitAsync(0)) return;
        try
        {
            var secrets = _secrets();
            foreach (var f in _feeds)
            {
                var st = _status[f.Name];
                if (!f.Available(secrets)) { st.Status = "Needs API key (see Settings)"; continue; }
                var path = Path.Combine(Paths.FeedsDir, f.FileName);
                if (!force && File.Exists(path) && DateTime.UtcNow - File.GetLastWriteTimeUtc(path) < f.Interval) continue;
                try
                {
                    st.Status = "Downloading…";
                    using var req = f.Request(secrets);
                    using var resp = await _http.SendAsync(req);
                    var body = await resp.Content.ReadAsStringAsync();
                    if (!resp.IsSuccessStatusCode)
                    {
                        st.Status = $"Failed: HTTP {(int)resp.StatusCode}";
                        AppLog.Warn($"Feed {f.Name}: HTTP {(int)resp.StatusCode} {Truncate(body, 200)}");
                        continue;
                    }
                    // Sanity check before replacing a good file with an error page.
                    var test = new IntelDbBuilder();
                    var count = f.Parse(body, test);
                    if (count == 0)
                    {
                        st.Status = "Failed: empty or unexpected response";
                        AppLog.Warn($"Feed {f.Name}: no indicators in response: {Truncate(body, 200)}");
                        continue;
                    }
                    await File.WriteAllTextAsync(path + ".tmp", body);
                    File.Move(path + ".tmp", path, true);
                    if (f.Name == "MalwareBazaar") MergeMalwareBazaar(body);
                    st.Status = "OK";
                }
                catch (Exception ex)
                {
                    st.Status = "Failed: " + ex.Message;
                    AppLog.Error($"Feed {f.Name} download failed", ex);
                }
            }
            await RefreshGeoAsync(force, secrets);
            Rebuild();
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    /// <summary>MalwareBazaar "recent" only covers a short window, so ThreatX keeps a rolling 90-day hash list.</summary>
    private static void MergeMalwareBazaar(string csv)
    {
        var today = DateTime.UtcNow.ToString("yyyy-MM-dd");
        var cutoff = DateTime.UtcNow.AddDays(-90).ToString("yyyy-MM-dd");
        var map = new Dictionary<string, (string Sig, string Date)>(StringComparer.OrdinalIgnoreCase);
        if (File.Exists(MbCumulativeFile))
        {
            foreach (var line in File.ReadLines(MbCumulativeFile))
            {
                var t = line.Split('\t');
                if (t.Length >= 3 && string.CompareOrdinal(t[2], cutoff) >= 0) map[t[0]] = (t[1], t[2]);
            }
        }
        var b = new IntelDbBuilder();
        foreach (var l in csv.Split('\n'))
        {
            var s = l.Trim();
            if (s.Length == 0 || s.StartsWith('#')) continue;
            var f = FeedParsers.SplitCsv(s);
            if (f.Count < 2 || f[1].Length != 64) continue;
            var sig = f.Count > 8 && f[8] != "n/a" ? f[8] : "";
            map[f[1]] = (sig.Replace('\t', ' '), today);
        }
        File.WriteAllLines(MbCumulativeFile, map.Select(kv => $"{kv.Key}\t{kv.Value.Sig}\t{kv.Value.Date}"));
    }

    private async Task RefreshGeoAsync(bool force, Secrets s)
    {
        var st = _status["Location database"];
        var useMaxMind = s.MaxMindAccountId.Length > 0 && s.MaxMindLicenseKey.Length > 0;
        var cityName = useMaxMind ? "GeoLite2-City.mmdb" : "dbip-city-lite.mmdb";
        var cityPath = Path.Combine(Paths.FeedsDir, cityName);
        var maxAge = useMaxMind ? TimeSpan.FromDays(7) : TimeSpan.FromDays(30);
        if (!force && File.Exists(cityPath) && DateTime.UtcNow - File.GetLastWriteTimeUtc(cityPath) < maxAge)
        {
            st.Status = "OK"; st.LastUpdated = File.GetLastWriteTimeUtc(cityPath);
            return;
        }
        try
        {
            st.Status = "Downloading…";
            var installs = new List<(string, string)>();
            if (useMaxMind)
            {
                foreach (var edition in new[] { "GeoLite2-City", "GeoLite2-ASN" })
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get,
                        $"https://download.maxmind.com/geoip/databases/{edition}/download?suffix=tar.gz");
                    req.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                        Convert.ToBase64String(Encoding.ASCII.GetBytes($"{s.MaxMindAccountId}:{s.MaxMindLicenseKey}")));
                    using var resp = await _http.SendAsync(req);
                    resp.EnsureSuccessStatusCode();
                    var tmp = Path.Combine(Paths.FeedsDir, edition + ".mmdb.new");
                    await using (var gz = new GZipStream(await resp.Content.ReadAsStreamAsync(), CompressionMode.Decompress))
                    {
                        var reader = new TarReader(gz);
                        TarEntry? entry;
                        var found = false;
                        while ((entry = await reader.GetNextEntryAsync()) is not null)
                        {
                            if (entry.Name.EndsWith(".mmdb", StringComparison.OrdinalIgnoreCase) && entry.DataStream is not null)
                            {
                                await using var outFs = File.Create(tmp);
                                await entry.DataStream.CopyToAsync(outFs);
                                found = true;
                                break;
                            }
                        }
                        if (!found) throw new InvalidDataException($"{edition}: no .mmdb in archive");
                    }
                    installs.Add((tmp, edition + ".mmdb"));
                }
            }
            else
            {
                foreach (var kind in new[] { "city", "asn" })
                {
                    var tmp = Path.Combine(Paths.FeedsDir, $"dbip-{kind}-lite.mmdb.new");
                    var ok = false;
                    // DB-IP publishes a new file each month; early in the month it may not exist yet.
                    for (var back = 0; back <= 1 && !ok; back++)
                    {
                        var month = DateTime.UtcNow.AddMonths(-back);
                        var url = $"https://download.db-ip.com/free/dbip-{kind}-lite-{month:yyyy-MM}.mmdb.gz";
                        using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);
                        if (!resp.IsSuccessStatusCode) continue;
                        await using var gz = new GZipStream(await resp.Content.ReadAsStreamAsync(), CompressionMode.Decompress);
                        await using var outFs = File.Create(tmp);
                        await gz.CopyToAsync(outFs);
                        ok = true;
                    }
                    if (!ok) throw new InvalidOperationException($"DB-IP {kind} database not available");
                    installs.Add((tmp, $"dbip-{kind}-lite.mmdb"));
                }
            }
            _geo.Install(installs);
            st.Status = "OK";
            st.LastUpdated = DateTime.UtcNow;
        }
        catch (Exception ex)
        {
            st.Status = "Failed: " + ex.Message;
            AppLog.Error("Location database download failed", ex);
        }
    }

    /// <summary>Re-reads every downloaded feed file plus the custom lists and swaps in a new indicator set.</summary>
    public void Rebuild()
    {
        var b = new IntelDbBuilder();
        foreach (var f in _feeds)
        {
            var st = _status[f.Name];
            var file = f.Name == "MalwareBazaar" && File.Exists(MbCumulativeFile)
                ? MbCumulativeFile
                : Path.Combine(Paths.FeedsDir, f.FileName);
            if (!File.Exists(file)) continue;
            try
            {
                st.Indicators = f.Parse(File.ReadAllText(file), b);
                var raw = Path.Combine(Paths.FeedsDir, f.FileName);
                st.LastUpdated = File.GetLastWriteTimeUtc(File.Exists(raw) ? raw : file);
                if (st.Status is "Not downloaded" or "Downloading…") st.Status = "OK";
            }
            catch (Exception ex)
            {
                st.Status = "Parse error: " + ex.Message;
                AppLog.Error($"Parsing feed {f.Name} failed", ex);
            }
        }

        var settings = _settings();
        var custom = new IntelHit("Your custom blocklist", ThreatCategory.MaliciousIP, Severity.High, "On your custom blocklist");
        var customDomain = custom with { Category = ThreatCategory.MaliciousDomain };
        foreach (var ip in settings.CustomBlockIps) b.AddCidr(ip, custom);
        foreach (var d in settings.CustomBlockDomains) b.AddDomain(d, customDomain);
        foreach (var d in settings.DomainSafelist) b.AddSafelisted(d);
        var cs = _status["Your custom blocklist"];
        cs.Indicators = settings.CustomBlockIps.Count + settings.CustomBlockDomains.Count;
        cs.Status = cs.Indicators > 0 ? "OK" : "Empty";

        var geoFile = new[] { "GeoLite2-City.mmdb", "dbip-city-lite.mmdb" }.Select(n => Path.Combine(Paths.FeedsDir, n)).FirstOrDefault(File.Exists);
        if (geoFile is not null)
        {
            var gs = _status["Location database"];
            gs.LastUpdated ??= File.GetLastWriteTimeUtc(geoFile);
            if (gs.Status == "Not downloaded") gs.Status = "OK";
            gs.Indicators = 0;
        }

        Current = b.Build();
        AppLog.Info($"Threat intel rebuilt: {Current.IpCount} IPs/ranges, {Current.DomainCount} domains, {Current.UrlCount} URLs, {Current.HashCount} hashes");
        Updated?.Invoke();
    }

    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n] + "…";

    public void Dispose()
    {
        _timer?.Dispose();
        _http.Dispose();
    }
}
