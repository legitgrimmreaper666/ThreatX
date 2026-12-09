using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using ThreatX.Core;
using ThreatX.Intel;

namespace ThreatX.Detectors;

/// <summary>
/// Scans new files in watched folders (Downloads, Desktop): SHA-256 against malware hash lists,
/// MalwareBazaar, VirusTotal and ClamAV, plus the website each file was downloaded from.
/// </summary>
public sealed class FileDetector : DetectorBase
{
    private static readonly HashSet<string> Interesting = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".msi", ".msix", ".appx", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".hta", ".lnk", ".jar", ".zip", ".rar", ".7z", ".iso", ".img", ".vhd", ".cab", ".docm", ".xlsm", ".pptm",
        ".doc", ".xls", ".ppt", ".rtf", ".pdf", ".one", ".apk", ".reg", ".cpl", ".sys",
    };
    private static readonly HashSet<string> Partial = new(StringComparer.OrdinalIgnoreCase) { ".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload" };

    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Channel<string> _queue = Channel.CreateUnbounded<string>();
    private readonly ConcurrentDictionary<string, DateTime> _recent = new(StringComparer.OrdinalIgnoreCase);

    public FileDetector(ThreatEngine e) : base(e) { }
    public override string Name => "File scanner";
    public override string Description => "New downloads checked against malware hash lists, VirusTotal and ClamAV";
    public override bool IsEnabled(AppSettings s) => s.EnableFileScan;

    public override void Start()
    {
        foreach (var folder in Settings.WatchedFolders.Where(Directory.Exists))
        {
            var w = new FileSystemWatcher(folder)
            {
                IncludeSubdirectories = false,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite,
                InternalBufferSize = 64 * 1024,
            };
            w.Created += (_, e) => Enqueue(e.FullPath);
            w.Renamed += (_, e) => Enqueue(e.FullPath);
            w.EnableRaisingEvents = true;
            _watchers.Add(w);
        }
        _ = Task.Run(Worker);
        Status = $"Watching {_watchers.Count} folder(s)";
    }

    private void Enqueue(string path)
    {
        var ext = Path.GetExtension(path);
        if (Partial.Contains(ext) || !Interesting.Contains(ext)) return;
        if (_recent.TryGetValue(path, out var t) && DateTime.UtcNow - t < TimeSpan.FromMinutes(1)) return;
        _recent[path] = DateTime.UtcNow;
        _queue.Writer.TryWrite(path);
    }

    /// <summary>Manually scan a file (used by the "Scan a file" button).</summary>
    public void ScanNow(string path) => _queue.Writer.TryWrite(path);

    private async Task Worker()
    {
        try
        {
            await foreach (var path in _queue.Reader.ReadAllAsync(Cts.Token))
            {
                try { await ScanAsync(path); }
                catch (Exception ex) { AppLog.Error($"Scanning {path}", ex); }
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task ScanAsync(string path)
    {
        if (!await WaitUntilStable(path)) return;
        var fi = new FileInfo(path);
        if (fi.Length > 1024L * 1024 * 1024) return; // >1 GB: skip

        string sha;
        await using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            sha = Convert.ToHexString(await SHA256.HashDataAsync(fs, Cts.Token)).ToLowerInvariant();

        var (hostUrl, referrer) = ReadZoneIdentifier(path);
        var domain = NetUtil.HostOf(hostUrl ?? referrer);
        var sourceIp = domain is null ? null : await NetUtil.ResolveAsync(domain);

        ThreatEvent Make(Severity sev, string title, string desc, string source, string? family) => new()
        {
            Category = ThreatCategory.Malware, Severity = sev, Title = title, Description = desc,
            FilePath = path, FileHash = sha, Url = hostUrl, Domain = domain, SourceIp = sourceIp,
            IntelSource = source, MalwareFamily = family, Direction = domain is null ? TrafficDirection.Local : TrafficDirection.Outbound,
            Extra = new Dictionary<string, string> { ["File size"] = $"{fi.Length:N0} bytes" }
                .Concat(referrer is null ? Array.Empty<KeyValuePair<string, string>>() : new[] { KeyValuePair.Create("Referrer page", referrer) })
                .ToDictionary(k => k.Key, k => k.Value),
        };

        // 1. Local hash lists (instant, offline)
        var hit = Engine.Intel.MatchHash(sha);
        if (hit is not null)
        {
            Report(Make(Severity.Critical, $"Known malware file: {fi.Name}",
                $"{fi.Name} matches a known malware sample on {hit.Source}" + (hit.ThreatName is null ? "." : $" ({hit.ThreatName}).") +
                " Delete it and run a full Defender scan.", hit.Source, hit.ThreatName));
            return;
        }

        // 2. MalwareBazaar API
        var mb = await Engine.Lookups.MalwareBazaarAsync(sha);
        if (mb is not null)
        {
            Report(Make(Severity.Critical, $"Known malware file: {fi.Name}",
                $"{fi.Name} is a known malware sample on MalwareBazaar ({mb.MalwareName ?? "unclassified"}). Delete it and run a full Defender scan.",
                mb.Source, mb.MalwareName));
            return;
        }

        // 3. ClamAV (if installed)
        var clam = RunClamAv(path);
        if (clam is not null)
        {
            Report(Make(Severity.High, $"ClamAV flagged {fi.Name}", $"ClamAV detected {clam} in {fi.Name}.", "ClamAV", clam));
            return;
        }

        // 4. VirusTotal (rate-limited)
        var vt = await Engine.Lookups.VirusTotalAsync(sha);
        if (vt is not null && vt.Severity >= Severity.Low)
        {
            Report(Make(vt.Severity, $"VirusTotal: {vt.Positives}/{vt.Total} engines flag {fi.Name}",
                $"{vt.Positives} of {vt.Total} antivirus engines on VirusTotal detect {fi.Name}" + (vt.MalwareName is null ? "." : $" (most common label: {vt.MalwareName}).") +
                (vt.Positives < 3 ? " A low count can be a false positive." : " Treat this file as dangerous."),
                vt.Source, vt.MalwareName));
            return;
        }

        // 5. Downloaded from a known-bad site?
        var siteHit = Engine.Intel.MatchUrl(hostUrl) ?? Engine.Intel.MatchDomain(domain);
        if (siteHit is not null)
        {
            var e = Make(Severity.High, $"{fi.Name} was downloaded from a malicious site",
                $"The file came from {domain}, which is listed by {siteHit.Source}" + (siteHit.ThreatName is null ? "." : $" ({siteHit.ThreatName}).") +
                " Don't open it.", siteHit.Source, siteHit.ThreatName);
            e.Category = siteHit.Category == ThreatCategory.Phishing ? ThreatCategory.Phishing : ThreatCategory.MaliciousDomain;
            Report(e);
        }
    }

    private static async Task<bool> WaitUntilStable(string path)
    {
        long last = -1;
        for (var i = 0; i < 120; i++)
        {
            await Task.Delay(1000);
            if (!File.Exists(path)) return false;
            try
            {
                var len = new FileInfo(path).Length;
                if (len == last && len > 0)
                {
                    using var _ = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    return true;
                }
                last = len;
            }
            catch (IOException) { /* still being written */ }
        }
        return false;
    }

    /// <summary>Windows stores where a download came from in the file's Zone.Identifier stream.</summary>
    public static (string? HostUrl, string? Referrer) ReadZoneIdentifier(string path)
    {
        try
        {
            var text = File.ReadAllText(path + ":Zone.Identifier");
            return ParseZone(text);
        }
        catch { return (null, null); }
    }

    public static (string? HostUrl, string? Referrer) ParseZone(string text)
    {
        string? host = null, referrer = null;
        foreach (var line in text.Split('\n').Select(l => l.Trim()))
        {
            if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase)) host = line[8..];
            else if (line.StartsWith("ReferrerUrl=", StringComparison.OrdinalIgnoreCase)) referrer = line[12..];
        }
        if (host == "about:internet") host = null;
        return (host, referrer);
    }

    private string? RunClamAv(string path)
    {
        var exe = Settings.ClamScanPath;
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe)) return null;
        var (code, output) = NetUtil.Run(exe, $"--no-summary \"{path}\"", 180_000);
        if (code != 1) return null; // 0 = clean, 1 = virus found, 2 = error
        var line = output.Split('\n').FirstOrDefault(l => l.TrimEnd().EndsWith("FOUND"));
        if (line is null) return "malware";
        var colon = line.LastIndexOf(": ", StringComparison.Ordinal);
        return colon < 0 ? line.Trim() : line[(colon + 2)..].Replace("FOUND", "").Trim();
    }

    public override void Dispose()
    {
        foreach (var w in _watchers) w.Dispose();
        _queue.Writer.TryComplete();
        base.Dispose();
    }
}

/// <summary>
/// Local HTTP endpoint (http://127.0.0.1:47800) that the ThreatX browser extension reports pages to.
/// Checks the page, its scripts, iframes and form targets against threat intel and records suspicious
/// page behaviour (crypto-miners, hidden iframes, obfuscated code).
/// </summary>
public sealed class BrowserBridge : DetectorBase
{
    public sealed class PageReport
    {
        public string Url { get; set; } = "";
        public string? Title { get; set; }
        public List<string> Scripts { get; set; } = new();
        public List<string> Iframes { get; set; } = new();
        public List<string> FormActions { get; set; } = new();
        public List<PageFlag> Flags { get; set; } = new();
    }

    public sealed class PageFlag
    {
        public string Type { get; set; } = "";
        public string Detail { get; set; } = "";
    }

    public sealed record PageVerdict(string Result, List<string> Reasons, Severity Severity, ThreatCategory Category);

    private HttpListener? _listener;
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();

    public BrowserBridge(ThreatEngine e) : base(e) { }
    public override string Name => "Browser extension";
    public override string Description => "Receives page reports from the ThreatX browser extension";
    public override bool IsEnabled(AppSettings s) => s.EnableBrowserBridge;
    public DateTime? LastReport { get; private set; }

    public override void Start()
    {
        _listener = new HttpListener();
        _listener.Prefixes.Add($"http://127.0.0.1:{Settings.BrowserBridgePort}/");
        _listener.Start();
        _ = Task.Run(AcceptLoop);
        Status = $"Listening on 127.0.0.1:{Settings.BrowserBridgePort} (waiting for extension)";
    }

    private async Task AcceptLoop()
    {
        while (_listener is { IsListening: true } && !Cts.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try { ctx = await _listener.GetContextAsync(); }
            catch { return; }
            _ = Task.Run(() => Handle(ctx));
        }
    }

    private async Task Handle(HttpListenerContext ctx)
    {
        var req = ctx.Request;
        var resp = ctx.Response;
        try
        {
            // Only the extension may talk to us — web pages cannot fake an extension Origin.
            var origin = req.Headers["Origin"];
            if (origin is not null && !(origin.StartsWith("chrome-extension://") || origin.StartsWith("moz-extension://") || origin.StartsWith("extension://")))
            {
                resp.StatusCode = 403;
                return;
            }
            if (origin is not null)
            {
                resp.AddHeader("Access-Control-Allow-Origin", origin);
                resp.AddHeader("Access-Control-Allow-Headers", "Content-Type");
                resp.AddHeader("Access-Control-Allow-Methods", "GET, POST");
            }
            if (req.HttpMethod == "OPTIONS") { resp.StatusCode = 204; return; }

            object result;
            switch (req.Url?.AbsolutePath)
            {
                case "/api/ping":
                    result = new { ok = true, app = "ThreatX", version = "1.1.1" };
                    break;
                case "/api/page" when req.HttpMethod == "POST":
                    using (var reader = new StreamReader(req.InputStream, Encoding.UTF8))
                    {
                        var body = await reader.ReadToEndAsync();
                        var page = JsonSerializer.Deserialize<PageReport>(body, Json.Options) ?? new PageReport();
                        LastReport = DateTime.Now;
                        Status = $"Connected — last page {DateTime.Now:T}";
                        var v = Evaluate(page, Engine.Intel);
                        if (v.Result != "clean") ReportPage(page, v);
                        result = new { verdict = v.Result, reasons = v.Reasons };
                    }
                    break;
                default:
                    resp.StatusCode = 404;
                    return;
            }
            var bytes = JsonSerializer.SerializeToUtf8Bytes(result, Json.Options);
            resp.ContentType = "application/json";
            await resp.OutputStream.WriteAsync(bytes);
        }
        catch (Exception ex)
        {
            AppLog.Error("Browser bridge request", ex);
            try { resp.StatusCode = 500; } catch { }
        }
        finally
        {
            try { resp.Close(); } catch { }
        }
    }

    public static PageVerdict Evaluate(PageReport page, IntelDb intel)
    {
        var reasons = new List<string>();
        var sev = Severity.Info;
        var cat = ThreatCategory.MaliciousWebContent;
        void Raise(Severity s, ThreatCategory c, string reason)
        {
            reasons.Add(reason);
            if (s > sev) { sev = s; cat = c; }
        }

        var pageHit = intel.MatchUrl(page.Url);
        if (pageHit is not null)
            Raise(pageHit.Severity, pageHit.Category == ThreatCategory.Phishing ? ThreatCategory.Phishing : ThreatCategory.MaliciousDomain,
                $"This page is listed by {pageHit.Source}" + (pageHit.ThreatName is null ? "" : $" ({pageHit.ThreatName})"));

        foreach (var s in page.Scripts.Distinct().Take(300))
        {
            var h = intel.MatchUrl(s);
            if (h is not null) Raise(Severity.High, ThreatCategory.MaliciousWebContent, $"Loads a script from {NetUtil.HostOf(s)} ({h.Source})");
        }
        foreach (var f in page.Iframes.Distinct().Take(100))
        {
            var h = intel.MatchUrl(f);
            if (h is not null) Raise(Severity.High, ThreatCategory.MaliciousWebContent, $"Embeds a frame from {NetUtil.HostOf(f)} ({h.Source})");
        }
        foreach (var a in page.FormActions.Distinct().Take(50))
        {
            var host = NetUtil.HostOf(a);
            var h = intel.MatchUrl(a);
            if (h is not null) Raise(Severity.High, ThreatCategory.Phishing, $"A form sends your input to {host} ({h.Source})");
        }
        foreach (var flag in page.Flags.Take(50))
        {
            switch (flag.Type)
            {
                case "cryptominer": Raise(Severity.Medium, ThreatCategory.MaliciousWebContent, "Crypto-mining script: " + flag.Detail); break;
                case "credentialFormOffsite": Raise(Severity.Low, ThreatCategory.Phishing, "Password form posts to another site: " + flag.Detail); break;
                case "insecurePasswordForm": Raise(Severity.Low, ThreatCategory.MaliciousWebContent, "Password form is sent unencrypted: " + flag.Detail); break;
                case "hiddenIframe": Raise(Severity.Low, ThreatCategory.MaliciousWebContent, "Invisible frame from another site: " + flag.Detail); break;
                case "obfuscatedScript": Raise(Severity.Low, ThreatCategory.MaliciousWebContent, "Heavily obfuscated script: " + flag.Detail); break;
                default: Raise(Severity.Info, ThreatCategory.MaliciousWebContent, $"{flag.Type}: {flag.Detail}"); break;
            }
        }
        var verdict = sev >= Severity.High ? "malicious" : sev >= Severity.Low ? "suspicious" : "clean";
        return new PageVerdict(verdict, reasons, sev, cat);
    }

    private void ReportPage(PageReport page, PageVerdict v)
    {
        var host = NetUtil.HostOf(page.Url) ?? page.Url;
        if (_reported.TryGetValue(host, out var last) && DateTime.UtcNow - last < TimeSpan.FromMinutes(30)) return;
        _reported[host] = DateTime.UtcNow;
        _ = Task.Run(async () =>
        {
            Report(new ThreatEvent
            {
                Category = v.Category,
                Severity = v.Severity,
                Title = v.Category == ThreatCategory.Phishing ? $"Phishing page: {host}" : $"Malicious web content on {host}",
                Description = string.Join(". ", v.Reasons) + ".",
                Url = page.Url,
                Domain = host,
                SourceIp = await NetUtil.ResolveAsync(host),
                Direction = TrafficDirection.Outbound,
                Protocol = "HTTPS",
                Extra = string.IsNullOrEmpty(page.Title) ? null : new() { ["Page title"] = page.Title! },
            });
        });
    }

    public override void Dispose()
    {
        try { _listener?.Stop(); _listener?.Close(); } catch { }
        base.Dispose();
    }
}

/// <summary>
/// Connects to the ThreatX hub on your NAS: pulls NAS/router events (failed NAS logins, router
/// attacks) into your timeline and pushes this PC's events to the hub for a central log.
/// </summary>
public sealed class HubClient : DetectorBase
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly Channel<ThreatEvent> _push = Channel.CreateUnbounded<ThreatEvent>();

    public HubClient(ThreatEngine e) : base(e) { }
    public override string Name => "NAS hub";
    public override string Description => "Central hub on your Synology NAS (NAS logins, router logs, shared log)";
    public override bool IsEnabled(AppSettings s) => s.EnableHub;

    private sealed class HubEventsResponse
    {
        public List<JsonElement> Events { get; set; } = new();
    }

    public override void Start()
    {
        if (string.IsNullOrWhiteSpace(Settings.HubUrl)) { Status = "No hub address set"; return; }
        Loop(TimeSpan.FromSeconds(Math.Max(5, Settings.HubPollSeconds)), () => PollAsync().GetAwaiter().GetResult(), TimeSpan.FromSeconds(3));
        _ = Task.Run(PushWorker);
        Status = "Connecting…";
    }

    private HttpRequestMessage Request(HttpMethod m, string path, HttpContent? content = null)
    {
        var r = new HttpRequestMessage(m, Settings.HubUrl.TrimEnd('/') + path) { Content = content };
        r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Engine.Secrets.HubToken);
        return r;
    }

    private async Task PollAsync()
    {
        var initial = Engine.State.LastHubEventId == 0;
        using var req = Request(HttpMethod.Get, $"/api/events?since_id={Engine.State.LastHubEventId}&limit={(initial ? 200 : 500)}");
        using var resp = await _http.SendAsync(req, Cts.Token);
        if (!resp.IsSuccessStatusCode) { Status = $"Hub error: HTTP {(int)resp.StatusCode}"; return; }
        var data = JsonSerializer.Deserialize<HubEventsResponse>(await resp.Content.ReadAsStringAsync(), Json.Options);
        long maxId = Engine.State.LastHubEventId;
        foreach (var el in data?.Events ?? new())
        {
            var hubId = el.TryGetProperty("hubId", out var hid) && hid.ValueKind == JsonValueKind.Number ? hid.GetInt64() : 0;
            maxId = Math.Max(maxId, hubId);
            ThreatEvent? e;
            try { e = el.Deserialize<ThreatEvent>(Json.Options); }
            catch (JsonException) { continue; }
            if (e is null || e.Origin == Environment.MachineName || Engine.Store.ContainsId(e.Id)) continue;
            e.Detector = "Hub";
            Engine.Report(e, notify: !initial);
        }
        if (maxId != Engine.State.LastHubEventId)
        {
            Engine.State.LastHubEventId = maxId;
            Engine.SaveState();
        }
        Status = $"Connected — synced {DateTime.Now:T}";
    }

    public void Push(ThreatEvent e) => _push.Writer.TryWrite(e);

    private async Task PushWorker()
    {
        try
        {
            await foreach (var e in _push.Reader.ReadAllAsync(Cts.Token))
            {
                try
                {
                    var json = JsonSerializer.Serialize(e, Json.Options);
                    using var req = Request(HttpMethod.Post, "/api/events", new StringContent(json, Encoding.UTF8, "application/json"));
                    using var resp = await _http.SendAsync(req, Cts.Token);
                    if (!resp.IsSuccessStatusCode) AppLog.Warn($"Hub push failed: HTTP {(int)resp.StatusCode}");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    AppLog.Warn("Hub push failed: " + ex.Message);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    public static async Task<string> TestAsync(string url, string token)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
            using var req = new HttpRequestMessage(HttpMethod.Get, url.TrimEnd('/') + "/api/health");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var resp = await http.SendAsync(req);
            var body = await resp.Content.ReadAsStringAsync();
            if (resp.StatusCode == HttpStatusCode.Unauthorized) return "Connected, but the token is wrong.";
            if (!resp.IsSuccessStatusCode) return $"Hub answered HTTP {(int)resp.StatusCode}.";
            using var doc = JsonDocument.Parse(body);
            var count = doc.RootElement.TryGetProperty("events", out var c) ? c.GetInt64() : 0;
            return $"Connected to ThreatX hub — {count:N0} events stored.";
        }
        catch (Exception ex)
        {
            return "Could not reach the hub: " + ex.Message;
        }
    }

    public override void Dispose()
    {
        _push.Writer.TryComplete();
        base.Dispose();
        _http.Dispose();
    }
}
