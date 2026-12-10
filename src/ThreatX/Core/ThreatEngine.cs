using System.Collections.Concurrent;
using System.Threading.Channels;
using ThreatX.Detectors;
using ThreatX.Intel;

namespace ThreatX.Core;

/// <summary>
/// The heart of ThreatX: owns settings, the threat log, threat intel and every detector.
/// Detectors call <see cref="Report"/>; events are enriched (location, AbuseIPDB), saved,
/// optionally auto-blocked, pushed to the hub and turned into notifications.
/// </summary>
public sealed class ThreatEngine : IDisposable
{
    private readonly Channel<(ThreatEvent Event, bool Notify)> _queue = Channel.CreateUnbounded<(ThreatEvent, bool)>();
    private readonly ConcurrentDictionary<string, DateTime> _lastNotified = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly List<DetectorBase> _detectors = new();
    private Task? _loop;

    public AppSettings Settings { get; private set; }
    public Secrets Secrets { get; private set; }
    public AppState State { get; }
    public ThreatStore Store { get; } = new();
    public GeoService Geo { get; } = new();
    public FeedManager Feeds { get; }
    public Lookups Lookups { get; }
    public BackupService Backup { get; }
    public AppFirewall Firewall { get; private set; } = null!;
    public IpBlockList IpBlocks { get; private set; } = null!;
    private Timer? _expiryTimer;
    private Timer? _countryTimer;
    private readonly ConcurrentDictionary<string, DateTime> _countrySeen = new();
    public IntelDb Intel => Feeds.Current;

    /// <summary>IP → domain name, learned from DNS lookups, so connections can show which site they belong to.</summary>
    public ConcurrentDictionary<string, string> DnsNames { get; } = new();

    public DateTime? NotificationsPausedUntil { get; set; }
    public event Action<ThreatEvent>? NotificationRequested;
    public event Action? DetectorsChanged;

    public IReadOnlyList<DetectorBase> Detectors { get { lock (_detectors) return _detectors.ToList(); } }
    public ConnectionDetector? Connections => Detectors.OfType<ConnectionDetector>().FirstOrDefault();
    public HubClient? Hub => Detectors.OfType<HubClient>().FirstOrDefault();

    public ThreatEngine()
    {
        Paths.Ensure();
        Settings = SettingsStore.LoadSettings();
        Secrets = SettingsStore.LoadSecrets();
        State = SettingsStore.LoadState();
        Feeds = new FeedManager(() => Settings, () => Secrets, Geo);
        Lookups = new Lookups(() => Secrets);
        Backup = new BackupService(this);
        Firewall = new AppFirewall();
        IpBlocks = new IpBlockList(() => Settings);
    }

    public void Start()
    {
        AppLog.Info("ThreatX starting");
        Store.Load(Settings.LogRetentionDays);
        if (State.SetupVersion < SystemSetup.CurrentSetupVersion)
        {
            SystemSetup.ConfigureWindowsLogging();
            State.SystemConfigured = true;
            State.SetupVersion = SystemSetup.CurrentSetupVersion;
            SaveState();
        }
        // Re-register every start so the task always points at the exe that is actually running.
        if (Settings.StartWithWindows) SystemSetup.SetAutostart(true);
        Feeds.Start();
        _loop = Task.Run(ProcessLoop);
        StartDetectors();
        Backup.Start();
        _expiryTimer = new Timer(_ =>
        {
            try { Firewall.RemoveExpired(DateTime.UtcNow); } catch (Exception ex) { AppLog.Error("Expiring app blocks", ex); }
            try { IpBlocks.RemoveExpired(DateTime.UtcNow); } catch (Exception ex) { AppLog.Error("Expiring IP blocks", ex); }
        }, null, TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(1));
        _countryTimer = new Timer(_ => CheckBlockedCountries(), null, TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(10));
    }

    private void StartDetectors()
    {
        lock (_detectors)
        {
            _detectors.AddRange(new DetectorBase[]
            {
                new DefenderDetector(this),
                new SecurityLogDetector(this),
                new ConnectionDetector(this),
                new FirewallLogDetector(this),
                new DnsDetector(this),
                new MitmDetector(this),
                new PacketDetector(this),
                new FileDetector(this),
                new BrowserBridge(this),
                new HubClient(this),
                new SysmonDetector(this),
                new HostIntrusionDetector(this),
                new SuricataDetector(this),
                new AnomalyDetector(this),
            });
            foreach (var d in _detectors)
            {
                if (!d.IsEnabled(Settings)) { d.Status = "Off"; continue; }
                try
                {
                    d.Start();
                    if (d.Status == "Stopped") d.Status = "Running";
                }
                catch (Exception ex)
                {
                    d.Status = "Error: " + ex.Message;
                    AppLog.Error($"Detector {d.Name} failed to start", ex);
                }
            }
        }
        DetectorsChanged?.Invoke();
    }

    private void StopDetectors()
    {
        lock (_detectors)
        {
            foreach (var d in _detectors)
            {
                try { d.Dispose(); } catch (Exception ex) { AppLog.Error($"Stopping {d.Name}", ex); }
            }
            _detectors.Clear();
        }
    }

    /// <summary>Called by detectors. Thread-safe and non-blocking.</summary>
    public void Report(ThreatEvent e, bool notify = true) => _queue.Writer.TryWrite((e, notify));

    private async Task ProcessLoop()
    {
        await foreach (var (e, notify) in _queue.Reader.ReadAllAsync(_cts.Token))
        {
            try
            {
                if (IsIgnoredByUser(e)) continue;
                await EnrichAsync(e);
                MaybeAutoBlock(e);
                Store.Add(e);
                if (notify && ShouldNotify(e)) NotificationRequested?.Invoke(e);
                if (e.Detector != "Hub" && Settings.EnableHub && Settings.HubPushLocalEvents) Hub?.Push(e);
            }
            catch (Exception ex)
            {
                AppLog.Error("Processing event failed", ex);
            }
        }
    }

    private async Task EnrichAsync(ThreatEvent e)
    {
        if (string.IsNullOrEmpty(e.SourceIp)) return;
        Geo.Apply(e);
        if (e.Domain is null && DnsNames.TryGetValue(e.SourceIp, out var dn)) e.Domain = dn;
        if (!NetUtil.IsPublic(e.SourceIp)) return;
        if (e.AbuseScore is null && e.Severity >= Severity.Medium)
        {
            var r = await Lookups.CheckIpAsync(e.SourceIp);
            if (r is not null)
            {
                e.AbuseScore = r.Score;
                e.AbuseReports = r.Reports;
                e.UsageType ??= r.UsageType;
                e.Isp ??= r.Isp;
                e.IsTor = r.IsTor;
                e.CountryCode ??= r.CountryCode;
            }
        }
        e.ReverseDns ??= await NetUtil.ReverseDnsAsync(e.SourceIp);
    }

    private void MaybeAutoBlock(ThreatEvent e)
    {
        MaybeAutoBlockApp(e);
        var reason = BlockRules.Evaluate(e, Settings);
        if (reason is null) return;
        if (IpBlocks.IsBlocked(e.SourceIp)) { e.Action = "Blocked (already)"; return; }
        var hours = Settings.BlockRuleHours;
        var err = IpBlocks.Block(e.SourceIp!, reason, hours > 0 ? TimeSpan.FromHours(hours) : null, automatic: true, e.CountryCode);
        if (err is null)
        {
            e.Action = hours > 0 ? $"Blocked automatically for {hours} h ({reason})" : $"Blocked automatically ({reason})";
            (e.Extra ??= new())["Blocking rule"] = reason;
        }
        else AppLog.Warn($"Auto-block of {e.SourceIp} failed: {err}");
    }

    /// <summary>Low/medium persistence and firewall-rule alerts matching the user's "don't alert about this" list.</summary>
    private bool IsIgnoredByUser(ThreatEvent e)
    {
        if (e.Category is not (ThreatCategory.Persistence or ThreatCategory.DefenseEvasion) || e.Severity >= Severity.High) return false;
        var list = Settings.IgnoredPersistence;
        if (list.Count == 0) return false;
        string? X(string k) => e.Extra is not null && e.Extra.TryGetValue(k, out var v) ? v : null;
        return PersistenceFilter.IsIgnored(list, e.Title, e.FilePath, e.ProcessName, X("Runs"), X("Task"));
    }

    /// <summary>
    /// "Block these countries": every 10 s, look for connections from (and optionally to) those countries
    /// in the live connection list and report them, which blocks them through the normal pipeline.
    /// </summary>
    private void CheckBlockedCountries()
    {
        try
        {
            var s = Settings;
            if (s.BlockCountries.Count == 0 || Connections is not { } conns) return;
            var now = DateTime.UtcNow;
            foreach (var c in conns.Snapshot)
            {
                var inbound = c.Direction == "In";
                if (!inbound && !s.BlockCountriesOutbound) continue;
                if (c.CountryCode.Length != 2 || !s.BlockCountries.Contains(c.CountryCode, StringComparer.OrdinalIgnoreCase)) continue;
                if (!NetUtil.IsPublic(c.RemoteIp) || IpBlocks.IsBlocked(c.RemoteIp)) continue;
                if (_countrySeen.TryGetValue(c.RemoteIp, out var seen) && now - seen < TimeSpan.FromMinutes(10)) continue;
                _countrySeen[c.RemoteIp] = now;
                var country = c.Country.Length > 0 ? c.Country : c.CountryCode;
                Report(new ThreatEvent
                {
                    Category = inbound ? ThreatCategory.RemoteAccess : ThreatCategory.MaliciousIP, Severity = Severity.Low,
                    Title = inbound ? $"Connection from a blocked country: {c.RemoteIp} ({c.CountryCode})" : $"{c.Process} connected to a blocked country: {c.RemoteIp} ({c.CountryCode})",
                    Description = $"{(inbound ? "An incoming" : "An outgoing")} connection {(inbound ? "from" : "to")} {c.RemoteIp} ({country}) was seen for {c.Process}. " +
                                  "That country is on your block list in Settings → Automatic response, so the IP is being blocked.",
                    SourceIp = c.RemoteIp, SourcePort = c.RemotePort > 0 ? c.RemotePort : null, CountryCode = c.CountryCode,
                    Direction = inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound, ProcessName = c.Process,
                    ProcessId = c.Pid > 0 ? c.Pid : null, Domain = c.Domain.Length > 0 ? c.Domain : null, Detector = "Blocking rules",
                }, notify: false);
            }
        }
        catch (Exception ex) { AppLog.Error("Country block check", ex); }
    }

    /// <summary>Cuts a program off when it is caught talking to a botnet server or flooding the network (if enabled).</summary>
    private void MaybeAutoBlockApp(ThreatEvent e)
    {
        if (!Settings.AutoBlockApps || e.Category != ThreatCategory.BotnetActivity || e.Severity < Severity.High) return;
        if (e.Direction != TrafficDirection.Outbound || e.ProcessId is not > 4) return;
        var path = AppFirewall.ProcessPath(e.ProcessId.Value) ?? e.FilePath;
        if (path is null || AppFirewall.CannotBlock(path) is not null || AppFirewall.IsWindowsComponent(path) || Firewall.IsBlocked(path)) return;
        var err = Firewall.Add(new AppBlockRule
        {
            ProgramPath = path, Direction = BlockDirection.Outbound, Automatic = true,
            Reason = $"Automatic: {e.Title}",
        });
        if (err is null)
        {
            e.Action = $"{AppFirewall.FileName(path)} cut off from the internet automatically";
            e.FilePath ??= path;
        }
        else AppLog.Warn($"Auto app block failed: {err}");
    }

    public bool ShouldNotify(ThreatEvent e)
    {
        var s = Settings;
        if (!s.NotificationsEnabled) return false;
        if (NotificationsPausedUntil is { } until && DateTime.Now < until) return false;
        if (e.Severity < s.MinNotifySeverity) return false;
        if (s.DisabledNotifyCategories.Contains(e.Category)) return false;
        if (!string.IsNullOrEmpty(e.CountryCode) && s.MutedCountries.Contains(e.CountryCode, StringComparer.OrdinalIgnoreCase)) return false;
        var now = DateTime.UtcNow;
        if (_lastNotified.TryGetValue(e.DedupeKey, out var last) && now - last < TimeSpan.FromMinutes(Math.Max(0, s.NotifyCooldownMinutes)))
            return false;
        _lastNotified[e.DedupeKey] = now;
        return true;
    }

    public void ApplySettings(AppSettings settings, Secrets secrets)
    {
        var autostartChanged = settings.StartWithWindows != Settings.StartWithWindows;
        Settings = settings;
        Secrets = secrets;
        SettingsStore.SaveSettings(settings);
        SettingsStore.SaveSecrets(secrets);
        if (autostartChanged) SystemSetup.SetAutostart(settings.StartWithWindows);
        Feeds.Rebuild();
        StopDetectors();
        StartDetectors();
        _ = Feeds.RefreshAsync(false);
    }

    public void SaveState()
    {
        lock (State) SettingsStore.SaveState(State);
    }

    public void Dispose()
    {
        AppLog.Info("ThreatX stopping");
        StopDetectors();
        _expiryTimer?.Dispose();
        _countryTimer?.Dispose();
        Backup.Dispose();
        _queue.Writer.TryComplete();
        _cts.Cancel();
        Feeds.Dispose();
        Lookups.Dispose();
        Geo.Dispose();
    }
}
