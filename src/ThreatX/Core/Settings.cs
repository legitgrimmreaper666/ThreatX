using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ThreatX.Core;

/// <summary>User-editable settings, saved to C:\ProgramData\ThreatX\settings.json.</summary>
public sealed class AppSettings
{
    // ---- General ----
    public bool StartWithWindows { get; set; } = true;
    public int LogRetentionDays { get; set; } = 365;

    // ---- Detection modules ----
    public bool EnableDefender { get; set; } = true;
    public bool EnableSecurityLog { get; set; } = true;
    public bool EnableConnections { get; set; } = true;
    public bool EnableFirewallLog { get; set; } = true;
    public bool EnableDns { get; set; } = true;
    public bool EnableDnsHijackCheck { get; set; } = true;
    public bool EnableMitm { get; set; } = true;
    public bool EnablePacketCapture { get; set; } = true;
    public bool EnableFileScan { get; set; } = true;
    public bool EnableBrowserBridge { get; set; } = true;
    public bool EnableHub { get; set; } = false;
    public bool EnableHostIntrusion { get; set; } = true;
    public bool EnableSysmon { get; set; } = true;
    public bool EnablePayloadInspection { get; set; } = true;
    public bool EnableSuricata { get; set; } = true;
    public bool EnableAnomaly { get; set; } = true;

    // ---- Notifications ----
    public bool NotificationsEnabled { get; set; } = true;
    public Severity MinNotifySeverity { get; set; } = Severity.Low;
    public List<ThreatCategory> DisabledNotifyCategories { get; set; } = new();
    /// <summary>ISO country codes (e.g. "US", or "LAN" for local network) whose threats should not raise notifications.</summary>
    public List<string> MutedCountries { get; set; } = new();
    public int NotifyCooldownMinutes { get; set; } = 10;

    // ---- Response ----
    public bool AutoBlock { get; set; } = false;
    /// <summary>Cut a program off the internet automatically when it contacts a botnet server or floods the network.</summary>
    public bool AutoBlockApps { get; set; } = false;
    public List<string> BlockedIps { get; set; } = new();

    // ---- Blocking rules (v1.1.2): block the source IP automatically when ThreatX sees this behaviour ----
    public bool BlockPortScans { get; set; } = false;
    public bool BlockBruteForce { get; set; } = false;
    public bool BlockRemoteAccessProbes { get; set; } = false;
    public bool BlockKnownMalicious { get; set; } = false;
    public bool BlockIntrusionAttempts { get; set; } = false;
    /// <summary>ISO country codes: IPs from these countries are blocked as soon as ThreatX sees them in a threat or an incoming connection.</summary>
    public List<string> BlockCountries { get; set; } = new();
    /// <summary>Also block connections this PC makes to the countries above (can break sites/games hosted there).</summary>
    public bool BlockCountriesOutbound { get; set; } = false;
    /// <summary>How long automatic IP blocks last. 0 = permanent.</summary>
    public int BlockRuleHours { get; set; } = 24;
    [JsonIgnore] public string BlockCountriesText
    {
        get => string.Join(", ", BlockCountries);
        set => BlockCountries = (value ?? "").Split(new[] { ',', ';', ' ', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim().ToUpperInvariant()).Where(s => s.Length == 2 && s.All(char.IsAsciiLetter)).Distinct().ToList();
    }

    // ---- Alert noise (v1.1.2) ----
    /// <summary>Don't alert about scheduled tasks/services created by Windows itself or by Microsoft Store apps.</summary>
    public bool IgnoreTrustedPersistence { get; set; } = true;
    /// <summary>Task names, program paths or service names (or parts of them) never to alert about as persistence.</summary>
    public List<string> IgnoredPersistence { get; set; } = new();
    [JsonIgnore] public string IgnoredPersistenceText { get => Join(IgnoredPersistence); set => IgnoredPersistence = Split(value); }

    // ---- Monitoring ----
    public List<string> WatchedFolders { get; set; } = new()
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
    };
    public List<string> CertWatchHosts { get; set; } = new() { "www.google.com", "www.microsoft.com", "www.cloudflare.com", "login.live.com" };
    public string ClamScanPath { get; set; } = @"C:\Program Files\ClamAV\clamscan.exe";
    public string FirewallLogPath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\LogFiles\Firewall\pfirewall.log");
    public int PortScanThreshold { get; set; } = 15;          // distinct ports from one IP within 60 s
    public int InboundFloodThreshold { get; set; } = 300;     // dropped packets from one IP within 10 s
    public int SynFloodThreshold { get; set; } = 500;         // inbound SYN packets per second (packet capture)
    public int OutboundFloodThreshold { get; set; } = 150;    // simultaneous half-open outbound connections per process
    public List<string> CustomBlockIps { get; set; } = new();
    public List<string> CustomBlockDomains { get; set; } = new();
    public List<string> DomainSafelist { get; set; } = new();
    public int BrowserBridgePort { get; set; } = 47800;

    // ---- Intrusion detection ----
    public string SuricataDir { get; set; } = @"C:\Program Files\Suricata";
    public string SuricataEvePath { get; set; } = @"C:\Program Files\Suricata\log\eve.json";
    public bool AutoUpdateSuricataRules { get; set; } = true;
    public int AnomalyLearningDays { get; set; } = 7;
    public List<string> AnomalyIgnoreProcesses { get; set; } = new();
    [JsonIgnore] public string AnomalyIgnoreProcessesText { get => Join(AnomalyIgnoreProcesses); set => AnomalyIgnoreProcesses = Split(value); }

    // ---- Backup ----
    public string BackupFolder { get; set; } = "";
    public string BackupTime { get; set; } = "02:00";
    public int BackupRetentionDays { get; set; } = 30;
    public bool BackupToHub { get; set; } = false;

    // ---- Central hub (NAS) ----
    public string HubUrl { get; set; } = "";
    public bool HubPushLocalEvents { get; set; } = true;
    public int HubPollSeconds { get; set; } = 15;

    // ---- Multi-line text helpers for the settings screen ----
    [JsonIgnore] public string WatchedFoldersText { get => Join(WatchedFolders); set => WatchedFolders = Split(value); }
    [JsonIgnore] public string CertWatchHostsText { get => Join(CertWatchHosts); set => CertWatchHosts = Split(value); }
    [JsonIgnore] public string CustomBlockIpsText { get => Join(CustomBlockIps); set => CustomBlockIps = Split(value); }
    [JsonIgnore] public string CustomBlockDomainsText { get => Join(CustomBlockDomains); set => CustomBlockDomains = Split(value); }
    [JsonIgnore] public string DomainSafelistText { get => Join(DomainSafelist); set => DomainSafelist = Split(value); }
    [JsonIgnore] public string MutedCountriesText
    {
        get => string.Join(", ", MutedCountries);
        set => MutedCountries = value.Split(new[] { ',', ';', ' ', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim().ToUpperInvariant()).Distinct().ToList();
    }

    private static string Join(IEnumerable<string> l) => string.Join(Environment.NewLine, l);
    private static List<string> Split(string s) => (s ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
        .Select(x => x.Trim()).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public TimeSpan BackupTimeOfDay => TimeSpan.TryParse(BackupTime, out var t) ? t : new TimeSpan(2, 0, 0);
}

/// <summary>API keys and tokens. Stored encrypted with Windows DPAPI in secrets.dat.</summary>
public sealed class Secrets
{
    public string AbuseIpDbKey { get; set; } = "";
    public string AbuseChKey { get; set; } = "";
    public string VirusTotalKey { get; set; } = "";
    public string MaxMindAccountId { get; set; } = "";
    public string MaxMindLicenseKey { get; set; } = "";
    public string HubToken { get; set; } = "";
}

/// <summary>Internal state that is not a user setting.</summary>
public sealed class AppState
{
    public bool SystemConfigured { get; set; }
    /// <summary>Bumped when ThreatX needs more Windows logging switched on (2 = intrusion detection).</summary>
    public int SetupVersion { get; set; }
    public string? SuricataRulesResult { get; set; }
    public string? LastBackupDate { get; set; }
    public string? LastBackupResult { get; set; }
    public long LastHubEventId { get; set; }
    public Dictionary<string, string> KnownGatewayMacs { get; set; } = new();
    public List<string> RootCertBaseline { get; set; } = new();
    public List<string> RootCertsAddedSinceBaseline { get; set; } = new();
    public Dictionary<string, string> KnownDhcpServers { get; set; } = new();
}

public static class SettingsStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ThreatX-secrets-v1");
    private static readonly object Gate = new();

    public static AppSettings LoadSettings() => Load<AppSettings>(Paths.SettingsFile) ?? new AppSettings();
    public static void SaveSettings(AppSettings s) => Save(Paths.SettingsFile, s);

    public static AppState LoadState() => Load<AppState>(Paths.StateFile) ?? new AppState();
    public static void SaveState(AppState s) => Save(Paths.StateFile, s);

    public static Secrets LoadSecrets()
    {
        try
        {
            if (!File.Exists(Paths.SecretsFile)) return new Secrets();
            var enc = File.ReadAllBytes(Paths.SecretsFile);
            var plain = ProtectedData.Unprotect(enc, Entropy, DataProtectionScope.CurrentUser);
            return JsonSerializer.Deserialize<Secrets>(plain, Json.Options) ?? new Secrets();
        }
        catch (Exception ex)
        {
            AppLog.Error("Could not read secrets", ex);
            return new Secrets();
        }
    }

    public static void SaveSecrets(Secrets s)
    {
        lock (Gate)
        {
            Paths.Ensure();
            var plain = JsonSerializer.SerializeToUtf8Bytes(s, Json.Options);
            var enc = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(Paths.SecretsFile, enc);
        }
    }

    private static T? Load<T>(string file) where T : class
    {
        try
        {
            if (!File.Exists(file)) return null;
            return JsonSerializer.Deserialize<T>(File.ReadAllText(file), Json.Options);
        }
        catch (Exception ex)
        {
            AppLog.Error($"Could not read {file}; using defaults", ex);
            return null;
        }
    }

    private static void Save<T>(string file, T value)
    {
        lock (Gate)
        {
            Paths.Ensure();
            var tmp = file + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(value, Json.Indented));
            File.Move(tmp, file, true);
        }
    }
}
