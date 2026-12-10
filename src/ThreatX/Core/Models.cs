using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ThreatX.Core;

public enum Severity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

public enum ThreatCategory
{
    Malware,
    MaliciousIP,
    MaliciousDomain,
    Phishing,
    MaliciousWebContent,
    BruteForce,
    PortScan,
    DDoS,
    BotnetActivity,
    ManInTheMiddle,
    DnsHijack,
    RogueDhcp,
    SuspiciousCertificate,
    AccountChange,
    LogTampering,
    NasLoginFailure,
    RouterAlert,
    IntrusionAttempt,
    SuspiciousProcess,
    Persistence,
    CredentialTheft,
    DefenseEvasion,
    RemoteAccess,
    Anomaly,
}

public enum TrafficDirection { Unknown, Inbound, Outbound, Local }

/// <summary>Static descriptions, colours and default severities for each threat category.</summary>
public sealed record CategoryInfo(ThreatCategory Category, string Name, string Color, string Description)
{
    public static readonly IReadOnlyDictionary<ThreatCategory, CategoryInfo> All = new Dictionary<ThreatCategory, CategoryInfo>
    {
        [ThreatCategory.Malware] = new(ThreatCategory.Malware, "Malware", "#FF4D6A",
            "Viruses, trojans, ransomware and other malicious files found by Microsoft Defender, malware hash lists, VirusTotal or ClamAV."),
        [ThreatCategory.MaliciousIP] = new(ThreatCategory.MaliciousIP, "Malicious IP", "#FF8A3D",
            "Connections to or from IP addresses that appear on threat-intelligence blocklists (AbuseIPDB, Spamhaus, abuse.ch)."),
        [ThreatCategory.MaliciousDomain] = new(ThreatCategory.MaliciousDomain, "Malicious domain", "#FFB020",
            "Your PC looked up a domain known to distribute malware or control infected machines (URLhaus, ThreatFox)."),
        [ThreatCategory.Phishing] = new(ThreatCategory.Phishing, "Phishing", "#F062C0",
            "Websites built to steal passwords or payment details by imitating real sites."),
        [ThreatCategory.MaliciousWebContent] = new(ThreatCategory.MaliciousWebContent, "Malicious web content", "#C77DFF",
            "Suspicious code inside web pages, such as crypto-miners, hidden iframes or heavily obfuscated scripts (needs the browser extension)."),
        [ThreatCategory.BruteForce] = new(ThreatCategory.BruteForce, "Brute-force login", "#E5484D",
            "Repeated failed sign-in attempts against this PC, usually someone guessing passwords."),
        [ThreatCategory.PortScan] = new(ThreatCategory.PortScan, "Port scan", "#3DD6D0",
            "A remote machine probing many ports on this PC to find services it can attack."),
        [ThreatCategory.DDoS] = new(ThreatCategory.DDoS, "DDoS / flood", "#FF3B30",
            "A flood of traffic aimed at overwhelming this PC (SYN flood, ICMP flood, connection floods)."),
        [ThreatCategory.BotnetActivity] = new(ThreatCategory.BotnetActivity, "Botnet activity", "#FF5E99",
            "Signs this PC may be infected and taking part in a botnet: contacting botnet control servers or sending floods."),
        [ThreatCategory.ManInTheMiddle] = new(ThreatCategory.ManInTheMiddle, "Man-in-the-middle", "#7C5CFF",
            "Something on your network may be intercepting traffic: ARP spoofing, router impersonation or HTTPS interception."),
        [ThreatCategory.DnsHijack] = new(ThreatCategory.DnsHijack, "DNS hijacking", "#5C9DFF",
            "DNS answers are being altered, which can silently send you to fake websites."),
        [ThreatCategory.RogueDhcp] = new(ThreatCategory.RogueDhcp, "Rogue DHCP server", "#4CC38A",
            "A second device is handing out network settings, a common way to redirect traffic through an attacker."),
        [ThreatCategory.SuspiciousCertificate] = new(ThreatCategory.SuspiciousCertificate, "Suspicious certificate", "#9B8AFB",
            "A new trusted root certificate appeared, or a website's certificate failed validation."),
        [ThreatCategory.AccountChange] = new(ThreatCategory.AccountChange, "Account change", "#F5A524",
            "New user accounts, accounts added to Administrators, or account lockouts."),
        [ThreatCategory.LogTampering] = new(ThreatCategory.LogTampering, "Log tampering", "#D4D4D8",
            "Security logs were cleared, which attackers do to hide their tracks."),
        [ThreatCategory.NasLoginFailure] = new(ThreatCategory.NasLoginFailure, "NAS login attempt", "#38BDF8",
            "Failed or blocked sign-ins on your Synology NAS, reported by the ThreatX hub."),
        [ThreatCategory.RouterAlert] = new(ThreatCategory.RouterAlert, "Router alert", "#A3E635",
            "Attacks or blocked traffic reported by your router's logs via the ThreatX hub."),
        [ThreatCategory.IntrusionAttempt] = new(ThreatCategory.IntrusionAttempt, "Intrusion attempt", "#FF2D55",
            "Network attack signatures: exploit attempts (Log4Shell, SQL injection, path traversal…), attack tools and Suricata IDS alerts."),
        [ThreatCategory.SuspiciousProcess] = new(ThreatCategory.SuspiciousProcess, "Suspicious program activity", "#FF9F0A",
            "Programs behaving like an attacker: encoded PowerShell, download cradles, Office spawning shells, abused Windows tools."),
        [ThreatCategory.Persistence] = new(ThreatCategory.Persistence, "Persistence", "#BF5AF2",
            "Something set itself up to survive a restart: new services, scheduled tasks, startup entries, WMI subscriptions."),
        [ThreatCategory.CredentialTheft] = new(ThreatCategory.CredentialTheft, "Credential theft", "#FF453A",
            "Attempts to steal passwords: reading LSASS memory, dumping the SAM, Mimikatz-style tools."),
        [ThreatCategory.DefenseEvasion] = new(ThreatCategory.DefenseEvasion, "Defence evasion", "#FFD60A",
            "Attempts to blind your defences: Defender switched off or excluded, firewall disabled, shadow copies deleted, code injection."),
        [ThreatCategory.RemoteAccess] = new(ThreatCategory.RemoteAccess, "Remote access", "#64D2FF",
            "Successful Remote Desktop or network sign-ins, and internet hosts probing remote-access services (RDP, SMB, SSH, VNC)."),
        [ThreatCategory.Anomaly] = new(ThreatCategory.Anomaly, "Unusual behaviour", "#AC8E68",
            "Departures from what is normal for this PC: programs going online for the first time, new countries, new open ports, hacker-tool ports."),
    };

    public static CategoryInfo Of(ThreatCategory c) => All[c];
}

public static class SeverityInfo
{
    public static string Color(Severity s) => s switch
    {
        Severity.Critical => "#FF3B5C",
        Severity.High => "#FF7A45",
        Severity.Medium => "#FFC53D",
        Severity.Low => "#4FC3F7",
        _ => "#8B93A7",
    };
}

/// <summary>One detected threat. Persisted as one JSON line in the daily log files.</summary>
public sealed class ThreatEvent
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public ThreatCategory Category { get; set; }
    public Severity Severity { get; set; } = Severity.Medium;
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
    /// <summary>Which ThreatX module produced the event (e.g. "Defender", "DNS", "Hub").</summary>
    public string Detector { get; set; } = "";
    /// <summary>Machine that detected it (useful when events come from the hub).</summary>
    public string Origin { get; set; } = Environment.MachineName;

    // Network: SourceIp is always the REMOTE / suspicious party, whichever way the traffic flowed.
    public TrafficDirection Direction { get; set; }
    public string? SourceIp { get; set; }
    public int? SourcePort { get; set; }
    public string? LocalIp { get; set; }
    public int? LocalPort { get; set; }
    public string? Protocol { get; set; }
    public string? Domain { get; set; }
    public string? Url { get; set; }
    public string? MacAddress { get; set; }

    // Location / ownership of SourceIp
    public string? CountryCode { get; set; }
    public string? Country { get; set; }
    public string? Region { get; set; }
    public string? City { get; set; }
    public double? Latitude { get; set; }
    public double? Longitude { get; set; }
    public long? Asn { get; set; }
    public string? AsnOrg { get; set; }
    public string? Isp { get; set; }
    public string? ReverseDns { get; set; }
    public int? AbuseScore { get; set; }
    public int? AbuseReports { get; set; }
    public string? UsageType { get; set; }
    public bool? IsTor { get; set; }

    // Files / processes
    public string? FilePath { get; set; }
    public string? FileHash { get; set; }
    public string? ProcessName { get; set; }
    public int? ProcessId { get; set; }
    public string? UserName { get; set; }

    // Intel
    public string? IntelSource { get; set; }
    public string? MalwareFamily { get; set; }
    public string Action { get; set; } = "Detected";
    public Dictionary<string, string>? Extra { get; set; }

    // ---------- Display helpers (not persisted) ----------
    [JsonIgnore] public DateTime LocalTime => TimestampUtc.ToLocalTime();
    [JsonIgnore] public string TimeText => LocalTime.ToString("HH:mm:ss", CultureInfo.CurrentCulture);
    [JsonIgnore] public string DateTimeText => LocalTime.ToString("ddd d MMM yyyy, HH:mm:ss", CultureInfo.CurrentCulture);
    [JsonIgnore] public string DayGroup
    {
        get
        {
            var d = LocalTime.Date;
            if (d == DateTime.Today) return "Today";
            if (d == DateTime.Today.AddDays(-1)) return "Yesterday";
            return d.ToString("dddd d MMMM yyyy", CultureInfo.CurrentCulture);
        }
    }
    [JsonIgnore] public string CategoryName => CategoryInfo.Of(Category).Name;
    [JsonIgnore] public string CategoryColor => CategoryInfo.Of(Category).Color;
    [JsonIgnore] public string SeverityColor => SeverityInfo.Color(Severity);
    [JsonIgnore] public string SeverityText => Severity.ToString().ToUpperInvariant();
    [JsonIgnore] public string LocationText
    {
        get
        {
            if (string.IsNullOrEmpty(SourceIp)) return "";
            if (!string.IsNullOrEmpty(CountryCode) && CountryCode == "LAN") return "Local network";
            var parts = new[] { City, Region, Country }.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct();
            var s = string.Join(", ", parts);
            return string.IsNullOrEmpty(s) ? "Unknown location" : s;
        }
    }
    [JsonIgnore] public string SourceSummary
    {
        get
        {
            var bits = new List<string>();
            if (!string.IsNullOrEmpty(SourceIp)) bits.Add(SourcePort is > 0 ? $"{SourceIp}:{SourcePort}" : SourceIp!);
            if (!string.IsNullOrEmpty(CountryCode)) bits.Add(CountryCode == "LAN" ? "LAN" : $"{CountryCode} {City}".Trim());
            if (!string.IsNullOrEmpty(AsnOrg)) bits.Add(AsnOrg!);
            if (!string.IsNullOrEmpty(Domain)) bits.Add(Domain!);
            else if (!string.IsNullOrEmpty(ProcessName)) bits.Add(ProcessName!);
            else if (!string.IsNullOrEmpty(FilePath)) bits.Add(Path.GetFileName(FilePath));
            return string.Join("  ·  ", bits);
        }
    }

    /// <summary>All populated fields as label/value rows for the details panel.</summary>
    [JsonIgnore] public IReadOnlyList<DetailRow> Details
    {
        get
        {
            var rows = new List<DetailRow>();
            void Add(string label, object? v)
            {
                var s = v switch
                {
                    null => null,
                    double d => d.ToString("0.####", CultureInfo.InvariantCulture),
                    _ => v.ToString(),
                };
                if (!string.IsNullOrWhiteSpace(s)) rows.Add(new DetailRow(label, s!));
            }
            Add("Detected", DateTimeText);
            Add("Category", CategoryName);
            Add("Severity", Severity);
            Add("Action", Action);
            Add("Detected by", Detector);
            Add("Device", Origin);
            if (Direction != TrafficDirection.Unknown) Add("Direction", Direction);
            Add("Source IP", SourceIp);
            Add("Source port", SourcePort);
            Add("Protocol", Protocol);
            Add("Local address", LocalIp is null ? null : LocalPort is > 0 ? $"{LocalIp}:{LocalPort}" : LocalIp);
            Add("Domain", Domain);
            Add("URL", Url);
            Add("Reverse DNS", ReverseDns);
            Add("MAC address", MacAddress);
            Add("Country", Country is null ? null : $"{Country} ({CountryCode})");
            Add("Region", Region);
            Add("City", City);
            if (Latitude is not null && Longitude is not null) Add("Coordinates", $"{Latitude:0.###}, {Longitude:0.###}");
            Add("ASN", Asn is null ? null : $"AS{Asn}");
            Add("Network owner", AsnOrg);
            Add("ISP", Isp);
            Add("Usage type", UsageType);
            Add("AbuseIPDB score", AbuseScore is null ? null : $"{AbuseScore}% ({AbuseReports ?? 0} reports)");
            Add("Tor exit node", IsTor == true ? "Yes" : null);
            Add("Process", ProcessName is null ? null : ProcessId is > 0 ? $"{ProcessName} (PID {ProcessId})" : ProcessName);
            Add("User", UserName);
            Add("File", FilePath);
            Add("SHA-256", FileHash);
            Add("Malware family", MalwareFamily);
            Add("Intel source", IntelSource);
            if (Extra is not null) foreach (var kv in Extra) Add(kv.Key, kv.Value);
            return rows;
        }
    }

    /// <summary>Key used to suppress repeat notifications for the same threat.</summary>
    [JsonIgnore] public string DedupeKey => $"{Category}|{SourceIp}|{Domain}|{FileHash}|{Title}";

    public string ToClipboardText()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"ThreatX — {Title}");
        if (!string.IsNullOrEmpty(Description)) sb.AppendLine(Description);
        sb.AppendLine();
        foreach (var r in Details) sb.AppendLine($"{r.Label}: {r.Value}");
        return sb.ToString();
    }
}

public sealed record DetailRow(string Label, string Value);

public static class Json
{
    public static readonly JsonSerializerOptions Options = Create(false);
    public static readonly JsonSerializerOptions Indented = Create(true);

    private static JsonSerializerOptions Create(bool indented)
    {
        var o = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            WriteIndented = indented,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        };
        o.Converters.Add(new JsonStringEnumConverter());
        return o;
    }
}
