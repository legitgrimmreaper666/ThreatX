using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Text.RegularExpressions;
using ThreatX.Core;

namespace ThreatX.Detectors;

/// <summary>Microsoft Defender detections (Defender Operational event log).</summary>
public sealed partial class DefenderDetector : DetectorBase
{
    private EventLogSubscription? _sub;

    public DefenderDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Defender";
    public override string Description => "Malware found by Microsoft Defender";
    public override bool IsEnabled(AppSettings s) => s.EnableDefender;

    public override void Start()
    {
        // 1116 = malware detected, 1117 = action taken, 1015 = suspicious behaviour, 1006 = legacy detection
        _sub = new EventLogSubscription("Microsoft-Windows-Windows Defender/Operational",
            "*[System[(EventID=1006 or EventID=1015 or EventID=1116 or EventID=1117)]]", OnEvent);
        Status = "Running";
    }

    private void OnEvent(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        var e = FromDefenderData(r.Id, d);
        e.TimestampUtc = r.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;
        _ = ResolveAndReport(e);
    }

    private async Task ResolveAndReport(ThreatEvent e)
    {
        if (e.Domain is not null && e.SourceIp is null) e.SourceIp = await NetUtil.ResolveAsync(e.Domain);
        Report(e);
    }

    /// <summary>Builds a ThreatEvent from Defender's event fields. Public for unit tests.</summary>
    public static ThreatEvent FromDefenderData(int eventId, IReadOnlyDictionary<string, string> d)
    {
        string? Get(string k) => d.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;
        var threat = Get("Threat Name") ?? "Unknown threat";
        var path = Get("Path");
        var url = path is null ? null : UrlRegex().Match(path) is { Success: true } m ? m.Value : null;
        var file = path is null ? null : FileRegex().Match(path) is { Success: true } f ? f.Groups[1].Value.Trim() : null;
        var sevName = Get("Severity Name") ?? "";
        var sev = sevName switch
        {
            "Severe" => Severity.Critical,
            "High" => Severity.High,
            "Moderate" => Severity.Medium,
            "Low" => Severity.Low,
            _ => Severity.High,
        };
        var action = Get("Action Name");
        var e = new ThreatEvent
        {
            Category = ThreatCategory.Malware,
            Severity = eventId == 1117 ? Severity.Info : sev,
            Title = eventId switch
            {
                1117 => $"Defender took action on {threat}",
                1015 => $"Suspicious behaviour: {threat}",
                _ => $"Malware detected: {threat}",
            },
            Description = $"Microsoft Defender reported {threat} ({Get("Category Name") ?? "threat"}, severity {sevName}).",
            MalwareFamily = threat,
            FilePath = file ?? path,
            Url = url,
            Domain = NetUtil.HostOf(url),
            ProcessName = Get("Process Name"),
            UserName = Get("Detection User"),
            IntelSource = "Microsoft Defender",
            Action = action ?? (eventId == 1116 ? "Detected" : "Reported"),
            Extra = new()
            {
                ["Defender threat ID"] = Get("Threat ID") ?? "",
                ["Detection origin"] = Get("Origin Name") ?? "",
                ["Detection source"] = Get("Source Name") ?? "",
            },
        };
        if (e.Domain is not null && IPAddress.TryParse(e.Domain, out _)) e.SourceIp = e.Domain;
        e.Extra = e.Extra.Where(kv => kv.Value.Length > 0).ToDictionary(kv => kv.Key, kv => kv.Value);
        return e;
    }

    [GeneratedRegex(@"https?://[^\s|;]+", RegexOptions.IgnoreCase)]
    private static partial Regex UrlRegex();

    [GeneratedRegex(@"(?:file|webfile|containerfile):_([^|;]+)", RegexOptions.IgnoreCase)]
    private static partial Regex FileRegex();

    public override void Dispose()
    {
        _sub?.Dispose();
        base.Dispose();
    }
}

/// <summary>Windows Security log: failed sign-ins, brute force, account and group changes, cleared logs.</summary>
public sealed class SecurityLogDetector : DetectorBase
{
    private EventLogSubscription? _sub;
    private readonly ConcurrentDictionary<string, List<DateTime>> _failures = new();
    private readonly ConcurrentDictionary<string, DateTime> _bruteReported = new();

    public SecurityLogDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Windows sign-ins";
    public override string Description => "Failed logons, brute force, new admins, cleared logs";
    public override bool IsEnabled(AppSettings s) => s.EnableSecurityLog;

    public override void Start()
    {
        _sub = new EventLogSubscription("Security",
            "*[System[(EventID=4625 or EventID=4720 or EventID=4732 or EventID=4740 or EventID=1102)]]", OnEvent);
        Status = "Running";
    }

    private void OnEvent(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        string? Get(string k) => d.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v) && v != "-" ? v : null;
        var when = r.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;
        switch (r.Id)
        {
            case 4625:
                HandleFailedLogon(when, Get("IpAddress"), Get("IpPort"), Get("TargetUserName"), Get("TargetDomainName"),
                    Get("LogonType"), Get("WorkstationName"), Get("ProcessName"), Get("Status"), Get("SubStatus"));
                break;
            case 4720:
                Report(new ThreatEvent
                {
                    TimestampUtc = when, Category = ThreatCategory.AccountChange, Severity = Severity.Medium,
                    Title = $"New user account created: {Get("TargetUserName")}",
                    Description = $"Account '{Get("TargetUserName")}' was created by {Get("SubjectUserName")}. If you didn't do this, someone may have taken control of this PC.",
                    UserName = Get("SubjectUserName"),
                });
                break;
            case 4732:
                var isAdmins = Get("TargetSid") == "S-1-5-32-544";
                Report(new ThreatEvent
                {
                    TimestampUtc = when, Category = ThreatCategory.AccountChange, Severity = isAdmins ? Severity.High : Severity.Low,
                    Title = isAdmins ? "Account added to Administrators" : $"Account added to group {Get("TargetUserName")}",
                    Description = $"{Get("MemberName") ?? Get("MemberSid")} was added to '{Get("TargetUserName")}' by {Get("SubjectUserName")}.",
                    UserName = Get("SubjectUserName"),
                });
                break;
            case 4740:
                Report(new ThreatEvent
                {
                    TimestampUtc = when, Category = ThreatCategory.AccountChange, Severity = Severity.Medium,
                    Title = $"Account locked out: {Get("TargetUserName")}",
                    Description = $"Too many wrong passwords for '{Get("TargetUserName")}' (from computer {Get("TargetDomainName")}).",
                    UserName = Get("TargetUserName"),
                });
                break;
            case 1102:
                Report(new ThreatEvent
                {
                    TimestampUtc = when, Category = ThreatCategory.LogTampering, Severity = Severity.High,
                    Title = "Security log was cleared",
                    Description = "The Windows Security event log was wiped. Attackers do this to hide what they did. If you didn't clear it, investigate.",
                });
                break;
        }
    }

    private void HandleFailedLogon(DateTime when, string? ip, string? port, string? user, string? domain, string? logonType,
        string? workstation, string? process, string? status, string? subStatus)
    {
        var remote = ip is not null && ip != "127.0.0.1" && ip != "::1";
        var reason = subStatus switch
        {
            "0xc0000064" => "user name does not exist",
            "0xc000006a" => "wrong password",
            "0xc0000234" => "account locked",
            "0xc0000072" => "account disabled",
            "0xc000006f" => "outside allowed hours",
            _ => status ?? "unknown",
        };
        var typeText = logonType switch
        {
            "2" => "at the keyboard", "3" => "over the network (file sharing/SMB)", "7" => "unlock screen",
            "8" => "network, clear-text", "10" => "Remote Desktop", "11" => "cached credentials", _ => $"type {logonType}",
        };

        var e = new ThreatEvent
        {
            TimestampUtc = when,
            Category = ThreatCategory.BruteForce,
            Severity = remote ? Severity.Low : Severity.Info,
            Title = remote ? $"Failed sign-in from {ip}" : "Failed sign-in on this PC",
            Description = $"Sign-in as '{(domain is null ? "" : domain + "\\")}{user}' failed ({reason}), {typeText}.",
            SourceIp = remote ? ip : null,
            SourcePort = int.TryParse(port, out var p) && p > 0 ? p : null,
            Direction = remote ? TrafficDirection.Inbound : TrafficDirection.Local,
            UserName = user,
            ProcessName = process is null ? null : Path.GetFileName(process),
            Extra = workstation is null ? null : new() { ["Workstation"] = workstation },
        };
        Report(e);

        // Brute force: 5+ failures from the same source within 10 minutes.
        var key = ip ?? "local";
        var list = _failures.GetOrAdd(key, _ => new List<DateTime>());
        int count;
        lock (list)
        {
            list.Add(when);
            list.RemoveAll(t => when - t > TimeSpan.FromMinutes(10));
            count = list.Count;
        }
        if (count >= 5 && (!_bruteReported.TryGetValue(key, out var last) || when - last > TimeSpan.FromMinutes(30)))
        {
            _bruteReported[key] = when;
            Report(new ThreatEvent
            {
                TimestampUtc = when,
                Category = ThreatCategory.BruteForce,
                Severity = remote && NetUtil.IsPublic(ip) ? Severity.Critical : Severity.High,
                Title = remote ? $"Brute-force attack from {ip}" : "Repeated failed sign-ins on this PC",
                Description = $"{count} failed sign-ins in 10 minutes (latest user '{user}', {typeText}). Someone may be guessing passwords.",
                SourceIp = remote ? ip : null,
                Direction = remote ? TrafficDirection.Inbound : TrafficDirection.Local,
                UserName = user,
                Extra = new() { ["Attempts (10 min)"] = count.ToString() },
            });
        }
    }

    public override void Dispose()
    {
        _sub?.Dispose();
        base.Dispose();
    }
}

/// <summary>
/// Every DNS lookup made by this PC (DNS-Client Operational log) is checked against malicious and
/// phishing domain lists. Also runs periodic DNS-hijacking checks.
/// </summary>
public sealed class DnsDetector : DetectorBase
{
    private EventLogSubscription? _sub;
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();

    public DnsDetector(ThreatEngine e) : base(e) { }
    public override string Name => "DNS";
    public override string Description => "Domain lookups vs. malware/phishing lists; DNS hijack checks";
    public override bool IsEnabled(AppSettings s) => s.EnableDns || s.EnableDnsHijackCheck;

    public override void Start()
    {
        if (Settings.EnableDns)
        {
            // 3008 = query completed (has QueryName and QueryResults)
            _sub = new EventLogSubscription("Microsoft-Windows-DNS-Client/Operational", "*[System[(EventID=3008)]]", OnEvent);
        }
        if (Settings.EnableDnsHijackCheck) Loop(TimeSpan.FromMinutes(30), () => HijackCheck().GetAwaiter().GetResult(), TimeSpan.FromMinutes(1));
        Status = "Running";
    }

    private void OnEvent(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        if (!d.TryGetValue("QueryName", out var name) || string.IsNullOrWhiteSpace(name)) return;
        name = name.TrimEnd('.').ToLowerInvariant();
        var ips = ParseResults(d.TryGetValue("QueryResults", out var res) ? res : "");
        foreach (var ip in ips) Engine.DnsNames[ip] = name;

        var hit = Engine.Intel.MatchDomain(name);
        if (hit is null) return;
        if (_reported.TryGetValue(name, out var last) && DateTime.UtcNow - last < TimeSpan.FromHours(1)) return;
        _reported[name] = DateTime.UtcNow;

        var pid = r.ProcessId ?? 0;
        var category = hit.Category is ThreatCategory.MaliciousIP ? ThreatCategory.MaliciousDomain : hit.Category;
        Report(new ThreatEvent
        {
            TimestampUtc = r.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow,
            Category = category,
            Severity = hit.Severity,
            Title = category == ThreatCategory.Phishing ? $"Phishing site visited: {name}" : $"Malicious domain contacted: {name}",
            Description = $"This PC looked up {name}, which is listed by {hit.Source}" + (hit.ThreatName is null ? "." : $" as: {hit.ThreatName}."),
            Domain = name,
            SourceIp = ips.FirstOrDefault(NetUtil.IsPublic),
            Direction = TrafficDirection.Outbound,
            ProcessId = pid > 0 ? pid : null,
            ProcessName = NetUtil.ProcessName(pid),
            IntelSource = hit.Source,
            MalwareFamily = hit.ThreatName,
            Protocol = "DNS",
        });
    }

    /// <summary>QueryResults looks like "::ffff:93.184.216.34;2606:2800::1;type:5 cname.example.net;".</summary>
    public static List<string> ParseResults(string results)
    {
        var list = new List<string>();
        foreach (var part in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IPAddress.TryParse(part, out var ip)) list.Add(NetUtil.Normalize(ip));
        }
        return list;
    }

    /// <summary>
    /// Asks the system resolver for names whose real answers never change. Wrong answers mean
    /// something between you and the internet is rewriting DNS.
    /// </summary>
    private async Task HijackCheck()
    {
        var expected = new Dictionary<string, string[]>
        {
            ["one.one.one.one"] = new[] { "1.1.1.1", "1.0.0.1" },
            ["dns.google"] = new[] { "8.8.8.8", "8.8.4.4" },
        };
        foreach (var (host, good) in expected)
        {
            IPAddress[] answers;
            try { answers = await Dns.GetHostAddressesAsync(host, System.Net.Sockets.AddressFamily.InterNetwork); }
            catch { continue; } // offline
            if (answers.Length == 0) continue;
            var got = answers.Select(a => a.ToString()).ToArray();
            if (!got.Any(good.Contains))
            {
                Report(new ThreatEvent
                {
                    Category = ThreatCategory.DnsHijack,
                    Severity = Severity.High,
                    Title = $"DNS answer for {host} was altered",
                    Description = $"{host} should resolve to {string.Join(" / ", good)} but your DNS returned {string.Join(", ", got)}. Your router or network DNS may be hijacked.",
                    Domain = host,
                    SourceIp = got.FirstOrDefault(),
                    Protocol = "DNS",
                });
            }
        }

        // NXDOMAIN rewriting: a random name must not exist.
        var random = $"threatx-check-{Guid.NewGuid():N}.com";
        try
        {
            var a = await Dns.GetHostAddressesAsync(random);
            if (a.Length > 0)
            {
                Report(new ThreatEvent
                {
                    Category = ThreatCategory.DnsHijack,
                    Severity = Severity.Medium,
                    Title = "DNS is answering for domains that don't exist",
                    Description = $"A made-up domain resolved to {a[0]}. Some ISPs do this for ads, but it is also a sign of DNS hijacking.",
                    Domain = random,
                    SourceIp = a[0].ToString(),
                    Protocol = "DNS",
                });
            }
        }
        catch { /* expected: host not found */ }
    }

    public override void Dispose()
    {
        _sub?.Dispose();
        base.Dispose();
    }
}
