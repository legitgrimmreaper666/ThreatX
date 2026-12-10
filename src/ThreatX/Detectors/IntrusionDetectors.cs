using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using System.Formats.Tar;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ThreatX.Core;

namespace ThreatX.Detectors;

internal static class IdsEvents
{
    /// <summary>Turns a process-rule hit into a timeline event.</summary>
    public static ThreatEvent FromHit(ProcessInfo p, RuleHit h, string detector)
    {
        var sha = p.Hashes is null ? null : Regex.Match(p.Hashes, "SHA256=([A-Fa-f0-9]{64})") is { Success: true } m ? m.Groups[1].Value.ToLowerInvariant() : null;
        var extra = new Dictionary<string, string>
        {
            ["Command line"] = ProcessRules.Truncate(p.CommandLine, 2000),
            ["Rule"] = h.RuleId,
            ["MITRE ATT&CK"] = h.Mitre,
            ["Seen by"] = p.Source,
        };
        if (!string.IsNullOrEmpty(p.ParentImage)) extra["Parent process"] = p.ParentPid > 0 ? $"{p.ParentImage} (PID {p.ParentPid})" : p.ParentImage!;
        if (!string.IsNullOrEmpty(p.ParentCommandLine)) extra["Parent command line"] = ProcessRules.Truncate(p.ParentCommandLine, 1000);
        return new ThreatEvent
        {
            Category = h.Category,
            Severity = h.Severity,
            Title = h.Title,
            Description = h.Description,
            Detector = detector,
            Direction = TrafficDirection.Local,
            ProcessName = p.Name,
            ProcessId = p.Pid > 0 ? p.Pid : null,
            FilePath = p.Image,
            FileHash = sha,
            UserName = p.User,
            IntelSource = "ThreatX intrusion rules",
            Extra = extra,
        };
    }

    public static int ParseInt(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return 0;
        s = s.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return int.TryParse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var h) ? h : 0;
        return int.TryParse(s, out var v) ? v : 0;
    }

    public static string? Get(IReadOnlyDictionary<string, string> d, string key) =>
        d.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) && v != "-" ? v : null;
}

/// <summary>
/// Reads Microsoft Sysmon (standalone, or the built-in Windows 11 feature) — the richest source of
/// "what happened after a break-in": process launches, LSASS access, code injection, startup entries,
/// unsigned drivers, WMI persistence and process tampering.
/// </summary>
public sealed class SysmonDetector : DetectorBase
{
    /// <summary>True while Sysmon events are being received, so the Windows 4688 path doesn't duplicate them.</summary>
    public static volatile bool Active;

    private EventLogSubscription? _sub;
    private readonly ReconTracker _recon = new();
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();
    public long EventsSeen;

    public SysmonDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Sysmon (host IDS)";
    public override string Description => "Process, credential-theft, injection and persistence rules from Sysmon";
    public override bool IsEnabled(AppSettings s) => s.EnableSysmon;

    public override void Start()
    {
        try
        {
            _sub = new EventLogSubscription("Microsoft-Windows-Sysmon/Operational",
                "*[System[(EventID=1 or EventID=6 or EventID=8 or EventID=10 or EventID=11 or EventID=12 or EventID=13 or EventID=14 or EventID=19 or EventID=20 or EventID=21 or EventID=25)]]",
                OnEvent);
            Active = true;
            Status = "Running";
        }
        catch (Exception ex)
        {
            Active = false;
            Status = "Sysmon not installed (optional — see guide)";
            AppLog.Info("Sysmon channel not available: " + ex.Message);
        }
    }

    private void OnEvent(EventRecord r)
    {
        Interlocked.Increment(ref EventsSeen);
        var d = EventLogSubscription.Data(r);
        foreach (var e in Map(r.Id, d, _recon, DateTime.UtcNow))
        {
            e.TimestampUtc = r.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;
            var key = $"{e.Title}|{e.FilePath}|{e.Extra?.GetValueOrDefault("Command line")}";
            if (_reported.TryGetValue(key, out var last) && DateTime.UtcNow - last < TimeSpan.FromMinutes(10)) continue;
            _reported[key] = DateTime.UtcNow;
            Report(e);
        }
    }

    private static readonly HashSet<string> SuspiciousLsassAccess = new(StringComparer.OrdinalIgnoreCase)
    {
        "0x1010", "0x1410", "0x1438", "0x143a", "0x1418", "0x1f0fff", "0x1f1fff", "0x1f2fff", "0x1f3fff", "0x1fffff", "0x40", "0x1400",
    };

    private static bool Trusted(string? image)
    {
        if (string.IsNullOrEmpty(image)) return false;
        var i = image.ToLowerInvariant();
        return i.Contains(@"\windows\system32\") || i.Contains(@"\windows\syswow64\")
               || i.Contains(@"\programdata\microsoft\windows defender\") || i.Contains(@"\program files\windows defender")
               || i.Contains(@"\program files\microsoft security client") || i.EndsWith(@"\threatx.exe");
    }

    /// <summary>Maps one Sysmon event to zero or more threats. Public for unit tests.</summary>
    public static List<ThreatEvent> Map(int id, IReadOnlyDictionary<string, string> d, ReconTracker recon, DateTime now)
    {
        string? G(string k) => IdsEvents.Get(d, k);
        var list = new List<ThreatEvent>();
        ThreatEvent Ev(ThreatCategory cat, Severity sev, string title, string desc, string mitre, string? image, Dictionary<string, string>? extra = null)
        {
            var x = extra ?? new Dictionary<string, string>();
            x["MITRE ATT&CK"] = mitre;
            x["Seen by"] = "Sysmon";
            return new ThreatEvent
            {
                Category = cat, Severity = sev, Title = title, Description = desc, Detector = "Sysmon (host IDS)",
                Direction = TrafficDirection.Local, FilePath = image, ProcessName = image is null ? null : ProcessInfo.FileName(image),
                ProcessId = IdsEvents.ParseInt(G("ProcessId") ?? G("SourceProcessId")) is var pid && pid > 0 ? pid : null,
                UserName = G("User") ?? G("SourceUser"), IntelSource = "ThreatX intrusion rules", Extra = x,
            };
        }

        switch (id)
        {
            case 1:
            {
                var p = new ProcessInfo(G("Image") ?? "", G("CommandLine") ?? "", G("ParentImage"), G("ParentCommandLine"), G("User"),
                    IdsEvents.ParseInt(G("ProcessId")), IdsEvents.ParseInt(G("ParentProcessId")), "Sysmon", G("OriginalFileName"), G("Hashes"));
                foreach (var h in ProcessRules.Evaluate(p)) list.Add(IdsEvents.FromHit(p, h, "Sysmon (host IDS)"));
                if (recon.Observe(p, now) is { } rh) list.Add(IdsEvents.FromHit(p, rh, "Sysmon (host IDS)"));
                break;
            }
            case 6 when string.Equals(G("Signed"), "false", StringComparison.OrdinalIgnoreCase):
                list.Add(Ev(ThreatCategory.DefenseEvasion, Severity.High, $"Unsigned driver loaded: {ProcessInfo.FileName(G("ImageLoaded") ?? "")}",
                    "A kernel driver without a valid signature was loaded. Rootkits load drivers like this to hide from security tools.",
                    "T1014 / T1543.003", G("ImageLoaded"), new() { ["Signature status"] = G("SignatureStatus") ?? "", ["Hashes"] = G("Hashes") ?? "" }));
                break;
            case 8 when !Trusted(G("SourceImage")):
                list.Add(Ev(ThreatCategory.DefenseEvasion, Severity.High, $"Code injection: {ProcessInfo.FileName(G("SourceImage") ?? "?")} → {ProcessInfo.FileName(G("TargetImage") ?? "?")}",
                    $"{G("SourceImage")} started a thread inside {G("TargetImage")}. Malware injects code into other programs to hide and to steal data.",
                    "T1055", G("SourceImage"), new() { ["Target process"] = G("TargetImage") ?? "", ["Start function"] = G("StartFunction") ?? "", ["Start module"] = G("StartModule") ?? "" }));
                break;
            case 10 when (G("TargetImage") ?? "").EndsWith(@"\lsass.exe", StringComparison.OrdinalIgnoreCase)
                         && !Trusted(G("SourceImage")) && SuspiciousLsassAccess.Contains(G("GrantedAccess") ?? ""):
                list.Add(Ev(ThreatCategory.CredentialTheft, Severity.Critical, $"{ProcessInfo.FileName(G("SourceImage") ?? "?")} read the memory of LSASS",
                    $"{G("SourceImage")} opened lsass.exe (where Windows keeps sign-in secrets) with access rights used by password-dumping tools ({G("GrantedAccess")}). Change your passwords from another device and run a Defender offline scan.",
                    "T1003.001", G("SourceImage"), new() { ["Granted access"] = G("GrantedAccess") ?? "" }));
                break;
            case 11:
            {
                var target = G("TargetFilename") ?? "";
                var t = target.ToLowerInvariant();
                if (t.Contains(@"\start menu\programs\startup\"))
                    list.Add(Ev(ThreatCategory.Persistence, Severity.Medium, $"File added to Startup folder: {ProcessInfo.FileName(target)}",
                        $"{G("Image")} placed {target} in a Startup folder, so it runs every time you sign in.", "T1547.001", G("Image"),
                        new() { ["File created"] = target }));
                else if (t.Contains(@"\windows\system32\tasks\") && !Trusted(G("Image")))
                    list.Add(Ev(ThreatCategory.Persistence, Severity.Medium, $"Scheduled task file written: {ProcessInfo.FileName(target)}",
                        $"{G("Image")} wrote a scheduled-task definition directly.", "T1053.005", G("Image"), new() { ["File created"] = target }));
                break;
            }
            case 12 or 13 or 14:
            {
                var key = G("TargetObject") ?? "";
                var k = key.ToLowerInvariant();
                var details = G("Details") ?? "";
                var dl = details.ToLowerInvariant();
                var autorun = k.Contains(@"\currentversion\run") || k.Contains(@"\policies\explorer\run") || k.EndsWith(@"\winlogon\shell")
                              || k.EndsWith(@"\winlogon\userinit") || (k.Contains("image file execution options") && k.EndsWith(@"\debugger"))
                              || (k.Contains(@"\services\") && k.EndsWith(@"\imagepath"));
                if (!autorun || (id == 12 && !k.Contains(@"\currentversion\run"))) break;
                if (G("EventType") is "DeleteValue" or "DeleteKey") break;
                if ((G("Image") ?? "").EndsWith(@"\threatx.exe", StringComparison.OrdinalIgnoreCase)) break;
                var bad = dl.Contains(@"\temp\") || dl.Contains(@"\appdata\local\temp") || dl.Contains(@"\users\public\") || dl.Contains("powershell")
                          || dl.Contains("mshta") || dl.Contains("rundll32") || dl.Contains("wscript") || dl.Contains("cmd.exe /c") || dl.Contains("regsvr32");
                var debuggerHijack = k.Contains("image file execution options");
                list.Add(Ev(ThreatCategory.Persistence, debuggerHijack || bad ? Severity.High : Severity.Low,
                    debuggerHijack ? $"Program hijack (IFEO debugger) set for {key.Split('\\').Reverse().Skip(1).FirstOrDefault()}" : "New auto-start registry entry",
                    $"{G("Image")} set {key} = {ProcessRules.Truncate(details, 300)}. " + (bad ? "It points at a script or temporary folder, which is typical of malware." : "Installers do this too; check you recognise it."),
                    debuggerHijack ? "T1546.012" : "T1547.001", G("Image"), new() { ["Registry key"] = key, ["Value"] = ProcessRules.Truncate(details, 1000) }));
                break;
            }
            case 19 or 20 or 21:
                list.Add(Ev(ThreatCategory.Persistence, Severity.High, "WMI event subscription created",
                    $"A WMI event {(id == 19 ? "filter" : id == 20 ? "consumer" : "binding")} was created ({G("Name") ?? G("Consumer")}). Fileless malware uses WMI subscriptions to run itself silently.",
                    "T1546.003", null, new() { ["Operation"] = G("Operation") ?? "", ["Details"] = ProcessRules.Truncate(G("Query") ?? G("Destination") ?? G("Filter") ?? "", 500) }));
                break;
            case 25 when !(G("Image") ?? "").Contains(@"\Program Files", StringComparison.OrdinalIgnoreCase):
                list.Add(Ev(ThreatCategory.DefenseEvasion, Severity.High, $"Process tampering detected: {ProcessInfo.FileName(G("Image") ?? "?")}",
                    $"Sysmon saw {G("Image")} being hollowed out or replaced in memory ({G("Type")}), a technique malware uses to run inside a legitimate program.",
                    "T1055.012", G("Image")));
                break;
        }
        return list;
    }

    public override void Dispose()
    {
        _sub?.Dispose();
        Active = false;
        base.Dispose();
    }
}

/// <summary>
/// Host intrusion detection from Windows' own logs (no extra software): process launches (4688) when Sysmon
/// isn't installed, new services, new scheduled tasks, Remote Desktop / network sign-ins, Defender being
/// switched off or excluded, malicious PowerShell script blocks and new inbound firewall rules.
/// </summary>
public sealed class HostIntrusionDetector : DetectorBase
{
    private readonly List<EventLogSubscription> _subs = new();
    private readonly ReconTracker _recon = new();
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();

    public HostIntrusionDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Host intrusion (Windows logs)";
    public override string Description => "New services/tasks, RDP sign-ins, Defender tampering, malicious PowerShell, process rules";
    public override bool IsEnabled(AppSettings s) => s.EnableHostIntrusion;

    public override void Start()
    {
        var ok = new List<string>();
        void Sub(string log, string xpath, Action<EventRecord> handler, string label)
        {
            try { _subs.Add(new EventLogSubscription(log, xpath, handler)); ok.Add(label); }
            catch (Exception ex) { AppLog.Warn($"{Name}: cannot watch {log}: {ex.Message}"); }
        }
        Sub("Security", "*[System[(EventID=4688 or EventID=4698)]]", OnSecurity, "processes/tasks");
        Sub("Security", "*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']]", OnLogon, "sign-ins");
        Sub("System", "*[System[(EventID=7045 or EventID=104)]]", OnSystem, "services");
        Sub("Microsoft-Windows-Windows Defender/Operational", "*[System[(EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012)]]", OnDefender, "Defender");
        Sub("Microsoft-Windows-PowerShell/Operational", "*[System[(EventID=4104)]]", OnPowerShell, "PowerShell");
        Sub("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "*[System[(EventID=2004 or EventID=2097)]]", OnFirewallRule, "firewall rules");
        Status = ok.Count == 0 ? "Error: no Windows logs available" : $"Watching {string.Join(", ", ok)}";
    }

    private void Emit(ThreatEvent e, EventRecord r, string key, TimeSpan window)
    {
        if (_reported.TryGetValue(key, out var last) && DateTime.UtcNow - last < window) return;
        _reported[key] = DateTime.UtcNow;
        e.TimestampUtc = r.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow;
        Report(e);
    }

    private void OnSecurity(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        string? G(string k) => IdsEvents.Get(d, k);
        if (r.Id == 4688)
        {
            if (SysmonDetector.Active) return; // Sysmon gives the same and more
            var p = new ProcessInfo(G("NewProcessName") ?? "", G("CommandLine") ?? "", G("ParentProcessName"), null,
                G("SubjectUserName"), IdsEvents.ParseInt(G("NewProcessId")), IdsEvents.ParseInt(G("ProcessId")), "Windows Security log (4688)");
            var hits = ProcessRules.Evaluate(p);
            if (_recon.Observe(p, DateTime.UtcNow) is { } rh) hits.Add(rh);
            foreach (var h in hits) Emit(IdsEvents.FromHit(p, h, Name), r, $"{h.RuleId}|{p.CommandLine}", TimeSpan.FromMinutes(10));
        }
        else if (r.Id == 4698)
        {
            var task = G("TaskName") ?? "?";
            if (task.TrimStart('\\').StartsWith("ThreatX", StringComparison.OrdinalIgnoreCase)) return;
            var xml = G("TaskContent") ?? "";
            var cmd = Regex.Match(xml, "<Command>(.*?)</Command>", RegexOptions.Singleline).Groups[1].Value;
            var args = Regex.Match(xml, "<Arguments>(.*?)</Arguments>", RegexOptions.Singleline).Groups[1].Value;
            var full = WebUtility.HtmlDecode($"{cmd} {args}".Trim());
            var fl = full.ToLowerInvariant();
            var bad = fl.Contains(@"\temp\") || fl.Contains(@"\appdata\") || fl.Contains(@"\users\public\") || fl.Contains("powershell")
                      || fl.Contains("mshta") || fl.Contains("rundll32") || fl.Contains("wscript") || fl.Contains("http");
            if (!bad && Settings.IgnoreTrustedPersistence && PersistenceFilter.IsTrustedTask(task, full)) return;
            if (!bad && PersistenceFilter.IsIgnored(Settings.IgnoredPersistence, task, full)) return;
            Emit(new ThreatEvent
            {
                Category = ThreatCategory.Persistence, Severity = bad ? Severity.High : Severity.Low,
                Title = $"Scheduled task created: {task}",
                Description = $"{G("SubjectUserName")} created a task that runs: {ProcessRules.Truncate(full, 300)}. " +
                              (bad ? "It runs a script or something from a temporary folder — typical of malware staying on a PC." : "Software updaters do this too; check you recognise it."),
                UserName = G("SubjectUserName"), Direction = TrafficDirection.Local,
                Extra = new() { ["Task"] = task, ["Runs"] = ProcessRules.Truncate(full, 1000), ["MITRE ATT&CK"] = "T1053.005" },
            }, r, "task|" + task, TimeSpan.FromMinutes(30));
        }
    }

    private void OnLogon(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        string? G(string k) => IdsEvents.Get(d, k);
        var type = G("LogonType");
        var ip = G("IpAddress");
        if (ip is null || ip is "127.0.0.1" or "::1") return;
        var isPublic = NetUtil.IsPublic(ip);
        if (type == "3" && !isPublic) return; // ordinary file sharing on your own network
        var user = $"{G("TargetDomainName")}\\{G("TargetUserName")}";
        Emit(new ThreatEvent
        {
            Category = ThreatCategory.RemoteAccess,
            Severity = isPublic ? Severity.High : Severity.Low,
            Title = type == "10" ? $"Remote Desktop sign-in from {ip}" : $"Network sign-in from the internet: {ip}",
            Description = $"'{user}' signed in {(type == "10" ? "with Remote Desktop" : "over the network")} from {ip}" +
                          (isPublic ? ". This came from the internet. If it wasn't you, disconnect the PC and change the password immediately." : " on your local network."),
            SourceIp = ip, SourcePort = IdsEvents.ParseInt(G("IpPort")) is var port && port > 0 ? port : null,
            Direction = TrafficDirection.Inbound, UserName = user, Action = "Allowed (successful sign-in)",
            Protocol = type == "10" ? "RDP" : G("AuthenticationPackageName"),
            Extra = new() { ["Workstation"] = G("WorkstationName") ?? "", ["MITRE ATT&CK"] = type == "10" ? "T1021.001" : "T1078" },
        }, r, $"logon|{ip}|{user}", TimeSpan.FromMinutes(30));
    }

    private void OnSystem(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        string? G(string k) => IdsEvents.Get(d, k);
        if (r.Id == 104)
        {
            Emit(new ThreatEvent
            {
                Category = ThreatCategory.LogTampering, Severity = Severity.High, Title = "A Windows event log was cleared",
                Description = $"The {G("Channel") ?? "System/application"} log was cleared by {G("SubjectUserName") ?? "someone"}. Attackers clear logs to hide what they did.",
                UserName = G("SubjectUserName"), Extra = new() { ["MITRE ATT&CK"] = "T1070.001" },
            }, r, "clear|" + G("Channel"), TimeSpan.FromMinutes(10));
            return;
        }
        var name = G("ServiceName") ?? "?";
        var path = G("ImagePath") ?? "";
        var pl = path.ToLowerInvariant();
        var bad = pl.Contains(@"\temp\") || pl.Contains(@"\appdata\") || pl.Contains(@"\users\public\") || pl.Contains(@"\downloads\")
                  || pl.Contains("powershell") || pl.Contains("cmd.exe /c") || pl.Contains("%comspec%") || pl.Contains("mshta") || pl.Contains("rundll32");
        if (!bad && Settings.IgnoreTrustedPersistence && PersistenceFilter.IsTrustedServicePath(path)) return;
        if (!bad && PersistenceFilter.IsIgnored(Settings.IgnoredPersistence, name, path)) return;
        Emit(new ThreatEvent
        {
            Category = ThreatCategory.Persistence, Severity = bad ? Severity.High : Severity.Low,
            Title = $"New Windows service installed: {name}",
            Description = $"A service '{name}' was installed to run {ProcessRules.Truncate(path, 300)} as {G("AccountName") ?? "?"}. " +
                          (bad ? "It runs from a temporary/user folder or through a script — a strong sign of an intruder (e.g. PsExec, remote-access tools)." : "Drivers and software installers create services too; check you recognise it."),
            FilePath = path, Direction = TrafficDirection.Local,
            Extra = new() { ["Start type"] = G("StartType") ?? "", ["Service type"] = G("ServiceType") ?? "", ["MITRE ATT&CK"] = "T1543.003" },
        }, r, "svc|" + name, TimeSpan.FromHours(1));
    }

    private void OnDefender(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        string? G(string k) => IdsEvents.Get(d, k);
        if (r.Id == 5007)
        {
            var nv = G("New Value") ?? "";
            if (!nv.Contains("Exclusions", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(nv)) return;
            if (!string.IsNullOrEmpty(G("Old Value")) && !nv.Contains('=') && G("Old Value")!.Length > nv.Length) return; // removal
            Emit(new ThreatEvent
            {
                Category = ThreatCategory.DefenseEvasion, Severity = Severity.Medium,
                Title = "Microsoft Defender exclusion added",
                Description = $"Defender was told to skip: {ProcessRules.Truncate(nv, 300)}. Malware adds exclusions so it isn't scanned. Remove it in Windows Security → Virus & threat protection → Exclusions if you didn't add it.",
                Extra = new() { ["New value"] = nv, ["MITRE ATT&CK"] = "T1562.001" },
            }, r, "excl|" + nv, TimeSpan.FromHours(1));
            return;
        }
        var what = r.Id switch { 5001 => "real-time protection", 5010 => "spyware and unwanted-software scanning", _ => "virus scanning" };
        Emit(new ThreatEvent
        {
            Category = ThreatCategory.DefenseEvasion, Severity = Severity.High,
            Title = $"Microsoft Defender {what} was turned off",
            Description = $"Defender's {what} is now disabled. If you didn't do this (or install another antivirus), malware may have switched it off. Turn it back on in Windows Security.",
            Extra = new() { ["MITRE ATT&CK"] = "T1562.001" },
        }, r, "def|" + r.Id, TimeSpan.FromMinutes(30));
    }

    private void OnPowerShell(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        var script = IdsEvents.Get(d, "ScriptBlockText");
        if (script is null) return;
        foreach (var h in ProcessRules.EvaluateScriptBlock(script))
        {
            Emit(new ThreatEvent
            {
                Category = h.Category, Severity = h.Severity, Title = h.Title, Description = h.Description,
                Direction = TrafficDirection.Local, ProcessName = "powershell.exe",
                ProcessId = r.ProcessId is > 0 ? r.ProcessId : null, FilePath = IdsEvents.Get(d, "Path"),
                IntelSource = "ThreatX intrusion rules",
                Extra = new() { ["Script excerpt"] = ProcessRules.Truncate(script, 1500), ["Rule"] = h.RuleId, ["MITRE ATT&CK"] = h.Mitre, ["Seen by"] = "PowerShell script block logging" },
            }, r, $"{h.RuleId}|{script.GetHashCode()}", TimeSpan.FromMinutes(10));
        }
    }

    private void OnFirewallRule(EventRecord r)
    {
        var d = EventLogSubscription.Data(r);
        string? G(string k) => IdsEvents.Get(d, k);
        var rule = G("RuleName") ?? "?";
        if (rule.StartsWith("ThreatX", StringComparison.OrdinalIgnoreCase)) return;
        if (G("Direction") is not ("1" or "Inbound")) return;
        var app = G("ApplicationPath") ?? "any program";
        if (Settings.IgnoreTrustedPersistence && PersistenceFilter.IsStoreAppProgram(G("ApplicationPath"))) return;
        if (PersistenceFilter.IsIgnored(Settings.IgnoredPersistence, rule, G("ApplicationPath"))) return;
        Emit(new ThreatEvent
        {
            Category = ThreatCategory.DefenseEvasion, Severity = Severity.Low,
            Title = $"New inbound firewall rule: {rule}",
            Description = $"A rule letting the network reach {app} was added by {G("ModifyingApplication") ?? "a program"}. Games and apps do this, but so do backdoors that want to accept connections.",
            FilePath = G("ApplicationPath"), Direction = TrafficDirection.Inbound,
            Extra = new() { ["Local ports"] = G("LocalPorts") ?? "", ["Action"] = G("Action") ?? "", ["MITRE ATT&CK"] = "T1562.004" },
        }, r, "fw|" + rule, TimeSpan.FromHours(6));
    }

    public override void Dispose()
    {
        foreach (var s in _subs) s.Dispose();
        base.Dispose();
    }
}

/// <summary>
/// Network IDS: reads alerts from Suricata (https://suricata.io) running with the free Emerging Threats
/// Open ruleset (tens of thousands of exploit, malware and attack signatures), and keeps those rules updated.
/// </summary>
public sealed class SuricataDetector : DetectorBase
{
    private long _pos = -1;
    private string _partial = "";
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();
    public long AlertsSeen;

    public SuricataDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Suricata (network IDS)";
    public override string Description => "Emerging Threats signatures: exploits, malware traffic, attack tools";
    public override bool IsEnabled(AppSettings s) => s.EnableSuricata;

    public override void Start()
    {
        if (!File.Exists(Path.Combine(Settings.SuricataDir, "suricata.exe")) && !File.Exists(Settings.SuricataEvePath))
        {
            Status = "Suricata not installed (optional — see guide)";
            return;
        }
        Loop(TimeSpan.FromSeconds(2), Tail);
        if (Settings.AutoUpdateSuricataRules)
        {
            Loop(TimeSpan.FromHours(12), () =>
            {
                var rules = Path.Combine(Settings.SuricataDir, "rules", "suricata.rules");
                if (!File.Exists(rules) || DateTime.UtcNow - File.GetLastWriteTimeUtc(rules) > TimeSpan.FromDays(7))
                {
                    var result = UpdateRulesAsync(Settings).GetAwaiter().GetResult();
                    lock (Engine.State) Engine.State.SuricataRulesResult = result;
                    Engine.SaveState();
                }
            }, TimeSpan.FromMinutes(3));
        }
        Status = "Running";
    }

    private void Tail()
    {
        var path = Settings.SuricataEvePath;
        if (!File.Exists(path)) { Status = "Waiting for Suricata's eve.json (is the Suricata service running?)"; return; }
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (_pos < 0 || fs.Length < _pos) { _pos = _pos < 0 ? fs.Length : 0; _partial = ""; }
        if (fs.Length == _pos) { Status = $"Running — {AlertsSeen:N0} alerts so far"; return; }
        fs.Seek(_pos, SeekOrigin.Begin);
        var toRead = (int)Math.Min(fs.Length - _pos, 16 * 1024 * 1024);
        var buf = new byte[toRead];
        var read = fs.Read(buf, 0, toRead);
        _pos += read;
        var text = _partial + Encoding.UTF8.GetString(buf, 0, read);
        var lines = text.Split('\n');
        _partial = lines[^1];
        foreach (var line in lines.Take(lines.Length - 1))
        {
            if (!line.Contains("\"event_type\":\"alert\"")) continue;
            var e = ParseAlert(line);
            if (e is null) continue;
            Interlocked.Increment(ref AlertsSeen);
            var key = $"{e.Extra?.GetValueOrDefault("Signature ID")}|{e.SourceIp}";
            if (_reported.TryGetValue(key, out var last) && DateTime.UtcNow - last < TimeSpan.FromMinutes(10)) continue;
            _reported[key] = DateTime.UtcNow;
            Report(e);
        }
        Status = $"Running — {AlertsSeen:N0} alerts so far";
    }

    /// <summary>Parses one EVE JSON "alert" line. Public for unit tests.</summary>
    public static ThreatEvent? ParseAlert(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (S(root, "event_type") != "alert" || !root.TryGetProperty("alert", out var a)) return null;
            var sig = S(a, "signature") ?? "Suricata alert";
            var sid = a.TryGetProperty("signature_id", out var sidEl) ? sidEl.ToString() : "";
            var cat = S(a, "category") ?? "";
            var sevNum = a.TryGetProperty("severity", out var sv) && sv.TryGetInt32(out var n) ? n : 3;
            var src = S(root, "src_ip");
            var dst = S(root, "dest_ip");
            int? Port(string k) => root.TryGetProperty(k, out var p) && p.TryGetInt32(out var v) ? v : null;
            var srcPublic = NetUtil.IsPublic(src);
            var inbound = srcPublic || (!NetUtil.IsPublic(dst) && !srcPublic);
            var remote = inbound ? src : dst;
            var local = inbound ? dst : src;
            var sev = sevNum switch { 1 => Severity.High, 2 => Severity.Medium, _ => Severity.Low };
            var upper = sig.ToUpperInvariant();
            if (upper.StartsWith("ET INFO") || upper.StartsWith("ET POLICY") || upper.StartsWith("SURICATA ")) sev = sev > Severity.Low ? sev - 1 : Severity.Info;
            if (sevNum == 1 && (upper.Contains("EXPLOIT") || upper.Contains("MALWARE") || upper.Contains("TROJAN") || upper.Contains("CNC") || upper.Contains("RANSOM"))) sev = Severity.Critical;
            var category = upper.Contains("MALWARE") || upper.Contains("TROJAN") || upper.Contains("CNC") || upper.Contains("BOTCC")
                ? ThreatCategory.BotnetActivity
                : upper.Contains("SCAN") ? ThreatCategory.PortScan : ThreatCategory.IntrusionAttempt;
            var extra = new Dictionary<string, string> { ["Signature ID"] = sid, ["Rule category"] = cat, ["Seen by"] = "Suricata" };
            if (root.TryGetProperty("http", out var http))
            {
                if (S(http, "hostname") is { } h) extra["HTTP host"] = h;
                if (S(http, "url") is { } u) extra["HTTP URL"] = ProcessRules.Truncate(u, 500);
                if (S(http, "http_user_agent") is { } ua) extra["User agent"] = ProcessRules.Truncate(ua, 300);
            }
            if (S(root, "app_proto") is { } ap) extra["Application protocol"] = ap;
            if (S(a, "action") is { } act) extra["Suricata action"] = act;
            DateTime ts = DateTime.UtcNow;
            var tsText = S(root, "timestamp");
            if (tsText is not null && DateTimeOffset.TryParse(tsText.Split(' ')[0], CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dto)) ts = dto.UtcDateTime;
            return new ThreatEvent
            {
                TimestampUtc = ts,
                Category = category,
                Severity = sev,
                Title = sig,
                Description = $"Suricata matched '{sig}' ({cat}) on traffic {(inbound ? "from" : "to")} {remote}. These rules come from the Emerging Threats Open ruleset.",
                Detector = "Suricata (network IDS)",
                SourceIp = remote,
                SourcePort = inbound ? Port("src_port") : Port("dest_port"),
                LocalIp = local,
                LocalPort = inbound ? Port("dest_port") : Port("src_port"),
                Protocol = S(root, "proto"),
                Domain = extra.TryGetValue("HTTP host", out var hh) ? hh : null,
                Direction = inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound,
                IntelSource = "Suricata / Emerging Threats Open",
                MalwareFamily = category == ThreatCategory.BotnetActivity ? sig : null,
                Action = S(a, "action") == "blocked" ? "Blocked by Suricata" : "Detected",
                Extra = extra,
            };
        }
        catch (JsonException) { return null; }
    }

    private static string? S(JsonElement e, string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    /// <summary>
    /// Downloads the Emerging Threats Open ruleset that matches the installed Suricata version, combines it
    /// into rules\suricata.rules and restarts the Suricata service.
    /// </summary>
    public static async Task<string> UpdateRulesAsync(AppSettings s)
    {
        var exe = Path.Combine(s.SuricataDir, "suricata.exe");
        if (!File.Exists(exe)) return $"{DateTime.Now:g}: Suricata not found in {s.SuricataDir}";
        var (_, verOut) = NetUtil.Run(exe, "-V");
        var ver = Regex.Match(verOut, @"(\d+\.\d+\.\d+)").Groups[1].Value;
        var candidates = new[] { ver, "8.0.1", "7.0.3" }.Where(v => v.Length > 0).Distinct().ToList();
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("ThreatX/1.0");
        byte[]? archive = null;
        string? used = null;
        foreach (var v in candidates)
        {
            try
            {
                using var resp = await http.GetAsync($"https://rules.emergingthreats.net/open/suricata-{v}/emerging.rules.tar.gz");
                if (!resp.IsSuccessStatusCode) continue;
                archive = await resp.Content.ReadAsByteArrayAsync();
                used = v;
                break;
            }
            catch (Exception ex) { AppLog.Warn($"ET Open download for {v}: {ex.Message}"); }
        }
        if (archive is null) return $"{DateTime.Now:g}: could not download the Emerging Threats rules (tried {string.Join(", ", candidates)})";

        var sb = new StringBuilder();
        var files = 0;
        await using (var gz = new GZipStream(new MemoryStream(archive), CompressionMode.Decompress))
        {
            var tar = new TarReader(gz);
            TarEntry? entry;
            while ((entry = await tar.GetNextEntryAsync()) is not null)
            {
                if (!entry.Name.EndsWith(".rules", StringComparison.OrdinalIgnoreCase) || entry.DataStream is null) continue;
                using var reader = new StreamReader(entry.DataStream);
                sb.Append("# ---- ").AppendLine(ProcessInfo.FileName(entry.Name));
                sb.AppendLine(await reader.ReadToEndAsync());
                files++;
            }
        }
        var combined = sb.ToString();
        var rulesDir = Path.Combine(s.SuricataDir, "rules");
        Directory.CreateDirectory(rulesDir);
        var target = Path.Combine(rulesDir, "suricata.rules");
        if (File.Exists(target)) File.Copy(target, target + ".bak", true);
        await File.WriteAllTextAsync(target, combined);
        var active = combined.Split('\n').Count(l => l.StartsWith("alert ") || l.StartsWith("drop "));

        var (_, q) = NetUtil.Run("sc", "query suricata");
        var restarted = "";
        if (q.Contains("SERVICE_NAME", StringComparison.OrdinalIgnoreCase))
        {
            NetUtil.Run("net", "stop suricata", 60_000);
            var (code, _) = NetUtil.Run("net", "start suricata", 60_000);
            restarted = code == 0 ? ", Suricata service restarted" : ", but the Suricata service did not restart (check its configuration)";
        }
        var result = $"{DateTime.Now:g}: installed {active:N0} active rules from {files} files (ET Open for Suricata {used}){restarted}";
        AppLog.Info("Suricata rules: " + result);
        return result;
    }
}

/// <summary>
/// Learns what's normal for this PC (which programs go online, which countries they talk to, which
/// ports are open) and flags departures from it. Also flags connections on ports favoured by hacking tools.
/// </summary>
public sealed class AnomalyDetector : DetectorBase
{
    public sealed class ProcBaseline
    {
        public DateTime FirstSeenUtc { get; set; }
        public HashSet<string> Countries { get; set; } = new();
    }

    public sealed class Baseline
    {
        public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
        public Dictionary<string, ProcBaseline> Processes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Listening { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Countries { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private static readonly HashSet<int> HackerPorts = new() { 4444, 4445, 1337, 31337, 6666, 6667, 6668, 6669, 6697, 12345, 54321, 9001, 9030, 2222, 5554, 1080 };
    private static readonly HashSet<string> SystemListeners = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe", "System", "System Idle",
    };

    private static string BaselineFile => Path.Combine(Paths.DataDir, "anomaly-baseline.json");
    private Baseline _baseline = new();
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();

    public AnomalyDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Anomaly detection";
    public override string Description => "Learns normal behaviour; flags new programs online, new countries, new open ports, hacker-tool ports";
    public override bool IsEnabled(AppSettings s) => s.EnableAnomaly && s.EnableConnections;

    public override void Start()
    {
        try
        {
            if (File.Exists(BaselineFile))
                _baseline = JsonSerializer.Deserialize<Baseline>(File.ReadAllText(BaselineFile), Json.Options) ?? new Baseline();
        }
        catch (Exception ex) { AppLog.Error("Anomaly baseline unreadable; starting fresh", ex); _baseline = new Baseline(); }
        Loop(TimeSpan.FromSeconds(30), Tick, TimeSpan.FromSeconds(20));
        UpdateStatus();
    }

    private void UpdateStatus()
    {
        var days = (DateTime.UtcNow - _baseline.StartedUtc).TotalDays;
        Status = days < Settings.AnomalyLearningDays
            ? $"Learning what's normal (day {Math.Floor(days) + 1} of {Settings.AnomalyLearningDays}, {_baseline.Processes.Count} programs seen)"
            : $"Watching ({_baseline.Processes.Count} known programs, {_baseline.Countries.Count} countries)";
    }

    private void Tick()
    {
        var conns = Engine.Connections;
        if (conns is null) return;
        var ignore = new HashSet<string>(Settings.AnomalyIgnoreProcesses, StringComparer.OrdinalIgnoreCase);
        List<ThreatEvent> events;
        bool changed;
        lock (_baseline)
            events = Evaluate(_baseline, conns.Snapshot, conns.Listening, DateTime.UtcNow, Settings.AnomalyLearningDays, ignore, out changed);
        foreach (var e in events)
        {
            var key = e.Title + "|" + e.SourceIp;
            if (_reported.TryGetValue(key, out var last) && DateTime.UtcNow - last < TimeSpan.FromHours(1)) continue;
            _reported[key] = DateTime.UtcNow;
            e.Detector = Name;
            Report(e);
        }
        if (changed)
        {
            lock (_baseline)
            {
                var tmp = BaselineFile + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(_baseline, Json.Options));
                File.Move(tmp, BaselineFile, true);
            }
        }
        UpdateStatus();
    }

    /// <summary>Compares current activity with the baseline and learns. Public and static for unit tests.</summary>
    public static List<ThreatEvent> Evaluate(Baseline b, IEnumerable<LiveConnection> conns, IEnumerable<ListeningPort> listens,
        DateTime now, int learningDays, ISet<string> ignore, out bool changed)
    {
        changed = false;
        var events = new List<ThreatEvent>();
        var learning = (now - b.StartedUtc).TotalDays < learningDays;

        foreach (var c in conns)
        {
            if (string.IsNullOrEmpty(c.CountryCode) || c.CountryCode == "LAN" || c.Process.StartsWith("PID ") || ignore.Contains(c.Process)) continue;

            if (c.Direction == "Out" && HackerPorts.Contains(c.RemotePort))
            {
                events.Add(new ThreatEvent
                {
                    Category = ThreatCategory.Anomaly, Severity = Severity.Medium,
                    Title = $"{c.Process} connected on hacker-tool port {c.RemotePort}",
                    Description = $"{c.Process} connected to {c.Remote} ({c.Country}). Port {c.RemotePort} is a default for tools like Metasploit, IRC botnets, Tor or backdoors. It can be legitimate, but it's worth checking.",
                    SourceIp = c.RemoteIp, SourcePort = c.RemotePort, ProcessName = c.Process, ProcessId = c.Pid,
                    Direction = TrafficDirection.Outbound, Protocol = "TCP",
                    Extra = new() { ["MITRE ATT&CK"] = "T1571" },
                });
            }

            if (!b.Processes.TryGetValue(c.Process, out var pb))
            {
                b.Processes[c.Process] = new ProcBaseline { FirstSeenUtc = now, Countries = new() { c.CountryCode } };
                b.Countries.Add(c.CountryCode);
                changed = true;
                if (!learning)
                    events.Add(new ThreatEvent
                    {
                        Category = ThreatCategory.Anomaly, Severity = Severity.Low,
                        Title = $"First time online: {c.Process}",
                        Description = $"{c.Process} connected to the internet for the first time since ThreatX started learning ({c.Remote}, {c.Country}, {c.Owner}). New software does this; malware does too.",
                        SourceIp = c.RemoteIp, SourcePort = c.RemotePort, ProcessName = c.Process, ProcessId = c.Pid,
                        Direction = c.Direction == "In" ? TrafficDirection.Inbound : TrafficDirection.Outbound, Protocol = "TCP",
                    });
                continue;
            }
            if (pb.Countries.Add(c.CountryCode))
            {
                changed = true;
                var newForPc = b.Countries.Add(c.CountryCode);
                if (!learning && (now - pb.FirstSeenUtc).TotalDays >= 3)
                    events.Add(new ThreatEvent
                    {
                        Category = ThreatCategory.Anomaly, Severity = newForPc ? Severity.Medium : Severity.Low,
                        Title = newForPc ? $"First connection ever to {c.Country}: {c.Process}" : $"{c.Process} contacted a new country",
                        Description = $"{c.Process} connected to {c.Remote} in {c.Country} ({c.Owner}), a country it has never contacted before" +
                                      (newForPc ? " — and no program on this PC has." : "."),
                        SourceIp = c.RemoteIp, SourcePort = c.RemotePort, ProcessName = c.Process, ProcessId = c.Pid,
                        Direction = c.Direction == "In" ? TrafficDirection.Inbound : TrafficDirection.Outbound, Protocol = "TCP",
                    });
            }
        }

        foreach (var l in listens)
        {
            if (l.Address is "127.0.0.1" or "::1" || l.Process.StartsWith("PID ") || ignore.Contains(l.Process)) continue;
            var system = SystemListeners.Contains(l.Process);
            if (system && l.Port >= 49152) continue; // Windows RPC dynamic ports
            var key = l.Port >= 49152 ? $"{l.Process}|high" : $"{l.Process}|{l.Port}";
            if (!b.Listening.Add(key)) continue;
            changed = true;
            if (!learning)
                events.Add(new ThreatEvent
                {
                    Category = ThreatCategory.Anomaly, Severity = system ? Severity.Low : Severity.Medium,
                    Title = $"New program accepting network connections: {l.Process} on port {l.Port}",
                    Description = $"{l.Process} (PID {l.Pid}) started listening on {l.Address}:{l.Port}, so other devices can connect to it. Backdoors and remote-access trojans do this; so do games, media servers and development tools.",
                    ProcessName = l.Process, ProcessId = l.Pid, LocalIp = l.Address, LocalPort = l.Port,
                    Direction = TrafficDirection.Inbound, Protocol = "TCP", Extra = new() { ["MITRE ATT&CK"] = "T1219 / T1571" },
                });
        }
        return events.Count > 10 ? events.Take(10).ToList() : events;
    }

    public void ResetBaseline()
    {
        lock (_baseline)
        {
            _baseline = new Baseline();
            try { File.Delete(BaselineFile); } catch { }
        }
        UpdateStatus();
    }
}
