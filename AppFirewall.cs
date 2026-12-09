using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ThreatX.Core;

public enum BlockDirection { Both, Outbound, Inbound }
public enum BlockProtocol { Any, TCP, UDP }

/// <summary>One per-app block created by ThreatX (may map to one or two Windows Firewall rules).</summary>
public sealed class AppBlockRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string ProgramPath { get; set; } = "";
    public BlockDirection Direction { get; set; } = BlockDirection.Both;
    public BlockProtocol Protocol { get; set; } = BlockProtocol.Any;
    /// <summary>Ports: remote ports for outbound, local ports for inbound. e.g. "80" or "80,8080" or "6000-6100". Empty = all.</summary>
    public string Ports { get; set; } = "";
    /// <summary>Remote IP or range (CIDR). Empty = any address.</summary>
    public string RemoteAddress { get; set; } = "";
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime? ExpiresUtc { get; set; }
    public string Reason { get; set; } = "";
    public bool Automatic { get; set; }

    public string RuleBaseName => $"ThreatX App Block {Id}";
    public string AppName => AppFirewall.FileName(ProgramPath);
    public string DirectionText => Direction switch { BlockDirection.Outbound => "Outgoing", BlockDirection.Inbound => "Incoming", _ => "All traffic" };
    public string ProtocolText => Protocol == BlockProtocol.Any ? "Any" : Protocol.ToString();
    public string PortsText => string.IsNullOrWhiteSpace(Ports) ? "All" : Ports;
    public string RemoteText => string.IsNullOrWhiteSpace(RemoteAddress) ? "Any address" : RemoteAddress;
    public string CreatedText => CreatedUtc.ToLocalTime().ToString("g");
    public string ExpiresText => ExpiresUtc is null ? "Never" : ExpiresUtc.Value.ToLocalTime().ToString("g");
    public string Summary
    {
        get
        {
            var parts = new List<string> { DirectionText.ToLowerInvariant() };
            if (Protocol != BlockProtocol.Any) parts.Add(Protocol.ToString());
            if (!string.IsNullOrWhiteSpace(Ports)) parts.Add($"port {Ports}");
            if (!string.IsNullOrWhiteSpace(RemoteAddress)) parts.Add($"to/from {RemoteAddress}");
            return $"{AppName}: {string.Join(", ", parts)}";
        }
    }
}

/// <summary>
/// Blocks individual programs with Windows Firewall rules named "ThreatX App Block &lt;id&gt;".
/// Rules are remembered in C:\ProgramData\ThreatX\app-blocks.json so they can be listed, expired and removed.
/// </summary>
public sealed class AppFirewall
{
    public delegate (int Code, string Output) Runner(string file, string args);

    private readonly Runner _run;
    private readonly string _file;
    private readonly object _gate = new();
    private List<AppBlockRule> _rules = new();

    public event Action? Changed;

    public AppFirewall(Runner? runner = null, string? storeFile = null)
    {
        _run = runner ?? ((f, a) => NetUtil.Run(f, a));
        _file = storeFile ?? Path.Combine(Paths.DataDir, "app-blocks.json");
        Load();
    }

    /// <summary>Programs whose network access must never be cut (Windows would break or ThreatX would blind itself).</summary>
    private static readonly HashSet<string> Forbidden = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe", "winlogon.exe",
        "dns.exe", "dnscache", "MsMpEng.exe", "NisSrv.exe", "MpDefenderCoreService.exe", "SecurityHealthService.exe",
        "threatx.exe", "wuauclt.exe", "TiWorker.exe", "TrustedInstaller.exe",
    };

    /// <summary>Returns null when the program can be blocked, otherwise the reason it can't.</summary>
    public static string? CannotBlock(string? programPath)
    {
        if (string.IsNullOrWhiteSpace(programPath)) return "No program path is known for this item.";
        if (programPath.Contains('"')) return "That program path is not valid.";
        var name = FileName(programPath);
        if (Forbidden.Contains(name))
            return $"{name} is a core Windows or security component. Blocking it would break your internet connection, Windows Update or your antivirus.";
        if (programPath.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase))
            return "Microsoft Store apps can't be blocked by program path yet. Use Windows Security → Firewall → Allow an app instead.";
        if (!programPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return "Only .exe programs can be blocked.";
        return null;
    }

    /// <summary>True for programs under C:\Windows that need an extra "are you sure?".</summary>
    public static bool IsWindowsComponent(string programPath) =>
        programPath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase);

    public static string? ValidatePorts(string ports)
    {
        if (string.IsNullOrWhiteSpace(ports)) return null;
        foreach (var part in ports.Split(',', StringSplitOptions.TrimEntries))
        {
            var m = Regex.Match(part, @"^(\d{1,5})(?:-(\d{1,5}))?$");
            if (!m.Success) return $"'{part}' is not a port or port range (examples: 80   80,443   6000-6100).";
            var a = int.Parse(m.Groups[1].Value);
            var b = m.Groups[2].Success ? int.Parse(m.Groups[2].Value) : a;
            if (a < 1 || b > 65535 || b < a) return $"'{part}' is outside 1–65535.";
        }
        return null;
    }

    public static string? ValidateAddress(string address)
    {
        if (string.IsNullOrWhiteSpace(address)) return null;
        var a = address.Trim();
        var ipPart = a.Split('/')[0];
        if (!IPAddress.TryParse(ipPart, out var ip)) return $"'{a}' is not an IP address or range (examples: 203.0.113.5   203.0.113.0/24).";
        if (a.Contains('/'))
        {
            var max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
            if (!int.TryParse(a.Split('/')[1], out var bits) || bits < 0 || bits > max) return $"'{a}' has an invalid range size.";
        }
        return null;
    }

    /// <summary>The netsh commands a rule needs. Public for unit tests.</summary>
    public static List<string> BuildCommands(AppBlockRule r)
    {
        var dirs = r.Direction switch
        {
            BlockDirection.Outbound => new[] { "out" },
            BlockDirection.Inbound => new[] { "in" },
            _ => new[] { "out", "in" },
        };
        var cmds = new List<string>();
        foreach (var d in dirs)
        {
            var args = $"advfirewall firewall add rule name=\"{r.RuleBaseName} ({d})\" dir={d} action=block program=\"{r.ProgramPath}\" enable=yes profile=any";
            var protocol = r.Protocol;
            if (protocol == BlockProtocol.Any && !string.IsNullOrWhiteSpace(r.Ports)) protocol = BlockProtocol.TCP; // ports need a protocol
            if (protocol != BlockProtocol.Any) args += $" protocol={protocol}";
            if (!string.IsNullOrWhiteSpace(r.Ports)) args += d == "out" ? $" remoteport={r.Ports.Replace(" ", "")}" : $" localport={r.Ports.Replace(" ", "")}";
            if (!string.IsNullOrWhiteSpace(r.RemoteAddress)) args += $" remoteip={r.RemoteAddress.Trim()}";
            args += $" description=\"Created by ThreatX: {Sanitize(r.Reason)}\"";
            cmds.Add(args);
        }
        return cmds;
    }

    private static string Sanitize(string? s)
    {
        var t = Regex.Replace(s ?? "", "[\"\r\n]", "'").Trim();
        return t.Length > 200 ? t[..200] : t;
    }

    /// <summary>File name from a Windows path (works whatever OS the code runs on).</summary>
    public static string FileName(string? path)
    {
        if (string.IsNullOrEmpty(path)) return "";
        var i = path.LastIndexOfAny(new[] { '\\', '/' });
        return i < 0 ? path : path[(i + 1)..];
    }

    /// <summary>Creates the block. Returns null on success, or an error message.</summary>
    public string? Add(AppBlockRule rule)
    {
        var why = CannotBlock(rule.ProgramPath) ?? ValidatePorts(rule.Ports) ?? ValidateAddress(rule.RemoteAddress);
        if (why is not null) return why;
        if (rule.Protocol == BlockProtocol.Any && !string.IsNullOrWhiteSpace(rule.Ports)) rule.Protocol = BlockProtocol.TCP;
        lock (_gate)
        {
            if (_rules.Any(x => Same(x, rule))) return "An identical block already exists for this app.";
            var created = new List<string>();
            foreach (var cmd in BuildCommands(rule))
            {
                var (code, output) = _run("netsh", cmd);
                if (code != 0)
                {
                    foreach (var dir in created) _run("netsh", $"advfirewall firewall delete rule name=\"{rule.RuleBaseName} ({dir})\"");
                    AppLog.Warn($"App block failed: {output}");
                    return "Windows Firewall refused the rule: " + output.Trim();
                }
                created.Add(cmd.Contains("dir=out") ? "out" : "in");
            }
            _rules.Add(rule);
            Save();
        }
        AppLog.Info($"Blocked {rule.Summary} (rule {rule.Id})");
        Changed?.Invoke();
        return null;
    }

    public bool Remove(string id)
    {
        AppBlockRule? rule;
        lock (_gate)
        {
            rule = _rules.FirstOrDefault(r => r.Id == id);
            if (rule is null) return false;
            foreach (var d in new[] { "out", "in" })
                _run("netsh", $"advfirewall firewall delete rule name=\"{rule.RuleBaseName} ({d})\"");
            _rules.Remove(rule);
            Save();
        }
        AppLog.Info($"Unblocked {rule.Summary} (rule {rule.Id})");
        Changed?.Invoke();
        return true;
    }

    /// <summary>Removes blocks whose expiry time has passed. Returns how many were removed.</summary>
    public int RemoveExpired(DateTime nowUtc)
    {
        List<string> expired;
        lock (_gate) expired = _rules.Where(r => r.ExpiresUtc is { } e && e <= nowUtc).Select(r => r.Id).ToList();
        foreach (var id in expired) Remove(id);
        return expired.Count;
    }

    public void RemoveAll()
    {
        List<string> ids;
        lock (_gate) ids = _rules.Select(r => r.Id).ToList();
        foreach (var id in ids) Remove(id);
    }

    public IReadOnlyList<AppBlockRule> Rules { get { lock (_gate) return _rules.OrderByDescending(r => r.CreatedUtc).ToList(); } }

    public bool IsBlocked(string programPath) =>
        Rules.Any(r => string.Equals(r.ProgramPath, programPath, StringComparison.OrdinalIgnoreCase)
                       && r.Direction != BlockDirection.Inbound && string.IsNullOrEmpty(r.Ports) && string.IsNullOrEmpty(r.RemoteAddress));

    private static bool Same(AppBlockRule a, AppBlockRule b) =>
        string.Equals(a.ProgramPath, b.ProgramPath, StringComparison.OrdinalIgnoreCase) && a.Direction == b.Direction
        && a.Protocol == b.Protocol && a.Ports.Replace(" ", "") == b.Ports.Replace(" ", "") && a.RemoteAddress.Trim() == b.RemoteAddress.Trim();

    private void Load()
    {
        try
        {
            if (File.Exists(_file)) _rules = JsonSerializer.Deserialize<List<AppBlockRule>>(File.ReadAllText(_file), Json.Options) ?? new();
        }
        catch (Exception ex) { AppLog.Error("Could not read app-blocks.json", ex); }
    }

    private void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
        var tmp = _file + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_rules, Json.Indented));
        File.Move(tmp, _file, true);
    }

    /// <summary>Full path of a running process (ThreatX runs as admin, so it can read other processes).</summary>
    public static string? ProcessPath(int pid)
    {
        if (pid <= 4) return null;
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.MainModule?.FileName;
        }
        catch { return null; }
    }
}
