using System.Net;
using System.Text.Json;

namespace ThreatX.Core;

/// <summary>One IP address blocked in Windows Firewall by ThreatX (rules "ThreatX Block &lt;ip&gt;").</summary>
public sealed class IpBlockEntry
{
    public string Ip { get; set; } = "";
    public string Reason { get; set; } = "";
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    /// <summary>Null = permanent.</summary>
    public DateTime? ExpiresUtc { get; set; }
    public bool Automatic { get; set; }
    public string? CountryCode { get; set; }

    public string CreatedText => CreatedUtc.ToLocalTime().ToString("d MMM yyyy h:mm tt");
    public string ExpiresText => ExpiresUtc is { } x ? x.ToLocalTime().ToString("d MMM h:mm tt") : "Never";
    public string SourceText => Automatic ? "Automatic" : "You";
}

/// <summary>
/// Keeps the list of blocked IPs, with reason and expiry, in C:\ProgramData\ThreatX\ip-blocks.json.
/// Settings.BlockedIps is kept in step so older code (and uninstall cleanup) still see every block.
/// </summary>
public sealed class IpBlockList
{
    private readonly object _gate = new();
    private readonly Func<AppSettings> _settings;
    private readonly Func<string, bool> _block;
    private readonly Func<string, bool> _unblock;
    private readonly Action<AppSettings> _saveSettings;
    private readonly string _file;
    private readonly Dictionary<string, IpBlockEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<DateTime> _recentAuto = new();

    /// <summary>Safety valve: at most this many automatic blocks per 10 minutes (stops a runaway rule filling the firewall).</summary>
    public int MaxAutoBlocksPer10Min { get; set; } = 60;

    public event Action? Changed;

    public IpBlockList(Func<AppSettings> settings, Func<string, bool>? block = null, Func<string, bool>? unblock = null,
        Action<AppSettings>? saveSettings = null, string? file = null)
    {
        _settings = settings;
        _block = block ?? FirewallBlocker.Block;
        _unblock = unblock ?? FirewallBlocker.Unblock;
        _saveSettings = saveSettings ?? SettingsStore.SaveSettings;
        _file = file ?? Path.Combine(Paths.DataDir, "ip-blocks.json");
        Load();
    }

    private void Load()
    {
        lock (_gate)
        {
            try
            {
                if (File.Exists(_file))
                    foreach (var e in JsonSerializer.Deserialize<List<IpBlockEntry>>(File.ReadAllText(_file), Json.Options) ?? new())
                        if (Normalize(e.Ip) is { } ip) { e.Ip = ip; _entries[ip] = e; }
            }
            catch (Exception ex) { AppLog.Error("Reading ip-blocks.json", ex); }

            // Blocks made before v1.1.2 only exist in settings: adopt them as permanent manual blocks.
            var s = _settings();
            foreach (var raw in s.BlockedIps.ToList())
                if (Normalize(raw) is { } ip && !_entries.ContainsKey(ip))
                    _entries[ip] = new IpBlockEntry { Ip = ip, Reason = "Blocked before ThreatX 1.1.2", CreatedUtc = DateTime.UtcNow };
            SyncSettingsLocked(save: false);
        }
    }

    public static string? Normalize(string? ip) => IPAddress.TryParse(ip?.Trim(), out var a) ? a.ToString() : null;

    public IReadOnlyList<IpBlockEntry> Entries
    {
        get { lock (_gate) return _entries.Values.OrderByDescending(e => e.CreatedUtc).ToList(); }
    }

    public bool IsBlocked(string? ip)
    {
        var n = Normalize(ip);
        if (n is null) return false;
        lock (_gate) return _entries.ContainsKey(n);
    }

    /// <summary>Blocks an IP. Returns null on success (or if already blocked), otherwise an error message.</summary>
    public string? Block(string ip, string reason, TimeSpan? duration, bool automatic, string? countryCode = null)
    {
        var n = Normalize(ip);
        if (n is null) return "That isn't a valid IP address.";
        if (!NetUtil.IsPublic(n)) return "That's a device on your own network — ThreatX won't block it by IP.";
        var expires = duration is { } d && d > TimeSpan.Zero ? DateTime.UtcNow + d : (DateTime?)null;
        lock (_gate)
        {
            if (_entries.TryGetValue(n, out var existing))
            {
                // Already blocked: a manual block makes it permanent, an automatic one may only extend it.
                if (!automatic) { existing.ExpiresUtc = null; existing.Automatic = false; existing.Reason = reason; }
                else if (existing.ExpiresUtc is { } old && (expires is null || expires > old)) existing.ExpiresUtc = expires;
                else return null;
                SaveLocked();
            }
            else
            {
                if (automatic)
                {
                    var now = DateTime.UtcNow;
                    while (_recentAuto.Count > 0 && now - _recentAuto.Peek() > TimeSpan.FromMinutes(10)) _recentAuto.Dequeue();
                    if (_recentAuto.Count >= MaxAutoBlocksPer10Min)
                    {
                        AppLog.Warn($"Auto-block limit reached ({MaxAutoBlocksPer10Min} per 10 minutes); not blocking {n}");
                        return "Automatic block limit reached";
                    }
                    _recentAuto.Enqueue(now);
                }
                if (!_block(n)) return "Windows Firewall refused the rule (see the diagnostics log).";
                _entries[n] = new IpBlockEntry { Ip = n, Reason = reason, ExpiresUtc = expires, Automatic = automatic, CountryCode = countryCode };
                SyncSettingsLocked(save: true);
                SaveLocked();
            }
        }
        Changed?.Invoke();
        return null;
    }

    public bool Unblock(string ip)
    {
        var n = Normalize(ip);
        if (n is null) return false;
        lock (_gate)
        {
            if (!_entries.Remove(n)) { _unblock(n); return false; }
            _unblock(n);
            SyncSettingsLocked(save: true);
            SaveLocked();
        }
        Changed?.Invoke();
        return true;
    }

    public int RemoveExpired(DateTime nowUtc)
    {
        List<string> expired;
        lock (_gate)
        {
            expired = _entries.Values.Where(e => e.ExpiresUtc is { } x && x <= nowUtc).Select(e => e.Ip).ToList();
            if (expired.Count == 0) return 0;
            foreach (var ip in expired)
            {
                _unblock(ip);
                _entries.Remove(ip);
                AppLog.Info($"IP block expired: {ip}");
            }
            SyncSettingsLocked(save: true);
            SaveLocked();
        }
        Changed?.Invoke();
        return expired.Count;
    }

    /// <summary>Removes every IP block (uninstall).</summary>
    public void RemoveAll()
    {
        lock (_gate)
        {
            foreach (var ip in _entries.Keys.ToList()) _unblock(ip);
            _entries.Clear();
            SyncSettingsLocked(save: true);
            SaveLocked();
        }
    }

    private void SyncSettingsLocked(bool save)
    {
        var s = _settings();
        lock (s)
        {
            s.BlockedIps = _entries.Keys.OrderBy(x => x).ToList();
        }
        if (save) _saveSettings(s);
    }

    private void SaveLocked()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
            var tmp = _file + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(_entries.Values.ToList(), Json.Indented));
            File.Move(tmp, _file, true);
        }
        catch (Exception ex) { AppLog.Error("Saving ip-blocks.json", ex); }
    }
}
