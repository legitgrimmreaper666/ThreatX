using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using ThreatX.Core;
using ThreatX.Intel;
using ThreatX.Native;

namespace ThreatX.Detectors;

public sealed record LiveConnection(
    string Process, int Pid, string Direction, string Local, string Remote, string RemoteIp, string State,
    string Domain, string Country, string Owner, string Intel, bool Flagged, int RemotePort = 0, string CountryCode = "");

public sealed record ListeningPort(string Process, int Pid, string Address, int Port);

public sealed class TrafficStats
{
    public double DownBytesPerSec { get; set; }
    public double UpBytesPerSec { get; set; }
    public int Connections { get; set; }
    public int Established { get; set; }
    public int Inbound { get; set; }
    public int Outbound { get; set; }
    public int Listening { get; set; }
    public int Flagged { get; set; }
    public int PublicHosts { get; set; }
}

/// <summary>
/// Watches every TCP connection in and out of this PC (like "netstat -ano" every 2 seconds),
/// checks each remote IP against threat intel, and detects connection floods in both directions.
/// </summary>
public sealed class ConnectionDetector : DetectorBase
{
    private readonly ConcurrentDictionary<string, DateTime> _seen = new();
    private readonly ConcurrentDictionary<string, DateTime> _floodReported = new();
    private long _lastRx, _lastTx;
    private DateTime _lastStatAt;

    public IReadOnlyList<LiveConnection> Snapshot { get; private set; } = Array.Empty<LiveConnection>();
    public IReadOnlyList<ListeningPort> Listening { get; private set; } = Array.Empty<ListeningPort>();
    public TrafficStats Stats { get; private set; } = new();

    public ConnectionDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Connections";
    public override string Description => "All inbound/outbound TCP connections vs. threat intel; connection floods";
    public override bool IsEnabled(AppSettings s) => s.EnableConnections;

    public override void Start()
    {
        Loop(TimeSpan.FromSeconds(2), Poll);
        Status = "Running";
    }

    private void Poll()
    {
        var conns = IpHelper.GetTcpConnections();
        var now = DateTime.UtcNow;
        var listenPorts = conns.Where(c => c.State == TcpConnState.Listen).Select(c => c.LocalPort).ToHashSet();
        var names = new Dictionary<int, string?>();
        string? ProcName(int pid) => names.TryGetValue(pid, out var n) ? n : names[pid] = NetUtil.ProcessName(pid);

        var live = new List<LiveConnection>(conns.Count);
        var stats = new TrafficStats();
        var synSent = new Dictionary<int, List<string>>();
        var synRcvd = new List<string>();
        var publicHosts = new HashSet<string>();
        var intel = Engine.Intel;

        var listening = new List<ListeningPort>();
        foreach (var c in conns)
        {
            if (c.State == TcpConnState.Listen)
            {
                stats.Listening++;
                listening.Add(new ListeningPort(ProcName(c.ProcessId) ?? $"PID {c.ProcessId}", c.ProcessId, NetUtil.Normalize(c.LocalAddress), c.LocalPort));
                continue;
            }
            if (c.RemoteAddress.Equals(IPAddress.Any) || c.RemoteAddress.Equals(IPAddress.IPv6Any)) continue;
            stats.Connections++;
            if (c.State == TcpConnState.Established) stats.Established++;

            var rip = NetUtil.Normalize(c.RemoteAddress);
            var inbound = c.State != TcpConnState.SynSent && listenPorts.Contains(c.LocalPort);
            if (inbound) stats.Inbound++; else stats.Outbound++;
            if (c.State == TcpConnState.SynSent) (synSent.TryGetValue(c.ProcessId, out var l) ? l : synSent[c.ProcessId] = new()).Add(rip);
            if (c.State == TcpConnState.SynReceived) synRcvd.Add(rip);

            var isPublic = NetUtil.IsPublic(c.RemoteAddress);
            if (isPublic) publicHosts.Add(rip);
            var hit = isPublic ? intel.MatchIp(rip) : null;
            var geo = isPublic ? Engine.Geo.Lookup(rip) : GeoService.Lan;
            Engine.DnsNames.TryGetValue(rip, out var domain);
            var proc = ProcName(c.ProcessId) ?? $"PID {c.ProcessId}";

            live.Add(new LiveConnection(
                proc, c.ProcessId, inbound ? "In" : "Out",
                Endpoint(c.LocalAddress, c.LocalPort), Endpoint(c.RemoteAddress, c.RemotePort), rip, c.State.ToString(),
                domain ?? "", geo is null ? "" : geo.CountryCode == "LAN" ? "LAN" : $"{geo.CountryCode} {geo.City}".Trim(),
                geo?.AsnOrg ?? "", hit is null ? "" : $"{hit.Source}: {hit.ThreatName}", hit is not null, c.RemotePort, geo?.CountryCode ?? ""));

            if (hit is null) continue;
            stats.Flagged++;
            var key = $"{c.ProcessId}|{rip}";
            if (_seen.TryGetValue(key, out var last) && now - last < TimeSpan.FromHours(1)) continue;
            _seen[key] = now;
            Report(new ThreatEvent
            {
                Category = hit.Category,
                Severity = inbound ? hit.Severity : (Severity)Math.Min((int)Severity.Critical, (int)hit.Severity + (hit.Category == ThreatCategory.BotnetActivity ? 1 : 0)),
                Title = inbound
                    ? $"Inbound connection from malicious IP {rip}"
                    : hit.Category == ThreatCategory.BotnetActivity
                        ? $"{proc} contacted a botnet control server"
                        : $"{proc} connected to malicious IP {rip}",
                Description = $"{(inbound ? "Remote host" : proc)} {(inbound ? "connected to port " + c.LocalPort : "connected to " + rip + ":" + c.RemotePort)}. " +
                              $"{rip} is listed by {hit.Source}{(hit.ThreatName is null ? "" : " (" + hit.ThreatName + ")")}.",
                SourceIp = rip,
                SourcePort = c.RemotePort,
                LocalIp = NetUtil.Normalize(c.LocalAddress),
                LocalPort = c.LocalPort,
                Direction = inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound,
                Protocol = "TCP",
                ProcessId = c.ProcessId,
                ProcessName = proc,
                Domain = domain,
                IntelSource = hit.Source,
                MalwareFamily = hit.ThreatName,
                Extra = new() { ["Connection state"] = c.State.ToString() },
            });
        }

        DetectFloods(synSent, synRcvd, ProcName, now);
        stats.PublicHosts = publicHosts.Count;
        UpdateThroughput(stats, now);
        Stats = stats;
        Listening = listening;
        Snapshot = live.OrderByDescending(x => x.Flagged).ThenBy(x => x.Process, StringComparer.OrdinalIgnoreCase).ToList();

        foreach (var kv in _seen.Where(kv => now - kv.Value > TimeSpan.FromHours(2)).ToList()) _seen.TryRemove(kv.Key, out _);
    }

    private void DetectFloods(Dictionary<int, List<string>> synSent, List<string> synRcvd, Func<int, string?> procName, DateTime now)
    {
        var threshold = Math.Max(20, Settings.OutboundFloodThreshold);
        foreach (var (pid, targets) in synSent)
        {
            if (targets.Count < threshold) continue;
            var key = "out|" + pid;
            if (_floodReported.TryGetValue(key, out var last) && now - last < TimeSpan.FromMinutes(10)) continue;
            _floodReported[key] = now;
            var top = targets.GroupBy(t => t).OrderByDescending(g => g.Count()).First();
            var singleTarget = top.Count() >= targets.Count / 2;
            var proc = procName(pid) ?? $"PID {pid}";
            Report(new ThreatEvent
            {
                Category = ThreatCategory.BotnetActivity,
                Severity = singleTarget ? Severity.High : Severity.Medium,
                Title = singleTarget ? $"{proc} is flooding {top.Key}" : $"{proc} is opening connections to many hosts",
                Description = singleTarget
                    ? $"{targets.Count} half-open connections from {proc}, mostly to {top.Key}. This looks like this PC is taking part in a DDoS attack — a sign of infection."
                    : $"{targets.Count} half-open connections to {targets.Distinct().Count()} different hosts from {proc}. Malware that scans or spreads behaves like this (some P2P apps do too).",
                SourceIp = singleTarget ? top.Key : null,
                Direction = TrafficDirection.Outbound,
                Protocol = "TCP",
                ProcessId = pid,
                ProcessName = proc,
                Extra = new() { ["Half-open connections"] = targets.Count.ToString(), ["Distinct targets"] = targets.Distinct().Count().ToString() },
            });
        }

        if (synRcvd.Count >= 100 && (!_floodReported.TryGetValue("in", out var lastIn) || now - lastIn > TimeSpan.FromMinutes(10)))
        {
            _floodReported["in"] = now;
            var sources = synRcvd.GroupBy(s => s).OrderByDescending(g => g.Count()).ToList();
            Report(new ThreatEvent
            {
                Category = ThreatCategory.DDoS,
                Severity = Severity.High,
                Title = "SYN flood against this PC",
                Description = $"{synRcvd.Count} half-open inbound connections from {sources.Count} addresses. Top sources: " +
                              string.Join(", ", sources.Take(5).Select(g => $"{g.Key} ({g.Count()})")),
                SourceIp = sources[0].Key,
                Direction = TrafficDirection.Inbound,
                Protocol = "TCP",
                Extra = new() { ["Half-open connections"] = synRcvd.Count.ToString(), ["Distinct sources"] = sources.Count.ToString() },
            });
        }
    }

    private void UpdateThroughput(TrafficStats stats, DateTime now)
    {
        long rx = 0, tx = 0;
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            try
            {
                var st = ni.GetIPStatistics();
                rx += st.BytesReceived;
                tx += st.BytesSent;
            }
            catch { }
        }
        var secs = (now - _lastStatAt).TotalSeconds;
        if (_lastStatAt != default && secs > 0 && rx >= _lastRx && tx >= _lastTx)
        {
            stats.DownBytesPerSec = (rx - _lastRx) / secs;
            stats.UpBytesPerSec = (tx - _lastTx) / secs;
        }
        _lastRx = rx; _lastTx = tx; _lastStatAt = now;
    }

    private static string Endpoint(IPAddress a, int port) =>
        a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !a.IsIPv4MappedToIPv6 ? $"[{a}]:{port}" : $"{NetUtil.Normalize(a)}:{port}";
}

public sealed record FirewallRecord(DateTime Time, string Action, string Protocol, string SrcIp, string DstIp, int SrcPort, int DstPort, string Path);

/// <summary>
/// Tails the Windows Firewall log (pfirewall.log) for dropped packets: port scans, floods and
/// blocked connection attempts from known-bad IPs.
/// </summary>
public sealed class FirewallLogDetector : DetectorBase
{
    private string[] _fields = "date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path".Split(' ');
    private long _pos = -1;
    private string _partial = "";
    private readonly Dictionary<string, List<(DateTime T, int Port)>> _ports = new();
    private readonly Dictionary<string, List<DateTime>> _drops = new();
    private readonly List<(DateTime T, string Ip)> _allDrops = new();
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();

    public FirewallLogDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Firewall log";
    public override string Description => "Port scans, floods and blocked attackers from Windows Firewall drops";
    public override bool IsEnabled(AppSettings s) => s.EnableFirewallLog;

    public override void Start()
    {
        Loop(TimeSpan.FromSeconds(2), Tail);
        Status = "Running";
    }

    private void Tail()
    {
        var path = Settings.FirewallLogPath;
        if (!File.Exists(path)) { Status = "Waiting for firewall log (enable logging in Settings → Repair Windows logging)"; return; }
        Status = "Running";
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (_pos < 0 || fs.Length < _pos) { _pos = _pos < 0 ? fs.Length : 0; _partial = ""; } // first run: start at end; rotated: start over
        if (fs.Length == _pos) return;
        fs.Seek(_pos, SeekOrigin.Begin);
        var toRead = (int)Math.Min(fs.Length - _pos, 8 * 1024 * 1024);
        var buf = new byte[toRead];
        var read = fs.Read(buf, 0, toRead);
        _pos += read;
        var text = _partial + Encoding.ASCII.GetString(buf, 0, read);
        var lines = text.Split('\n');
        _partial = lines[^1];
        foreach (var raw in lines.Take(lines.Length - 1))
        {
            var line = raw.TrimEnd('\r');
            if (line.StartsWith("#Fields:")) { _fields = line[8..].Trim().Split(' '); continue; }
            var rec = Parse(_fields, line);
            if (rec is not null) Analyze(rec);
        }
    }

    public static FirewallRecord? Parse(string[] fields, string line)
    {
        if (line.Length == 0 || line[0] == '#') return null;
        var v = line.Split(' ');
        string F(string name)
        {
            var i = Array.IndexOf(fields, name);
            return i >= 0 && i < v.Length ? v[i] : "-";
        }
        if (!DateTime.TryParseExact($"{F("date")} {F("time")}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var t))
            return null;
        int.TryParse(F("src-port"), out var sp);
        int.TryParse(F("dst-port"), out var dp);
        return new FirewallRecord(t.ToUniversalTime(), F("action"), F("protocol"), F("src-ip"), F("dst-ip"), sp, dp, F("path"));
    }

    private void Analyze(FirewallRecord r)
    {
        if (r.Action != "DROP" || r.Path != "RECEIVE") return;
        var ip = r.SrcIp;
        if (!IPAddress.TryParse(ip, out var addr) || IPAddress.IsLoopback(addr)) return;
        var isPublic = NetUtil.IsPublic(addr);
        var t = r.Time;

        // Known-bad source that the firewall blocked
        var hit = isPublic ? Engine.Intel.MatchIp(ip) : null;
        if (hit is not null && Once("intel|" + ip, t, TimeSpan.FromHours(1)))
        {
            Report(new ThreatEvent
            {
                TimestampUtc = t, Category = hit.Category, Severity = Severity.Low,
                Title = $"Blocked connection attempt from malicious IP {ip}",
                Description = $"Windows Firewall dropped {r.Protocol} traffic from {ip} to port {r.DstPort}. The IP is listed by {hit.Source}" +
                              (hit.ThreatName is null ? "." : $" ({hit.ThreatName})."),
                SourceIp = ip, SourcePort = r.SrcPort, LocalIp = r.DstIp, LocalPort = r.DstPort, Protocol = r.Protocol,
                Direction = TrafficDirection.Inbound, IntelSource = hit.Source, MalwareFamily = hit.ThreatName,
                Action = "Blocked by Windows Firewall",
            });
        }

        // Port scan: many distinct destination ports from one IP within 60 s
        if (r.DstPort > 0)
        {
            var ports = _ports.TryGetValue(ip, out var pl) ? pl : _ports[ip] = new();
            ports.Add((t, r.DstPort));
            ports.RemoveAll(p => t - p.T > TimeSpan.FromSeconds(60));
            var distinct = ports.Select(p => p.Port).Distinct().Count();
            if (distinct >= Settings.PortScanThreshold && Once("scan|" + ip, t, TimeSpan.FromMinutes(30)))
            {
                Report(new ThreatEvent
                {
                    TimestampUtc = t, Category = ThreatCategory.PortScan, Severity = isPublic ? Severity.High : Severity.Medium,
                    Title = $"Port scan from {ip}",
                    Description = $"{ip} probed {distinct} different ports in under a minute (e.g. {string.Join(", ", ports.Select(p => p.Port).Distinct().Take(12))}). " +
                                  (isPublic ? "Something on the internet is looking for weaknesses on this PC." : "A device on your own network is scanning this PC — check it for malware."),
                    SourceIp = ip, Protocol = r.Protocol, Direction = TrafficDirection.Inbound, Action = "Blocked by Windows Firewall",
                    Extra = new() { ["Ports probed"] = distinct.ToString() },
                });
            }
        }

        // Flood from a single source
        var drops = _drops.TryGetValue(ip, out var dl) ? dl : _drops[ip] = new();
        drops.Add(t);
        drops.RemoveAll(d => t - d > TimeSpan.FromSeconds(10));
        if (drops.Count >= Settings.InboundFloodThreshold && Once("flood|" + ip, t, TimeSpan.FromMinutes(10)))
        {
            Report(new ThreatEvent
            {
                TimestampUtc = t, Category = ThreatCategory.DDoS, Severity = Severity.High,
                Title = $"Traffic flood from {ip}",
                Description = $"{drops.Count} packets from {ip} were dropped in 10 seconds ({r.Protocol}).",
                SourceIp = ip, Protocol = r.Protocol, Direction = TrafficDirection.Inbound, Action = "Blocked by Windows Firewall",
                Extra = new() { ["Packets in 10 s"] = drops.Count.ToString() },
            });
        }

        // Distributed flood: lots of drops from many sources
        _allDrops.Add((t, ip));
        _allDrops.RemoveAll(d => t - d.T > TimeSpan.FromSeconds(10));
        if (_allDrops.Count >= Settings.InboundFloodThreshold * 5)
        {
            var sources = _allDrops.Select(d => d.Ip).Distinct().Count();
            if (sources >= 20 && Once("ddos", t, TimeSpan.FromMinutes(10)))
            {
                var top = _allDrops.GroupBy(d => d.Ip).OrderByDescending(g => g.Count()).Take(5).Select(g => $"{g.Key} ({g.Count()})");
                Report(new ThreatEvent
                {
                    TimestampUtc = t, Category = ThreatCategory.DDoS, Severity = Severity.Critical,
                    Title = "Distributed flood (DDoS) against this PC",
                    Description = $"{_allDrops.Count} dropped packets from {sources} different addresses in 10 seconds. Top sources: {string.Join(", ", top)}.",
                    SourceIp = _allDrops.GroupBy(d => d.Ip).OrderByDescending(g => g.Count()).First().Key,
                    Direction = TrafficDirection.Inbound, Action = "Blocked by Windows Firewall",
                    Extra = new() { ["Distinct sources"] = sources.ToString() },
                });
            }
        }

        if (_ports.Count > 5000) { _ports.Clear(); _drops.Clear(); } // memory guard
    }

    private bool Once(string key, DateTime t, TimeSpan window)
    {
        if (_reported.TryGetValue(key, out var last) && t - last < window) return false;
        _reported[key] = t;
        return true;
    }
}
