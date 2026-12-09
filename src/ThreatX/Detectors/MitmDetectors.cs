using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using ThreatX.Core;
using ThreatX.Native;

namespace ThreatX.Detectors;

/// <summary>
/// Man-in-the-middle checks that need no extra software:
///  • router MAC address changes / duplicates in the ARP table (ARP spoofing)
///  • new trusted root certificates (HTTPS interception, malware, adware proxies)
///  • test HTTPS connections to well-known sites to catch certificate tampering.
/// </summary>
public sealed class MitmDetector : DetectorBase
{
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();

    public MitmDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Man-in-the-middle";
    public override string Description => "ARP spoofing, router impersonation, rogue root certificates, HTTPS interception";
    public override bool IsEnabled(AppSettings s) => s.EnableMitm;

    public override void Start()
    {
        Loop(TimeSpan.FromSeconds(10), CheckArp);
        Loop(TimeSpan.FromSeconds(60), CheckRootStore, TimeSpan.FromSeconds(5));
        Loop(TimeSpan.FromMinutes(30), () => CheckCertificatesAsync().GetAwaiter().GetResult(), TimeSpan.FromMinutes(2));
        Status = "Running";
    }

    public static List<(string InterfaceId, IPAddress Gateway, int IfIndex, string InterfaceName)> Gateways()
    {
        var list = new List<(string, IPAddress, int, string)>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            IPInterfaceProperties props;
            try { props = ni.GetIPProperties(); } catch { continue; }
            int index;
            try { index = props.GetIPv4Properties()?.Index ?? -1; } catch { index = -1; }
            foreach (var g in props.GatewayAddresses)
            {
                if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))
                    list.Add((ni.Id, g.Address, index, ni.Name));
            }
        }
        return list;
    }

    private void CheckArp()
    {
        var arp = IpHelper.GetArpTable();
        foreach (var (ifId, gw, ifIndex, ifName) in Gateways())
        {
            var entry = arp.FirstOrDefault(a => a.Address.Equals(gw) && a.InterfaceIndex == ifIndex);
            if (entry == default) entry = arp.FirstOrDefault(a => a.Address.Equals(gw));
            if (entry == default || entry.Mac is "00-00-00-00-00-00" or "FF-FF-FF-FF-FF-FF") continue;

            var key = $"{ifId}|{gw}";
            string? known;
            lock (Engine.State) Engine.State.KnownGatewayMacs.TryGetValue(key, out known);
            if (known is null)
            {
                lock (Engine.State) Engine.State.KnownGatewayMacs[key] = entry.Mac;
                Engine.SaveState();
            }
            else if (!string.Equals(known, entry.Mac, StringComparison.OrdinalIgnoreCase))
            {
                if (Once("gwchange|" + key, TimeSpan.FromMinutes(30)))
                {
                    Report(new ThreatEvent
                    {
                        Category = ThreatCategory.ManInTheMiddle,
                        Severity = Severity.High,
                        Title = $"Router hardware address changed on {ifName}",
                        Description = $"Your router {gw} used to have MAC {known}, now it is {entry.Mac}. If you didn't replace your router, " +
                                      "another device may be impersonating it (ARP spoofing) to intercept your traffic.",
                        SourceIp = gw.ToString(),
                        MacAddress = entry.Mac,
                        Extra = new() { ["Previous MAC"] = known, ["Interface"] = ifName },
                    });
                }
                lock (Engine.State) Engine.State.KnownGatewayMacs[key] = entry.Mac;
                Engine.SaveState();
            }

            var impostors = arp.Where(a => a.IsDynamic && a.InterfaceIndex == entry.InterfaceIndex && !a.Address.Equals(gw)
                                           && string.Equals(a.Mac, entry.Mac, StringComparison.OrdinalIgnoreCase)
                                           && !a.Address.GetAddressBytes()[3].Equals((byte)255)).ToList();
            if (impostors.Count > 0 && Once("dupmac|" + key, TimeSpan.FromMinutes(30)))
            {
                Report(new ThreatEvent
                {
                    Category = ThreatCategory.ManInTheMiddle,
                    Severity = Severity.Critical,
                    Title = "Another device is claiming to be your router",
                    Description = $"{string.Join(", ", impostors.Select(i => i.Address))} and your router {gw} share the same MAC address {entry.Mac}. " +
                                  "This is the classic sign of ARP spoofing: your traffic may be flowing through that device.",
                    SourceIp = impostors[0].Address.ToString(),
                    MacAddress = entry.Mac,
                    Extra = new() { ["Router"] = gw.ToString(), ["Interface"] = ifName },
                });
            }
        }
    }

    private void CheckRootStore()
    {
        var current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var loc in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            using var store = new X509Store(StoreName.Root, loc);
            store.Open(OpenFlags.ReadOnly);
            foreach (var c in store.Certificates)
            {
                current[c.Thumbprint] = $"{c.GetNameInfo(X509NameType.SimpleName, false)} ({loc})";
                c.Dispose();
            }
        }

        List<string> added;
        lock (Engine.State)
        {
            if (Engine.State.RootCertBaseline.Count == 0)
            {
                Engine.State.RootCertBaseline = current.Keys.ToList();
                Engine.SaveState();
                return;
            }
            var baseline = new HashSet<string>(Engine.State.RootCertBaseline, StringComparer.OrdinalIgnoreCase);
            added = current.Keys.Where(t => !baseline.Contains(t)).ToList();
            if (added.Count == 0) return;
            Engine.State.RootCertBaseline.AddRange(added);
            Engine.State.RootCertsAddedSinceBaseline.AddRange(added);
        }
        Engine.SaveState();
        foreach (var thumb in added)
        {
            Report(new ThreatEvent
            {
                Category = ThreatCategory.SuspiciousCertificate,
                Severity = Severity.Medium,
                Title = $"New trusted root certificate: {current[thumb]}",
                Description = "A new certificate authority was added to Windows' trusted list. Antivirus, VPN or developer tools (Fiddler) " +
                              "do this legitimately, but malware and adware use it to decrypt your HTTPS traffic. If you don't recognise it, remove it in certmgr.msc.",
                Extra = new() { ["Thumbprint"] = thumb },
            });
        }
    }

    private async Task CheckCertificatesAsync()
    {
        foreach (var host in Settings.CertWatchHosts)
        {
            if (Cts.IsCancellationRequested) return;
            SslPolicyErrors errors = SslPolicyErrors.None;
            string? issuer = null, rootThumb = null, rootName = null;
            try
            {
                using var tcp = new TcpClient();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(Cts.Token);
                cts.CancelAfter(TimeSpan.FromSeconds(8));
                await tcp.ConnectAsync(host, 443, cts.Token);
                await using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, chain, err) =>
                {
                    errors = err;
                    issuer = (cert as X509Certificate2)?.Issuer ?? cert?.Issuer;
                    if (chain is not null && chain.ChainElements.Count > 0)
                    {
                        var root = chain.ChainElements[^1].Certificate;
                        rootThumb = root.Thumbprint;
                        rootName = root.GetNameInfo(X509NameType.SimpleName, false);
                    }
                    return true; // we only inspect; the connection is closed straight away
                });
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cts.Token);
            }
            catch (OperationCanceledException) { continue; }
            catch (SocketException) { continue; } // offline
            catch (Exception ex) { AppLog.Warn($"Cert check {host}: {ex.Message}"); continue; }

            bool intercepted;
            lock (Engine.State) intercepted = rootThumb is not null && Engine.State.RootCertsAddedSinceBaseline.Contains(rootThumb, StringComparer.OrdinalIgnoreCase);

            if (intercepted && Once("intercept|" + host, TimeSpan.FromHours(6)))
            {
                Report(new ThreatEvent
                {
                    Category = ThreatCategory.ManInTheMiddle,
                    Severity = Severity.Critical,
                    Title = $"HTTPS traffic to {host} is being intercepted",
                    Description = $"The certificate for {host} was issued by '{rootName}', a root certificate that was added to this PC after ThreatX was installed. " +
                                  "Software on this PC or your network is decrypting your HTTPS traffic.",
                    Domain = host, Protocol = "TLS",
                    Extra = new() { ["Issuer"] = issuer ?? "", ["Root"] = rootName ?? "" },
                });
            }
            else if (errors != SslPolicyErrors.None && Once("certerr|" + host, TimeSpan.FromHours(6)))
            {
                Report(new ThreatEvent
                {
                    Category = ThreatCategory.SuspiciousCertificate,
                    Severity = Severity.High,
                    Title = $"Invalid certificate presented for {host}",
                    Description = $"Connecting to {host} returned a certificate that failed validation ({errors}). On a normal network this never happens " +
                                  "for major sites — something may be intercepting your traffic (captive portal, proxy or attacker).",
                    Domain = host, Protocol = "TLS",
                    Extra = new() { ["Issuer"] = issuer ?? "", ["Errors"] = errors.ToString() },
                });
            }
        }
    }

    private bool Once(string key, TimeSpan window)
    {
        var now = DateTime.UtcNow;
        if (_reported.TryGetValue(key, out var last) && now - last < window) return false;
        _reported[key] = now;
        return true;
    }
}

/// <summary>
/// Packet-level checks using Npcap (optional): live ARP spoofing, rogue DHCP servers,
/// SYN floods and ICMP floods. Without Npcap the rest of ThreatX still works.
/// </summary>
public sealed class PacketDetector : DetectorBase
{
    private readonly ConcurrentDictionary<string, DateTime> _reported = new();
    private readonly ConcurrentDictionary<string, int> _sources = new();
    private readonly List<Thread> _threads = new();
    private HashSet<uint> _localIps = new();
    /// <summary>Subnets of this PC's virtual adapters (Hyper-V Default Switch, WSL, VirtualBox host-only…).</summary>
    private List<(uint Net, uint Mask)> _virtualNets = new();
    private Dictionary<uint, string> _gatewayMacs = new();
    private string? _primaryGateway;
    private int _synIn, _icmpIn;
    private long _packets;
    private readonly ConcurrentDictionary<(uint, uint, int, int), int> _flows = new();
    private static readonly Dictionary<int, string> RemoteAccessPorts = new()
    {
        [22] = "SSH", [23] = "Telnet", [135] = "Windows RPC", [139] = "NetBIOS", [445] = "SMB file sharing",
        [3389] = "Remote Desktop", [5900] = "VNC", [5985] = "WinRM", [5986] = "WinRM (HTTPS)",
    };

    private static bool IsPublicIp(uint v) => NetUtil.IsPublic(new IPAddress(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v }));

    private void ReportProbe(uint src, int port, string service)
    {
        var ip = Ip(src);
        if (!Once($"probe|{ip}|{port}", TimeSpan.FromHours(1))) return;
        Report(new ThreatEvent
        {
            Category = ThreatCategory.RemoteAccess,
            Severity = Severity.Medium,
            Title = $"Internet host trying to reach {service} on this PC",
            Description = $"{ip} sent a connection request to port {port} ({service}). Packets from the internet can only reach this port if it is forwarded or exposed on your router — check your router's port forwarding / DMZ settings.",
            SourceIp = ip, LocalPort = port, Direction = TrafficDirection.Inbound, Protocol = "TCP",
            Extra = new() { ["MITRE ATT&CK"] = "T1133 / T1021" },
        });
    }

    private void ReportPayload(PayloadSignatures.Hit h, bool inbound, uint src, uint dst, int sport, int dport)
    {
        var remote = Ip(inbound ? src : dst);
        if (!Once($"payload|{h.Id}|{remote}", TimeSpan.FromMinutes(10))) return;
        Report(new ThreatEvent
        {
            Category = h.Category,
            Severity = h.Severity,
            Title = inbound ? $"{h.Name} from {remote}" : $"{h.Name} sent from this PC to {remote}",
            Description = inbound
                ? $"Traffic arriving from {remote} contains a known attack pattern ({h.Name})."
                : $"This PC sent traffic containing a known attack pattern ({h.Name}) to {remote}. Unless you were testing, a program on this PC may be compromised.",
            SourceIp = remote,
            SourcePort = inbound ? sport : dport,
            LocalIp = Ip(inbound ? dst : src),
            LocalPort = inbound ? dport : sport,
            Direction = inbound ? TrafficDirection.Inbound : TrafficDirection.Outbound,
            Protocol = "TCP",
            IntelSource = "ThreatX payload signatures",
            Extra = new() { ["Rule"] = h.Id, ["Matched content"] = h.Detail },
        });
    }

    public PacketDetector(ThreatEngine e) : base(e) { }
    public override string Name => "Packet capture";
    public override string Description => "Live ARP spoofing, rogue DHCP, SYN/ICMP floods, exploit signatures in traffic (needs Npcap)";
    public override bool IsEnabled(AppSettings s) => s.EnablePacketCapture;
    public long PacketsSeen => Interlocked.Read(ref _packets);

    public override void Start()
    {
        if (!Pcap.IsAvailable)
        {
            Status = "Npcap not installed (optional)";
            return;
        }
        RefreshNetworkInfo();
        var devices = Pcap.ListDevices();
        var active = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(n => n.Id).ToList();
        var chosen = devices.Where(d => active.Any(id => d.Name.Contains(id, StringComparison.OrdinalIgnoreCase))).ToList();
        if (chosen.Count == 0) { Status = "No active network adapter found for capture"; return; }

        foreach (var dev in chosen)
        {
            var t = new Thread(() =>
            {
                try { Pcap.Capture(dev.Name, 2048, OnPacket, Cts.Token); }
                catch (Exception ex) { Status = "Error: " + ex.Message; AppLog.Error($"Capture on {dev.Description}", ex); }
            }) { IsBackground = true, Name = "ThreatX capture " + dev.Description };
            _threads.Add(t);
            t.Start();
        }
        Loop(TimeSpan.FromSeconds(1), EvaluateRates);
        Loop(TimeSpan.FromSeconds(60), RefreshNetworkInfo, TimeSpan.FromSeconds(60));
        Status = $"Capturing on {chosen.Count} adapter(s)";
    }

    private void RefreshNetworkInfo()
    {
        var ips = new HashSet<uint>();
        var vnets = new List<(uint, uint)>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var isVirtual = NetUtil.IsVirtualAdapter(ni.Name, ni.Description) || NetUtil.IsVirtualMac(IpHelper.FormatMac(ni.GetPhysicalAddress().GetAddressBytes()));
                foreach (var u in ni.GetIPProperties().UnicastAddresses)
                {
                    if (u.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var ip = NetUtil.ToUInt(u.Address);
                    ips.Add(ip);
                    if (isVirtual)
                    {
                        var prefix = Math.Clamp(u.PrefixLength, 8, 32);
                        var mask = prefix == 32 ? uint.MaxValue : ~(uint.MaxValue >> prefix);
                        vnets.Add((ip & mask, mask));
                    }
                }
            }
            catch { }
        }
        _localIps = ips;
        _virtualNets = vnets;
        var gws = new Dictionary<uint, string>();
        lock (Engine.State)
        {
            foreach (var (key, mac) in Engine.State.KnownGatewayMacs)
            {
                var ip = key.Split('|').Last();
                if (IPAddress.TryParse(ip, out var a)) gws[NetUtil.ToUInt(a)] = mac;
            }
        }
        _gatewayMacs = gws;
        _primaryGateway = MitmDetector.Gateways().Select(g => g.Gateway.ToString()).FirstOrDefault();
    }

    private void OnPacket(ReadOnlySpan<byte> p, int len)
    {
        Interlocked.Increment(ref _packets);
        if (p.Length < 14) return;
        var etherType = p[12] << 8 | p[13];
        if (etherType == 0x0806 && p.Length >= 42) { HandleArp(p); return; }
        if (etherType != 0x0800 || p.Length < 34) return;

        var ihl = (p[14] & 0x0F) * 4;
        var proto = p[23];
        var src = (uint)(p[26] << 24 | p[27] << 16 | p[28] << 8 | p[29]);
        var dst = (uint)(p[30] << 24 | p[31] << 16 | p[32] << 8 | p[33]);
        var l4 = 14 + ihl;
        var inbound = _localIps.Contains(dst);

        if (proto == 6 && p.Length >= l4 + 20)
        {
            var flags = p[l4 + 13];
            var sport = p[l4] << 8 | p[l4 + 1];
            var dport = p[l4 + 2] << 8 | p[l4 + 3];
            var outbound = _localIps.Contains(src);
            if (inbound && (flags & 0x02) != 0 && (flags & 0x10) == 0) // SYN without ACK
            {
                Interlocked.Increment(ref _synIn);
                _sources.AddOrUpdate(Ip(src), 1, (_, n) => n + 1);
                if (RemoteAccessPorts.TryGetValue(dport, out var svc) && IsPublicIp(src)) ReportProbe(src, dport, svc);
            }
            var dataOffset = (p[l4 + 12] >> 4) * 4;
            var payloadStart = l4 + dataOffset;
            if (Settings.EnablePayloadInspection && (inbound || outbound) && dataOffset >= 20 && payloadStart < p.Length
                && PayloadSignatures.ShouldInspect(sport, dport))
            {
                var flow = (src, dst, sport, dport);
                var seen = _flows.AddOrUpdate(flow, 1, (_, n) => n + 1);
                if (seen <= 4)
                {
                    var hits = PayloadSignatures.Scan(p[payloadStart..], inbound, dport);
                    foreach (var h in hits) ReportPayload(h, inbound, src, dst, sport, dport);
                }
                if (_flows.Count > 50_000) _flows.Clear();
            }
        }
        else if (proto == 1 && inbound && p.Length > l4 && p[l4] == 8) // ICMP echo request
        {
            Interlocked.Increment(ref _icmpIn);
            _sources.AddOrUpdate(Ip(src), 1, (_, n) => n + 1);
        }
        else if (proto == 17 && p.Length >= l4 + 8)
        {
            var sport = p[l4] << 8 | p[l4 + 1];
            var dport = p[l4 + 2] << 8 | p[l4 + 3];
            if (sport == 67 && dport == 68) HandleDhcp(p, l4 + 8, src);
        }
    }

    private bool IsLocalOrVirtual(uint ip) => _localIps.Contains(ip) || _virtualNets.Any(v => (ip & v.Mask) == v.Net);

    private void HandleArp(ReadOnlySpan<byte> p)
    {
        var op = p[20] << 8 | p[21];
        if (op != 2 && op != 1) return;
        var senderMac = IpHelper.FormatMac(p.Slice(22, 6));
        var senderIp = (uint)(p[28] << 24 | p[29] << 16 | p[30] << 8 | p[31]);
        if (!_gatewayMacs.TryGetValue(senderIp, out var known)) return;
        if (string.Equals(known, senderMac, StringComparison.OrdinalIgnoreCase)) return;
        if (!Once("arp|" + senderMac, TimeSpan.FromMinutes(10))) return;
        Report(new ThreatEvent
        {
            Category = ThreatCategory.ManInTheMiddle,
            Severity = Severity.Critical,
            Title = $"ARP spoofing: {senderMac} claims to be your router",
            Description = $"A device with MAC {senderMac} is announcing itself as your router {Ip(senderIp)} (real router MAC: {known}). " +
                          "This is an active man-in-the-middle attack on your local network, unless you just replaced your router.",
            SourceIp = Ip(senderIp),
            MacAddress = senderMac,
            Protocol = "ARP",
            Extra = new() { ["Real router MAC"] = known },
        });
    }

    /// <summary>DHCP: BOOTP header is 236 bytes, then the 4-byte magic cookie, then options.</summary>
    private void HandleDhcp(ReadOnlySpan<byte> p, int bootp, uint srcIp)
    {
        var opt = bootp + 240;
        if (p.Length < opt) return;
        int msgType = 0;
        uint serverId = srcIp;
        while (opt < p.Length)
        {
            var code = p[opt];
            if (code == 255) break;
            if (code == 0) { opt++; continue; }
            if (opt + 1 >= p.Length) break;
            var l = p[opt + 1];
            if (opt + 2 + l > p.Length) break;
            if (code == 53 && l >= 1) msgType = p[opt + 2];
            if (code == 54 && l == 4) serverId = (uint)(p[opt + 2] << 24 | p[opt + 3] << 16 | p[opt + 4] << 8 | p[opt + 5]);
            opt += 2 + l;
        }
        if (msgType is not (2 or 5)) return; // OFFER or ACK
        var server = Ip(serverId);
        var mac = IpHelper.FormatMac(p.Slice(6, 6));
        // Ignore DHCP from this PC itself (Hyper-V/WSL NAT, mobile hotspot) and from virtual networks:
        // those only serve virtual machines and never reach your real network adapter.
        if (IsLocalOrVirtual(serverId) || NetUtil.IsVirtualMac(mac)) return;
        var key = "gw:" + (_primaryGateway ?? "unknown");
        string? known;
        lock (Engine.State)
        {
            // Older versions could learn a virtual adapter's DHCP server first; replace it with the real one.
            if (Engine.State.KnownDhcpServers.TryGetValue(key, out known) && IPAddress.TryParse(known, out var ka) && IsLocalOrVirtual(NetUtil.ToUInt(ka)))
                Engine.State.KnownDhcpServers.Remove(key);
            if (!Engine.State.KnownDhcpServers.TryGetValue(key, out known))
            {
                Engine.State.KnownDhcpServers[key] = server;
                known = server;
            }
        }
        if (known == server) { Engine.SaveState(); return; }
        if (!Once("dhcp|" + server, TimeSpan.FromHours(1))) return;
        Report(new ThreatEvent
        {
            Category = ThreatCategory.RogueDhcp,
            Severity = Severity.High,
            Title = $"Rogue DHCP server detected: {server}",
            Description = $"Your network's DHCP server is {known}, but {server} (MAC {mac}) is also handing out network settings. " +
                          "A rogue DHCP server can redirect your DNS and traffic through an attacker. Check for unknown routers or infected devices.",
            SourceIp = server,
            MacAddress = mac,
            Protocol = "DHCP",
            Extra = new() { ["Known DHCP server"] = known },
        });
    }

    private void EvaluateRates()
    {
        var syn = Interlocked.Exchange(ref _synIn, 0);
        var icmp = Interlocked.Exchange(ref _icmpIn, 0);
        var top = _sources.OrderByDescending(kv => kv.Value).Take(5).ToList();
        var distinct = _sources.Count;
        _sources.Clear();

        if (syn >= Settings.SynFloodThreshold && Once("synflood", TimeSpan.FromMinutes(10)))
        {
            Report(new ThreatEvent
            {
                Category = ThreatCategory.DDoS,
                Severity = distinct >= 20 ? Severity.Critical : Severity.High,
                Title = distinct >= 20 ? "Distributed SYN flood (DDoS)" : $"SYN flood from {top.FirstOrDefault().Key}",
                Description = $"{syn} connection requests per second from {distinct} sources. Top: {string.Join(", ", top.Select(t => $"{t.Key} ({t.Value})"))}.",
                SourceIp = top.FirstOrDefault().Key,
                Direction = TrafficDirection.Inbound,
                Protocol = "TCP",
                Extra = new() { ["SYN packets/s"] = syn.ToString(), ["Sources"] = distinct.ToString() },
            });
        }
        if (icmp >= 200 && Once("icmpflood", TimeSpan.FromMinutes(10)))
        {
            Report(new ThreatEvent
            {
                Category = ThreatCategory.DDoS,
                Severity = Severity.High,
                Title = "ICMP (ping) flood",
                Description = $"{icmp} ping requests per second from {distinct} sources. Top: {string.Join(", ", top.Select(t => $"{t.Key} ({t.Value})"))}.",
                SourceIp = top.FirstOrDefault().Key,
                Direction = TrafficDirection.Inbound,
                Protocol = "ICMP",
                Extra = new() { ["Pings/s"] = icmp.ToString() },
            });
        }
    }

    private static string Ip(uint v) => $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}";

    private bool Once(string key, TimeSpan window)
    {
        var now = DateTime.UtcNow;
        if (_reported.TryGetValue(key, out var last) && now - last < window) return false;
        _reported[key] = now;
        return true;
    }
}
