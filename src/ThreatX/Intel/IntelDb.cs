using System.Net;
using System.Net.Sockets;
using ThreatX.Core;

namespace ThreatX.Intel;

/// <summary>Why an indicator is on a list.</summary>
public sealed record IntelHit(string Source, ThreatCategory Category, Severity Severity, string? ThreatName = null);

/// <summary>Immutable snapshot of every indicator ThreatX knows about. Rebuilt when feeds update.</summary>
public sealed class IntelDb
{
    public static readonly IntelDb Empty = new IntelDbBuilder().Build();

    internal Dictionary<string, IntelHit> Ips { get; init; } = new();
    internal Dictionary<string, IntelHit> Domains { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    internal Dictionary<string, IntelHit> Hashes { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    internal Dictionary<string, IntelHit> Urls { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    internal (uint Net, uint Mask, IntelHit Hit)[] Cidrs { get; init; } = Array.Empty<(uint, uint, IntelHit)>();
    internal HashSet<string> Safelist { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public int IpCount => Ips.Count + Cidrs.Length;
    public int DomainCount => Domains.Count;
    public int HashCount => Hashes.Count;
    public int UrlCount => Urls.Count;
    public int Total => IpCount + DomainCount + HashCount + UrlCount;

    public IntelHit? MatchIp(string? ipText)
    {
        if (ipText is null || !IPAddress.TryParse(ipText, out var ip)) return null;
        if (!NetUtil.IsPublic(ip)) return null;
        var norm = NetUtil.Normalize(ip);
        if (Ips.TryGetValue(norm, out var hit)) return hit;
        var v4 = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
        if (v4.AddressFamily != AddressFamily.InterNetwork) return null;
        var u = NetUtil.ToUInt(v4);
        foreach (var c in Cidrs)
            if ((u & c.Mask) == c.Net) return c.Hit;
        return null;
    }

    /// <summary>Matches a domain and its parent domains (evil.example.com → example.com), unless safelisted.</summary>
    public IntelHit? MatchDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return null;
        var d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(d, out _)) return MatchIp(d);
        if (IsSafelisted(d)) return null;
        while (true)
        {
            if (Domains.TryGetValue(d, out var hit)) return hit;
            var dot = d.IndexOf('.');
            if (dot < 0 || d.IndexOf('.', dot + 1) < 0) return null; // stop at registrable "example.com"
            d = d[(dot + 1)..];
        }
    }

    public bool IsSafelisted(string domain)
    {
        var d = domain.ToLowerInvariant();
        while (true)
        {
            if (Safelist.Contains(d)) return true;
            var dot = d.IndexOf('.');
            if (dot < 0) return false;
            d = d[(dot + 1)..];
        }
    }

    public IntelHit? MatchUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var u = url.Trim();
        if (Urls.TryGetValue(u, out var hit)) return hit;
        if (Urls.TryGetValue(u.TrimEnd('/'), out hit)) return hit;
        return MatchDomain(NetUtil.HostOf(u));
    }

    public IntelHit? MatchHash(string? hash) =>
        hash is not null && Hashes.TryGetValue(hash.Trim(), out var hit) ? hit : null;
}

public sealed class IntelDbBuilder
{
    private readonly Dictionary<string, IntelHit> _ips = new();
    private readonly Dictionary<string, IntelHit> _domains = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IntelHit> _hashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IntelHit> _urls = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(uint, uint, IntelHit)> _cidrs = new();
    private readonly HashSet<string> _safelist = new(DefaultSafelist, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Big platforms that host user content. Malware is often uploaded to them, so feeds list their
    /// URLs — but flagging the whole domain would cause constant false alarms. Full-URL matches
    /// (browser extension) still work for these.
    /// </summary>
    public static readonly string[] DefaultSafelist =
    {
        "google.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "youtube.com", "goo.gl",
        "microsoft.com", "live.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com", "1drv.ms",
        "windows.net", "azureedge.net", "azurewebsites.net", "msn.com", "bing.com", "windowsupdate.com",
        "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org",
        "dropbox.com", "dropboxusercontent.com", "box.com", "mega.nz", "mediafire.com",
        "discord.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me",
        "amazonaws.com", "cloudfront.net", "amazon.com", "apple.com", "icloud.com",
        "cloudflare.com", "workers.dev", "pages.dev", "r2.dev", "akamaized.net", "fastly.net",
        "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.net", "twitter.com", "x.com",
        "wikipedia.org", "duckduckgo.com", "yahoo.com", "zoom.us", "slack.com", "notion.so",
        "pastebin.com", "archive.org", "sourceforge.net", "weebly.com", "wixsite.com", "blogspot.com",
        "synology.com", "quickconnect.to", "anthropic.com", "claude.ai",
    };

    public void AddIp(string ip, IntelHit hit)
    {
        if (!IPAddress.TryParse(ip.Trim(), out var a)) return;
        _ips.TryAdd(NetUtil.Normalize(a), hit);
    }

    public void AddCidr(string cidr, IntelHit hit)
    {
        if (!cidr.Contains('/')) { AddIp(cidr, hit); return; }
        if (NetUtil.TryParseCidr(cidr, out var net, out var mask)) _cidrs.Add((net, mask, hit));
    }

    public void AddDomain(string domain, IntelHit hit)
    {
        var d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length == 0) return;
        if (IPAddress.TryParse(d, out _)) { AddIp(d, hit); return; }
        _domains.TryAdd(d, hit);
    }

    public void AddUrl(string url, IntelHit hit)
    {
        var u = url.Trim();
        if (u.Length == 0) return;
        _urls.TryAdd(u, hit);
        var host = NetUtil.HostOf(u);
        if (host is not null) AddDomain(host, hit);
    }

    public void AddHash(string hash, IntelHit hit)
    {
        var h = hash.Trim();
        if (h.Length is 32 or 40 or 64) _hashes.TryAdd(h, hit);
    }

    public void AddSafelisted(string domain)
    {
        var d = domain.Trim().ToLowerInvariant();
        if (d.Length > 0) _safelist.Add(d);
    }

    public IntelDb Build() => new()
    {
        Ips = _ips,
        Domains = _domains,
        Hashes = _hashes,
        Urls = _urls,
        Cidrs = _cidrs.ToArray(),
        Safelist = _safelist,
    };
}
