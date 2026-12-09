using System.Collections.Concurrent;
using System.Net;
using ThreatX.Core;

namespace ThreatX.Intel;

public sealed record GeoInfo(string? CountryCode, string? Country, string? Region, string? City,
    double? Latitude, double? Longitude, long? Asn, string? AsnOrg);

/// <summary>
/// Offline IP → location / network-owner lookups using .mmdb files in the feeds folder.
/// Prefers MaxMind GeoLite2 (if you added a MaxMind key), otherwise DB-IP Lite (no account needed).
/// </summary>
public sealed class GeoService : IDisposable
{
    private readonly object _gate = new();
    private MmdbReader? _city;
    private MmdbReader? _asn;
    private readonly ConcurrentDictionary<string, GeoInfo?> _cache = new();

    public static readonly GeoInfo Lan = new("LAN", "Local network", null, null, null, null, null, null);

    public string Status { get; private set; } = "No location database yet";

    public void Reload()
    {
        lock (_gate)
        {
            _city?.Dispose(); _city = null;
            _asn?.Dispose(); _asn = null;
            _cache.Clear();
            _city = Open("GeoLite2-City.mmdb") ?? Open("dbip-city-lite.mmdb");
            _asn = Open("GeoLite2-ASN.mmdb") ?? Open("dbip-asn-lite.mmdb");
            Status = _city is null
                ? "No location database yet (downloading…)"
                : $"{_city.DatabaseType} ({_city.BuildDate:yyyy-MM-dd})" + (_asn is null ? "" : $" + {_asn.DatabaseType}");
            AppLog.Info("Geo databases: " + Status);
        }
    }

    /// <summary>Swaps freshly downloaded databases in (the old files are memory-mapped, so close them first).</summary>
    public void Install(IEnumerable<(string TempPath, string FinalName)> files)
    {
        lock (_gate)
        {
            _city?.Dispose(); _city = null;
            _asn?.Dispose(); _asn = null;
            foreach (var (tmp, name) in files)
            {
                try { File.Move(tmp, Path.Combine(Paths.FeedsDir, name), true); }
                catch (Exception ex) { AppLog.Error($"Could not install {name}", ex); }
            }
            Reload();
        }
    }

    private static MmdbReader? Open(string name)
    {
        var p = Path.Combine(Paths.FeedsDir, name);
        if (!File.Exists(p)) return null;
        try { return new MmdbReader(p); }
        catch (Exception ex) { AppLog.Error($"Cannot open {name}", ex); return null; }
    }

    public GeoInfo? Lookup(string? ipText)
    {
        if (string.IsNullOrEmpty(ipText) || !IPAddress.TryParse(ipText, out var ip)) return null;
        if (!NetUtil.IsPublic(ip)) return Lan;
        return _cache.GetOrAdd(NetUtil.Normalize(ip), _ => LookupUncached(ip));
    }

    private GeoInfo? LookupUncached(IPAddress ip)
    {
        lock (_gate)
        {
            try
            {
                var c = _city?.Lookup(ip);
                var a = _asn?.Lookup(ip);
                if (c is null && a is null) return null;
                string? Str(Dictionary<string, object?>? r, params object[] p) => MmdbReader.Get(r, p) as string;
                double? Dbl(Dictionary<string, object?>? r, params object[] p) => MmdbReader.Get(r, p) is double d ? d : null;
                var asnObj = MmdbReader.Get(a, "autonomous_system_number");
                return new GeoInfo(
                    Str(c, "country", "iso_code") ?? Str(c, "registered_country", "iso_code"),
                    Str(c, "country", "names", "en") ?? Str(c, "registered_country", "names", "en"),
                    Str(c, "subdivisions", 0, "names", "en"),
                    Str(c, "city", "names", "en"),
                    Dbl(c, "location", "latitude"),
                    Dbl(c, "location", "longitude"),
                    asnObj is null ? null : Convert.ToInt64(asnObj),
                    Str(a, "autonomous_system_organization"));
            }
            catch (Exception ex)
            {
                AppLog.Error("Geo lookup failed", ex);
                return null;
            }
        }
    }

    public void Apply(ThreatEvent e)
    {
        var g = Lookup(e.SourceIp);
        if (g is null) return;
        e.CountryCode ??= g.CountryCode;
        e.Country ??= g.Country;
        e.Region ??= g.Region;
        e.City ??= g.City;
        e.Latitude ??= g.Latitude;
        e.Longitude ??= g.Longitude;
        e.Asn ??= g.Asn;
        e.AsnOrg ??= g.AsnOrg;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _city?.Dispose();
            _asn?.Dispose();
        }
    }
}
