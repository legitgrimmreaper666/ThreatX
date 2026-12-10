using System.Text;
using System.Text.Json;
using ThreatX.Core;

namespace ThreatX.Intel;

/// <summary>Parsers for each threat feed's file format. Each returns the number of indicators added.</summary>
public static class FeedParsers
{
    private static IEnumerable<string> DataLines(string text) =>
        text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#') && !l.StartsWith(';'));

    /// <summary>abuse.ch Feodo Tracker: one botnet C2 IP per line.</summary>
    public static int Feodo(string text, IntelDbBuilder b)
    {
        var hit = new IntelHit("Feodo Tracker (abuse.ch)", ThreatCategory.BotnetActivity, Severity.High, "Botnet command-and-control server");
        var n = 0;
        foreach (var l in DataLines(text)) { b.AddIp(l.Split(',')[0], hit); n++; }
        return n;
    }

    /// <summary>Spamhaus DROP v4: NDJSON lines like {"cidr":"1.2.3.0/24","sblid":"SBL123","rir":"ripencc"}.</summary>
    public static int SpamhausDrop(string text, IntelDbBuilder b)
    {
        var n = 0;
        foreach (var l in DataLines(text))
        {
            if (!l.StartsWith('{')) { if (l.Contains('/')) { b.AddCidr(l.Split(' ', ';')[0], DropHit(null)); n++; } continue; }
            try
            {
                using var doc = JsonDocument.Parse(l);
                if (doc.RootElement.TryGetProperty("cidr", out var c))
                {
                    var sbl = doc.RootElement.TryGetProperty("sblid", out var s) ? s.GetString() : null;
                    b.AddCidr(c.GetString()!, DropHit(sbl));
                    n++;
                }
            }
            catch (JsonException) { }
        }
        return n;
    }

    private static IntelHit DropHit(string? sbl) =>
        new("Spamhaus DROP", ThreatCategory.MaliciousIP, Severity.High, sbl is null ? "Hijacked / criminal network" : $"Hijacked / criminal network ({sbl})");

    /// <summary>AbuseIPDB blacklist in plaintext mode: one IP per line.</summary>
    public static int AbuseIpDbBlacklist(string text, IntelDbBuilder b)
    {
        var hit = new IntelHit("AbuseIPDB blacklist (≥90% confidence)", ThreatCategory.MaliciousIP, Severity.Medium, "Heavily reported abusive IP");
        var n = 0;
        foreach (var l in DataLines(text)) { b.AddIp(l, hit); n++; }
        return n;
    }

    /// <summary>abuse.ch ThreatFox get_iocs JSON response.</summary>
    public static int ThreatFox(string json, IntelDbBuilder b)
    {
        var n = 0;
        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array) return 0;
        foreach (var ioc in data.EnumerateArray())
        {
            var value = Str(ioc, "ioc");
            var type = Str(ioc, "ioc_type");
            if (value is null || type is null) continue;
            var malware = Str(ioc, "malware_printable");
            var threatType = Str(ioc, "threat_type");
            var name = string.IsNullOrEmpty(malware) || malware == "Unknown malware"
                ? Str(ioc, "threat_type_desc") : $"{malware} ({Str(ioc, "threat_type_desc")})";
            var isC2 = threatType == "botnet_cc";
            switch (type)
            {
                case "ip:port":
                    b.AddIp(value.Split(':')[0], new IntelHit("ThreatFox (abuse.ch)",
                        isC2 ? ThreatCategory.BotnetActivity : ThreatCategory.MaliciousIP, Severity.High, name));
                    n++; break;
                case "domain":
                    b.AddDomain(value, new IntelHit("ThreatFox (abuse.ch)",
                        isC2 ? ThreatCategory.BotnetActivity : ThreatCategory.MaliciousDomain, Severity.High, name));
                    n++; break;
                case "url":
                    b.AddUrl(value, new IntelHit("ThreatFox (abuse.ch)", ThreatCategory.MaliciousDomain, Severity.High, name));
                    n++; break;
                case "md5_hash":
                case "sha1_hash":
                case "sha256_hash":
                    b.AddHash(value, new IntelHit("ThreatFox (abuse.ch)", ThreatCategory.Malware, Severity.Critical, malware));
                    n++; break;
            }
        }
        return n;
    }

    /// <summary>abuse.ch URLhaus CSV export ("id","dateadded","url","url_status",...) or plain URL list.</summary>
    public static int Urlhaus(string text, IntelDbBuilder b)
    {
        var n = 0;
        foreach (var l in DataLines(text))
        {
            string url; string? threat = null;
            if (l.StartsWith('"'))
            {
                var f = SplitCsv(l);
                if (f.Count < 3) continue;
                url = f[2];
                if (f.Count > 3 && f[3].Equals("offline", StringComparison.OrdinalIgnoreCase)) continue;
                threat = f.Count > 5 ? f[5] : null;
            }
            else if (l.StartsWith("http", StringComparison.OrdinalIgnoreCase)) url = l;
            else continue;
            b.AddUrl(url, new IntelHit("URLhaus (abuse.ch)", ThreatCategory.MaliciousDomain, Severity.High,
                string.IsNullOrEmpty(threat) ? "Malware distribution site" : $"Malware distribution ({threat})"));
            n++;
        }
        return n;
    }

    /// <summary>
    /// MalwareBazaar CSV export. Columns: first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter,
    /// file_name, file_type_guess, mime_type, signature, ...   Also accepts ThreatX's cumulative TSV.
    /// </summary>
    public static int MalwareBazaar(string text, IntelDbBuilder b)
    {
        var n = 0;
        foreach (var l in DataLines(text))
        {
            string sha; string? sig;
            if (l.Contains('\t'))
            {
                var t = l.Split('\t');
                sha = t[0]; sig = t.Length > 1 ? t[1] : null;
            }
            else
            {
                var f = SplitCsv(l);
                if (f.Count < 2) continue;
                sha = f[1];
                sig = f.Count > 8 ? f[8] : null;
            }
            if (sig is "n/a" or "") sig = null;
            if (sha.Length != 64) continue;
            b.AddHash(sha, new IntelHit("MalwareBazaar (abuse.ch)", ThreatCategory.Malware, Severity.Critical, sig));
            n++;
        }
        return n;
    }

    /// <summary>OpenPhish community feed: one phishing URL per line.</summary>
    public static int OpenPhish(string text, IntelDbBuilder b)
    {
        var n = 0;
        foreach (var l in DataLines(text))
        {
            if (!l.StartsWith("http", StringComparison.OrdinalIgnoreCase)) continue;
            b.AddUrl(l, new IntelHit("OpenPhish", ThreatCategory.Phishing, Severity.High, "Phishing website"));
            n++;
        }
        return n;
    }

    public static List<string> SplitCsv(string line)
    {
        var result = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                    else inQuotes = false;
                }
                else sb.Append(c);
            }
            else if (c == '"') inQuotes = true;
            else if (c == ',') { result.Add(sb.ToString().Trim()); sb.Clear(); }
            else sb.Append(c);
        }
        result.Add(sb.ToString().Trim());
        return result;
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
