using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace ThreatX.Core;

public static class NetUtil
{
    /// <summary>True for addresses on the public internet (not LAN, loopback, link-local, multicast…).</summary>
    public static bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return false;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return !(b[0] == 10 || b[0] == 0 || b[0] == 127
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)  // CGNAT
                || b[0] >= 224);                                 // multicast/reserved
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.Equals(IPAddress.IPv6None)) return false;
            var b = ip.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return false; // unique local fc00::/7
            return true;
        }
        return false;
    }

    public static bool IsPublic(string? ip) => ip is not null && IPAddress.TryParse(ip, out var a) && IsPublic(a);

    public static string Normalize(IPAddress ip) => (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();

    /// <summary>MAC prefixes used by virtual network adapters (Hyper-V/WSL, VirtualBox, VMware, Parallels, QEMU/KVM).</summary>
    private static readonly string[] VirtualMacPrefixes = { "00-15-5D", "08-00-27", "0A-00-27", "00-50-56", "00-0C-29", "00-05-69", "00-1C-14", "00-1C-42", "52-54-00" };

    public static bool IsVirtualMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return false;
        var m = mac.Trim().Replace(':', '-').ToUpperInvariant();
        return VirtualMacPrefixes.Any(p => m.StartsWith(p, StringComparison.Ordinal));
    }

    /// <summary>True for Windows' virtual adapters: Hyper-V "vEthernet" switches, WSL, VirtualBox, VMware, Docker…</summary>
    public static bool IsVirtualAdapter(string? name, string? description)
    {
        var t = $"{name} {description}";
        return new[] { "vEthernet", "Hyper-V", "WSL", "VirtualBox", "VMware", "Virtual Ethernet", "Docker", "Npcap Loopback", "Default Switch" }
            .Any(k => t.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    public static uint ToUInt(IPAddress ip)
    {
        var b = ip.MapToIPv4().GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static bool TryParseCidr(string s, out uint network, out uint mask)
    {
        network = 0; mask = 0;
        var parts = s.Trim().Split('/');
        if (!IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var bits = 32;
        if (parts.Length > 1 && (!int.TryParse(parts[1], out bits) || bits < 0 || bits > 32)) return false;
        mask = bits == 0 ? 0 : uint.MaxValue << (32 - bits);
        network = ToUInt(ip) & mask;
        return true;
    }

    /// <summary>Extracts the host part of a URL (or returns the input if it already is a host).</summary>
    public static string? HostOf(string? urlOrHost)
    {
        if (string.IsNullOrWhiteSpace(urlOrHost)) return null;
        var s = urlOrHost.Trim();
        if (!s.Contains("://")) s = "http://" + s;
        return Uri.TryCreate(s, UriKind.Absolute, out var u) ? u.Host.Trim('[', ']').TrimEnd('.').ToLowerInvariant() : null;
    }

    /// <summary>Resolve a host name with a timeout; returns the first public IPv4/IPv6 address or null.</summary>
    public static async Task<string?> ResolveAsync(string host, int timeoutMs = 3000)
    {
        try
        {
            if (IPAddress.TryParse(host, out var direct)) return Normalize(direct);
            var t = Dns.GetHostAddressesAsync(host);
            if (await Task.WhenAny(t, Task.Delay(timeoutMs)) != t) return null;
            var a = t.Result.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork) ?? t.Result.FirstOrDefault();
            return a is null ? null : Normalize(a);
        }
        catch { return null; }
    }

    public static async Task<string?> ReverseDnsAsync(string ip, int timeoutMs = 2000)
    {
        try
        {
            var t = Dns.GetHostEntryAsync(ip);
            if (await Task.WhenAny(t, Task.Delay(timeoutMs)) != t) return null;
            var name = t.Result.HostName;
            return string.IsNullOrEmpty(name) || name == ip ? null : name;
        }
        catch { return null; }
    }

    /// <summary>Runs a command-line tool hidden and returns (exitCode, output).</summary>
    public static (int Code, string Output) Run(string file, string args, int timeoutMs = 30000)
    {
        try
        {
            var psi = new ProcessStartInfo(file, args)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi)!;
            var outTask = p.StandardOutput.ReadToEndAsync();
            var errTask = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(true); } catch { }
                return (-1, "timeout");
            }
            return (p.ExitCode, outTask.Result + errTask.Result);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    public static string? ProcessName(int pid)
    {
        if (pid <= 0) return pid == 0 ? "System Idle" : null;
        if (pid == 4) return "System";
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName + ".exe";
        }
        catch { return null; }
    }
}
