namespace ThreatX.Core;

/// <summary>
/// Decides whether a threat's source IP should be blocked automatically, based on the
/// "Blocking rules" in Settings. Returns a short reason (shown in the Firewall Rules tab),
/// or null to leave it alone. Pure logic, so it is unit-tested.
/// </summary>
public static class BlockRules
{
    public static string? Evaluate(ThreatEvent e, AppSettings s)
    {
        // Never block your own network, and never block from events relayed by the NAS hub:
        // blocking on this PC doesn't protect the NAS (use DSM's own Auto Block for that), and a
        // failed NAS sign-in from your phone on mobile data would otherwise lock your phone out of this PC.
        if (!NetUtil.IsPublic(e.SourceIp) || e.Detector == "Hub") return null;
        if (e.Severity < Severity.Low) return null;

        var cc = e.CountryCode ?? "";
        if (cc.Length == 2 && s.BlockCountries.Contains(cc, StringComparer.OrdinalIgnoreCase))
        {
            // Outbound threats (this PC contacting a blocked country) only count if outbound country blocking is on,
            // unless it's a real threat that another rule would block anyway (checked below).
            if (e.Direction != TrafficDirection.Outbound || s.BlockCountriesOutbound)
                return $"Country {cc.ToUpperInvariant()} is on your block list";
        }

        switch (e.Category)
        {
            case ThreatCategory.PortScan when s.BlockPortScans:
                return "Port scan";
            case ThreatCategory.BruteForce when s.BlockBruteForce:
                return "Brute-force sign-in attempts";
            case ThreatCategory.RemoteAccess when s.BlockRemoteAccessProbes:
                // A *successful* remote sign-in might be you connecting from outside — don't lock you out.
                if (e.Action?.StartsWith("Allowed", StringComparison.OrdinalIgnoreCase) == true) return null;
                if (e.Direction == TrafficDirection.Outbound) return null;
                return "Remote-access probe (RDP/SMB/SSH/VNC…)";
            case ThreatCategory.MaliciousIP or ThreatCategory.BotnetActivity when s.BlockKnownMalicious && e.Severity >= Severity.Medium:
                return "On a threat-intelligence blocklist";
            case ThreatCategory.IntrusionAttempt or ThreatCategory.DDoS when s.BlockIntrusionAttempts && e.Severity >= Severity.Medium:
                return e.Category == ThreatCategory.DDoS ? "Flood / DDoS" : "Intrusion attempt (attack signature)";
        }

        // The original v1.0 option: any high-severity attacker.
        if (s.AutoBlock && e.Severity >= Severity.High && e.Category is ThreatCategory.MaliciousIP or ThreatCategory.BotnetActivity
                or ThreatCategory.BruteForce or ThreatCategory.PortScan or ThreatCategory.DDoS)
            return "High-severity attacker";
        return null;
    }

    /// <summary>True if any automatic IP blocking is switched on.</summary>
    public static bool AnyEnabled(AppSettings s) => s.AutoBlock || s.BlockPortScans || s.BlockBruteForce || s.BlockRemoteAccessProbes
        || s.BlockKnownMalicious || s.BlockIntrusionAttempts || s.BlockCountries.Count > 0;
}
