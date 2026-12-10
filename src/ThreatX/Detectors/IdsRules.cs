using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;
using ThreatX.Core;

namespace ThreatX.Detectors;

/// <summary>A process start, from Sysmon (event 1) or Windows Security (event 4688).</summary>
public sealed record ProcessInfo(
    string Image, string CommandLine, string? ParentImage, string? ParentCommandLine,
    string? User, int Pid, int ParentPid, string Source, string? OriginalFileName = null, string? Hashes = null)
{
    public string Name => FileName(Image).ToLowerInvariant();
    public string ParentName => ParentImage is null ? "" : FileName(ParentImage).ToLowerInvariant();

    /// <summary>File name from a Windows path (works regardless of the OS the code runs on).</summary>
    public static string FileName(string? path)
    {
        if (string.IsNullOrEmpty(path)) return "";
        var i = path.LastIndexOfAny(new[] { '\\', '/' });
        return i < 0 ? path : path[(i + 1)..];
    }
}

public sealed record RuleHit(string RuleId, ThreatCategory Category, Severity Severity, string Title, string Description, string Mitre);

/// <summary>
/// Host intrusion rules (MITRE ATT&amp;CK-style). Pure functions — no I/O — so they are unit-tested.
/// </summary>
public static partial class ProcessRules
{
    private static readonly HashSet<string> PowerShells = new() { "powershell.exe", "pwsh.exe", "powershell_ise.exe" };
    private static readonly HashSet<string> Shells = new()
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "bitsadmin.exe", "certutil.exe", "schtasks.exe", "wmic.exe", "msiexec.exe", "bash.exe", "curl.exe",
    };
    private static readonly HashSet<string> OfficeApps = new()
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe", "acrord32.exe", "acrobat.exe",
    };
    private static readonly HashSet<string> SystemNames = new()
    {
        "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "lsm.exe", "taskhostw.exe",
    };
    private static readonly Dictionary<string, string> RenamableTools = new(StringComparer.OrdinalIgnoreCase)
    {
        ["powershell.exe"] = "PowerShell", ["pwsh.dll"] = "PowerShell 7", ["cmd.exe"] = "Command Prompt", ["certutil.exe"] = "CertUtil",
        ["rundll32.exe"] = "Rundll32", ["regsvr32.exe"] = "Regsvr32", ["mshta.exe"] = "MSHTA", ["wmic.exe"] = "WMIC",
        ["psexec.c"] = "PsExec", ["procdump"] = "ProcDump", ["mimikatz.exe"] = "Mimikatz", ["nc.exe"] = "Netcat", ["7z.exe"] = "7-Zip",
    };

    [GeneratedRegex(@"\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase)]
    private static partial Regex EncodedArg();

    /// <summary>Evaluates one process start against every rule.</summary>
    public static List<RuleHit> Evaluate(ProcessInfo p)
    {
        var hits = new List<RuleHit>();
        if (p.ParentName == "threatx.exe" || p.Name == "threatx.exe") return hits; // ThreatX's own setup commands
        var c = (p.CommandLine ?? "").ToLowerInvariant();
        var n = p.Name;
        bool Has(params string[] parts) => parts.All(x => c.Contains(x, StringComparison.Ordinal));
        bool Any(params string[] parts) => parts.Any(x => c.Contains(x, StringComparison.Ordinal));
        void Hit(string id, ThreatCategory cat, Severity sev, string title, string desc, string mitre) =>
            hits.Add(new RuleHit(id, cat, sev, title, desc, mitre));

        var ps = PowerShells.Contains(n);
        if (ps && EncodedArg().IsMatch(" " + p.CommandLine))
        {
            var decoded = TryDecodePowerShell(p.CommandLine ?? "");
            Hit("TX-PS-ENC", ThreatCategory.SuspiciousProcess, Severity.High, "Encoded PowerShell command",
                "PowerShell was started with a Base64-encoded command, a common way for malware to hide what it runs." +
                (decoded is null ? "" : $" Decoded: {Truncate(decoded, 300)}"), "T1059.001 / T1027");
        }
        if (ps && Any("iex", "invoke-expression") && Any("downloadstring", "downloadfile", "net.webclient", "invoke-webrequest", "iwr ", "irm ", "invoke-restmethod", "start-bitstransfer", "downloaddata"))
            Hit("TX-PS-CRADLE", ThreatCategory.SuspiciousProcess, Severity.High, "PowerShell download-and-run",
                "PowerShell downloaded code from the internet and executed it straight from memory (a 'download cradle').", "T1105 / T1059.001");
        if (ps && Any("-w hidden", "-windowstyle hidden", "-win hidden", "-w 1 ") && Any("-nop", "-noprofile", "bypass"))
            Hit("TX-PS-HIDDEN", ThreatCategory.SuspiciousProcess, Severity.Medium, "Hidden PowerShell with execution-policy bypass",
                "PowerShell was launched invisibly with its safety settings bypassed.", "T1059.001 / T1564.003");
        if (OfficeApps.Contains(p.ParentName) && Shells.Contains(n))
            Hit("TX-OFFICE-CHILD", ThreatCategory.SuspiciousProcess, Severity.Critical, $"{Pretty(p.ParentName)} started {n}",
                $"An Office/PDF app launched {n}. This is how malicious documents (macros, exploits) take over a PC. Close the document and run a Defender full scan.", "T1566.001 / T1204.002");
        if (n == "mshta.exe" && Any("http:", "https:", "javascript:", "vbscript:"))
            Hit("TX-MSHTA", ThreatCategory.SuspiciousProcess, Severity.High, "MSHTA running remote or inline script",
                "mshta.exe was used to run script code from the web or the command line — a classic malware trick.", "T1218.005");
        if (n == "regsvr32.exe" && Has("/i:") && Any("http", "scrobj"))
            Hit("TX-REGSVR32", ThreatCategory.SuspiciousProcess, Severity.High, "Regsvr32 loading a remote script (Squiblydoo)",
                "regsvr32.exe was abused to download and run a script, bypassing application controls.", "T1218.010");
        if (n == "rundll32.exe" && Any("javascript:", "runhtmlapplication", "url.dll,fileprotocolhandler http"))
            Hit("TX-RUNDLL32", ThreatCategory.SuspiciousProcess, Severity.High, "Rundll32 running script code",
                "rundll32.exe was used to run script code, a common way to launch malware.", "T1218.011");
        if (n == "certutil.exe" && Any("urlcache", "-decode", "/decode", "-decodehex", "/decodehex", "-ping"))
            Hit("TX-CERTUTIL", ThreatCategory.SuspiciousProcess, Severity.High, "CertUtil used to download or decode a file",
                "certutil.exe (a certificate tool) was used to download or decode files — almost always malicious on a home PC.", "T1105 / T1140");
        if (n == "bitsadmin.exe" && Any("/transfer", "/addfile", "/setnotifycmdline"))
            Hit("TX-BITS", ThreatCategory.SuspiciousProcess, Severity.Medium, "BITSAdmin file transfer",
                "bitsadmin.exe was used to download a file or schedule a command.", "T1197");
        if ((n == "vssadmin.exe" && Has("delete", "shadows")) || (n == "wmic.exe" && Has("shadowcopy", "delete"))
            || (n == "wbadmin.exe" && Has("delete", "catalog")) || (n == "bcdedit.exe" && Has("recoveryenabled", "no"))
            || (ps && Has("win32_shadowcopy") && Any("delete", "remove-")))
            Hit("TX-RANSOM-PREP", ThreatCategory.DefenseEvasion, Severity.Critical, "Backups / shadow copies being deleted",
                "Windows restore points or backups are being deleted. Ransomware does this right before encrypting files. Disconnect from the network now and run a Defender offline scan.", "T1490");
        if ((Any("procdump") && Has("lsass")) || (Has("comsvcs") && Has("minidump"))
            || Any("sekurlsa", "lsadump", "mimikatz", "kerberos::", "privilege::debug", "invoke-mimikatz")
            || (n == "reg.exe" && Has("save") && Any(@"hklm\sam", @"hklm\security", @"hklm\system", @"hkey_local_machine\sam"))
            || (n == "ntdsutil.exe" && Has("ifm")))
            Hit("TX-CRED-DUMP", ThreatCategory.CredentialTheft, Severity.Critical, "Password-stealing activity",
                "A command matched known credential-dumping techniques (LSASS memory dumps, Mimikatz, copying the SAM database). Change your passwords from a different device.", "T1003");
        if ((ps && Any("set-mppreference") && Any("disablerealtimemonitoring", "disablebehaviormonitoring", "disableioavprotection", "disablescriptscanning", "exclusionpath", "exclusionprocess"))
            || (ps && Any("add-mppreference") && Any("exclusion"))
            || ((n == "sc.exe" || n == "net.exe" || n == "net1.exe") && Has("windefend") && Any("stop", "config", "delete"))
            || (n == "reg.exe" && Has("windows defender") && Any("disableantispyware", "disablerealtimemonitoring")))
            Hit("TX-DEFENDER-TAMPER", ThreatCategory.DefenseEvasion, Severity.High, "Attempt to switch off or bypass Microsoft Defender",
                "A command tried to disable Defender protection or add an exclusion so malware isn't scanned.", "T1562.001");
        if (n == "netsh.exe" && ((Has("firewall") && Has("opmode") && Has("disable")) || (Has("advfirewall") && Has("state") && Has("off"))))
            Hit("TX-FW-OFF", ThreatCategory.DefenseEvasion, Severity.High, "Windows Firewall being turned off",
                "A command switched Windows Firewall off.", "T1562.004");
        if ((n == "wevtutil.exe" && Any(" cl ", " clear-log ")) || (ps && Any("clear-eventlog", "remove-eventlog")) || (n == "fsutil.exe" && Has("usn") && Has("deletejournal")))
            Hit("TX-LOG-CLEAR", ThreatCategory.LogTampering, Severity.High, "Event logs being cleared from the command line",
                "Someone is wiping Windows logs to hide their tracks.", "T1070.001");
        if ((n == "net.exe" || n == "net1.exe") && Has(" user ") && Has("/add"))
            Hit("TX-USER-ADD", ThreatCategory.AccountChange, Severity.High, "User account created from the command line",
                "A new Windows account was created with 'net user /add'. Attackers create accounts to keep access.", "T1136.001");
        if ((n == "net.exe" || n == "net1.exe") && Has("localgroup") && Any("administrators", "remote desktop users") && Has("/add"))
            Hit("TX-ADMIN-ADD", ThreatCategory.AccountChange, Severity.High, "Account added to Administrators / Remote Desktop Users",
                "An account was given admin or Remote Desktop rights from the command line.", "T1098");
        if (n == "schtasks.exe" && Has("/create"))
            Hit("TX-SCHTASK", ThreatCategory.Persistence, Any(@"\temp\", @"\appdata\", @"\public\", "powershell", "mshta", "http") ? Severity.High : Severity.Low,
                "Scheduled task created from the command line", $"Command: {Truncate(p.CommandLine, 300)}", "T1053.005");
        if (n == "reg.exe" && Has(" add ") && Any(@"\currentversion\run", @"\winlogon", @"image file execution options", @"\currentversion\policies\explorer\run"))
            Hit("TX-REG-RUN", ThreatCategory.Persistence, Severity.Medium, "Startup registry entry added from the command line",
                $"Something added an auto-start entry: {Truncate(p.CommandLine, 300)}", "T1547.001");
        if (n == "sc.exe" && Any(" create ", " config ") && Has("binpath"))
            Hit("TX-SC-CREATE", ThreatCategory.Persistence, Severity.Medium, "Windows service created or changed from the command line",
                $"Command: {Truncate(p.CommandLine, 300)}", "T1543.003");
        if (n == "wmic.exe" && Has("process") && Has("call") && Has("create"))
            Hit("TX-WMIC-EXEC", ThreatCategory.SuspiciousProcess, Severity.Medium, "WMIC used to start a process",
                "wmic.exe was used to launch a program, a technique used for stealthy or remote execution.", "T1047");
        if ((n == "installutil.exe" || n == "cmstp.exe" || n == "msxsl.exe" || n == "odbcconf.exe") && c.Length > n.Length + 5)
            Hit("TX-LOLBIN", ThreatCategory.SuspiciousProcess, Severity.Medium, $"Rarely-used Windows tool {n} executed",
                $"{n} is abused to run code past security controls. Command: {Truncate(p.CommandLine, 200)}", "T1218");
        if (SystemNames.Contains(n) && !InSystemDir(p.Image))
            Hit("TX-MASQ", ThreatCategory.DefenseEvasion, Severity.Critical, $"Fake system process: {n} running from {p.Image[..Math.Max(0, p.Image.Length - n.Length - 1)]}",
                $"Real {n} only ever runs from C:\\Windows\\System32. A copy elsewhere is malware pretending to be Windows.", "T1036.005");
        if (!string.IsNullOrEmpty(p.OriginalFileName) && RenamableTools.TryGetValue(p.OriginalFileName, out var tool)
            && !string.Equals(p.OriginalFileName, n, StringComparison.OrdinalIgnoreCase) && !(p.OriginalFileName.Equals("pwsh.dll", StringComparison.OrdinalIgnoreCase) && n == "pwsh.exe"))
            Hit("TX-RENAMED", ThreatCategory.DefenseEvasion, tool is "Mimikatz" ? Severity.Critical : Severity.High, $"Renamed {tool} running as {n}",
                $"This program is really {tool} ({p.OriginalFileName}) but was renamed to {n}, a trick to dodge detection.", "T1036.003");
        if (Any("nc.exe -e", "ncat -e", "nc -e ", "/dev/tcp/", "new-object system.net.sockets.tcpclient"))
            Hit("TX-REVSHELL", ThreatCategory.SuspiciousProcess, Severity.Critical, "Possible reverse shell",
                $"The command line looks like a reverse shell giving a remote attacker control: {Truncate(p.CommandLine, 200)}", "T1059");
        return hits;
    }

    /// <summary>Rules for PowerShell script blocks (event 4104), which show code even when it was obfuscated on the command line.</summary>
    public static List<RuleHit> EvaluateScriptBlock(string script)
    {
        var hits = new List<RuleHit>();
        var s = script.ToLowerInvariant();
        bool Any(params string[] parts) => parts.Any(x => s.Contains(x, StringComparison.Ordinal));
        if (Any("amsiutils", "amsiinitfailed", "amsiscanbuffer", "amsicontext"))
            hits.Add(new("TX-AMSI-BYPASS", ThreatCategory.DefenseEvasion, Severity.High, "PowerShell AMSI bypass",
                "A script tried to disable Windows' anti-malware scan interface so malicious PowerShell isn't checked.", "T1562.001"));
        if (Any("invoke-mimikatz", "sekurlsa::", "lsadump::", "invoke-kerberoast", "get-gpppassword", "out-minidump"))
            hits.Add(new("TX-PS-CREDTOOLS", ThreatCategory.CredentialTheft, Severity.Critical, "PowerShell credential-theft tool",
                "A known password-stealing PowerShell tool ran.", "T1003"));
        if (Any("invoke-shellcode", "virtualalloc", "createthread") && Any("[dllimport", "add-type", "getdelegateforfunctionpointer"))
            hits.Add(new("TX-PS-SHELLCODE", ThreatCategory.SuspiciousProcess, Severity.High, "PowerShell injecting code into memory",
                "A script allocated executable memory and started a thread — typical of shellcode loaders.", "T1055"));
        if (Any("reflection.assembly]::load", "assembly]::load(") && Any("frombase64string", "downloaddata"))
            hits.Add(new("TX-PS-REFLECT", ThreatCategory.SuspiciousProcess, Severity.High, "PowerShell loading a hidden program from memory",
                "A script loaded a .NET program from Base64 or the internet without saving it to disk.", "T1620"));
        if (Any("net.sockets.tcpclient") && Any("getstream", ".read(") && Any("iex", "invoke-expression", "out-string"))
            hits.Add(new("TX-PS-REVSHELL", ThreatCategory.SuspiciousProcess, Severity.Critical, "PowerShell reverse shell",
                "A script opened a network connection and runs the commands it receives — remote control by an attacker.", "T1059.001"));
        if (Any("iex", "invoke-expression") && Any("downloadstring", "invoke-webrequest", "net.webclient", "invoke-restmethod"))
            hits.Add(new("TX-PS-CRADLE2", ThreatCategory.SuspiciousProcess, Severity.High, "PowerShell download-and-run (script block)",
                "A script downloaded code and executed it from memory.", "T1105"));
        return hits;
    }

    public static string? TryDecodePowerShell(string commandLine)
    {
        var m = Regex.Match(commandLine, @"[-/]e\w*\s+([A-Za-z0-9+/=]{16,})", RegexOptions.IgnoreCase);
        if (!m.Success) return null;
        try { return Encoding.Unicode.GetString(Convert.FromBase64String(m.Groups[1].Value)); }
        catch { return null; }
    }

    public static bool InSystemDir(string image)
    {
        var i = image.Replace('/', '\\').ToLowerInvariant();
        return i.Contains(@"\windows\system32\") || i.Contains(@"\windows\syswow64\") || i.Contains(@"\windows\winsxs\") || i.StartsWith(@"\systemroot\") || !i.Contains('\\');
    }

    private static string Pretty(string exe) => exe switch
    {
        "winword.exe" => "Word", "excel.exe" => "Excel", "powerpnt.exe" => "PowerPoint", "outlook.exe" => "Outlook",
        "onenote.exe" => "OneNote", "acrord32.exe" or "acrobat.exe" => "Adobe Reader", _ => exe,
    };

    public static string Truncate(string? s, int n) => s is null ? "" : s.Length <= n ? s : s[..n] + "…";
}

/// <summary>Spots bursts of reconnaissance commands (whoami, net user, systeminfo…) run by the same parent.</summary>
public sealed class ReconTracker
{
    private static readonly (string Exe, string? Arg)[] ReconCommands =
    {
        ("whoami.exe", null), ("systeminfo.exe", null), ("nltest.exe", null), ("quser.exe", null), ("qwinsta.exe", null),
        ("net.exe", " user"), ("net.exe", " group"), ("net.exe", " localgroup"), ("net.exe", " view"), ("net.exe", " share"),
        ("net1.exe", " user"), ("ipconfig.exe", "/all"), ("netstat.exe", "-an"), ("arp.exe", "-a"), ("route.exe", "print"),
        ("tasklist.exe", null), ("query.exe", "user"), ("cmdkey.exe", "/list"), ("nslookup.exe", null), ("hostname.exe", null),
    };
    private readonly ConcurrentDictionary<int, List<(DateTime T, string Cmd)>> _byParent = new();
    private readonly ConcurrentDictionary<int, DateTime> _reported = new();

    public RuleHit? Observe(ProcessInfo p, DateTime now)
    {
        var c = (p.CommandLine ?? "").ToLowerInvariant();
        var match = ReconCommands.FirstOrDefault(r => r.Exe == p.Name && (r.Arg is null || c.Contains(r.Arg)));
        if (match.Exe is null || p.ParentName == "threatx.exe") return null;
        var list = _byParent.GetOrAdd(p.ParentPid, _ => new());
        int distinct;
        lock (list)
        {
            list.Add((now, match.Exe + match.Arg));
            list.RemoveAll(x => now - x.T > TimeSpan.FromMinutes(2));
            distinct = list.Select(x => x.Cmd).Distinct().Count();
        }
        if (distinct < 5) return null;
        if (_reported.TryGetValue(p.ParentPid, out var last) && now - last < TimeSpan.FromMinutes(30)) return null;
        _reported[p.ParentPid] = now;
        return new RuleHit("TX-RECON", ThreatCategory.SuspiciousProcess, Severity.Medium,
            $"Reconnaissance commands run by {p.ParentName}",
            $"{distinct} different system-discovery commands ran within 2 minutes from {p.ParentImage}. Attackers do this right after getting in, to see who and where they are. If you weren't troubleshooting, investigate.",
            "T1082 / T1033 / T1087");
    }
}

/// <summary>Network payload signatures for unencrypted traffic (HTTP, Telnet, FTP, SMB…). Pure: unit-tested.</summary>
public static class PayloadSignatures
{
    public sealed record Hit(string Id, string Name, ThreatCategory Category, Severity Severity, string Detail);

    private static readonly int[] EncryptedPorts = { 443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 3389, 5061, 8443 };
    private static readonly string[] HttpMethods = { "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "PROPFIND " };
    private static readonly string[] AttackTools = { "masscan", "zgrab", "nmap scripting engine", "sqlmap", "nikto", "nuclei", "dirbuster", "gobuster", "wpscan", "hydra", "fuzz faster u fool", "acunetix", "netsparker", "jaeles", "l9explore", "censysinspect" };

    public static bool ShouldInspect(int srcPort, int dstPort) =>
        Array.IndexOf(EncryptedPorts, srcPort) < 0 && Array.IndexOf(EncryptedPorts, dstPort) < 0;

    /// <summary>
    /// Scans the start of a TCP payload. <paramref name="inbound"/> = the packet is arriving at this PC.
    /// <paramref name="toLocalService"/> = it is addressed to a port this PC is listening on (requests to us).
    /// </summary>
    public static List<Hit> Scan(ReadOnlySpan<byte> payload, bool inbound, int dstPort)
    {
        var hits = new List<Hit>();
        if (payload.Length < 4) return hits;
        var len = Math.Min(payload.Length, 2048);
        var text = Encoding.Latin1.GetString(payload[..len]);
        var lower = text.ToLowerInvariant();
        var isHttpRequest = HttpMethods.Any(m => text.StartsWith(m, StringComparison.Ordinal));
        var decoded = isHttpRequest ? SafeUrlDecode(lower) : lower;
        bool Has(string s) => decoded.Contains(s, StringComparison.Ordinal) || lower.Contains(s, StringComparison.Ordinal);
        string Snip(string key)
        {
            var i = decoded.IndexOf(key, StringComparison.Ordinal);
            if (i < 0) i = 0;
            var start = Math.Max(0, i - 30);
            return new string(decoded.Substring(start, Math.Min(120, decoded.Length - start)).Select(ch => ch < 32 || ch > 126 ? '.' : ch).ToArray());
        }

        // --- Exploits (any direction: we also flag our own PC sending them, which means it's infected or compromised)
        if (Has("${jndi:") || Has("${${") || (Has("jndi:") && (Has("ldap") || Has("rmi:") || Has("dns:"))))
            hits.Add(new("TX-NET-LOG4SHELL", "Log4Shell (Log4j) exploit attempt", ThreatCategory.IntrusionAttempt, Severity.Critical, Snip("jndi")));
        if (Has("() {") && (Has(":;") || Has(": ;")))
            hits.Add(new("TX-NET-SHELLSHOCK", "Shellshock (Bash) exploit attempt", ThreatCategory.IntrusionAttempt, Severity.High, Snip("() {")));
        if (Has("uid=0(root)"))
            hits.Add(new("TX-NET-ROOTID", "Command output 'uid=0(root)' seen in traffic", ThreatCategory.IntrusionAttempt, Severity.High, Snip("uid=0(root)")));

        if (isHttpRequest && inbound)
        {
            if (Has("../../") || Has("..\\..\\") || Has("%2e%2e%2f") || Has("..%2f") || Has("..%5c"))
                hits.Add(new("TX-NET-TRAVERSAL", "Path traversal attack", ThreatCategory.IntrusionAttempt, Severity.High, Snip("..")));
            if (Has("/etc/passwd") || Has("/etc/shadow") || Has("win.ini") || Has("boot.ini") || Has("/proc/self/environ"))
                hits.Add(new("TX-NET-SENSITIVEFILE", "Attempt to read system files over the web", ThreatCategory.IntrusionAttempt, Severity.High, Snip("/etc/")));
            if (Has("union select") || Has("union all select") || Has("' or '1'='1") || Has("' or 1=1") || Has("\" or 1=1") || Has("xp_cmdshell") || Has("information_schema") || (Has("sleep(") && Has("'")) || Has("waitfor delay"))
                hits.Add(new("TX-NET-SQLI", "SQL injection attempt", ThreatCategory.IntrusionAttempt, Severity.High, Snip("select")));
            if (Has("<script") || Has("javascript:alert") || Has("onerror=alert") || Has("<svg/onload"))
                hits.Add(new("TX-NET-XSS", "Cross-site scripting (XSS) attempt", ThreatCategory.IntrusionAttempt, Severity.Medium, Snip("<")));
            if (Has(";wget ") || Has("|wget ") || Has("$(wget") || Has(";curl ") || Has("|curl ") || Has("$(curl") || Has(";chmod ") || Has("/bin/sh -c") || Has("/bin/bash -c") || Has("cmd.exe /c") || Has("powershell -e") || Has("|sh;") || Has("`wget"))
                hits.Add(new("TX-NET-CMDI", "Command injection / remote code execution attempt", ThreatCategory.IntrusionAttempt, Severity.High, Snip("wget")));
            if (Has("eval(base64_decode") || Has("<?php") && (Has("system(") || Has("shell_exec") || Has("passthru(")))
                hits.Add(new("TX-NET-WEBSHELL", "PHP web-shell upload attempt", ThreatCategory.IntrusionAttempt, Severity.High, Snip("<?php")));
            var ua = AttackTools.FirstOrDefault(t => lower.Contains("user-agent:", StringComparison.Ordinal) && lower.Contains(t, StringComparison.Ordinal));
            if (ua is not null)
                hits.Add(new("TX-NET-ATTACKTOOL", $"Attack tool detected: {ua}", ThreatCategory.IntrusionAttempt, Severity.Medium, Snip(ua)));
        }

        // SMBv1 negotiate (EternalBlue / WannaCry era)
        if (inbound && dstPort == 445 && payload.Length > 9 && payload[4] == 0xFF && payload[5] == (byte)'S' && payload[6] == (byte)'M' && payload[7] == (byte)'B' && payload[8] == 0x72)
            hits.Add(new("TX-NET-SMB1", "SMBv1 connection attempt (EternalBlue-style)", ThreatCategory.IntrusionAttempt, Severity.High, "SMB1 NEGOTIATE"));

        // Passwords sent in clear text from this PC
        if (!inbound)
        {
            if (isHttpRequest && lower.Contains("\nauthorization: basic ", StringComparison.Ordinal))
                hits.Add(new("TX-NET-CLEARTEXT-HTTP", "Password sent unencrypted (HTTP Basic auth)", ThreatCategory.Anomaly, Severity.Low, "Authorization: Basic …"));
            if ((dstPort == 21 || dstPort == 110 || dstPort == 143 || dstPort == 23) && (lower.StartsWith("pass ") || lower.Contains(" login ")))
                hits.Add(new("TX-NET-CLEARTEXT", $"Password sent unencrypted (port {dstPort})", ThreatCategory.Anomaly, Severity.Low, $"port {dstPort}"));
        }
        return hits;
    }

    private static string SafeUrlDecode(string s)
    {
        try { return Uri.UnescapeDataString(s.Replace('+', ' ')); }
        catch { return s; }
    }
}

/// <summary>
/// Separates harmless persistence (Windows' own scheduled tasks, Microsoft Store apps) from things worth an alert,
/// and applies the user's "don't alert about this" list. Only ever used for low-severity alerts — anything that
/// looks malicious (temp folders, scripts, downloads) is always reported.
/// </summary>
public static class PersistenceFilter
{
    private const string StoreAppsDir = @"\program files\windowsapps\";

    /// <summary>The program part of a command line: the quoted path, or everything up to and including ".exe".</summary>
    public static string ExtractExe(string? command)
    {
        var c = (command ?? "").Trim();
        if (c.Length == 0) return "";
        if (c[0] == '"')
        {
            var end = c.IndexOf('"', 1);
            return end > 1 ? c[1..end] : c.Trim('"');
        }
        var exe = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exe > 0) return c[..(exe + 4)];
        var space = c.IndexOf(' ');
        return space > 0 ? c[..space] : c;
    }

    /// <summary>True if the program lives in the protected Microsoft Store apps folder (only Windows can write there).</summary>
    public static bool IsStoreAppProgram(string? command)
    {
        var exe = ExtractExe(command).Replace('/', '\\');
        var i = exe.IndexOf(StoreAppsDir, StringComparison.OrdinalIgnoreCase);
        return i is >= 0 and <= 3 && !exe.Contains("..", StringComparison.Ordinal); // "C:\Program Files\WindowsApps\..."
    }

    /// <summary>Windows' own task folders, and tasks that run a Microsoft Store app.</summary>
    public static bool IsTrustedTask(string? taskName, string? runs)
    {
        var t = (taskName ?? "").TrimStart('\\');
        if (t.StartsWith(@"Microsoft\", StringComparison.OrdinalIgnoreCase)) return true;   // \Microsoft\Windows\... built-in tasks
        if (t.StartsWith(@"SoftLanding\", StringComparison.OrdinalIgnoreCase)) return true; // Windows tips / Action Center tasks
        return IsStoreAppProgram(runs);
    }

    /// <summary>Services run from the Store apps folder or Defender's own platform folder.</summary>
    public static bool IsTrustedServicePath(string? imagePath)
    {
        if (IsStoreAppProgram(imagePath)) return true;
        var exe = ExtractExe(imagePath);
        return exe.Contains(@"\ProgramData\Microsoft\Windows Defender\Platform\", StringComparison.OrdinalIgnoreCase) && !exe.Contains("..");
    }

    /// <summary>True if any entry of the user's ignore list (3+ characters) appears in any of the given texts.</summary>
    public static bool IsIgnored(IEnumerable<string> ignoreList, params string?[] texts) =>
        ignoreList.Any(p => p.Trim().Length >= 3 && texts.Any(t => t?.Contains(p.Trim(), StringComparison.OrdinalIgnoreCase) == true));

    /// <summary>What to add to the ignore list for a given alert: the program if there is one, otherwise the task/service/rule name.</summary>
    public static string? IgnoreKeyFor(ThreatEvent e)
    {
        string? Get(string k) => e.Extra is not null && e.Extra.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;
        if (Get("Runs") is { } runs && ExtractExe(runs) is { Length: > 3 } exe) return exe;
        if (!string.IsNullOrWhiteSpace(e.FilePath) && ExtractExe(e.FilePath) is { Length: > 3 } fp) return fp;
        if (Get("Task") is { } task) return task;
        var colon = e.Title.IndexOf(": ", StringComparison.Ordinal);
        return colon > 0 && colon + 2 < e.Title.Length ? e.Title[(colon + 2)..] : null;
    }
}
