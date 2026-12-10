using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;

namespace ThreatX.Core;

/// <summary>One-time Windows configuration so the logs ThreatX reads are actually being written.</summary>
public static class SystemSetup
{
    public const string TaskName = "ThreatX";
    public const int CurrentSetupVersion = 2;

    public static void ConfigureWindowsLogging()
    {
        var steps = new (string File, string Args, string What)[]
        {
            // DNS lookups → event log (lets ThreatX see every domain your PC looks up)
            ("wevtutil", "sl Microsoft-Windows-DNS-Client/Operational /e:true", "Enable DNS client logging"),
            // Firewall log of dropped packets (port scans, floods, blocked attackers)
            ("netsh", "advfirewall set allprofiles logging droppedconnections enable", "Enable firewall drop logging"),
            ("netsh", "advfirewall set allprofiles logging maxfilesize 32767", "Increase firewall log size"),
            // Audit policy (GUIDs are language-independent): Logon failures, user and group changes, lockouts
            ("auditpol", "/set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /failure:enable", "Audit failed logons"),
            ("auditpol", "/set /subcategory:{0CCE9217-69AE-11D9-BED3-505054503030} /failure:enable", "Audit account lockouts"),
            ("auditpol", "/set /subcategory:{0CCE9235-69AE-11D9-BED3-505054503030} /success:enable", "Audit user account changes"),
            ("auditpol", "/set /subcategory:{0CCE9237-69AE-11D9-BED3-505054503030} /success:enable", "Audit security group changes"),
            // --- Intrusion detection (setup version 2) ---
            ("auditpol", "/set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /success:enable /failure:enable", "Audit successful logons (RDP / network sign-ins)"),
            ("auditpol", "/set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable", "Audit process creation"),
            ("auditpol", "/set /subcategory:{0CCE9227-69AE-11D9-BED3-505054503030} /success:enable", "Audit scheduled task creation (other object access)"),
            ("reg", @"add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f", "Include command lines in process events"),
            ("reg", @"add HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f", "Enable PowerShell script block logging"),
            ("wevtutil", "sl Security /ms:268435456", "Enlarge the Security log to 256 MB"),
            ("wevtutil", "sl \"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall\" /e:true", "Enable firewall rule-change logging"),
        };
        foreach (var (file, args, what) in steps)
        {
            var (code, output) = NetUtil.Run(file, args);
            if (code == 0) AppLog.Info($"Setup: {what} — OK");
            else AppLog.Warn($"Setup: {what} — exit {code}: {output.Trim()}");
        }
    }

    /// <summary>The Sysmon configuration shipped next to ThreatX.exe (installer: {app}\IDS).</summary>
    public static string SysmonConfigPath => Path.Combine(AppContext.BaseDirectory, "IDS", "threatx-sysmon.xml");

    /// <summary>Installs Sysmon with ThreatX's configuration, or updates the configuration if Sysmon is already installed.</summary>
    public static string ApplySysmonConfig(string sysmonExe)
    {
        if (!File.Exists(SysmonConfigPath)) return "ThreatX's Sysmon configuration file is missing: " + SysmonConfigPath;
        if (!File.Exists(sysmonExe)) return "Sysmon not found at " + sysmonExe;
        var (code, output) = NetUtil.Run(sysmonExe, $"-accepteula -i \"{SysmonConfigPath}\"", 120_000);
        if (code != 0 && output.Contains("already", StringComparison.OrdinalIgnoreCase))
            (code, output) = NetUtil.Run(sysmonExe, $"-accepteula -c \"{SysmonConfigPath}\"", 120_000);
        AppLog.Info($"Sysmon apply: exit {code}: {output.Trim()}");
        return code == 0 ? "Sysmon is installed and using the ThreatX configuration." : $"Sysmon returned exit code {code}: {output.Trim()}";
    }

    /// <summary>
    /// Starts ThreatX at sign-in with admin rights via Task Scheduler (the normal "Run" registry key
    /// cannot start apps that need elevation without a UAC prompt).
    /// </summary>
    public static void SetAutostart(bool enable)
    {
        if (enable)
        {
            var exe = Environment.ProcessPath ?? "ThreatX.exe";
            var (code, output) = NetUtil.Run("schtasks",
                $"/Create /TN \"{TaskName}\" /TR \"\\\"{exe}\\\" --minimized\" /SC ONLOGON /RL HIGHEST /DELAY 0000:20 /F");
            AppLog.Info($"Autostart task create: exit {code} {output.Trim()}");
        }
        else
        {
            var (code, output) = NetUtil.Run("schtasks", $"/Delete /TN \"{TaskName}\" /F");
            AppLog.Info($"Autostart task delete: exit {code} {output.Trim()}");
        }
    }

    /// <summary>Called by the uninstaller: removes the scheduled task and every firewall rule ThreatX added.</summary>
    public static void UninstallCleanup()
    {
        SetAutostart(false);
        var s = SettingsStore.LoadSettings();
        try { new IpBlockList(() => s).RemoveAll(); } catch (Exception ex) { AppLog.Error("Removing IP blocks", ex); }
        foreach (var ip in s.BlockedIps) FirewallBlocker.Unblock(ip);
        try { new AppFirewall().RemoveAll(); } catch (Exception ex) { AppLog.Error("Removing app blocks", ex); }
    }
}

/// <summary>Blocks IPs with Windows Firewall rules named "ThreatX Block &lt;ip&gt;".</summary>
public static class FirewallBlocker
{
    public static string RuleName(string ip) => $"ThreatX Block {ip}";

    public static bool Block(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return false; // strict validation — the value goes on a command line
        var norm = a.ToString();
        var ok = true;
        foreach (var dir in new[] { "in", "out" })
        {
            var (code, output) = NetUtil.Run("netsh",
                $"advfirewall firewall add rule name=\"{RuleName(norm)}\" dir={dir} action=block remoteip={norm} enable=yes");
            if (code != 0) { ok = false; AppLog.Warn($"Block {norm} ({dir}) failed: {output}"); }
        }
        if (ok) AppLog.Info($"Blocked {norm} in Windows Firewall");
        return ok;
    }

    public static bool Unblock(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return false;
        var (code, output) = NetUtil.Run("netsh", $"advfirewall firewall delete rule name=\"{RuleName(a.ToString())}\"");
        AppLog.Info($"Unblock {a}: exit {code} {output.Trim()}");
        return code == 0;
    }
}

/// <summary>
/// Daily backup of the threat log: zips the logs folder, keeps copies locally, in your chosen
/// folder (e.g. a NAS share like \\DS224\ThreatX) and optionally uploads to the hub.
/// If the PC was off at backup time, the backup runs as soon as ThreatX starts.
/// </summary>
public sealed class BackupService : IDisposable
{
    private readonly ThreatEngine _engine;
    private Timer? _timer;
    private int _running;

    public BackupService(ThreatEngine engine) => _engine = engine;

    public void Start() => _timer = new Timer(_ => Tick(), null, TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(10));

    private void Tick()
    {
        var s = _engine.Settings;
        var today = DateTime.Today.ToString("yyyy-MM-dd");
        if (_engine.State.LastBackupDate == today) return;
        if (DateTime.Now.TimeOfDay < s.BackupTimeOfDay && _engine.State.LastBackupDate == DateTime.Today.AddDays(-1).ToString("yyyy-MM-dd"))
            return; // yesterday's backup exists; wait for today's scheduled time
        _ = RunAsync();
    }

    public async Task<string> RunAsync()
    {
        if (Interlocked.Exchange(ref _running, 1) == 1) return "A backup is already running";
        try
        {
            var s = _engine.Settings;
            var stamp = DateTime.Now.ToString("yyyy-MM-dd");
            var name = $"ThreatX-backup-{Environment.MachineName}-{stamp}.zip";
            var local = Path.Combine(Paths.BackupsDir, name);
            var tmp = local + ".tmp";
            if (File.Exists(tmp)) File.Delete(tmp);
            using (var zip = ZipFile.Open(tmp, ZipArchiveMode.Create))
            {
                foreach (var f in Directory.GetFiles(Paths.LogsDir, "*.jsonl"))
                {
                    // Logs may be appended to while we read, so copy with shared access.
                    var entry = zip.CreateEntry("logs/" + Path.GetFileName(f), CompressionLevel.Optimal);
                    await using var src = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    await using var dst = entry.Open();
                    await src.CopyToAsync(dst);
                }
                if (File.Exists(Paths.SettingsFile)) zip.CreateEntryFromFile(Paths.SettingsFile, "settings.json");
            }
            File.Move(tmp, local, true);
            var results = new List<string> { "saved locally" };

            if (!string.IsNullOrWhiteSpace(s.BackupFolder))
            {
                try
                {
                    Directory.CreateDirectory(s.BackupFolder);
                    File.Copy(local, Path.Combine(s.BackupFolder, name), true);
                    Prune(s.BackupFolder, s.BackupRetentionDays);
                    results.Add($"copied to {s.BackupFolder}");
                }
                catch (Exception ex)
                {
                    results.Add($"copy to {s.BackupFolder} FAILED ({ex.Message})");
                    AppLog.Error("Backup copy failed", ex);
                }
            }

            if (s.BackupToHub && s.EnableHub && !string.IsNullOrWhiteSpace(s.HubUrl))
            {
                try
                {
                    using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
                    using var form = new MultipartFormDataContent();
                    var bytes = await File.ReadAllBytesAsync(local);
                    var content = new ByteArrayContent(bytes);
                    content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
                    form.Add(content, "file", name);
                    form.Add(new StringContent(Environment.MachineName), "client");
                    using var req = new HttpRequestMessage(HttpMethod.Post, s.HubUrl.TrimEnd('/') + "/api/backup") { Content = form };
                    req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _engine.Secrets.HubToken);
                    using var resp = await http.SendAsync(req);
                    results.Add(resp.IsSuccessStatusCode ? "uploaded to hub" : $"hub upload FAILED (HTTP {(int)resp.StatusCode})");
                }
                catch (Exception ex)
                {
                    results.Add($"hub upload FAILED ({ex.Message})");
                }
            }

            Prune(Paths.BackupsDir, s.BackupRetentionDays);
            var summary = $"{DateTime.Now:g}: {string.Join(", ", results)}";
            _engine.State.LastBackupDate = DateTime.Today.ToString("yyyy-MM-dd");
            _engine.State.LastBackupResult = summary;
            _engine.SaveState();
            AppLog.Info("Backup: " + summary);
            return summary;
        }
        catch (Exception ex)
        {
            AppLog.Error("Backup failed", ex);
            _engine.State.LastBackupResult = $"{DateTime.Now:g}: FAILED — {ex.Message}";
            _engine.SaveState();
            return _engine.State.LastBackupResult;
        }
        finally
        {
            Interlocked.Exchange(ref _running, 0);
        }
    }

    private static void Prune(string dir, int days)
    {
        if (days <= 0) return;
        foreach (var f in Directory.GetFiles(dir, "ThreatX-backup-*.zip"))
        {
            if (File.GetLastWriteTime(f) < DateTime.Now.AddDays(-days))
            {
                try { File.Delete(f); } catch { }
            }
        }
    }

    public void Dispose() => _timer?.Dispose();
}
