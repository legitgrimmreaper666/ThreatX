namespace ThreatX.Core;

/// <summary>Where ThreatX keeps its data. Everything lives under C:\ProgramData\ThreatX.</summary>
public static class Paths
{
    public static string DataDir { get; private set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ThreatX");

    public static string LogsDir => Path.Combine(DataDir, "logs");
    public static string FeedsDir => Path.Combine(DataDir, "feeds");
    public static string BackupsDir => Path.Combine(DataDir, "backups");
    public static string SettingsFile => Path.Combine(DataDir, "settings.json");
    public static string SecretsFile => Path.Combine(DataDir, "secrets.dat");
    public static string StateFile => Path.Combine(DataDir, "state.json");
    public static string DiagnosticLog => Path.Combine(DataDir, "threatx-diagnostics.log");

    /// <summary>Used by tests to redirect storage.</summary>
    public static void Override(string dir) => DataDir = dir;

    public static void Ensure()
    {
        foreach (var d in new[] { DataDir, LogsDir, FeedsDir, BackupsDir }) Directory.CreateDirectory(d);
    }
}

/// <summary>Small rolling diagnostics log so problems can be investigated.</summary>
public static class AppLog
{
    private static readonly object Gate = new();

    public static void Info(string msg) => Write("INFO", msg);
    public static void Warn(string msg) => Write("WARN", msg);
    public static void Error(string msg, Exception? ex = null) => Write("ERROR", ex is null ? msg : $"{msg}: {ex}");

    private static void Write(string level, string msg)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(Paths.DataDir);
                var f = new FileInfo(Paths.DiagnosticLog);
                if (f.Exists && f.Length > 5 * 1024 * 1024)
                {
                    var old = Paths.DiagnosticLog + ".1";
                    if (File.Exists(old)) File.Delete(old);
                    File.Move(Paths.DiagnosticLog, old);
                }
                File.AppendAllText(Paths.DiagnosticLog, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} [{level}] {msg}{Environment.NewLine}");
            }
        }
        catch { /* never let logging crash the app */ }
    }
}
