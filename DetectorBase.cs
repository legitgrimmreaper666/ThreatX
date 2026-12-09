using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;
using ThreatX.Core;

namespace ThreatX.Detectors;

public abstract class DetectorBase : IDisposable
{
    protected readonly ThreatEngine Engine;
    protected readonly CancellationTokenSource Cts = new();

    protected DetectorBase(ThreatEngine engine) => Engine = engine;

    public abstract string Name { get; }
    public abstract string Description { get; }
    public abstract bool IsEnabled(AppSettings s);
    public abstract void Start();

    public string Status { get; set; } = "Stopped";

    protected AppSettings Settings => Engine.Settings;

    protected void Report(ThreatEvent e)
    {
        if (string.IsNullOrEmpty(e.Detector)) e.Detector = Name;
        Engine.Report(e);
    }

    /// <summary>Runs <paramref name="work"/> every <paramref name="interval"/> on a background task until disposed.</summary>
    protected void Loop(TimeSpan interval, Action work, TimeSpan? initialDelay = null)
    {
        var ct = Cts.Token;
        Task.Run(async () =>
        {
            try { await Task.Delay(initialDelay ?? TimeSpan.Zero, ct); } catch (OperationCanceledException) { return; }
            while (!ct.IsCancellationRequested)
            {
                try { work(); }
                catch (Exception ex)
                {
                    Status = "Error: " + ex.Message;
                    AppLog.Error($"{Name} loop error", ex);
                }
                try { await Task.Delay(interval, ct); } catch (OperationCanceledException) { return; }
            }
        }, ct);
    }

    public virtual void Dispose()
    {
        Cts.Cancel();
        Status = "Stopped";
    }
}

/// <summary>Live subscription to a Windows event log channel.</summary>
public sealed class EventLogSubscription : IDisposable
{
    private readonly EventLogWatcher _watcher;

    public EventLogSubscription(string logName, string xpath, Action<EventRecord> onEvent)
    {
        var query = new EventLogQuery(logName, PathType.LogName, xpath);
        _watcher = new EventLogWatcher(query);
        _watcher.EventRecordWritten += (_, e) =>
        {
            if (e.EventException is not null)
            {
                AppLog.Error($"Event log {logName}", e.EventException);
                return;
            }
            if (e.EventRecord is null) return;
            using var rec = e.EventRecord;
            try { onEvent(rec); }
            catch (Exception ex) { AppLog.Error($"Handling event from {logName}", ex); }
        };
        _watcher.Enabled = true;
    }

    /// <summary>Returns the event's EventData/Data name→value pairs.</summary>
    public static Dictionary<string, string> Data(EventRecord r)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var xml = XDocument.Parse(r.ToXml());
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        var nodes = xml.Root?.Element(ns + "EventData")?.Elements(ns + "Data") ?? Enumerable.Empty<XElement>();
        foreach (var d in nodes)
        {
            var name = d.Attribute("Name")?.Value;
            if (name is not null) map[name] = d.Value;
        }
        return map;
    }

    public void Dispose()
    {
        try { _watcher.Enabled = false; } catch { }
        _watcher.Dispose();
    }
}
