using ThreatX.Core;
using Drawing = System.Drawing;
using WinForms = System.Windows.Forms;

namespace ThreatX.UI;

/// <summary>
/// The ThreatX icon in the notification area (next to the clock). Shows a Windows notification for
/// each threat that passes your notification filters.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private readonly ThreatEngine _engine;
    private readonly WinForms.NotifyIcon _icon;
    private readonly Action _show;
    private readonly Action<ThreatEvent> _select;
    private readonly WinForms.ToolStripMenuItem _pause;
    private readonly WinForms.ToolStripMenuItem _resume;
    private readonly System.Windows.Threading.DispatcherTimer _tooltipTimer;
    private ThreatEvent? _lastShown;
    private bool _hintShown;

    public TrayIcon(ThreatEngine engine, Action show, Action exit, Action<ThreatEvent> select)
    {
        _engine = engine;
        _show = show;
        _select = select;

        var menu = new WinForms.ContextMenuStrip();
        var open = new WinForms.ToolStripMenuItem("Open ThreatX", null, (_, _) => _show())
        {
            Font = new Drawing.Font(WinForms.Control.DefaultFont, Drawing.FontStyle.Bold),
        };
        _pause = new WinForms.ToolStripMenuItem("Pause notifications for 1 hour", null, (_, _) =>
        {
            _engine.NotificationsPausedUntil = DateTime.Now.AddHours(1);
            UpdateMenu();
        });
        _resume = new WinForms.ToolStripMenuItem("Resume notifications", null, (_, _) =>
        {
            _engine.NotificationsPausedUntil = null;
            UpdateMenu();
        });
        var feeds = new WinForms.ToolStripMenuItem("Update threat feeds now", null, (_, _) => _ = _engine.Feeds.RefreshAsync(true));
        var quit = new WinForms.ToolStripMenuItem("Exit ThreatX (stops protection)", null, (_, _) => exit());
        menu.Items.AddRange(new WinForms.ToolStripItem[] { open, new WinForms.ToolStripSeparator(), _pause, _resume, feeds, new WinForms.ToolStripSeparator(), quit });
        menu.Opening += (_, _) => UpdateMenu();

        _icon = new WinForms.NotifyIcon
        {
            Icon = LoadIcon(),
            Text = "ThreatX — monitoring",
            Visible = true,
            ContextMenuStrip = menu,
        };
        _icon.MouseClick += (_, e) => { if (e.Button == WinForms.MouseButtons.Left) _show(); };
        _icon.BalloonTipClicked += (_, _) =>
        {
            _show();
            if (_lastShown is not null) _select(_lastShown);
        };

        _tooltipTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _tooltipTimer.Tick += (_, _) => UpdateTooltip();
        _tooltipTimer.Start();
        UpdateMenu();
    }

    private static Drawing.Icon LoadIcon()
    {
        try
        {
            var path = Environment.ProcessPath;
            if (path is not null) return Drawing.Icon.ExtractAssociatedIcon(path) ?? Drawing.SystemIcons.Shield;
        }
        catch { }
        return Drawing.SystemIcons.Shield;
    }

    private void UpdateMenu()
    {
        var paused = _engine.NotificationsPausedUntil is { } t && t > DateTime.Now;
        _pause.Visible = !paused;
        _resume.Visible = paused;
        _resume.Text = paused ? $"Resume notifications (paused until {_engine.NotificationsPausedUntil:t})" : "Resume notifications";
    }

    private void UpdateTooltip()
    {
        var today = _engine.Store.Snapshot().Count(e => e.LocalTime.Date == DateTime.Today && e.Severity >= Severity.Low);
        var text = today == 0 ? "ThreatX — no threats today" : $"ThreatX — {today} threat{(today == 1 ? "" : "s")} today";
        _icon.Text = text.Length > 63 ? text[..63] : text;
    }

    public void Notify(ThreatEvent e)
    {
        _lastShown = e;
        var title = $"{e.SeverityText} · {e.CategoryName}";
        var body = e.Title;
        var where = string.Join(" · ", new[] { e.SourceIp, e.LocationText, e.ProcessName }.Where(s => !string.IsNullOrWhiteSpace(s)));
        if (where.Length > 0) body += "\n" + where;
        if (body.Length > 250) body = body[..250];
        var icon = e.Severity >= Severity.High ? WinForms.ToolTipIcon.Error : e.Severity >= Severity.Medium ? WinForms.ToolTipIcon.Warning : WinForms.ToolTipIcon.Info;
        _icon.ShowBalloonTip(8000, title, body, icon);
        UpdateTooltip();
    }

    public void ShowHint()
    {
        if (_hintShown) return;
        _hintShown = true;
        _icon.ShowBalloonTip(5000, "ThreatX is still running",
            "ThreatX keeps protecting you from the notification area. Right-click the icon to exit.", WinForms.ToolTipIcon.Info);
    }

    public void Dispose()
    {
        _tooltipTimer.Stop();
        _icon.Visible = false;
        _icon.Dispose();
    }
}
