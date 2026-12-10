using System.Windows;
using System.Windows.Threading;
using ThreatX.Core;
using ThreatX.UI;

namespace ThreatX;

public partial class App : Application
{
    private const string MutexName = @"Global\ThreatX.SingleInstance";
    private const string ShowEventName = @"Global\ThreatX.ShowWindow";

    private Mutex? _mutex;
    private EventWaitHandle? _showEvent;
    private TrayIcon? _tray;
    private MainWindow? _window;

    public ThreatEngine? Engine { get; private set; }
    public bool IsExiting { get; private set; }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Used by the uninstaller: remove the scheduled task and firewall rules, then quit.
        if (e.Args.Contains("--uninstall-cleanup", StringComparer.OrdinalIgnoreCase))
        {
            SystemSetup.UninstallCleanup();
            Shutdown();
            return;
        }

        // Only one ThreatX at a time. A second launch just brings the first window forward.
        _mutex = new Mutex(true, MutexName, out var isFirst);
        if (!isFirst)
        {
            try { EventWaitHandle.OpenExisting(ShowEventName).Set(); } catch { }
            Shutdown();
            return;
        }
        _showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);
        new Thread(() =>
        {
            while (_showEvent.WaitOne()) Dispatcher.BeginInvoke(ShowMainWindow);
        }) { IsBackground = true, Name = "ThreatX show-window listener" }.Start();

        DispatcherUnhandledException += (_, a) => { AppLog.Error("UI error", a.Exception); a.Handled = true; };
        AppDomain.CurrentDomain.UnhandledException += (_, a) => AppLog.Error("Fatal error", a.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, a) => { AppLog.Error("Background task error", a.Exception); a.SetObserved(); };

        Engine = new ThreatEngine();
        _window = new MainWindow(Engine);
        _tray = new TrayIcon(Engine, ShowMainWindow, ExitApplication, _window.SelectEvent);
        Engine.NotificationRequested += ev => Dispatcher.BeginInvoke(() => _tray.Notify(ev));

        var startMinimized = e.Args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);
        if (!startMinimized) ShowMainWindow();

        try
        {
            await Task.Run(Engine.Start);
        }
        catch (Exception ex)
        {
            AppLog.Error("Engine start failed", ex);
            MessageBox.Show("ThreatX could not start its monitoring engine:\n\n" + ex.Message, "ThreatX", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        _window.OnEngineStarted();
    }

    public void ShowMainWindow()
    {
        if (_window is null) return;
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
        _window.Topmost = true;  // bring to front reliably, then release
        _window.Topmost = false;
        _window.Focus();
    }

    public void ExitApplication()
    {
        if (IsExiting) return;
        IsExiting = true;
        try { _tray?.Dispose(); } catch { }
        try { Engine?.Dispose(); } catch (Exception ex) { AppLog.Error("Shutdown", ex); }
        try { _mutex?.ReleaseMutex(); } catch { }
        Shutdown();
    }

    public void ShowTrayHint() => _tray?.ShowHint();
}
