using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Threading;
using ThreatX.Core;
using ThreatX.Detectors;
using ThreatX.UI;

namespace ThreatX;

public partial class MainWindow : Window
{
    private readonly ThreatEngine _engine;
    private readonly ObservableCollection<ThreatEvent> _events = new();
    private readonly HashSet<string> _ids = new();
    private readonly ListCollectionView _view;
    private readonly ObservableCollection<LiveConnection> _traffic = new();
    private readonly DispatcherTimer _statsTimer;
    private readonly DispatcherTimer _trafficTimer;
    private SettingsVm _vm = new();
    private bool _dirty = true;
    private bool _loaded;

    private ThreatCategory? _typeFilter;
    private string? _countryFilter;
    private Severity _minSeverity = Severity.Info;
    private string _search = "";

    public MainWindow(ThreatEngine engine)
    {
        InitializeComponent();
        _engine = engine;

        _view = (ListCollectionView)CollectionViewSource.GetDefaultView(_events);
        _view.SortDescriptions.Add(new SortDescription(nameof(ThreatEvent.TimestampUtc), ListSortDirection.Descending));
        _view.GroupDescriptions.Add(new PropertyGroupDescription(nameof(ThreatEvent.DayGroup)));
        _view.Filter = o => o is ThreatEvent e && Matches(e);
        TimelineList.ItemsSource = _view;
        TrafficGrid.ItemsSource = _traffic;

        TypeFilter.ItemsSource = new[] { new FilterOption { Label = "All threat types" } }
            .Concat(CategoryInfo.All.Values.Select(c => new FilterOption { Label = c.Name, Value = c.Category })).ToList();
        TypeFilter.SelectedIndex = 0;
        SeverityFilter.ItemsSource = new List<FilterOption>
        {
            new() { Label = "All severities", Value = Severity.Info },
            new() { Label = "Low and above", Value = Severity.Low },
            new() { Label = "Medium and above", Value = Severity.Medium },
            new() { Label = "High and above", Value = Severity.High },
            new() { Label = "Critical only", Value = Severity.Critical },
        };
        SeverityFilter.SelectedIndex = 0;
        RefreshCountryFilter();

        _engine.Store.Added += e => Dispatcher.BeginInvoke(() => AddEvent(e));
        _engine.Feeds.Updated += () => Dispatcher.BeginInvoke(UpdateHeader);
        _engine.DetectorsChanged += () => Dispatcher.BeginInvoke(UpdateHeader);
        _engine.Firewall.Changed += () => Dispatcher.BeginInvoke(RefreshFirewall);
        _engine.IpBlocks.Changed += () => Dispatcher.BeginInvoke(RefreshFirewall);

        _statsTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.5) };
        _statsTimer.Tick += (_, _) =>
        {
            if (_dirty) RefreshStats();
            UpdateHeader();
        };
        _statsTimer.Start();

        _trafficTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _trafficTimer.Tick += (_, _) =>
        {
            if (!IsVisible) return;
            if (Tabs.SelectedItem == TrafficTab) RefreshTraffic();
            if (Tabs.SelectedItem == SettingsTab) RefreshLiveStatus();
        };
        _trafficTimer.Start();

        StateChanged += (_, _) =>
        {
            // With a custom title bar, a maximised window overhangs the screen by the resize border.
            Root.Margin = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0);
            MaxBtn.Content = WindowState == WindowState.Maximized ? "" : "";
        };
        Closing += OnClosing;
        LoadSettingsVm();
        UpdateHeader();
    }

    // ===================================================================== data

    public void OnEngineStarted()
    {
        // Note: items must NOT be added inside _view.DeferRefresh() - WPF throws
        // "Cannot change ... while Refresh is being deferred" as soon as history exists.
        try
        {
            foreach (var e in _engine.Store.Snapshot())
                if (_ids.Add(e.Id)) _events.Add(e);
        }
        catch (Exception ex) { AppLog.Error("Loading history into timeline", ex); }
        finally
        {
            _loaded = true;
        }
        void Safe(string what, Action a)
        {
            try { a(); } catch (Exception ex) { AppLog.Error(what, ex); }
        }
        Safe("Country filter", RefreshCountryFilter);
        Safe("Settings", LoadSettingsVm);
        Safe("Statistics", RefreshStats);
        Safe("Header", UpdateHeader);
    }

    private void AddEvent(ThreatEvent e)
    {
        if (!_ids.Add(e.Id)) return;
        _events.Add(e);
        _dirty = true;
        if (!string.IsNullOrEmpty(e.CountryCode) && CountryFilter.ItemsSource is List<FilterOption> opts && opts.All(o => (o.Value as string) != e.CountryCode))
            RefreshCountryFilter();
    }

    private bool Matches(ThreatEvent e)
    {
        if (_typeFilter is { } t && e.Category != t) return false;
        if (_countryFilter is not null && !string.Equals(e.CountryCode, _countryFilter, StringComparison.OrdinalIgnoreCase)) return false;
        if (e.Severity < _minSeverity) return false;
        if (_search.Length > 0)
        {
            var hay = string.Join("\u0001", e.Title, e.Description, e.SourceIp, e.Domain, e.Url, e.FilePath, e.FileHash, e.ProcessName,
                e.MalwareFamily, e.Country, e.City, e.AsnOrg, e.IntelSource, e.UserName, e.MacAddress, e.Origin);
            if (hay.IndexOf(_search, StringComparison.OrdinalIgnoreCase) < 0) return false;
        }
        return true;
    }

    // ===================================================================== filters

    private void Filter_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!IsInitialized) return;
        _typeFilter = (TypeFilter.SelectedItem as FilterOption)?.Value as ThreatCategory?;
        _countryFilter = (CountryFilter.SelectedItem as FilterOption)?.Value as string;
        _minSeverity = (SeverityFilter.SelectedItem as FilterOption)?.Value is Severity s ? s : Severity.Info;
        ApplyFilters();
    }

    private void Search_Changed(object sender, TextChangedEventArgs e)
    {
        _search = SearchBox.Text.Trim();
        ApplyFilters();
    }

    private void ClearFilters_Click(object sender, RoutedEventArgs e)
    {
        TypeFilter.SelectedIndex = 0;
        CountryFilter.SelectedIndex = 0;
        SeverityFilter.SelectedIndex = 0;
        SearchBox.Text = "";
    }

    private void ApplyFilters()
    {
        _view?.Refresh();
        _dirty = true;
        RefreshStats();
    }

    private void RefreshCountryFilter()
    {
        var current = (CountryFilter.SelectedItem as FilterOption)?.Value as string;
        var countries = _events.Where(e => !string.IsNullOrEmpty(e.CountryCode))
            .GroupBy(e => e.CountryCode!.ToUpperInvariant())
            .Select(g => new { Code = g.Key, Name = g.First().CountryCode == "LAN" ? "Local network" : g.First().Country ?? g.Key, Count = g.Count() })
            .OrderByDescending(x => x.Count).ToList();
        var opts = new List<FilterOption> { new() { Label = "All locations" } };
        opts.AddRange(countries.Select(c => new FilterOption { Label = $"{c.Name} ({c.Count})", Value = c.Code }));
        CountryFilter.ItemsSource = opts;
        CountryFilter.SelectedItem = opts.FirstOrDefault(o => (o.Value as string) == current) ?? opts[0];
    }

    private void ViewCategory_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is not ThreatCategory cat) return;
        TypeFilter.SelectedItem = ((List<FilterOption>)TypeFilter.ItemsSource).First(o => o.Value is ThreatCategory c && c == cat);
        Tabs.SelectedItem = TimelineTab;
    }

    private void Tabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.Source != Tabs) return;
        var showFilters = Tabs.SelectedItem != TrafficTab && Tabs.SelectedItem != SettingsTab && Tabs.SelectedItem != FirewallTab;
        FilterBar.Visibility = showFilters ? Visibility.Visible : Visibility.Collapsed;
        if (Tabs.SelectedItem == TrafficTab) RefreshTraffic();
        if (Tabs.SelectedItem == SettingsTab) RefreshSettingsStatus();
        if (Tabs.SelectedItem == FirewallTab) RefreshFirewall();
    }

    // ===================================================================== statistics

    private void RefreshStats()
    {
        _dirty = false;
        var all = _events;
        var filtered = all.Where(Matches).ToList();
        var now = DateTime.Now;

        var today = all.Where(e => e.LocalTime.Date == DateTime.Today && e.Severity >= Severity.Low).ToList();
        TodayCount.Text = today.Count.ToString("N0");
        TodaySub.Text = today.Count == 0 ? "All quiet" : "Mostly " + today.GroupBy(e => e.CategoryName).OrderByDescending(g => g.Count()).First().Key;
        var week = all.Count(e => e.LocalTime > now.AddDays(-7) && e.Severity >= Severity.Low);
        WeekCount.Text = week.ToString("N0");
        WeekSub.Text = $"{all.Count:N0} events in history";
        var high = all.Where(e => e.LocalTime > now.AddHours(-24) && e.Severity >= Severity.High).ToList();
        HighCount.Text = high.Count.ToString("N0");
        HighSub.Text = high.Count == 0 ? "Nothing serious" : $"{high.Count(e => e.Severity == Severity.Critical)} critical";

        FilterCount.Text = filtered.Count == all.Count ? $"{all.Count:N0} events" : $"{filtered.Count:N0} of {all.Count:N0} events";
        EmptyTimeline.Visibility = filtered.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyTimelineSub.Text = all.Count == 0
            ? "ThreatX is watching. Detected threats will appear here."
            : "No events match the current filters.";

        // Threat type cards
        TypeCards.ItemsSource = CategoryInfo.All.Values.Select(c =>
        {
            var list = filtered.Where(e => e.Category == c.Category).ToList();
            var last = list.Count == 0 ? (DateTime?)null : list.Max(e => e.LocalTime);
            return new TypeCard
            {
                Category = c.Category, Name = c.Name, Description = c.Description, Color = c.Color, Count = list.Count,
                Last24h = list.Count(e => e.LocalTime > now.AddHours(-24)),
                LastSeen = last is null ? "Never detected" : $"Last seen {Ago(last.Value)} · {list.Count(e => e.LocalTime > now.AddHours(-24))} in 24 h",
            };
        }).OrderByDescending(c => c.Count).ThenBy(c => c.Name).ToList();

        // Bars
        ByTypeList.ItemsSource = Bars(filtered.GroupBy(e => e.Category).Select(g =>
            (CategoryInfo.Of(g.Key).Name, $"{g.Count(e => e.Severity >= Severity.High)} high/critical", g.Count(), CategoryInfo.Of(g.Key).Color)), 20);
        ByCountryList.ItemsSource = Bars(filtered.Where(e => !string.IsNullOrEmpty(e.CountryCode)).GroupBy(e => e.CountryCode!).Select(g =>
            (g.Key == "LAN" ? "Local network" : g.First().Country ?? g.Key, g.Key, g.Count(), "#22D3EE")), 15);
        TopSourceList.ItemsSource = Bars(filtered.Where(e => e.SourceIp is not null || e.Domain is not null)
            .GroupBy(e => e.SourceIp ?? e.Domain!).Select(g =>
            {
                var f = g.First();
                return (g.Key, string.Join(" · ", new[] { f.CountryCode, f.AsnOrg ?? f.Domain }.Where(s => !string.IsNullOrEmpty(s))), g.Count(), "#7C5CFF");
            }), 15);

        // 14-day chart
        var days = Enumerable.Range(0, 14).Select(i => DateTime.Today.AddDays(-13 + i)).ToList();
        var counts = days.Select(d => filtered.Count(e => e.LocalTime.Date == d)).ToList();
        var max = Math.Max(1, counts.Max());
        DayBars.ItemsSource = days.Select((d, i) => new DayBar
        {
            Label = d.ToString("ddd d", CultureInfo.CurrentCulture), Count = counts[i], Fraction = (double)counts[i] / max,
        }).ToList();
    }

    private static List<StatRow> Bars(IEnumerable<(string Label, string Sub, int Count, string Color)> rows, int take)
    {
        var list = rows.OrderByDescending(r => r.Count).Take(take).ToList();
        var max = Math.Max(1, list.Count == 0 ? 1 : list.Max(r => r.Count));
        return list.Select(r => new StatRow { Label = r.Label, Sub = r.Sub, Count = r.Count, Color = r.Color, Fraction = (double)r.Count / max }).ToList();
    }

    private static string Ago(DateTime t)
    {
        var d = DateTime.Now - t;
        if (d.TotalMinutes < 1) return "just now";
        if (d.TotalHours < 1) return $"{(int)d.TotalMinutes} min ago";
        if (d.TotalDays < 1) return $"{(int)d.TotalHours} h ago";
        return $"{(int)d.TotalDays} d ago";
    }

    private void UpdateHeader()
    {
        var intel = _engine.Intel;
        IntelCount.Text = intel.Total.ToString("N0");
        IntelSub.Text = $"{intel.IpCount:N0} IPs · {intel.DomainCount:N0} domains · {intel.HashCount:N0} hashes";

        var detectors = _engine.Detectors;
        var enabled = detectors.Where(d => d.IsEnabled(_engine.Settings)).ToList();
        var problems = enabled.Where(d => d.Status.StartsWith("Error") || d.Status.StartsWith("Waiting") || d.Status.StartsWith("Npcap") || d.Status.StartsWith("No ")).ToList();
        ModulesCount.Text = detectors.Count == 0 ? "–" : $"{enabled.Count - problems.Count} / {enabled.Count}";
        ModulesSub.Text = detectors.Count == 0 ? "Starting…" : problems.Count == 0 ? "All enabled modules running" : "Check: " + string.Join(", ", problems.Select(p => p.Name));
        ModulesCount.Foreground = problems.Any(p => p.Status.StartsWith("Error")) ? (Brush)FindResource("DangerBrush") : (Brush)FindResource("OkBrush");

        var paused = _engine.NotificationsPausedUntil is { } until && until > DateTime.Now;
        TitleStatus.Text = !_loaded ? "Starting…"
            : paused ? $"Monitoring · notifications paused until {_engine.NotificationsPausedUntil:t}"
            : $"Protected · monitoring {_engine.Connections?.Stats.Connections ?? 0} connections";
    }

    // ===================================================================== details panel

    private ThreatEvent? Selected => TimelineList.SelectedItem as ThreatEvent;

    private void TimelineList_SelectionChanged(object sender, SelectionChangedEventArgs e) => ShowDetails(Selected);

    private void ShowDetails(ThreatEvent? e)
    {
        if (e is null)
        {
            DetailsPanel.Visibility = Visibility.Collapsed;
            DetailsPlaceholder.Visibility = Visibility.Visible;
            return;
        }
        DetailsPlaceholder.Visibility = Visibility.Collapsed;
        DetailsPanel.Visibility = Visibility.Visible;
        DetSeverity.Background = BrushFrom(e.SeverityColor);
        DetSeverityText.Text = e.SeverityText;
        DetCategory.BorderBrush = BrushFrom(e.CategoryColor);
        DetCategoryText.Foreground = BrushFrom(e.CategoryColor);
        DetCategoryText.Text = e.CategoryName;
        DetTitle.Text = e.Title;
        DetDescription.Text = e.Description;
        DetRows.ItemsSource = e.Details;

        var publicIp = NetUtil.IsPublic(e.SourceIp);
        var blocked = publicIp && _engine.IpBlocks.IsBlocked(e.SourceIp);
        BlockBtn.Visibility = publicIp && !blocked ? Visibility.Visible : Visibility.Collapsed;
        UnblockBtn.Visibility = blocked ? Visibility.Visible : Visibility.Collapsed;
        AbuseBtn.Visibility = publicIp ? Visibility.Visible : Visibility.Collapsed;
        VtBtn.Visibility = e.FileHash is not null || e.Domain is not null || publicIp ? Visibility.Visible : Visibility.Collapsed;
        MapBtn.Visibility = e.Latitude is not null && e.Longitude is not null ? Visibility.Visible : Visibility.Collapsed;
        FolderBtn.Visibility = e.FilePath is not null && File.Exists(e.FilePath) ? Visibility.Visible : Visibility.Collapsed;
        BlockAppBtn.Visibility = ProgramPathFor(e) is not null ? Visibility.Visible : Visibility.Collapsed;
        IgnoreBtn.Visibility = CanIgnore(e) ? Visibility.Visible : Visibility.Collapsed;
        DetailsPanel.ScrollToTop();
    }

    /// <summary>Called from a notification click: shows the event in the timeline.</summary>
    public void SelectEvent(ThreatEvent e)
    {
        Tabs.SelectedItem = TimelineTab;
        var item = _events.FirstOrDefault(x => x.Id == e.Id) ?? e;
        if (!Matches(item)) ClearFilters_Click(this, new RoutedEventArgs());
        TimelineList.SelectedItem = item;
        TimelineList.ScrollIntoView(item);
    }

    private void Block_Click(object sender, RoutedEventArgs e)
    {
        var ip = Selected?.SourceIp;
        if (ip is null) return;
        if (MessageBox.Show(this, $"Block all traffic to and from {ip} with Windows Firewall?", "Block IP", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        var err = _engine.IpBlocks.Block(ip, $"Blocked by you: {Selected?.Title}", null, automatic: false, Selected?.CountryCode);
        if (err is not null) MessageBox.Show(this, err, "ThreatX", MessageBoxButton.OK, MessageBoxImage.Warning);
        ShowDetails(Selected);
    }

    private void Unblock_Click(object sender, RoutedEventArgs e)
    {
        var ip = Selected?.SourceIp;
        if (ip is null) return;
        Unblock(ip);
        ShowDetails(Selected);
    }

    private void Unblock(string ip) => _engine.IpBlocks.Unblock(ip);

    // ===================================================================== deleting entries

    private void TimelineList_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Delete) { DeleteSelected_Click(sender, e); e.Handled = true; }
    }

    private void DeleteSelected_Click(object sender, RoutedEventArgs e)
    {
        var sel = TimelineList.SelectedItems.OfType<ThreatEvent>().ToList();
        if (sel.Count == 0) return;
        var what = sel.Count == 1 ? $"“{sel[0].Title}”" : $"these {sel.Count} entries";
        if (MessageBox.Show(this, $"Delete {what} from the threat log?\n\nThis can't be undone (older daily backups still contain them).",
                "Delete", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        DeleteEvents(sel);
    }

    private void DeleteSimilar_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } ev) return;
        var key = ThreatStore.SimilarKey(ev);
        var similar = _events.Where(x => ThreatStore.SimilarKey(x) == key).ToList();
        if (MessageBox.Show(this, $"Delete all {similar.Count} entr{(similar.Count == 1 ? "y" : "ies")} like this one?\n\n" +
                $"Type: {ev.CategoryName}\nExample: {ev.Title}\n\nThis can't be undone (older daily backups still contain them).",
                "Delete all like this", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        DeleteEvents(similar);
    }

    private void DeleteShown_Click(object sender, RoutedEventArgs e)
    {
        var shown = _view.Cast<ThreatEvent>().ToList();
        if (shown.Count == 0) return;
        var filtered = shown.Count < _events.Count;
        var warn = filtered ? $"all {shown.Count} entries matching your current filters" : $"ALL {shown.Count} entries — your entire threat history";
        if (MessageBox.Show(this, $"Delete {warn}?\n\nThis can't be undone (older daily backups still contain them).",
                "Delete everything shown", MessageBoxButton.YesNo, filtered ? MessageBoxImage.Question : MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        DeleteEvents(shown);
    }

    private void DeleteEvents(IReadOnlyCollection<ThreatEvent> items)
    {
        if (items.Count == 0) return;
        try
        {
            _engine.Store.Remove(items.Select(x => x.Id));
        }
        catch (Exception ex)
        {
            AppLog.Error("Deleting events", ex);
            MessageBox.Show(this, "Couldn't delete: " + ex.Message, "ThreatX", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var set = items.Select(x => x.Id).ToHashSet();
        TimelineList.SelectedItems.Clear();
        for (var i = _events.Count - 1; i >= 0; i--)
            if (set.Contains(_events[i].Id)) _events.RemoveAt(i);   // ids stay in _ids so a deleted event never comes back
        ShowDetails(null);
        RefreshCountryFilter();
        RefreshStats();
        UpdateHeader();
    }

    // ===================================================================== alert noise

    private static bool CanIgnore(ThreatEvent e) =>
        e.Severity < Severity.High && PersistenceFilter.IgnoreKeyFor(e) is not null &&
        (e.Category == ThreatCategory.Persistence ||
         e.Category == ThreatCategory.DefenseEvasion && e.Title.StartsWith("New inbound firewall rule", StringComparison.Ordinal));

    private void IgnoreAlert_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } ev || PersistenceFilter.IgnoreKeyFor(ev) is not { } key) return;
        if (MessageBox.Show(this, $"Stop alerting about new tasks, services or firewall rules that mention:\n\n{key}\n\n" +
                "You can undo this in Settings → Intrusion detection → Alert noise. Anything that looks malicious is still reported.",
                "Don't alert about this again", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        void AddTo(AppSettings st)
        {
            lock (st)
                if (!st.IgnoredPersistence.Contains(key, StringComparer.OrdinalIgnoreCase)) st.IgnoredPersistence.Add(key);
        }
        AddTo(_engine.Settings);
        AddTo(_vm.S);
        SettingsStore.SaveSettings(_engine.Settings);
        SettingsRoot.DataContext = null;
        SettingsRoot.DataContext = _vm;
    }

    private void UnblockIps_Click(object sender, RoutedEventArgs e)
    {
        var sel = IpGrid.SelectedItems.OfType<IpBlockEntry>().ToList();
        if (sel.Count == 0)
        {
            MessageBox.Show(this, "Select one or more IP addresses in the list first.", "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var list = string.Join("\n", sel.Take(15).Select(x => $"• {x.Ip}  ({x.Reason})")) + (sel.Count > 15 ? $"\n…and {sel.Count - 15} more" : "");
        if (MessageBox.Show(this, $"Unblock these addresses?\n\n{list}", "Unblock IPs", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        foreach (var x in sel) _engine.IpBlocks.Unblock(x.Ip);
        RefreshFirewall();
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is { } s) Clipboard.SetText(s.ToClipboardText());
    }

    private void Abuse_Click(object sender, RoutedEventArgs e)
    {
        if (Selected?.SourceIp is { } ip) OpenUrl($"https://www.abuseipdb.com/check/{ip}");
    }

    private void Vt_Click(object sender, RoutedEventArgs e)
    {
        var s = Selected;
        if (s is null) return;
        if (s.FileHash is not null) OpenUrl($"https://www.virustotal.com/gui/file/{s.FileHash}");
        else if (s.Domain is not null) OpenUrl($"https://www.virustotal.com/gui/domain/{Uri.EscapeDataString(s.Domain)}");
        else if (s.SourceIp is not null) OpenUrl($"https://www.virustotal.com/gui/ip-address/{s.SourceIp}");
    }

    private void Map_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is { Latitude: { } lat, Longitude: { } lon })
        {
            var la = lat.ToString(CultureInfo.InvariantCulture);
            var lo = lon.ToString(CultureInfo.InvariantCulture);
            OpenUrl($"https://www.openstreetmap.org/?mlat={la}&mlon={lo}#map=9/{la}/{lo}");
        }
    }

    private void Folder_Click(object sender, RoutedEventArgs e)
    {
        if (Selected?.FilePath is { } p && File.Exists(p)) Process.Start("explorer.exe", $"/select,\"{p}\"");
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            FileName = $"ThreatX-export-{DateTime.Now:yyyy-MM-dd}.csv",
            Filter = "CSV file (*.csv)|*.csv",
        };
        if (dlg.ShowDialog(this) != true) return;
        var rows = _events.Where(Matches).OrderByDescending(x => x.TimestampUtc).ToList();
        _engine.Store.ExportCsv(dlg.FileName, rows);
        MessageBox.Show(this, $"Exported {rows.Count:N0} events.", "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    /// <summary>
    /// ThreatX runs as administrator; opening links through Explorer starts the browser with
    /// normal (non-admin) rights.
    /// </summary>
    private static void OpenUrl(string url)
    {
        if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return;
        try { Process.Start("explorer.exe", $"\"{url}\""); }
        catch (Exception ex) { AppLog.Error("Open URL", ex); }
    }

    private static SolidColorBrush BrushFrom(string hex) => (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;

    // ===================================================================== live traffic

    private void RefreshTraffic()
    {
        var conn = _engine.Connections;
        var pcap = _engine.Detectors.OfType<PacketDetector>().FirstOrDefault();
        TrafficCapture.Text = pcap is null ? "" : $"Packet capture: {pcap.Status}" + (pcap.PacketsSeen > 0 ? $" · {pcap.PacketsSeen:N0} packets inspected" : "");
        if (conn is null)
        {
            TrafficConns.Text = "Off";
            _traffic.Clear();
            return;
        }
        var st = conn.Stats;
        TrafficDown.Text = Rate(st.DownBytesPerSec);
        TrafficUp.Text = Rate(st.UpBytesPerSec);
        TrafficConns.Text = $"{st.Connections:N0}";
        TrafficInOut.Text = $"{st.Inbound:N0} / {st.Outbound:N0}";
        TrafficHosts.Text = $"{st.PublicHosts:N0}";
        TrafficFlagged.Text = $"{st.Flagged:N0}";

        IEnumerable<LiveConnection> rows = conn.Snapshot;
        if (OnlyFlagged.IsChecked == true) rows = rows.Where(r => r.Flagged);
        if (HideLocal.IsChecked == true) rows = rows.Where(r => r.Country != "LAN");
        var incoming = rows.GroupBy(Key).ToDictionary(g => g.Key, g => g.First());

        for (var i = _traffic.Count - 1; i >= 0; i--)
        {
            var key = Key(_traffic[i]);
            if (!incoming.TryGetValue(key, out var updated)) _traffic.RemoveAt(i);
            else
            {
                if (!updated.Equals(_traffic[i])) _traffic[i] = updated;
                incoming.Remove(key);
            }
        }
        foreach (var r in incoming.Values) _traffic.Add(r);

        static string Key(LiveConnection c) => $"{c.Pid}|{c.Local}|{c.Remote}";
    }

    private static string Rate(double bytesPerSec)
    {
        var bits = bytesPerSec * 8;
        return bits >= 1_000_000 ? $"{bits / 1_000_000:0.0} Mbps" : bits >= 1000 ? $"{bits / 1000:0} kbps" : $"{bits:0} bps";
    }

    private void OnlyFlagged_Click(object sender, RoutedEventArgs e)
    {
        _traffic.Clear();
        RefreshTraffic();
    }

    // ===================================================================== settings

    private void LoadSettingsVm()
    {
        var s = JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(_engine.Settings, Json.Options), Json.Options) ?? new AppSettings();
        var k = JsonSerializer.Deserialize<Secrets>(JsonSerializer.Serialize(_engine.Secrets, Json.Options), Json.Options) ?? new Secrets();
        var countries = _events.Where(e => !string.IsNullOrEmpty(e.CountryCode))
            .GroupBy(e => e.CountryCode!.ToUpperInvariant())
            .Select(g => new CountryToggle
            {
                Code = g.Key,
                Name = g.Key == "LAN" ? "Local network" : g.First().Country ?? g.Key,
                Count = g.Count(),
                Notify = !s.MutedCountries.Contains(g.Key, StringComparer.OrdinalIgnoreCase),
            })
            .OrderByDescending(c => c.Count).ToList();
        _vm = new SettingsVm
        {
            S = s,
            K = k,
            Categories = CategoryInfo.All.Values.Select(c => new CategoryToggle
            {
                Category = c.Category, Name = c.Name, Color = c.Color, Notify = !s.DisabledNotifyCategories.Contains(c.Category),
            }).ToList(),
            Countries = countries,
            ExtraMutedCountries = string.Join(", ", s.MutedCountries.Where(m => countries.All(c => !c.Code.Equals(m, StringComparison.OrdinalIgnoreCase)))),
        };
        SettingsRoot.DataContext = _vm;
        RefreshSettingsStatus();
    }

    private void RefreshSettingsStatus()
    {
        RefreshLiveStatus();
    }

    /// <summary>Statuses on the Settings tab that change on their own (refreshed every 2 s while the tab is open).</summary>
    private void RefreshLiveStatus()
    {
        FeedList.ItemsSource = _engine.Feeds.Statuses.ToList();
        DetectorList.ItemsSource = _engine.Detectors.Select(d => new { d.Name, d.Status, d.Description }).ToList();
        BackupStatus.Text = _engine.State.LastBackupResult ?? "No backup has run yet.";

        var sysmon = _engine.Detectors.OfType<SysmonDetector>().FirstOrDefault();
        SysmonStatus.Text = SysmonDetector.Active
            ? $"Active — {Interlocked.Read(ref sysmon!.EventsSeen):N0} events analysed since start."
            : "Not detected. Install it for the strongest host intrusion detection (see the guide), or rely on the built-in Windows-log rules.";
        var suricata = _engine.Detectors.OfType<SuricataDetector>().FirstOrDefault();
        SuricataStatus.Text = suricata is null ? "Turned off." : suricata.Status;
        SuricataRulesStatus.Text = _engine.State.SuricataRulesResult ?? "Rules not updated by ThreatX yet.";
        AnomalyStatus.Text = _engine.Detectors.OfType<AnomalyDetector>().FirstOrDefault()?.Status ?? "Turned off.";
    }

    private async void InstallSysmon_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Sysmon64.exe (from the Sysmon zip you downloaded from Microsoft Sysinternals)",
            Filter = "Sysmon|Sysmon64.exe;Sysmon.exe;sysmon*.exe|All programs|*.exe",
        };
        if (dlg.ShowDialog(this) != true) return;
        SysmonStatus.Text = "Installing Sysmon…";
        var result = await Task.Run(() => SystemSetup.ApplySysmonConfig(dlg.FileName));
        MessageBox.Show(this, result + "\n\nThreatX will restart its detectors to pick it up.", "Sysmon", MessageBoxButton.OK, MessageBoxImage.Information);
        await Task.Run(() => _engine.ApplySettings(_engine.Settings, _engine.Secrets));
        RefreshSettingsStatus();
        UpdateHeader();
    }

    private async void UpdateSuricata_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b) b.IsEnabled = false;
        SuricataRulesStatus.Text = "Downloading Emerging Threats rules (about 5 MB)…";
        try
        {
            var result = await SuricataDetector.UpdateRulesAsync(_vm.S);
            lock (_engine.State) _engine.State.SuricataRulesResult = result;
            _engine.SaveState();
            SuricataRulesStatus.Text = result;
        }
        finally
        {
            if (sender is Button b2) b2.IsEnabled = true;
        }
    }

    private void ResetBaseline_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "Forget everything ThreatX has learned about normal behaviour on this PC and start a new learning period?",
                "Reset baseline", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        _engine.Detectors.OfType<AnomalyDetector>().FirstOrDefault()?.ResetBaseline();
        RefreshSettingsStatus();
    }

    private async void Save_Click(object sender, RoutedEventArgs e)
    {
        var s = _vm.S;
        if (!TimeSpan.TryParse(s.BackupTime, out _))
        {
            MessageBox.Show(this, "Backup time must look like 02:00.", "ThreatX", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        s.DisabledNotifyCategories = _vm.Categories.Where(c => !c.Notify).Select(c => c.Category).ToList();
        var extra = _vm.ExtraMutedCountries.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim().ToUpperInvariant());
        s.MutedCountries = _vm.Countries.Where(c => !c.Notify).Select(c => c.Code).Concat(extra).Distinct().ToList();
        s.BlockedIps = _engine.Settings.BlockedIps.ToList();
        s.HubUrl = s.HubUrl.Trim();

        SaveBtn.IsEnabled = false;
        SaveStatus.Text = "Saving…";
        try
        {
            var secrets = _vm.K;
            await Task.Run(() => _engine.ApplySettings(s, secrets));
            SaveStatus.Text = $"Saved ✓ {DateTime.Now:t}";
            LoadSettingsVm();
            UpdateHeader();
        }
        catch (Exception ex)
        {
            AppLog.Error("Saving settings", ex);
            SaveStatus.Text = "Save failed: " + ex.Message;
        }
        finally
        {
            SaveBtn.IsEnabled = true;
        }
    }

    private void Revert_Click(object sender, RoutedEventArgs e)
    {
        LoadSettingsVm();
        SaveStatus.Text = "Changes discarded";
    }

    private async void RepairLogging_Click(object sender, RoutedEventArgs e)
    {
        await Task.Run(SystemSetup.ConfigureWindowsLogging);
        MessageBox.Show(this, "DNS logging, firewall drop logging and logon auditing have been (re)enabled.\nDetails are in the diagnostics log.",
            "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void ScanFile_Click(object sender, RoutedEventArgs e)
    {
        var scanner = _engine.Detectors.OfType<FileDetector>().FirstOrDefault();
        if (scanner is null || !_engine.Settings.EnableFileScan)
        {
            MessageBox.Show(this, "Turn on “Scan new downloads” and save first.", "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Choose a file to scan" };
        if (dlg.ShowDialog(this) != true) return;
        scanner.ScanNow(dlg.FileName);
        MessageBox.Show(this, "Scanning in the background. If the file is malicious it will appear in the timeline within a minute; if it is clean, nothing is added.",
            "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void OpenData_Click(object sender, RoutedEventArgs e) => Process.Start("explorer.exe", $"\"{Paths.DataDir}\"");
    private void OpenBackups_Click(object sender, RoutedEventArgs e) => Process.Start("explorer.exe", $"\"{Paths.BackupsDir}\"");
    private void OpenDiag_Click(object sender, RoutedEventArgs e)
    {
        if (File.Exists(Paths.DiagnosticLog)) Process.Start("notepad.exe", $"\"{Paths.DiagnosticLog}\"");
    }

    private void BrowseBackup_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Choose where to copy daily backups (e.g. a NAS share)" };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.S.BackupFolder = dlg.FolderName;
            SettingsRoot.DataContext = null;
            SettingsRoot.DataContext = _vm;
        }
    }

    private async void BackupNow_Click(object sender, RoutedEventArgs e)
    {
        BackupStatus.Text = "Backing up… (uses your saved settings)";
        BackupStatus.Text = await _engine.Backup.RunAsync();
    }

    private async void TestHub_Click(object sender, RoutedEventArgs e)
    {
        HubTestResult.Text = "Testing…";
        HubTestResult.Text = await HubClient.TestAsync(_vm.S.HubUrl.Trim(), _vm.K.HubToken.Trim());
    }

    private void OpenHub_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(_vm.S.HubUrl)) OpenUrl(_vm.S.HubUrl.Trim());
    }

    private async void UpdateFeeds_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b) b.IsEnabled = false;
        try
        {
            var refresh = _engine.Feeds.RefreshAsync(true);
            while (!refresh.IsCompleted)
            {
                RefreshSettingsStatus();
                await Task.WhenAny(refresh, Task.Delay(1000));
            }
            RefreshSettingsStatus();
            UpdateHeader();
        }
        finally
        {
            if (sender is Button b2) b2.IsEnabled = true;
        }
    }

    // ===================================================================== app blocking

    /// <summary>The program behind a threat: its file if that's an .exe, otherwise the running process.</summary>
    private static string? ProgramPathFor(ThreatEvent e)
    {
        if (e.FilePath is { } f && f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(f)) return f;
        return e.ProcessId is > 4 ? AppFirewall.ProcessPath(e.ProcessId.Value) : null;
    }

    private void OpenBlockDialog(string? path, BlockDirection direction = BlockDirection.Both, string? address = null, string? ports = null, string? reason = null)
    {
        if (path is not null && AppFirewall.CannotBlock(path) is { } why)
        {
            MessageBox.Show(this, why, "Can't block this app", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dlg = new BlockAppWindow(_engine, path, direction, address, ports, reason) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            RefreshFirewall();
            MessageBox.Show(this, "Blocked. You can see or undo it on the Firewall Rules tab.", "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void BlockApp_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } ev) return;
        var path = ProgramPathFor(ev);
        if (path is null)
        {
            MessageBox.Show(this, "That program is no longer running, so ThreatX can't find its file. Use Firewall Rules → Block an app… and browse to it.",
                "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var outbound = ev.Direction == TrafficDirection.Outbound || ev.Category == ThreatCategory.BotnetActivity;
        OpenBlockDialog(path, outbound ? BlockDirection.Outbound : BlockDirection.Both, null, null, $"Threat: {ev.Title}");
    }

    private LiveConnection? SelectedConnection => TrafficGrid.SelectedItem as LiveConnection;

    private string? ConnectionPath(LiveConnection c)
    {
        var path = AppFirewall.ProcessPath(c.Pid);
        if (path is null)
            MessageBox.Show(this, $"ThreatX can't find the program file for {c.Process} (it may have closed, or it's a protected Windows process).",
                "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
        return path;
    }

    private void CtxBlockAll_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedConnection is { } c && ConnectionPath(c) is { } p) OpenBlockDialog(p, BlockDirection.Both, null, null, $"Blocked from Live Traffic ({c.Remote})");
    }

    private void CtxBlockOut_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedConnection is { } c && ConnectionPath(c) is { } p) OpenBlockDialog(p, BlockDirection.Outbound, null, null, $"Blocked from Live Traffic ({c.Remote})");
    }

    private void CtxBlockAddress_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedConnection is { } c && ConnectionPath(c) is { } p)
            OpenBlockDialog(p, BlockDirection.Both, c.RemoteIp, null, $"Blocked from {c.RemoteIp} ({c.Domain})".Replace(" ()", ""));
    }

    private void CtxBlockPort_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedConnection is not { } c || ConnectionPath(c) is not { } p) return;
        var inbound = c.Direction == "In";
        var port = inbound ? c.Local[(c.Local.LastIndexOf(':') + 1)..] : c.RemotePort.ToString();
        OpenBlockDialog(p, inbound ? BlockDirection.Inbound : BlockDirection.Outbound, null, port, $"Blocked port {port} from Live Traffic");
    }

    private void CtxBlockIp_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedConnection is not { } c) return;
        if (!NetUtil.IsPublic(c.RemoteIp))
        {
            MessageBox.Show(this, "That's a device on your own network. Block a specific app instead.", "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (MessageBox.Show(this, $"Block all traffic to and from {c.RemoteIp} for every app?", "Block IP", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        var err = _engine.IpBlocks.Block(c.RemoteIp, $"Blocked by you from Live Traffic ({c.Process})", null, automatic: false, c.CountryCode);
        if (err is not null) MessageBox.Show(this, err, "ThreatX", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private void CtxCopy_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedConnection is { } c)
            Clipboard.SetText($"{c.Process} (PID {c.Pid}) {c.Direction} {c.Local} -> {c.Remote} {c.Domain} {c.Country} {c.Owner} {c.State} {c.Intel}".Trim());
    }

    private void BlockNewApp_Click(object sender, RoutedEventArgs e) => OpenBlockDialog(null);

    private void UnblockApp_Click(object sender, RoutedEventArgs e)
    {
        var rules = FirewallGrid.SelectedItems.OfType<AppBlockRule>().ToList();
        if (rules.Count == 0)
        {
            MessageBox.Show(this, "Select a rule in the list first.", "ThreatX", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var names = string.Join("\n", rules.Select(r => "• " + r.Summary));
        if (MessageBox.Show(this, $"Remove these blocks?\n\n{names}", "Unblock", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        foreach (var r in rules) _engine.Firewall.Remove(r.Id);
        RefreshFirewall();
    }

    private void FirewallGrid_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (FirewallGrid.SelectedItem is AppBlockRule r)
            MessageBox.Show(this, $"{r.Summary}\n\nProgram: {r.ProgramPath}\nCreated: {r.CreatedText}\nExpires: {r.ExpiresText}\nReason: {r.Reason}\nWindows Firewall rule: {r.RuleBaseName}",
                "Block details", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void RefreshFirewall()
    {
        var rules = _engine.Firewall.Rules;
        FirewallGrid.ItemsSource = rules;
        FirewallEmpty.Visibility = rules.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        FirewallCount.Text = rules.Count == 0 ? "" : $"{rules.Count} block{(rules.Count == 1 ? "" : "s")} active · {rules.Count(r => r.ExpiresUtc is not null)} temporary · {rules.Count(r => r.Automatic)} automatic";
        var ips = _engine.IpBlocks.Entries;
        IpGrid.ItemsSource = ips;
        IpEmpty.Visibility = ips.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        IpBlockCount.Text = ips.Count == 0 ? "" : $"{ips.Count} address{(ips.Count == 1 ? "" : "es")} blocked · {ips.Count(x => x.ExpiresUtc is not null)} temporary · {ips.Count(x => x.Automatic)} automatic";
        if (Selected is { } sel) ShowDetails(sel);
    }

    // ===================================================================== window chrome

    private void MinBtn_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void MaxBtn_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void CloseBtn_Click(object sender, RoutedEventArgs e) => Close();

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (Application.Current is App app && !app.IsExiting)
        {
            // Closing the window only hides it — ThreatX keeps running in the notification area.
            e.Cancel = true;
            Hide();
            app.ShowTrayHint();
        }
    }
}
