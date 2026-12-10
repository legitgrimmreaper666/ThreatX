using System.Windows;
using System.Windows.Controls;
using ThreatX.Core;

namespace ThreatX;

/// <summary>Dialog for blocking a program (all traffic, one direction, or only some ports / addresses).</summary>
public partial class BlockAppWindow : Window
{
    private readonly ThreatEngine _engine;
    private bool _ready;

    public BlockAppWindow(ThreatEngine engine, string? programPath, BlockDirection direction = BlockDirection.Both,
        string? remoteAddress = null, string? ports = null, string? reason = null)
    {
        InitializeComponent();
        _engine = engine;
        PathBox.Text = programPath ?? "";
        DirectionBox.SelectedIndex = (int)direction;
        DurationBox.SelectedIndex = 0;
        ProtocolBox.SelectedIndex = 0;
        AddressBox.Text = remoteAddress ?? "";
        PortsBox.Text = ports ?? "";
        ReasonBox.Text = reason ?? "";
        AdvancedExpander.IsExpanded = !string.IsNullOrEmpty(remoteAddress) || !string.IsNullOrEmpty(ports);
        _ready = true;
        UpdateSummary();
    }

    private BlockDirection Direction => (BlockDirection)Math.Max(0, DirectionBox.SelectedIndex);
    private BlockProtocol Protocol => (BlockProtocol)Math.Max(0, ProtocolBox.SelectedIndex);

    private DateTime? Expiry => DurationBox.SelectedIndex switch
    {
        1 => DateTime.UtcNow.AddHours(1),
        2 => DateTime.UtcNow.AddHours(24),
        3 => DateTime.UtcNow.AddDays(7),
        4 => DateTime.UtcNow.AddDays(30),
        _ => null,
    };

    private void Options_Changed(object sender, SelectionChangedEventArgs e) => UpdateSummary();
    private void Options_TextChanged(object sender, TextChangedEventArgs e) => UpdateSummary();
    private void PathBox_TextChanged(object sender, TextChangedEventArgs e) => UpdateSummary();

    private void UpdateSummary()
    {
        if (!_ready) return;
        PortsLabel.Text = Direction == BlockDirection.Inbound ? "Local ports (e.g. 8080)" : "Remote ports (e.g. 80 or 80,8080)";
        var path = PathBox.Text.Trim();
        var problem = AppFirewall.CannotBlock(path) ?? AppFirewall.ValidatePorts(PortsBox.Text) ?? AppFirewall.ValidateAddress(AddressBox.Text);
        var rule = BuildRule();
        SummaryText.Text = problem is null
            ? $"Will block {rule.Summary}." + (AppFirewall.IsWindowsComponent(path) ? "  ⚠ This is part of Windows — only block it if you're sure." : "")
            : problem;
        BlockButton.IsEnabled = problem is null;
        ErrorText.Visibility = Visibility.Collapsed;
    }

    private AppBlockRule BuildRule() => new()
    {
        ProgramPath = PathBox.Text.Trim(),
        Direction = Direction,
        Protocol = Protocol,
        Ports = PortsBox.Text.Trim(),
        RemoteAddress = AddressBox.Text.Trim(),
        ExpiresUtc = Expiry,
        Reason = string.IsNullOrWhiteSpace(ReasonBox.Text) ? "Blocked manually" : ReasonBox.Text.Trim(),
    };

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Choose the program to block", Filter = "Programs (*.exe)|*.exe" };
        if (dlg.ShowDialog(this) == true) PathBox.Text = dlg.FileName;
    }

    private void Block_Click(object sender, RoutedEventArgs e)
    {
        var rule = BuildRule();
        if (AppFirewall.IsWindowsComponent(rule.ProgramPath) &&
            MessageBox.Show(this, $"{rule.AppName} is part of Windows. Blocking it can stop Windows features from working.\n\nBlock it anyway?",
                "Block a Windows component?", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;
        var error = _engine.Firewall.Add(rule);
        if (error is not null)
        {
            ErrorText.Text = error;
            ErrorText.Visibility = Visibility.Visible;
            return;
        }
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
