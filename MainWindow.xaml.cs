using Microsoft.Win32;
using System.Collections.ObjectModel;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Media.Animation;

namespace RobloxIntegrityChecker;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<Finding> _items = new();
    private ScanReport? _lastReport;
    public MainWindow()
    {
        InitializeComponent();
        Opacity = 0;
        Loaded += (_, _) =>
        {
            var fadeIn = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(420))
            {
                EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut }
            };
            BeginAnimation(OpacityProperty, fadeIn);
        };
        FindingsGrid.ItemsSource = _items;
        FindingsGrid.SelectionChanged += (_, _) => ShowSelected();
        Log("Application ready — version 3 conservative inspection engine.");
        Log("Important: a clean result does not prove a client is unmodified. Findings are leads, not proof of cheating.");
    }

    private void SetNavigation(string page)
    {
        PageTitle.Text = page switch
        {
            "Dashboard" => "Security Overview",
            "Scanner" => "System Scanner",
            "Findings" => "Investigation Findings",
            _ => page
        };

        var buttons = new[] { DashboardNavButton, ScannerNavButton, FindingsNavButton,
                              HistoryNavButton, SettingsNavButton };
        foreach (var button in buttons)
            button.Background = new System.Windows.Media.SolidColorBrush(
                (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString("#1B2B43"));

        var selected = page switch
        {
            "Dashboard" => DashboardNavButton,
            "Scanner" => ScannerNavButton,
            "Findings" => FindingsNavButton,
            "History" => HistoryNavButton,
            _ => SettingsNavButton
        };
        selected.Background = new System.Windows.Media.SolidColorBrush(
            (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString("#19345A"));
    }

    private void DashboardNav_Click(object sender, RoutedEventArgs e)
    {
        SetNavigation("Dashboard");
        StatusText.Text = "DASHBOARD — OVERVIEW";
        ScanButton.Focus();
    }

    private void ScannerNav_Click(object sender, RoutedEventArgs e)
    {
        SetNavigation("Scanner");
        StatusText.Text = "SCANNER — READY TO INSPECT THIS DEVICE";
        ScanButton.Focus();
    }

    private void FindingsNav_Click(object sender, RoutedEventArgs e)
    {
        SetNavigation("Findings");
        StatusText.Text = $"FINDINGS — {_items.Count} OBSERVATION(S) IN CURRENT REPORT";
        FindingsGrid.Focus();
    }

    private void HistoryNav_Click(object sender, RoutedEventArgs e)
    {
        SetNavigation("History");
        MessageBox.Show(
            "No saved investigation history is available yet. Reports are currently kept for this app session only. Export a report to save it permanently.",
            "Investigation history", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void SettingsNav_Click(object sender, RoutedEventArgs e)
    {
        SetNavigation("Settings");
        MessageBox.Show(
            "Inspection settings\n\nMode: Read-only local inspection\nAutomatic actions: Disabled\nAutomatic cheat confirmations: Disabled\n\nThe scanner checks the limited evidence sources documented in the project. Findings are review leads, not proof of cheating.",
            "Settings", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void Log(string message)
    {
        Dispatcher.Invoke(() =>
        {
            LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}");
            LogBox.ScrollToEnd();
        });
    }

    private async void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        ScanButton.IsEnabled = false;
        ExportJsonButton.IsEnabled = ExportTextButton.IsEnabled = false;
        _items.Clear(); DetailsBox.Clear(); ScanProgress.Value = 0;
        var scanner = new ScannerV3(Log, (v, s) => Dispatcher.Invoke(() =>
        { ScanProgress.Value = v; ProgressText.Text = $"{v}%"; StatusText.Text = s; }));
        try
        {
            _lastReport = await scanner.RunAsync();
            foreach (var f in _lastReport.Findings) _items.Add(f);
            UpdateCounts();
            StatusText.Text = $"Completed at {_lastReport.FinishedAt:T} — review findings and false positives.";
            Log("Results populated.");
        }
        catch (Exception ex)
        {
            StatusText.Text = "Scan failed.";
            Log($"ERROR: {ex}");
            MessageBox.Show(ex.Message, "Scan error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            ScanButton.IsEnabled = true;
            ExportJsonButton.IsEnabled = ExportTextButton.IsEnabled = _lastReport != null;
        }
    }

    private void UpdateCounts()
    {
        CleanCount.Text = _items.Count(x => x.Severity == "Informational").ToString();
        SuspiciousCount.Text = _items.Count(x => x.Severity == "Suspicious").ToString();
        DetectedCount.Text = _lastReport == null ? "0" : (_lastReport.SettingsFilesInspected + _lastReport.RobloxFilesInspected).ToString();
    }

    private void ShowSelected()
    {
        if (FindingsGrid.SelectedItem is not Finding f) return;
        DetailsBox.Text = $"Timestamp: {f.Timestamp:O}{Environment.NewLine}" +
            $"Severity: {f.Severity}{Environment.NewLine}Category: {f.Category}{Environment.NewLine}" +
            $"Finding: {f.Title}{Environment.NewLine}{Environment.NewLine}" +
            $"Evidence:{Environment.NewLine}{f.Evidence}{Environment.NewLine}{Environment.NewLine}" +
            $"Explanation:{Environment.NewLine}{f.Explanation}{Environment.NewLine}{Environment.NewLine}" +
            $"Confidence: {f.Confidence}{Environment.NewLine}" +
            $"Recommended next step: {f.RecommendedAction}{Environment.NewLine}{Environment.NewLine}" +
            $"Context:{Environment.NewLine}{f.AdvantageContext}";
    }

    private async void ExportJson_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;
        var dlg = new SaveFileDialog { Filter = "JSON report (*.json)|*.json", FileName = $"RobloxScan-{DateTime.Now:yyyyMMdd-HHmmss}.json" };
        if (dlg.ShowDialog() != true) return;
        await File.WriteAllTextAsync(dlg.FileName, JsonSerializer.Serialize(_lastReport,
            new JsonSerializerOptions { WriteIndented = true }));
        Log($"JSON report saved: {dlg.FileName}");
    }

    private async void ExportText_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;
        var dlg = new SaveFileDialog { Filter = "Text report (*.txt)|*.txt", FileName = $"RobloxScan-{DateTime.Now:yyyyMMdd-HHmmss}.txt" };
        if (dlg.ShowDialog() != true) return;
        var sb = new StringBuilder();
        sb.AppendLine("ROBLOX INTEGRITY CHECKER REPORT");
        sb.AppendLine($"Host: {_lastReport.Host}");
        sb.AppendLine($"Started: {_lastReport.StartedAt:O}");
        sb.AppendLine($"Finished: {_lastReport.FinishedAt:O}");
        sb.AppendLine(_lastReport.Scope);
        sb.AppendLine($"Tool version: {_lastReport.ToolVersion}");
        sb.AppendLine("\nLIMITATIONS");
        foreach (var limitation in _lastReport.Limitations) sb.AppendLine("- " + limitation);
        sb.AppendLine(new string('=', 80));
        foreach (var f in _lastReport.Findings)
        {
            sb.AppendLine($"[{f.Severity}] {f.Category} — {f.Title}");
            sb.AppendLine($"Time: {f.Timestamp:O}");
            sb.AppendLine($"Evidence: {f.Evidence}");
            sb.AppendLine($"Explanation: {f.Explanation}");
            sb.AppendLine($"Confidence: {f.Confidence}");
            sb.AppendLine($"Recommended next step: {f.RecommendedAction}");
            if (!string.IsNullOrWhiteSpace(f.AdvantageContext)) sb.AppendLine($"Context: {f.AdvantageContext}");
            sb.AppendLine();
        }
        await File.WriteAllTextAsync(dlg.FileName, sb.ToString());
        Log($"Text report saved: {dlg.FileName}");
    }
}
