using Microsoft.Win32;
using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;

namespace RobloxIntegrityChecker;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<Finding> _items = new();
    private readonly ObservableCollection<HistoryEntry> _history = new();
    private readonly string _dataDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "RobloxIntegrityChecker");
    private readonly string _historyPath;
    private readonly string _settingsPath;
    private ScanReport? _lastReport;
    private bool _autoSave = true;
    private bool _loading;

    public MainWindow()
    {
        InitializeComponent();
        _historyPath = Path.Combine(_dataDirectory, "history");
        _settingsPath = Path.Combine(_dataDirectory, "settings.json");
        FindingsGrid.ItemsSource = _items;
        HistoryList.ItemsSource = _history;
        Directory.CreateDirectory(_historyPath);
        LoadSettings();
        LoadHistory();
        Log("Application ready. Standard user permissions are sufficient for supported checks.");
        Log("Findings are indicators only. A scan cannot prove cheating or prove a client is clean.");
        Navigate("Dashboard");
    }

    private void Log(string message)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.Invoke(() => Log(message));
            return;
        }
        if (LogBox == null) return;
        LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}");
        LogBox.ScrollToEnd();
    }

    private void Navigate(string page)
    {
        DashboardPage.Visibility = page == "Dashboard" ? Visibility.Visible : Visibility.Collapsed;
        ScannerPage.Visibility = page == "Scanner" ? Visibility.Visible : Visibility.Collapsed;
        FindingsPage.Visibility = page == "Findings" ? Visibility.Visible : Visibility.Collapsed;
        HistoryPage.Visibility = page == "History" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = page == "Settings" ? Visibility.Visible : Visibility.Collapsed;

        PageTitle.Text = page switch
        {
            "Dashboard" => "Dashboard",
            "Scanner" => "Scanner",
            "Findings" => "Investigation findings",
            "History" => "Investigation history",
            _ => "Settings"
        };
        PageSubtitle.Text = page switch
        {
            "Dashboard" => "Overview of local Roblox integrity inspections",
            "Scanner" => "Run and monitor a transparent, read-only inspection",
            "Findings" => "Search and review every observation from the selected scan",
            "History" => "Reopen previous inspections stored on this computer",
            _ => "Control local storage and understand inspection limitations"
        };

        DashboardNav.Background = page == "Dashboard" ? (System.Windows.Media.Brush)FindResource("Panel2") : System.Windows.Media.Brushes.Transparent;
        ScannerNav.Background = page == "Scanner" ? (System.Windows.Media.Brush)FindResource("Panel2") : System.Windows.Media.Brushes.Transparent;
        FindingsNav.Background = page == "Findings" ? (System.Windows.Media.Brush)FindResource("Panel2") : System.Windows.Media.Brushes.Transparent;
        HistoryNav.Background = page == "History" ? (System.Windows.Media.Brush)FindResource("Panel2") : System.Windows.Media.Brushes.Transparent;
        SettingsNav.Background = page == "Settings" ? (System.Windows.Media.Brush)FindResource("Panel2") : System.Windows.Media.Brushes.Transparent;

        if (page == "History") LoadHistory();
        if (page == "Findings") ApplyFindingFilter();
    }

    private void DashboardNav_Click(object sender, RoutedEventArgs e) => Navigate("Dashboard");
    private void ScannerNav_Click(object sender, RoutedEventArgs e) => Navigate("Scanner");
    private void FindingsNav_Click(object sender, RoutedEventArgs e) => Navigate("Findings");
    private void HistoryNav_Click(object sender, RoutedEventArgs e) => Navigate("History");
    private void SettingsNav_Click(object sender, RoutedEventArgs e) => Navigate("Settings");

    private async void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        if (ScanButton.IsEnabled == false) return;
        ScanButton.IsEnabled = false;
        ExportJsonButton.IsEnabled = false;
        ExportTextButton.IsEnabled = false;
        _items.Clear();
        DetailsBox.Clear();
        ScanProgress.Value = 0;
        StatusText.Text = "Starting read-only inspection…";
        ScannerStatusText.Text = "Inspection is running. Keep the computer owner informed.";
        Navigate("Scanner");

        var scanner = new Scanner(Log, (value, status) => Dispatcher.Invoke(() =>
        {
            ScanProgress.Value = value;
            ProgressText.Text = $"{value}%";
            StatusText.Text = status;
            ScannerStatusText.Text = status;
        }));

        try
        {
            _lastReport = await scanner.RunAsync();
            foreach (var finding in _lastReport.Findings) _items.Add(finding);
            UpdateCounts();
            ExportJsonButton.IsEnabled = ExportTextButton.IsEnabled = true;
            StatusText.Text = $"Completed at {_lastReport.FinishedAt:T} — review all findings.";
            ScannerStatusText.Text = StatusText.Text;
            DashboardStatus.Text = $"Last scan completed {_lastReport.FinishedAt:g}. {_lastReport.Findings.Count} observations recorded.";
            LatestActivityText.Text = DashboardStatus.Text;
            if (_autoSave) SaveReportToHistory(_lastReport);
            Log("Results populated. Open Findings to inspect details and false-positive context.");
            Navigate("Findings");
        }
        catch (Exception ex)
        {
            StatusText.Text = "Scan failed.";
            ScannerStatusText.Text = "Scan failed. See activity log for details.";
            Log($"ERROR: {ex}");
            MessageBox.Show(ex.Message, "Scan error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            ScanButton.IsEnabled = true;
        }
    }

    private void UpdateCounts()
    {
        CleanCount.Text = _items.Count(x => x.Severity == "Clean").ToString();
        SuspiciousCount.Text = _items.Count(x => x.Severity == "Suspicious").ToString();
        DetectedCount.Text = _items.Count.ToString();
        FindingCountText.Text = $"{_items.Count} findings";
    }

    private void FindingsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not Finding f) return;
        DetailsBox.Text =
            $"Timestamp: {f.Timestamp:O}{Environment.NewLine}" +
            $"Severity: {f.Severity}{Environment.NewLine}" +
            $"Category: {f.Category}{Environment.NewLine}" +
            $"Finding: {f.Title}{Environment.NewLine}{Environment.NewLine}" +
            $"Evidence:{Environment.NewLine}{f.Evidence}{Environment.NewLine}{Environment.NewLine}" +
            $"Explanation:{Environment.NewLine}{f.Explanation}{Environment.NewLine}{Environment.NewLine}" +
            $"Confidence: {f.Confidence}{Environment.NewLine}" +
            $"Recommended next step: {f.RecommendedAction}{Environment.NewLine}{Environment.NewLine}" +
            $"Context:{Environment.NewLine}{f.AdvantageContext}";
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFindingFilter();

    private void ApplyFindingFilter()
    {
        if (FindingsGrid == null) return;
        string query = SearchBox?.Text?.Trim() ?? "";
        var matches = _items.Where(f =>
            string.IsNullOrWhiteSpace(query) ||
            $"{f.Severity} {f.Category} {f.Title} {f.Evidence} {f.Explanation} {f.Confidence}"
                .Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
        FindingsGrid.ItemsSource = matches;
        FindingCountText.Text = $"{matches.Count} of {_items.Count} findings";
    }

    private void SaveReportToHistory(ScanReport report)
    {
        try
        {
            Directory.CreateDirectory(_historyPath);
            string file = Path.Combine(_historyPath, $"{report.FinishedAt:yyyyMMdd-HHmmssfff}.json");
            File.WriteAllText(file, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
            LoadHistory();
            Log("Inspection saved to local history.");
        }
        catch (Exception ex) { Log($"Could not save local history: {ex.Message}"); }
    }

    private void LoadHistory()
    {
        _history.Clear();
        if (!Directory.Exists(_historyPath)) return;
        foreach (string file in Directory.EnumerateFiles(_historyPath, "*.json").OrderByDescending(File.GetLastWriteTimeUtc))
        {
            try
            {
                var report = JsonSerializer.Deserialize<ScanReport>(File.ReadAllText(file));
                if (report != null)
                    _history.Add(new HistoryEntry
                    {
                        FilePath = file,
                        Report = report,
                        Title = $"{report.FinishedAt:g}  |  {report.Findings.Count} observations  |  {Path.GetFileName(file)}"
                    });
            }
            catch (Exception ex) { Log($"Skipped unreadable history entry: {Path.GetFileName(file)} ({ex.GetType().Name})"); }
        }
        LatestActivityText.Text = _history.Count == 0
            ? "No saved inspections yet."
            : $"{_history.Count} inspection(s) saved locally. Most recent: {_history[0].Report.FinishedAt:g}.";
    }

    private void HistoryList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (HistoryList.SelectedItem is not HistoryEntry entry) return;
        _lastReport = entry.Report;
        _items.Clear();
        foreach (var finding in entry.Report.Findings) _items.Add(finding);
        UpdateCounts();
        DashboardStatus.Text = $"Opened saved inspection from {entry.Report.FinishedAt:g}.";
        Log($"Opened history entry: {Path.GetFileName(entry.FilePath)}");
        Navigate("Findings");
    }

    private void RefreshHistory_Click(object sender, RoutedEventArgs e) => LoadHistory();

    private void SettingsChanged(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        _autoSave = AutoSaveCheck.IsChecked == true;
        SaveSettings();
    }

    private void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        _autoSave = AutoSaveCheck.IsChecked == true;
        SaveSettings();
        MessageBox.Show("Settings saved locally.", "Settings", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void LoadSettings()
    {
        _loading = true;
        try
        {
            if (File.Exists(_settingsPath))
            {
                var data = JsonSerializer.Deserialize<SettingsData>(File.ReadAllText(_settingsPath));
                _autoSave = data?.AutoSaveHistory ?? true;
            }
            AutoSaveCheck.IsChecked = _autoSave;
        }
        catch (Exception ex) { Log($"Settings could not be loaded: {ex.Message}"); }
        finally { _loading = false; }
    }

    private void SaveSettings()
    {
        try
        {
            Directory.CreateDirectory(_dataDirectory);
            File.WriteAllText(_settingsPath, JsonSerializer.Serialize(new SettingsData { AutoSaveHistory = _autoSave }, new JsonSerializerOptions { WriteIndented = true }));
            Log("Settings saved.");
        }
        catch (Exception ex) { Log($"Settings could not be saved: {ex.Message}"); }
    }

    private void ExportJson_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;
        var dialog = new SaveFileDialog { Filter = "JSON report (*.json)|*.json", FileName = $"RobloxScan-{DateTime.Now:yyyyMMdd-HHmmss}.json" };
        if (dialog.ShowDialog() != true) return;
        try
        {
            var report = CreateExportReport();
            File.WriteAllText(dialog.FileName, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
            Log($"JSON report exported to {dialog.FileName}");
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "Export error", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    private void ExportText_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;
        var dialog = new SaveFileDialog { Filter = "Text report (*.txt)|*.txt", FileName = $"RobloxScan-{DateTime.Now:yyyyMMdd-HHmmss}.txt" };
        if (dialog.ShowDialog() != true) return;
        try
        {
            var report = CreateExportReport();
            var builder = new StringBuilder();
            builder.AppendLine("ROBLOX INTEGRITY CHECKER REPORT");
            builder.AppendLine($"Host: {report.Host}");
            builder.AppendLine($"Started: {report.StartedAt:O}");
            builder.AppendLine($"Finished: {report.FinishedAt:O}");
            builder.AppendLine(report.Scope);
            builder.AppendLine($"Tool version: {report.ToolVersion}");
            builder.AppendLine("\nLIMITATIONS");
            foreach (var limitation in report.Limitations) builder.AppendLine("- " + limitation);
            builder.AppendLine(new string('=', 80));
            foreach (var finding in report.Findings)
            {
                builder.AppendLine($"[{finding.Severity}] {finding.Category} — {finding.Title}");
                builder.AppendLine($"Time: {finding.Timestamp:O}");
                if (!string.IsNullOrWhiteSpace(finding.Evidence)) builder.AppendLine($"Evidence: {finding.Evidence}");
                builder.AppendLine($"Explanation: {finding.Explanation}");
                builder.AppendLine($"Confidence: {finding.Confidence}");
                builder.AppendLine($"Recommended next step: {finding.RecommendedAction}");
                if (!string.IsNullOrWhiteSpace(finding.AdvantageContext)) builder.AppendLine($"Context: {finding.AdvantageContext}");
                builder.AppendLine();
            }
            File.WriteAllText(dialog.FileName, builder.ToString());
            Log($"Text report exported to {dialog.FileName}");
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "Export error", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    private ScanReport CreateExportReport()
    {
        var copy = JsonSerializer.Deserialize<ScanReport>(JsonSerializer.Serialize(_lastReport))!;
        copy.Host = "Omitted for privacy";
        return copy;
    }

    private sealed class HistoryEntry
    {
        public string FilePath { get; set; } = "";
        public ScanReport Report { get; set; } = new();
        public string Title { get; set; } = "";
    }

    private sealed class SettingsData
    {
        public bool AutoSaveHistory { get; set; } = true;
    }
}
