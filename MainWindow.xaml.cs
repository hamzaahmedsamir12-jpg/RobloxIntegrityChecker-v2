using Microsoft.Win32;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace RobloxIntegrityChecker;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<Finding> _items = new();
    private readonly ObservableCollection<Finding> _cheatIndicators = new();
    private readonly ObservableCollection<HistoryEntry> _history = new();
    private readonly string _dataDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "RobloxIntegrityChecker");
    private readonly string _historyPath;
    private readonly string _settingsPath;
    private ScanReport? _lastReport;
    private bool _autoSave = true;
    private bool _loading;
    private TimeSpan _lastDuration = TimeSpan.Zero;
    private CancellationTokenSource? _scanCancellation;

    public MainWindow()
    {
        InitializeComponent();

        _historyPath = Path.Combine(_dataDirectory, "history");
        _settingsPath = Path.Combine(_dataDirectory, "settings.json");

        FindingsGrid.ItemsSource = _items;
        CheatDetectionGrid.ItemsSource = _cheatIndicators;
        HistoryList.ItemsSource = _history;
        DataLocationText.Text = _dataDirectory;

        Directory.CreateDirectory(_historyPath);
        LoadSettings();
        LoadHistory();

        Log("Application ready. Standard user permissions are sufficient for supported checks.");
        Log("Strict detection is enabled. Only exact verified file hashes count as confirmed cheats.");
        Navigate("Dashboard");
        UpdateCatalogStatus();
    }

    private void Window_Loaded(object sender, RoutedEventArgs e)
    {
        // A short entrance transition gives the workspace a little depth without
        // relying on a third-party animation package or reducing scan reliability.
        RootContent.Opacity = 0;
        var transform = new TranslateTransform(0, 12);
        RootContent.RenderTransform = transform;

        var fade = new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(360))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        var rise = new DoubleAnimation(12, 0, TimeSpan.FromMilliseconds(420))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        RootContent.BeginAnimation(OpacityProperty, fade);
        transform.BeginAnimation(TranslateTransform.YProperty, rise);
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
        CheatDetectionPage.Visibility = page == "CheatDetection" ? Visibility.Visible : Visibility.Collapsed;
        HistoryPage.Visibility = page == "History" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = page == "Settings" ? Visibility.Visible : Visibility.Collapsed;

        PageTitle.Text = page switch
        {
            "Dashboard" => "Overview",
            "Scanner" => "Scanner",
            "Findings" => "Scan notes and coverage",
            "CheatDetection" => "Confirmed cheats",
            "History" => "Scan history",
            _ => "Settings"
        };

        PageSubtitle.Text = page switch
        {
            "Dashboard" => "Strict, local Roblox file checks",
            "Scanner" => "Run and monitor a transparent, read-only inspection",
            "Findings" => "Review basic scan notes separately from confirmed cheat matches",
            "CheatDetection" => "Only exact matches to verified cheat-file signatures appear here",
            "History" => "Reopen previous inspections stored on this computer",
            _ => "Control local storage and understand inspection limitations"
        };

        var selected = (Brush)FindResource("Panel");
        var idle = Brushes.Transparent;
        DashboardNav.Background = page == "Dashboard" ? selected : idle;
        ScannerNav.Background = page == "Scanner" ? selected : idle;
        FindingsNav.Background = page == "Findings" ? selected : idle;
        CheatDetectionNav.Background = page == "CheatDetection" ? selected : idle;
        HistoryNav.Background = page == "History" ? selected : idle;
        SettingsNav.Background = page == "Settings" ? selected : idle;

        DashboardNav.Foreground = page == "Dashboard" ? Brushes.White : (Brush)new BrushConverter().ConvertFromString("#A8B9D2")!;
        ScannerNav.Foreground = page == "Scanner" ? Brushes.White : (Brush)new BrushConverter().ConvertFromString("#A8B9D2")!;
        FindingsNav.Foreground = page == "Findings" ? Brushes.White : (Brush)new BrushConverter().ConvertFromString("#A8B9D2")!;
        CheatDetectionNav.Foreground = page == "CheatDetection" ? Brushes.White : (Brush)new BrushConverter().ConvertFromString("#A8B9D2")!;
        HistoryNav.Foreground = page == "History" ? Brushes.White : (Brush)new BrushConverter().ConvertFromString("#A8B9D2")!;
        SettingsNav.Foreground = page == "Settings" ? Brushes.White : (Brush)new BrushConverter().ConvertFromString("#A8B9D2")!;

        if (page == "History") LoadHistory();
        if (page == "Findings") ApplyFindingFilter();
        if (page == "CheatDetection") RefreshCheatIndicators();
    }

    private void DashboardNav_Click(object sender, RoutedEventArgs e) => Navigate("Dashboard");
    private void ScannerNav_Click(object sender, RoutedEventArgs e) => Navigate("Scanner");
    private void FindingsNav_Click(object sender, RoutedEventArgs e) => Navigate("Findings");
    private void CheatDetectionNav_Click(object sender, RoutedEventArgs e) => Navigate("CheatDetection");
    private void HistoryNav_Click(object sender, RoutedEventArgs e) => Navigate("History");
    private void SettingsNav_Click(object sender, RoutedEventArgs e) => Navigate("Settings");

    private async void ScanButton_Click(object sender, RoutedEventArgs e)
    {
        if (!ScanButton.IsEnabled || !DetectionScanButton.IsEnabled) return;

        bool fullPcScan = ScanModeCombo.SelectedIndex != 1;
        _lastReport = null;
        ScanButton.IsEnabled = false;
        DetectionScanButton.IsEnabled = false;
        CancelScanButton.IsEnabled = true;
        DetectionCancelButton.IsEnabled = true;
        _scanCancellation = new CancellationTokenSource();
        ExportJsonButton.IsEnabled = false;
        ExportTextButton.IsEnabled = false;
        ExportHtmlButton.IsEnabled = false;
        DetectionExportJsonButton.IsEnabled = false;
        DetectionExportTextButton.IsEnabled = false;
        DetectionExportHtmlButton.IsEnabled = false;
        _items.Clear();
        DetailsBox.Clear();
        CheatDetectionDetailsBox.Text = "Scanning for exact matches to verified cheat-file signatures…";
        ScanProgress.Value = 0;
        ProgressText.Text = "0%";
        StatusText.Text = "Preparing read-only inspection…";
        DetectionProgressBar.Value = 0;
        DetectionProgressText.Text = "0%";
        DetectionStatusText.Text = "Preparing read-only inspection…";

        // Always keep the results-first page visible so findings appear immediately.
        Navigate("CheatDetection");

        var timer = Stopwatch.StartNew();
        var scanner = new Scanner(Log, (value, status) => Dispatcher.Invoke(() =>
        {
            int percentage = Math.Clamp(value, 0, 100);
            ScanProgress.Value = percentage;
            ProgressText.Text = $"{percentage}%";
            StatusText.Text = status;
            DetectionProgressBar.Value = percentage;
            DetectionProgressText.Text = $"{percentage}%";
            DetectionStatusText.Text = status;
        }), finding => Dispatcher.Invoke(() =>
        {
            _items.Add(finding);
            UpdateCounts();
        }), fullPcScan: fullPcScan);

        try
        {
            _lastReport = await scanner.RunAsync(_scanCancellation.Token);
            timer.Stop();
            _lastDuration = timer.Elapsed;

            RefreshCheatIndicators();
            UpdateCounts();
            ExportJsonButton.IsEnabled = ExportTextButton.IsEnabled = ExportHtmlButton.IsEnabled = true;
            DetectionExportJsonButton.IsEnabled = DetectionExportTextButton.IsEnabled = DetectionExportHtmlButton.IsEnabled = true;

            int confirmedMatches = _lastReport.Findings.Count(x => DetectionPolicy.IsConfirmedCheat(x.Severity, x.IndicatorType));
            StatusText.Text = $"Completed at {_lastReport.FinishedAt:T} — {confirmedMatches:N0} confirmed cheat match(es).";
            DetectionStatusText.Text = $"{confirmedMatches:N0} confirmed cheat match(es). " +
                (_lastReport.SignatureCatalogEntryCount == 0
                    ? "No verified signature catalog is loaded."
                    : "Only exact verified file hashes count.");
            DetectionProgressBar.Value = 100;
            DetectionProgressText.Text = "100%";
            DashboardStatus.Text = $"Last scan completed {_lastReport.FinishedAt:g}. {confirmedMatches:N0} confirmed cheat match(es).";
            LastScanText.Text = _lastReport.FinishedAt.ToString("g");
            ScanDurationText.Text = FormatDuration(_lastDuration);
            LatestActivityText.Text = DashboardStatus.Text;

            if (_autoSave)
                SaveReportToHistory(_lastReport);

            Log($"Inspection completed in {FormatDuration(_lastDuration)}. {confirmedMatches:N0} confirmed cheat match(es).");
            Navigate("CheatDetection");
        }
        catch (OperationCanceledException)
        {
            timer.Stop();
            StatusText.Text = "Inspection cancelled. Partial live results remain visible but were not saved as a completed scan.";
            DetectionStatusText.Text = "Cancelled — partial observations are shown below; this run was not saved.";
            ProgressText.Text = "CANCELLED";
            DetectionProgressText.Text = "CANCELLED";
            UpdateCounts();
            Log("Inspection cancelled by the user.");
        }
        catch (Exception ex)
        {
            timer.Stop();
            StatusText.Text = "Inspection failed.";
            DetectionStatusText.Text = "Inspection failed. See the live activity log for details.";
            Log($"ERROR: {ex}");
            MessageBox.Show(ex.Message, "Inspection error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _scanCancellation?.Dispose();
            _scanCancellation = null;
            ScanButton.IsEnabled = true;
            DetectionScanButton.IsEnabled = true;
            CancelScanButton.IsEnabled = false;
            DetectionCancelButton.IsEnabled = false;
        }
    }

    private void CancelScanButton_Click(object sender, RoutedEventArgs e)
    {
        if (_scanCancellation == null) return;
        CancelScanButton.IsEnabled = false;
        DetectionCancelButton.IsEnabled = false;
        StatusText.Text = "Cancellation requested…";
        DetectionStatusText.Text = "Cancellation requested…";
        _scanCancellation.Cancel();
    }

    private static string FormatDuration(TimeSpan duration)
    {
        if (duration.TotalMinutes >= 1)
            return $"{(int)duration.TotalMinutes}m {duration.Seconds}s";
        return $"{Math.Max(0, duration.Seconds)}.{duration.Milliseconds / 100}s";
    }

    private void UpdateCatalogStatus()
    {
        if (CatalogStatusText == null) return;
        int count = VerifiedCheatSignatureCatalog.Count;
        CatalogStatusText.Text = count == 0
            ? "No verified cheat signatures are loaded. This build will show 0 confirmed matches until trusted signatures are added."
            : $"{count:N0} verified cheat file signature(s) loaded.";
        VerifiedCheatCount.Text = count.ToString("N0");
    }

    private void UpdateCounts()
    {
        int confirmed = _items.Count(x => DetectionPolicy.IsConfirmedCheat(x.Severity, x.IndicatorType));
        CleanCount.Text = confirmed.ToString("N0");
        SuspiciousCount.Text = "0";
        DetectedCount.Text = _items.Count.ToString("N0");
        FindingCountText.Text = $"{confirmed:N0} confirmed cheat match(es)";
        RefreshCheatIndicators();
    }

    private static bool IsDetectionPageItem(Finding finding) =>
        DetectionPolicy.IsConfirmedCheat(finding.Severity, finding.IndicatorType);

    private void RefreshCheatIndicators()
    {
        if (CheatDetectionGrid == null) return;
        var previouslySelected = CheatDetectionGrid.SelectedItem as Finding;
        _cheatIndicators.Clear();
        foreach (var finding in _items.Where(IsDetectionPageItem)
                     .OrderBy(f => f.ReviewPriority == "Exact match" ? 0 : f.ReviewPriority == "Elevated" ? 1 : f.ReviewPriority == "Medium" ? 2 : 3)
                     .ThenByDescending(f => f.Timestamp))
            _cheatIndicators.Add(finding);
        CheatIndicatorCount.Text = _cheatIndicators.Count.ToString("N0");
        ApplyCheatFilter();

        // Keep the user's selection during live updates; otherwise open the highest-priority result.
        if (previouslySelected != null && CheatDetectionGrid.Items.Contains(previouslySelected))
            CheatDetectionGrid.SelectedItem = previouslySelected;
        else if (CheatDetectionGrid.Items.Count > 0)
            CheatDetectionGrid.SelectedIndex = 0;

        if (_cheatIndicators.Count == 0)
            CheatDetectionDetailsBox.Text = VerifiedCheatSignatureCatalog.Count == 0
                ? "0 confirmed cheats found. No verified signatures are loaded in this build, so this is not a full clean result. Unverified flags are ignored."
                : "0 confirmed cheats found. No exact match to the loaded verified signatures was found in the checked locations.";
        else if (CheatDetectionGrid.SelectedItem == null)
            CheatDetectionDetailsBox.Text = "Select an indicator to inspect its evidence, why it matched, confidence level, and suggested next step.";
    }

    private void CheatSearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyCheatFilter();

    private void CheatFilterCombo_SelectionChanged(object sender, SelectionChangedEventArgs e) => ApplyCheatFilter();

    private void ApplyCheatFilter()
    {
        if (CheatDetectionGrid == null) return;
        string query = CheatSearchBox?.Text?.Trim() ?? "";
        int selectedFilter = CheatFilterCombo?.SelectedIndex ?? 0;
        var matches = _cheatIndicators.Where(f =>
            (selectedFilter == 0 ||
             (selectedFilter == 1 && DetectionPolicy.IsConfirmedCheat(f.Severity, f.IndicatorType))) &&
            (string.IsNullOrWhiteSpace(query) ||
             $"{f.Title} {f.Category} {f.SourcePath} {f.MatchedTerms} {f.Evidence} {f.Explanation} {f.Confidence}"
                .Contains(query, StringComparison.OrdinalIgnoreCase))).ToList();
        CheatDetectionGrid.ItemsSource = matches;
        CheatFilterCount.Text = $"{matches.Count} of {_cheatIndicators.Count} matches shown";
    }

    private void CheatDetectionGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (CheatDetectionGrid.SelectedItem is not Finding f) return;
        CheatDetectionDetailsBox.Text =
            $"Result: CONFIRMED CHEAT FILE MATCH{Environment.NewLine}" +
            $"Match type: Exact SHA-256 hash{Environment.NewLine}" +
            $"Indicator: {f.Title}{Environment.NewLine}" +
            $"Source: {f.Category}{Environment.NewLine}" +
            $"Matched terms: {(string.IsNullOrWhiteSpace(f.MatchedTerms) ? "Not applicable" : f.MatchedTerms)}{Environment.NewLine}" +
            $"Location: {(string.IsNullOrWhiteSpace(f.SourcePath) ? "Not recorded" : f.SourcePath)}{Environment.NewLine}" +
            $"Observation type: {f.Severity}{Environment.NewLine}" +
            $"Confidence: {f.Confidence}{Environment.NewLine}" +
            $"Observed: {f.Timestamp:g}{Environment.NewLine}{Environment.NewLine}" +
            $"Evidence:{Environment.NewLine}{f.Evidence}{Environment.NewLine}{Environment.NewLine}" +
            $"Why it matched:{Environment.NewLine}{f.Explanation}{Environment.NewLine}{Environment.NewLine}" +
            $"Next step: {f.RecommendedAction}";
    }

    private void FindingsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FindingsGrid.SelectedItem is not Finding f) return;

        DetailsBox.Text =
            $"Timestamp: {f.Timestamp:O}{Environment.NewLine}" +
            $"Type: {f.Severity}{Environment.NewLine}" +
            $"Category: {f.Category}{Environment.NewLine}" +
            $"Observation: {f.Title}{Environment.NewLine}{Environment.NewLine}" +
            $"Evidence:{Environment.NewLine}{f.Evidence}{Environment.NewLine}{Environment.NewLine}" +
            $"Explanation:{Environment.NewLine}{f.Explanation}{Environment.NewLine}{Environment.NewLine}" +
            $"Confidence: {f.Confidence}{Environment.NewLine}" +
            $"Recommended next step: {f.RecommendedAction}{Environment.NewLine}{Environment.NewLine}" +
            $"Context:{Environment.NewLine}{f.AdvantageContext}";
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFindingFilter();

    private void FindingFilterCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) ApplyFindingFilter();
    }

    private void ApplyFindingFilter()
    {
        if (FindingsGrid == null) return;

        string query = SearchBox?.Text?.Trim() ?? "";
        int selectedFilter = FindingFilterCombo?.SelectedIndex ?? 0;
        var matches = _items.Where(f =>
            (selectedFilter == 0 ||
             (selectedFilter == 1 && DetectionPolicy.IsConfirmedCheat(f.Severity, f.IndicatorType)) ||
             (selectedFilter == 2 && f.Severity == "Clean")) &&
            (string.IsNullOrWhiteSpace(query) ||
             $"{f.Severity} {f.Category} {f.Title} {f.SourcePath} {f.MatchedTerms} {f.Evidence} {f.Explanation} {f.Confidence}"
                .Contains(query, StringComparison.OrdinalIgnoreCase))).ToList();

        FindingsGrid.ItemsSource = matches;
        FindingCountText.Text = $"{matches.Count} of {_items.Count} observations";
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
        catch (Exception ex)
        {
            Log($"Could not save local history: {ex.Message}");
        }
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
                {
                    // Hide legacy heuristic flags from older reports. Version 4.0
                    // keeps only informational notes and exact verified matches.
                    report.Findings ??= new List<Finding>();
                    report.Limitations ??= new List<string>();
                    report.Findings = report.Findings
                        .Where(x => DetectionPolicy.ShouldRecord(x.Severity, x.IndicatorType))
                        .ToList();
                    _history.Add(new HistoryEntry
                    {
                        FilePath = file,
                        Report = report,
                        Title = report.FinishedAt.ToString("dddd, MMM d yyyy  •  HH:mm"),
                        Summary = $"{report.Findings.Count} observations  •  {report.Findings.Count(x => IsDetectionPageItem(x))} confirmed cheat matches  •  {Path.GetFileName(file)}"
                    });
                }
            }
            catch (Exception ex)
            {
                Log($"Skipped unreadable history entry: {Path.GetFileName(file)} ({ex.GetType().Name})");
            }
        }

        ApplyHistoryFilter();
        LatestActivityText.Text = _history.Count == 0
            ? "No saved inspections yet."
            : $"{_history.Count} inspection(s) saved locally. Most recent: {_history[0].Report.FinishedAt:g}.";
    }

    private void HistorySearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyHistoryFilter();

    private void ApplyHistoryFilter()
    {
        if (HistoryList == null) return;
        string query = HistorySearchBox?.Text?.Trim() ?? "";
        var matches = _history.Where(entry =>
            string.IsNullOrWhiteSpace(query) ||
            $"{entry.Title} {entry.Summary} {entry.FilePath}"
                .Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
        HistoryList.ItemsSource = matches;
        HistoryCountText.Text = $"{matches.Count} of {_history.Count} saved inspections";
    }

    private static string GetEvidenceIdentity(Finding finding)
    {
        if (!string.IsNullOrWhiteSpace(finding.EvidenceKey))
            return finding.EvidenceKey;

        // Backward compatibility for reports saved before evidence fingerprints existed.
        string material = string.Join("|", finding.Category, finding.Title, finding.SourcePath, finding.Evidence);
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(material)));
    }

    private void CompareTwoLatest_Click(object sender, RoutedEventArgs e)
    {
        var latest = _history.OrderByDescending(x => x.Report.FinishedAt).Take(2).ToArray();
        if (latest.Length < 2)
        {
            MessageBox.Show("Save at least two inspections before comparing reports.", "Not enough history",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var newer = latest[0].Report;
        var older = latest[1].Report;
        var olderIndicators = older.Findings.Where(IsDetectionPageItem).ToList();
        var newerIndicators = newer.Findings.Where(IsDetectionPageItem).ToList();
        var oldKeys = olderIndicators.Select(GetEvidenceIdentity).ToHashSet(StringComparer.Ordinal);
        var newKeys = newerIndicators.Select(GetEvidenceIdentity).ToHashSet(StringComparer.Ordinal);
        var newlyObserved = newerIndicators
            .Where(x => !oldKeys.Contains(GetEvidenceIdentity(x)))
            .Select(x => $"{x.Title} — {x.SourcePath}")
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(10).ToList();
        var noLongerObserved = olderIndicators
            .Where(x => !newKeys.Contains(GetEvidenceIdentity(x)))
            .Select(x => $"{x.Title} — {x.SourcePath}")
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(10).ToList();

        string change = newer.Findings.Count - older.Findings.Count >= 0
            ? $"+{newer.Findings.Count - older.Findings.Count}"
            : (newer.Findings.Count - older.Findings.Count).ToString();
        var summary = new StringBuilder();
        summary.AppendLine($"NEWER REPORT  {newer.FinishedAt:g}");
        summary.AppendLine($"Observations: {newer.Findings.Count} ({change} vs previous)");
        summary.AppendLine($"Confirmed cheat matches: {newer.Findings.Count(x => IsDetectionPageItem(x))}");
        summary.AppendLine();
        summary.AppendLine($"PREVIOUS REPORT  {older.FinishedAt:g}");
        summary.AppendLine($"Observations: {older.Findings.Count}");
        summary.AppendLine($"Confirmed cheat matches: {older.Findings.Count(x => IsDetectionPageItem(x))}");
        summary.AppendLine();
        summary.AppendLine($"Newly observed evidence items ({newlyObserved.Count} shown):");
        summary.AppendLine(newlyObserved.Count == 0 ? "None." : string.Join(Environment.NewLine, newlyObserved));
        summary.AppendLine();
        summary.AppendLine($"Previously observed items not present in the newer report ({noLongerObserved.Count} shown):");
        summary.AppendLine(noLongerObserved.Count == 0 ? "None." : string.Join(Environment.NewLine, noLongerObserved));
        summary.AppendLine();
        summary.AppendLine("Items are matched using stable evidence fingerprints (with a compatibility fallback for older reports). A missing item only means it was not observed in the newer scan; it does not prove deletion or removal.");
        summary.AppendLine("Only exact matches to the verified signature catalog are counted as confirmed cheat files.");
        MessageBox.Show(summary.ToString(), "Latest scan comparison", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void ClearHistory_Click(object sender, RoutedEventArgs e)
    {
        var answer = MessageBox.Show(
            "Delete all saved inspection reports from this computer? The currently loaded results will remain open.",
            "Clear local history", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;

        try
        {
            Directory.CreateDirectory(_historyPath);
            foreach (string file in Directory.EnumerateFiles(_historyPath, "*.json"))
                File.Delete(file);
            LoadHistory();
            Log("Local scan history cleared by user.");
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not clear all history files: {ex.Message}", "History error",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OpenDataFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(_dataDirectory);
            Process.Start(new ProcessStartInfo("explorer.exe", _dataDirectory) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open the data folder: {ex.Message}", "Folder error",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void HistoryList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (HistoryList.SelectedItem is not HistoryEntry entry) return;

        _lastReport = entry.Report;
        _items.Clear();
        foreach (var finding in entry.Report.Findings)
            _items.Add(finding);

        RefreshCheatIndicators();
        UpdateCounts();
        DashboardStatus.Text = $"Opened saved inspection from {entry.Report.FinishedAt:g}.";
        LastScanText.Text = entry.Report.FinishedAt.ToString("g");
        ScanDurationText.Text = "Not recorded for this saved scan";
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
        catch (Exception ex)
        {
            Log($"Settings could not be loaded: {ex.Message}");
        }
        finally
        {
            _loading = false;
        }
    }

    private void SaveSettings()
    {
        try
        {
            Directory.CreateDirectory(_dataDirectory);
            File.WriteAllText(_settingsPath,
                JsonSerializer.Serialize(new SettingsData { AutoSaveHistory = _autoSave }, new JsonSerializerOptions { WriteIndented = true }));
            Log("Settings saved.");
        }
        catch (Exception ex)
        {
            Log($"Settings could not be saved: {ex.Message}");
        }
    }

    private static bool ConfirmExport(string format)
    {
        string message =
            $"The {format} report may contain local file paths, file names, SHA-256 hashes, evidence details, and timestamps. " +
            "The computer name is omitted, but these details can still be sensitive. Review the report before sharing.\n\nContinue with export?";

        return MessageBox.Show(message, "Review report privacy", MessageBoxButton.YesNo,
            MessageBoxImage.Warning) == MessageBoxResult.Yes;
    }

    private void ExportJson_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;

        var dialog = new SaveFileDialog
        {
            Filter = "JSON report (*.json)|*.json",
            FileName = $"RobloxScan-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };
        if (dialog.ShowDialog() != true) return;
        if (!ConfirmExport("JSON"))
        {
            Log("JSON export cancelled by user.");
            return;
        }

        try
        {
            var report = CreateExportReport();
            File.WriteAllText(dialog.FileName,
                JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
            Log($"JSON report exported to {dialog.FileName}");
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Export error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ExportText_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;

        var dialog = new SaveFileDialog
        {
            Filter = "Text report (*.txt)|*.txt",
            FileName = $"RobloxScan-{DateTime.Now:yyyyMMdd-HHmmss}.txt"
        };
        if (dialog.ShowDialog() != true) return;
        if (!ConfirmExport("Text"))
        {
            Log("Text export cancelled by user.");
            return;
        }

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
            builder.AppendLine($"Confirmed cheat-file matches: {report.Findings.Count(x => DetectionPolicy.IsConfirmedCheat(x.Severity, x.IndicatorType)):N0}");
            builder.AppendLine($"Verified signatures loaded: {report.SignatureCatalogEntryCount:N0}");
            builder.AppendLine();
            builder.AppendLine("SCAN COVERAGE");
            builder.AppendLine($"Fixed drives inspected: {(report.ScanMode == "Full PC scan" ? report.FixedDrivesInspected.ToString() : "Not applicable to Roblox-focused scan")}");
            builder.AppendLine($"Files visited: {report.FilesVisited:N0}");
            builder.AppendLine("Keyword-based cheat flags: Disabled (strict detection only)");
            builder.AppendLine($"Inaccessible folders: {report.InaccessibleFolders:N0}");
            builder.AppendLine("Only exact matches to verified file signatures count as confirmed cheats.");
            builder.AppendLine("Files visited counts regular files enumerated in this scan's selected scope. SHA-256 hashing is limited to supported executable file types and only runs when verified catalog entries are loaded.");
            builder.AppendLine();
            builder.AppendLine("LIMITATIONS");

            foreach (var limitation in report.Limitations)
                builder.AppendLine("- " + limitation);

            builder.AppendLine(new string('=', 80));
            foreach (var finding in report.Findings)
            {
                builder.AppendLine($"[{finding.Severity} / {finding.IndicatorType}] {finding.Category} — {finding.Title}");
                builder.AppendLine($"Time: {finding.Timestamp:O}");
                if (!string.IsNullOrWhiteSpace(finding.Evidence))
                    builder.AppendLine($"Evidence: {finding.Evidence}");
                builder.AppendLine($"Explanation: {finding.Explanation}");
                builder.AppendLine($"Confidence: {finding.Confidence}");
                builder.AppendLine($"Recommended next step: {finding.RecommendedAction}");

                if (!string.IsNullOrWhiteSpace(finding.AdvantageContext))
                    builder.AppendLine($"Context: {finding.AdvantageContext}");

                builder.AppendLine();
            }

            File.WriteAllText(dialog.FileName, builder.ToString());
            Log($"Text report exported to {dialog.FileName}");
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Export error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ExportHtml_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;

        var dialog = new SaveFileDialog
        {
            Filter = "HTML investigation report (*.html)|*.html",
            FileName = $"RobloxInvestigation-{DateTime.Now:yyyyMMdd-HHmmss}.html"
        };
        if (dialog.ShowDialog() != true) return;
        if (!ConfirmExport("HTML"))
        {
            Log("HTML export cancelled by user.");
            return;
        }

        try
        {
            var report = CreateExportReport();
            File.WriteAllText(dialog.FileName, HtmlReportExporter.Build(report), new UTF8Encoding(false));
            Log($"HTML report exported to {dialog.FileName}");
            MessageBox.Show("The HTML report was created. Review it before sharing; it may contain file paths and other investigation details.",
                "Report exported", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "Export error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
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
        public string Summary { get; set; } = "";
    }

    private sealed class SettingsData
    {
        public bool AutoSaveHistory { get; set; } = true;
    }
}
