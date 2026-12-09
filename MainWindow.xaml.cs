using Microsoft.Win32;
using System.Collections.ObjectModel;
using System.Text;
using System.Text.Json;
using System.Windows;

namespace RobloxIntegrityChecker;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<Finding> _items = new();
    private ScanReport? _lastReport;

    private const string ExportWarning =
        "This report contains file paths, SHA-256 hashes, the computer name, and timestamps " +
        "from THIS computer. Review it before sharing it with anyone.\n\n" +
        "Continue with export?";

    public MainWindow()
    {
        InitializeComponent();
        FindingsGrid.ItemsSource = _items;
        FindingsGrid.SelectionChanged += (_, _) => ShowSelected();
        Log("Application ready. Standard user permissions are sufficient for the supported read-only checks.");
        Log("Important: a clean result does not prove a client is unmodified. Findings are leads, not proof of cheating.");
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
        var scanner = new Scanner(Log, (v, s) => Dispatcher.Invoke(() =>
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
        int clean = _items.Count(x => x.Severity == "Clean");
        int suspicious = _items.Count(x => x.Severity == "Suspicious");
        CleanCount.Text = clean.ToString();
        SuspiciousCount.Text = suspicious.ToString();
        // "Detected" is intentionally shown as the Suspicious count, not a
        // confirmed-cheat count. The tool never confirms cheating.
        DetectedCount.Text = suspicious.ToString();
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
        if (MessageBox.Show(ExportWarning, "Review before sharing", MessageBoxButton.OKCancel,
                MessageBoxImage.Warning) != MessageBoxResult.OK)
        {
            Log("JSON export cancelled by user.");
            return;
        }
        await File.WriteAllTextAsync(dlg.FileName, JsonSerializer.Serialize(_lastReport,
            new JsonSerializerOptions { WriteIndented = true }));
        Log($"JSON report saved: {dlg.FileName}");
    }

    private async void ExportText_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport == null) return;
        var dlg = new SaveFileDialog { Filter = "Text report (*.txt)|*.txt", FileName = $"RobloxScan-{DateTime.Now:yyyyMMdd-HHmmss}.txt" };
        if (dlg.ShowDialog() != true) return;
        if (MessageBox.Show(ExportWarning, "Review before sharing", MessageBoxButton.OKCancel,
                MessageBoxImage.Warning) != MessageBoxResult.OK)
        {
            Log("Text export cancelled by user.");
            return;
        }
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
