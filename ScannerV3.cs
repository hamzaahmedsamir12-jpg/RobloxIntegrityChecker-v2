using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace RobloxIntegrityChecker;

/// <summary>
/// Read-only Roblox-local triage scanner. It records observable evidence,
/// uses bounded file enumeration, and never treats a keyword match as proof.
/// </summary>
public sealed class ScannerV3
{
    private const int MaxSettingsFiles = 100;
    private const int MaxTopLevelFiles = 2000;
    private const long MaxHashBytes = 50L * 1024 * 1024;

    private readonly Action<string> _log;
    private readonly Action<int, string> _progress;

    public ScannerV3(Action<string> log, Action<int, string> progress)
    {
        _log = log;
        _progress = progress;
    }

    public async Task<ScanReport> RunAsync()
    {
        var report = new ScanReport
        {
            StartedAt = DateTime.Now,
            ToolVersion = "3.1.0",
            Scope = "Read-only Roblox-local triage: Roblox process metadata, client settings JSON, and a bounded inventory of top-level Roblox data files. Findings are review leads, not proof."
        };

        var findings = await Task.Run(() =>
        {
            var results = new List<Finding>();
            _log("Starting version 3.1 read-only inspection.");
            _progress(5, "Taking a process metadata snapshot");
            InspectProcesses(results, report);
            _progress(35, "Locating Roblox client settings");
            InspectClientSettings(results, report);
            _progress(70, "Reviewing Roblox data-folder filenames");
            InspectRobloxFiles(results, report);
            _progress(92, "Preparing evidence report");
            return results;
        });

        report.FinishedAt = DateTime.Now;
        report.Findings = findings
            .OrderByDescending(x => x.Severity == "Suspicious")
            .ThenBy(x => x.Category)
            .ToList();

        _progress(100, "Inspection complete");
        _log($"Inspection complete. {report.ProcessesObserved} Roblox process(es), {report.SettingsFilesInspected} settings file(s), {report.RobloxFilesInspected} top-level file(s) reviewed; {findings.Count} observation(s) recorded.");
        return report;
    }

    private void InspectProcesses(List<Finding> findings, ScanReport report)
    {
        int count = 0;
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                string name;
                try { name = process.ProcessName; }
                catch { continue; }

                if (!name.Contains("Roblox", StringComparison.OrdinalIgnoreCase))
                    continue;

                count++;
                string path = "Unavailable (Windows access restriction)";
                string windowTitle = "";
                try { path = process.MainModule?.FileName ?? path; }
                catch { /* Access restrictions are expected. */ }
                try { windowTitle = process.MainWindowTitle ?? ""; }
                catch { /* Window metadata may not be available. */ }

                Add(findings, "Informational", "Process",
                    "Roblox-named process observed",
                    $"PID={process.Id}; Name={name}; Path={path}; Window={windowTitle}",
                    "This is a process metadata snapshot only. It does not show what the process did or whether its client is modified.");

                if (IndicatorRules.HasProcessKeyword(name) ||
                    IndicatorRules.HasProcessKeyword(path) ||
                    IndicatorRules.HasProcessKeyword(windowTitle))
                {
                    Add(findings, "Suspicious", "Process metadata",
                        "Roblox process metadata matched a review keyword",
                        $"PID={process.Id}; Name={name}; Path={path}; Window={windowTitle}",
                        "A process name, path, or window title contains a broad review keyword. These fields are user-controlled and this match does not prove tampering or interaction with Roblox.",
                        "Low",
                        "Verify the program's publisher and origin with the computer owner. Do not accuse or take action based on this match alone.");
                }
            }
        }

        report.ProcessesObserved = count;
        if (count == 0)
        {
            Add(findings, "Informational", "Process",
                "No Roblox-named process was visible",
                "Process metadata snapshot",
                "No process with Roblox in its name was visible at scan time. This says nothing about past activity.");
        }
        _log($"Process metadata check complete: {count} Roblox process(es) observed.");
    }

    private void InspectClientSettings(List<Finding> findings, ScanReport report)
    {
        string root = GetRobloxRoot();
        if (!Directory.Exists(root))
        {
            Add(findings, "Informational", "Client settings",
                "Standard Roblox data directory was not found", root,
                "The standard per-user Roblox data directory was not present at scan time.");
            return;
        }

        var files = new List<string>();
        bool capped = false;
        try
        {
            foreach (string file in Directory.EnumerateFiles(root, "ClientAppSettings.json", SearchOption.AllDirectories))
            {
                if (files.Count == MaxSettingsFiles) { capped = true; break; }
                files.Add(file);
            }
        }
        catch (Exception ex)
        {
            Add(findings, "Informational", "Client settings",
                "Could not completely enumerate client settings files", ex.GetType().Name,
                "Windows permissions or filesystem changes limited this check. An access limitation is not evidence of tampering.");
        }

        foreach (string file in files)
        {
            try
            {
                string content = File.ReadAllText(file);
                using var document = JsonDocument.Parse(content);
                string hash = HashFile(file);
                report.SettingsFilesInspected++;

                Add(findings, "Informational", "Client settings",
                    "Client settings file observed",
                    $"Path={file}; SHA256={hash}; Bytes={new FileInfo(file).Length}",
                    "The presence of this file is not evidence of cheating. The SHA-256 hash identifies the exact contents observed during this scan.");

                foreach (string key in EnumeratePropertyNames(document.RootElement)
                    .Where(IndicatorRules.HasReviewSettingName)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .Take(30))
                {
                    Add(findings, "Suspicious", "Setting-name review",
                        "Setting name matched a manual-review keyword",
                        $"File={file}; Key={key}",
                        "A setting name alone does not establish its value, whether Roblox recognizes it, whether it is active, or whether it violates a game's rules.",
                        "Low",
                        "Compare the exact key and value with a current, game-specific policy. Do not treat this name match as proof.");
                }
            }
            catch (JsonException)
            {
                report.SettingsFilesInspected++;
                Add(findings, "Informational", "Client settings",
                    "Client settings file was not valid JSON",
                    $"Path={file}",
                    "The file could not be parsed as JSON. This can happen with incomplete or manually edited files and is not proof of cheating.");
            }
            catch (Exception ex)
            {
                _log($"Skipped settings file ({ex.GetType().Name}): {Path.GetFileName(file)}");
            }
        }

        if (capped)
            Add(findings, "Informational", "Scan coverage",
                "Client settings scan reached its safety limit",
                $"Maximum={MaxSettingsFiles}; Root={root}",
                "More settings files may exist. The scanner stopped at its configured limit to keep scan time predictable.");

        _log($"Client settings check complete: {report.SettingsFilesInspected} file(s) reviewed.");
    }

    private void InspectRobloxFiles(List<Finding> findings, ScanReport report)
    {
        string root = GetRobloxRoot();
        if (!Directory.Exists(root))
            return;

        int inspected = 0;
        bool capped = false;
        try
        {
            foreach (string file in Directory.EnumerateFiles(root, "*", SearchOption.TopDirectoryOnly))
            {
                if (inspected == MaxTopLevelFiles) { capped = true; break; }
                inspected++;

                string name = Path.GetFileName(file);
                if (!IndicatorRules.HasFileReviewName(name))
                    continue;

                string length;
                try { length = new FileInfo(file).Length.ToString(); }
                catch { length = "Unavailable"; }

                string hash = TryHashFile(file);
                Add(findings, "Suspicious", "Roblox data file",
                    "Filename matched a manual-review keyword",
                    $"Path={file}; Bytes={length}; SHA256={hash}",
                    "The filename matched a broad keyword. A name does not prove that the file ran, interacted with Roblox, or is malicious. File origin and contents need independent review.",
                    "Low",
                    "Ask the computer owner what the file is and verify its origin. Do not delete it based on this finding.");
            }
        }
        catch (Exception ex)
        {
            Add(findings, "Informational", "Roblox data files",
                "Could not completely inspect the Roblox data folder",
                $"Error={ex.GetType().Name}",
                "Filesystem permissions or changes limited this inventory. The scanner did not infer tampering from the limitation.");
        }

        report.RobloxFilesInspected = inspected;
        if (capped)
            Add(findings, "Informational", "Scan coverage",
                "Roblox data-file inventory reached its safety limit",
                $"Maximum={MaxTopLevelFiles}; Root={root}",
                "Additional top-level files may exist. The scanner stopped at its configured limit to keep scan time predictable.");

        _log($"Roblox data-file inventory complete: {inspected} top-level file(s) reviewed.");
    }

    private static string GetRobloxRoot() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Roblox");

    private static IEnumerable<string> EnumeratePropertyNames(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                yield return property.Name;
                foreach (string child in EnumeratePropertyNames(property.Value))
                    yield return child;
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
                foreach (string child in EnumeratePropertyNames(item))
                    yield return child;
        }
    }

    private static string HashFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static string TryHashFile(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Length > MaxHashBytes)
                return "Skipped (file exceeds 50 MiB hash limit)";
            return HashFile(path);
        }
        catch (Exception ex)
        {
            return $"Unavailable ({ex.GetType().Name})";
        }
    }

    private static void Add(List<Finding> findings, string severity, string category,
        string title, string evidence, string explanation, string confidence = "Informational",
        string action = "No action based on this observation alone.")
    {
        findings.Add(new Finding
        {
            Severity = severity,
            Category = category,
            Title = title,
            Evidence = evidence,
            Explanation = explanation,
            Confidence = confidence,
            RecommendedAction = action
        });
    }
}
