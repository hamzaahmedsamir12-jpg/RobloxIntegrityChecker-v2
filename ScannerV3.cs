using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace RobloxIntegrityChecker;

/// <summary>
/// Version 3 conservative scanner. It collects a small, explainable set of
/// Roblox-local observations and deliberately avoids low-context system-wide
/// heuristics. It is read-only and does not inspect process memory.
/// </summary>
public sealed class ScannerV3
{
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
            ToolVersion = "3.0.0",
            Scope = "Version 3 conservative, read-only Roblox-local triage. Findings are review leads, not proof."
        };

        var findings = await Task.Run(() =>
        {
            var results = new List<Finding>();
            _log("Starting version 3 read-only inspection.");
            _progress(10, "Checking Roblox process metadata");
            InspectProcesses(results);
            _progress(55, "Checking Roblox client settings");
            InspectClientSettings(results);
            _progress(90, "Preparing evidence report");
            return results;
        });

        report.FinishedAt = DateTime.Now;
        report.Findings = findings.OrderByDescending(x => x.Severity == "Suspicious").ToList();
        _progress(100, "Inspection complete");
        _log($"Version 3 inspection complete. {findings.Count} observation(s) recorded.");
        return report;
    }

    private void InspectProcesses(List<Finding> findings)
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
                try { path = process.MainModule?.FileName ?? path; }
                catch { /* Access restrictions are expected for some processes. */ }

                Add(findings, "Informational", "Process",
                    "Roblox-named process observed",
                    $"PID={process.Id}; Name={name}; Path={path}",
                    "This confirms only that a process with a Roblox-related name was visible. It does not establish whether the client is modified.");

                if (IndicatorRules.HasProcessKeyword(name) || IndicatorRules.HasProcessKeyword(path))
                {
                    Add(findings, "Suspicious", "Process metadata",
                        "Process metadata matched a broad review keyword",
                        $"PID={process.Id}; Name={name}; Path={path}",
                        "The name or path contains a broad keyword sometimes associated with modification tools. Names and paths are user-controlled and this is not proof that the process interacted with Roblox.",
                        "Low",
                        "Verify the program's publisher and origin with the computer owner. Do not accuse or take action based on this match alone.");
                }
            }
        }

        if (count == 0)
        {
            Add(findings, "Informational", "Process",
                "No Roblox-named process was visible",
                "Process metadata snapshot",
                "No process with Roblox in its name was visible at scan time. This does not establish anything about past activity.");
        }
    }

    private void InspectClientSettings(List<Finding> findings)
    {
        string root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Roblox");

        if (!Directory.Exists(root))
        {
            Add(findings, "Informational", "Client settings",
                "Standard Roblox data directory was not found", root,
                "The standard per-user Roblox data directory was not present at scan time.");
            return;
        }

        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(root, "ClientAppSettings.json", SearchOption.AllDirectories)
                .Take(25).ToArray();
        }
        catch (Exception ex)
        {
            Add(findings, "Informational", "Client settings",
                "Could not enumerate all client settings files", ex.GetType().Name,
                "Windows permissions or filesystem changes limited this check. The scan does not infer tampering from an access limitation.");
            return;
        }

        foreach (string file in files)
        {
            try
            {
                string content = File.ReadAllText(file);
                using var document = JsonDocument.Parse(content);
                string hash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)));

                Add(findings, "Informational", "Client settings",
                    "Client settings file observed",
                    $"Path={file}; SHA256={hash}",
                    "The presence of this file is not evidence of cheating. The hash identifies the exact file contents for later comparison.");

                foreach (string key in EnumeratePropertyNames(document.RootElement)
                    .Where(IndicatorRules.HasReviewSettingName).Distinct(StringComparer.OrdinalIgnoreCase).Take(20))
                {
                    Add(findings, "Suspicious", "Setting-name review",
                        "Setting name matched a conservative review keyword",
                        $"File={file}; Key={key}",
                        "The key name alone does not establish its value, whether Roblox recognizes it, whether it is active, or whether it violates a game's rules.",
                        "Low",
                        "Compare the exact key and value with a current, game-specific policy. Do not treat this name match as proof.");
                }
            }
            catch (JsonException)
            {
                Add(findings, "Informational", "Client settings",
                    "Client settings file was not valid JSON",
                    $"Path={file}",
                    "The file could not be parsed as JSON. This can result from an incomplete or manually edited file and is not proof of cheating.");
            }
            catch (Exception ex)
            {
                _log($"Skipped settings file ({ex.GetType().Name}): {Path.GetFileName(file)}");
            }
        }
    }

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
