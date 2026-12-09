namespace RobloxIntegrityChecker;

public sealed class Finding
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public string Severity { get; set; } = "Suspicious";
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    public string Evidence { get; set; } = "";
    public string Explanation { get; set; } = "";
    public string AdvantageContext { get; set; } = "";
    public string Confidence { get; set; } = "Low";
    public string RecommendedAction { get; set; } = "Review with the computer owner; do not treat this finding as proof.";
}

public sealed class ScanReport
{
    public DateTime StartedAt { get; set; }
    public DateTime FinishedAt { get; set; }
    public string Host { get; set; } = Environment.MachineName;
    public string Scope { get; set; } = "Voluntary, read-only Roblox-related triage. Findings are leads, not proof of cheating.";
    public string ToolVersion { get; set; } = "3.1.0";
    public int ProcessesObserved { get; set; }
    public int SettingsFilesInspected { get; set; }
    public int RobloxFilesInspected { get; set; }
    public List<string> Limitations { get; set; } = new()
    {
        "No scan can prove that a player cheated or did not cheat.",
        "The scanner reviews Roblox process metadata, up to 100 ClientAppSettings.json files, and up to 2,000 top-level files in the standard Roblox data folder.",
        "Filename and setting-name matches are low-confidence review leads; names do not prove execution, tampering, or a rules violation.",
        "The scanner does not inspect arbitrary process memory, remote handles, remote threads, or network traffic.",
        "Registry, named-pipe, and unsigned-module heuristics are intentionally excluded because they lack enough context for reliable conclusions.",
        "Filesystem permissions, file locks, and safety limits can prevent complete coverage."
    };
    public List<Finding> Findings { get; set; } = new();
}
