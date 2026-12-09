namespace RobloxIntegrityChecker;

public static class DetectionPolicy
{
    public static bool IsConfirmedCheat(string severity, string indicatorType) =>
        severity == "Detected" && indicatorType == "Verified cheat signature";

    public static bool ShouldRecord(string severity, string indicatorType) =>
        severity == "Clean" || IsConfirmedCheat(severity, indicatorType);
}

public sealed class Finding
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public string Severity { get; set; } = "Suspicious";
    public string IndicatorType { get; set; } = "Observation";
    public string ReviewPriority { get; set; } = "Low";
    public string SourcePath { get; set; } = "";
    public string MatchedTerms { get; set; } = "";
    // Stable identity for comparing the same observation across scans.
    public string EvidenceKey { get; set; } = "";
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
    public string Scope { get; set; } = "Read-only strict inspection. Only exact SHA-256 matches against independently verified cheat-file signatures count as confirmed detections.";
    public string ToolVersion { get; set; } = "5.0";
    public string SignatureCatalogVersion { get; set; } = "not loaded";
    public string ScanMode { get; set; } = "Full PC scan";
    public int SignatureCatalogEntryCount { get; set; }
    public int FilesVisited { get; set; }
    public int InaccessibleFolders { get; set; }
    public int KeywordMatches { get; set; }
    public int DetailedMatchesOmitted { get; set; }
    public int FixedDrivesInspected { get; set; }
    public List<string> Limitations { get; set; } = new()
    {
        "Only an exact SHA-256 match against an independently verified catalog entry is counted as a confirmed cheat file.",
        "The bundled signature catalog is empty in this build. Until trusted entries are added, the app cannot confirm known cheat files.",
        "A zero match count is not proof that the computer is clean.",
        "A file hash match identifies file bytes. It does not prove that the file was opened, injected, or used in a Roblox session.",
        "This tool does not inspect arbitrary process memory, remote handles, remote threads, manual-mapped images, or network traffic.",
        "The full scan checks supported executable file types on accessible fixed-drive directories only when the verified catalog contains entries; selected Windows and recovery/system directories are excluded.",
        "The full fixed-drive pass excludes Windows, Recovery, Recycle Bin, System Volume Information, PerfLogs, Config.Msi, MSOCache, and $WinREAgent; it also skips reparse points, inaccessible folders, network drives, and removable drives.",
        "Unverified names, settings, unsigned modules, installed-app names, startup entries, and registry keywords are ignored rather than labelled as cheats.",
        "Standard user permissions may limit which running Roblox modules Windows allows the app to inspect."
    };
    public List<Finding> Findings { get; set; } = new();
}
