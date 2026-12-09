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
    public string Scope { get; set; } = "Voluntary, read-only review of accessible local fixed-drive file and folder metadata (including hashes and available version/certificate details for keyword-matched files), installed-app and startup metadata, running processes, Roblox files/modules, and selected registry locations. Findings are leads, not proof of cheating.";
    public string ToolVersion { get; set; } = "4.0";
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
        "The full scan checks executable files on accessible fixed drives only when the verified catalog contains entries.",
        "Protected Windows folders, reparse-point targets, inaccessible folders, network drives, and removable drives are not covered by the fixed-drive scan.",
        "Unverified names, settings, unsigned modules, installed-app names, startup entries, and registry keywords are ignored rather than labelled as cheats.",
        "Standard user permissions may limit which running Roblox modules Windows allows the app to inspect."
    };
    public List<Finding> Findings { get; set; } = new();
}
