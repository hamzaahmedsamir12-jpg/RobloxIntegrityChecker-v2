namespace RobloxIntegrityChecker;

internal static class DetectionPolicy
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
    public string ToolVersion { get; set; } = "3.0";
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
        "No scan can prove that a player cheated or did not cheat.",
        "This tool does not inspect arbitrary process memory, remote handles, remote threads, or network traffic.",
        "Unsigned and third-party modules can be legitimate; publisher-name checks are not full certificate-chain validation.",
        "Client settings files and filenames can be legitimate and must be reviewed against a trusted policy.",
        "The PC-wide sweep checks accessible file and folder metadata only; it does not inspect arbitrary file contents or prove whether a program executed.",
        "Protected Windows/system folders, reparse-point targets, inaccessible folders, network drives, and removable drives are not covered by the local fixed-drive sweep.",
        "Keyword matches are review leads only and never produce a confirmed-cheat verdict.",
        "Verified detections require an exact SHA-256 match against the bundled curated signature catalog. The catalog is empty until independently verified entries are added, so this build currently cannot confirm known cheat files.",
        "SHA-256 values are file fingerprints. Only an exact match against a documented, independently verified catalog entry can produce a verified file-signature detection.",
        "A verified file match identifies the file bytes, not whether a person executed it or cheated during a Roblox session.",
        "File-version and certificate metadata are descriptive evidence only. Certificate presence or publisher text is not equivalent to full Authenticode trust validation."
    };
    public List<Finding> Findings { get; set; } = new();
}
