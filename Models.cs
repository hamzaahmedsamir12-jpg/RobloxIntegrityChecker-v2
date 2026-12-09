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
    public string ToolVersion { get; set; } = "3.0.0";
    public List<string> Limitations { get; set; } = new()
    {
        "No scan can prove that a player cheated or did not cheat.",
        "Version 3 intentionally avoids broad registry, named-pipe, and unsigned-module heuristics because they lack enough context for reliable conclusions.",
        "This tool does not inspect arbitrary process memory, remote handles, remote threads, or network traffic.",
        "Unsigned and third-party modules can be legitimate; publisher-name checks are not full certificate-chain validation.",
        "Client settings files and filenames can be legitimate and must be reviewed against a trusted policy."
    };
    public List<Finding> Findings { get; set; } = new();
}
