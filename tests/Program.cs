using RobloxIntegrityChecker;

static void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

Assert(RobloxAuthenticodeVerifier.IsRobloxPublisherSubject("CN=Roblox Corporation, O=Roblox Corporation, C=US"),
    "The expected Roblox publisher subject was not recognized.");
Assert(!RobloxAuthenticodeVerifier.IsRobloxPublisherSubject("CN=Unrelated Publisher, O=Unrelated Publisher, C=US"),
    "An unrelated publisher was incorrectly accepted.");
Assert(!RobloxAuthenticodeVerifier.IsRobloxPublisherSubject("CN=Roblox Corporation Fake, O=Roblox Corporation Fake"),
    "A lookalike publisher was incorrectly accepted.");

var report = new ScanReport
{
    ToolVersion = "5.0",
    ScanMode = "Full PC scan",
    FilesVisited = 1234,
    FixedDrivesInspected = 1,
    InaccessibleFolders = 7,
    KeywordMatches = 0,
    DetailedMatchesOmitted = 0,
    Scope = "Owner-authorized test scope <script>alert('scope')</script>",
    Findings =
    [
        new Finding
        {
            Severity = "Detected",
            IndicatorType = "Verified cheat signature",
            ReviewPriority = "Exact match",
            Category = "Test",
            Title = "Harmless test marker <script>alert('title')</script>",
            Evidence = "Path=C:\\Test\\marker.txt <img src=x onerror=alert(1)>",
            Explanation = "A test-only observation.",
            RecommendedAction = "Review with the owner."
        }
    ]
};

Assert(DetectionPolicy.IsConfirmedCheat("Detected", "Verified cheat signature"),
    "An exact verified signature was not counted as a confirmed cheat.");
Assert(!DetectionPolicy.IsConfirmedCheat("Suspicious", "Review lead"),
    "A suspicious keyword lead must never count as a confirmed cheat.");
Assert(!DetectionPolicy.IsConfirmedCheat("Clean", "Observation"),
    "A clean observation must not count as a confirmed cheat.");
Assert(!DetectionPolicy.ShouldRecord("Suspicious", "Review lead"),
    "Unverified review leads must be excluded from strict results.");
Assert(DetectionPolicy.ShouldRecord("Clean", "Observation"),
    "Normal scan notes should remain available.");
Assert(DetectionPolicy.ShouldRecord("Detected", "Verified cheat signature"),
    "An exact verified signature should remain recordable.");
Assert(!DetectionPolicy.ShouldRecord("Detected", "Observation"),
    "A detection label without a verified signature must never be recorded.");
Assert(!DetectionPolicy.ShouldRecord("Suspicious", "Verified cheat signature"),
    "A signature label without the detected severity must never be recorded.");

string html = HtmlReportExporter.Build(report);
Assert(html.Contains("Files visited"), "Coverage section is missing.");
Assert(html.Contains("1,234"), "File count is missing.");
Assert(html.Contains("&lt;script&gt;"), "HTML text was not escaped.");
Assert(!html.Contains("<script>alert('title')</script>"), "Untrusted title rendered as executable HTML.");
Assert(!html.Contains("<img src=x"), "Untrusted evidence rendered as HTML.");
Assert(html.Contains("does not prove") || html.Contains("not proof"), "Interpretation warning is missing.");
Assert(html.Contains("Confirmed cheat matches"), "Strict detection summary is missing.");
Assert(html.Contains("Files visited counts regular files enumerated"),
    "Coverage explanation does not match the scanner's file counter.");

var json = System.Text.Json.JsonSerializer.Serialize(report);
var roundTrip = System.Text.Json.JsonSerializer.Deserialize<ScanReport>(json);
Assert(roundTrip?.Findings.Count == 1, "Report JSON round-trip failed.");
Assert(roundTrip?.FilesVisited == 1234, "Coverage metrics did not survive JSON round-trip.");

Console.WriteLine("PASS: strict detection policy, HTML escaping, coverage output, and report JSON round-trip.");
