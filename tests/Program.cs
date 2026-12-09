using RobloxIntegrityChecker;

static void Assert(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

var report = new ScanReport
{
    ToolVersion = "3.0",
    ScanMode = "Full PC scan",
    FilesVisited = 1234,
    FixedDrivesInspected = 1,
    InaccessibleFolders = 7,
    KeywordMatches = 3,
    DetailedMatchesOmitted = 0,
    Scope = "Owner-authorized test scope <script>alert('scope')</script>",
    Findings =
    [
        new Finding
        {
            IndicatorType = "Review lead",
            ReviewPriority = "Low",
            Category = "Test",
            Title = "Harmless test marker <script>alert('title')</script>",
            Evidence = "Path=C:\\Test\\marker.txt <img src=x onerror=alert(1)>",
            Explanation = "A test-only observation.",
            RecommendedAction = "Review with the owner."
        }
    ]
};

string html = HtmlReportExporter.Build(report);
Assert(html.Contains("Files visited"), "Coverage section is missing.");
Assert(html.Contains("1,234"), "File count is missing.");
Assert(html.Contains("&lt;script&gt;"), "HTML text was not escaped.");
Assert(!html.Contains("<script>alert('title')</script>"), "Untrusted title rendered as executable HTML.");
Assert(!html.Contains("<img src=x"), "Untrusted evidence rendered as HTML.");
Assert(html.Contains("does not prove"), "Interpretation warning is missing.");

var json = System.Text.Json.JsonSerializer.Serialize(report);
var roundTrip = System.Text.Json.JsonSerializer.Deserialize<ScanReport>(json);
Assert(roundTrip?.Findings.Count == 1, "Report JSON round-trip failed.");
Assert(roundTrip?.FilesVisited == 1234, "Coverage metrics did not survive JSON round-trip.");

Console.WriteLine("PASS: HTML escaping, coverage output, interpretation warning, and report JSON round-trip.");
