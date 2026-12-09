using System.Net;
using System.Text;

namespace RobloxIntegrityChecker;

public static class HtmlReportExporter
{
    public static string Build(ScanReport report)
    {
        static string E(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
        var html = new StringBuilder();
        html.Append("""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Roblox Integrity Checker — Strict Detection Report</title>
<style>
:root{color-scheme:dark;--bg:#08111f;--panel:#111f32;--line:#29415f;--text:#edf4ff;--muted:#a5b6cd;--blue:#77bdff;--amber:#ffd27a;--green:#8ce0bc}
*{box-sizing:border-box}body{margin:0;padding:32px;background:var(--bg);color:var(--text);font:14px/1.6 Segoe UI,Arial,sans-serif}
main{max-width:1180px;margin:auto}.hero,.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;margin-bottom:18px}
h1{margin:0 0 6px;font-size:26px}h2{font-size:17px;margin:0 0 14px}.muted{color:var(--muted)}.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-top:18px}
.meta div{background:#0b1728;border:1px solid var(--line);padding:12px;border-radius:10px}.label{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.08em}
table{width:100%;border-collapse:collapse;table-layout:fixed}th,td{text-align:left;vertical-align:top;padding:11px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{color:var(--blue);font-size:11px;text-transform:uppercase}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;background:#253750;color:var(--text);font-size:11px}.verified{background:#174d3c;color:var(--green)}.lead{background:#59431f;color:var(--amber)}
article{border-top:1px solid var(--line);padding:15px 0}article:first-of-type{border-top:0}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1728;padding:12px;border-radius:8px;color:#d9e7fa;font:12px/1.5 Consolas,monospace}
ul{padding-left:22px}.notice{border-left:3px solid var(--amber);padding:10px 14px;background:#292316;color:#f4dfb5;border-radius:6px}
@media print{body{background:white;color:#111;padding:12px}.hero,.card{background:white;border-color:#bbb;break-inside:avoid}.muted{color:#444}th,td{border-color:#ccc}pre{white-space:pre-wrap;background:#f3f3f3;color:#111}.notice{background:#fff8e6;color:#332500}}
</style>
</head>
<body><main>
""");
        html.Append("<section class=\"hero\"><h1>Roblox Integrity Checker</h1><div class=\"muted\">Read-only PC investigation report · Version ")
            .Append(E(report.ToolVersion)).Append("</div><div class=\"meta\">")
            .Append(Meta("Scan mode", report.ScanMode))
            .Append(Meta("Started", report.StartedAt.ToString("yyyy-MM-dd HH:mm:ss zzz")))
            .Append(Meta("Finished", report.FinishedAt.ToString("yyyy-MM-dd HH:mm:ss zzz")))
            .Append(Meta("Duration", (report.FinishedAt - report.StartedAt).ToString(@"hh\:mm\:ss")))
            .Append(Meta("Computer", "Omitted for privacy"))
            .Append(Meta("Signature catalog", $"{report.SignatureCatalogVersion} ({report.SignatureCatalogEntryCount} entries)"))
            .Append("</div></section>");
        html.Append("<section class=\"card\"><h2>Scope and interpretation</h2><p>")
            .Append(E(report.Scope)).Append("</p><div class=\"notice\">Only an exact SHA-256 match to a verified catalog entry is counted as a confirmed cheat file. A hash match identifies file bytes; it does not prove the file was used in a Roblox session. A zero count is not proof that the PC is clean.</div></section>");
        html.Append("<section class=\"card\"><h2>Summary</h2><div class=\"meta\">")
            .Append(Meta("Total observations", report.Findings.Count.ToString()))
            .Append(Meta("Confirmed cheat matches", report.Findings.Count(x => DetectionPolicy.IsConfirmedCheat(x.Severity, x.IndicatorType)).ToString()))
            .Append(Meta("Verified signatures loaded", report.SignatureCatalogEntryCount.ToString()))
            .Append(Meta("Other scan notes", report.Findings.Count(x => !DetectionPolicy.IsConfirmedCheat(x.Severity, x.IndicatorType)).ToString()))
            .Append("</div></section>");
        html.Append("<section class=\"card\"><h2>Scan coverage</h2>");
        if (report.ScanMode == "Full PC scan")
        {
            html.Append("<div class=\"meta\">")
                .Append(Meta("Fixed drives inspected", report.FixedDrivesInspected.ToString()))
                .Append(Meta("Files visited", report.FilesVisited.ToString("N0")))
                .Append(Meta("Keyword-based cheat flags", "Disabled"))
                .Append(Meta("Inaccessible folders", report.InaccessibleFolders.ToString("N0")))
                .Append(Meta("Additional matches omitted", "0"))
                .Append("</div><p class=\"muted\">Files visited counts regular files enumerated in the selected scan scope. SHA-256 hashing is limited to supported executable file types and runs only when verified catalog entries are loaded. Excluded system locations, reparse points, and inaccessible folders are not covered.</p>");
        }
        else
            html.Append("<p class=\"muted\">The Roblox-focused profile checks Roblox-related locations only. It does not scan every file on fixed drives.</p>");
        html.Append("</section>");
        html.Append("<section class=\"card\"><h2>Findings</h2>");
        if (report.Findings.Count == 0) html.Append("<p class=\"muted\">No scan notes or confirmed matches were recorded. A zero count is not proof that the PC is clean.</p>");
        foreach (var f in report.Findings)
        {
            string css = DetectionPolicy.IsConfirmedCheat(f.Severity, f.IndicatorType) ? "verified" : "";
            html.Append("<article><span class=\"pill ").Append(css).Append("\">").Append(E(f.IndicatorType)).Append("</span> ")
                .Append("<span class=\"pill\">").Append(E(f.ReviewPriority)).Append("</span><h3>")
                .Append(E(f.Title)).Append("</h3><div class=\"muted\">").Append(E(f.Category)).Append(" · ")
                .Append(E(f.Timestamp.ToString("yyyy-MM-dd HH:mm:ss"))).Append("</div>")
                .Append("<p><b>Confidence:</b> ").Append(E(f.Confidence)).Append("</p>");
            if (!string.IsNullOrWhiteSpace(f.SourcePath))
                html.Append("<p><b>Location:</b> ").Append(E(f.SourcePath)).Append("</p>");
            if (!string.IsNullOrWhiteSpace(f.MatchedTerms))
                html.Append("<p><b>Matched terms:</b> ").Append(E(f.MatchedTerms)).Append("</p>");
            html.Append("<p><b>Evidence</b></p><pre>").Append(E(f.Evidence)).Append("</pre>")
                .Append("<p><b>Why it was recorded</b><br>").Append(E(f.Explanation)).Append("</p>")
                .Append("<p><b>Suggested next step</b><br>").Append(E(f.RecommendedAction)).Append("</p></article>");
        }
        html.Append("</section><section class=\"card\"><h2>Known limitations</h2><ul>");
        foreach (string limitation in report.Limitations) html.Append("<li>").Append(E(limitation)).Append("</li>");
        html.Append("</ul></section><p class=\"muted\">Generated locally by Roblox Integrity Checker. Review with the computer owner before sharing.</p></main></body></html>");
        return html.ToString();

        static string Meta(string label, string value) =>
            $"<div><span class=\"label\">{WebUtility.HtmlEncode(label)}</span>{WebUtility.HtmlEncode(value)}</div>";
    }
}
