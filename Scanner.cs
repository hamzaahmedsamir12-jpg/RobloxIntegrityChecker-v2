using Microsoft.Win32;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace RobloxIntegrityChecker;

public sealed class Scanner
{
    private readonly Action<string> _log;
    private readonly Action<int, string> _progress;
    private readonly List<Finding> _findings = new();

    // Broad heuristics for names/paths. Deliberately not a product blacklist.
    private static readonly string[] SuspiciousTerms =
        ["executor", "inject", "exploit", "cheat", "script-hub", "lua-mod", "unlocker"];

    // Narrowed: only terms that plausibly describe a cheat capability, not
    // general rendering/physics/perf flags that appear in legitimate configs.
    private static readonly string[] AdvantageFlagTerms =
        ["teleport", "noclip", "no_clip", "hitbox", "fly"];

    // Paths where unsigned modules are routine and not a useful signal.
    private static readonly string[] KnownGoodModuleDirs =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Roblox")
    ];

    private const int MaxTopLevelFiles = 2000;

    public Scanner(Action<string> log, Action<int, string> progress)
    {
        _log = log; _progress = progress;
    }

    public async Task<ScanReport> RunAsync()
    {
        _findings.Clear();
        var report = new ScanReport { StartedAt = DateTime.Now };
        await Task.Run(() =>
        {
            _log("Starting read-only inspection.");
            ScanProcesses();
            _progress(25, "Inspecting Roblox process modules");
            ScanRobloxModules();
            _progress(48, "Inspecting Roblox client files and FastFlag overrides");
            ScanRobloxFiles();
            _progress(68, "Inspecting Roblox-specific configuration only");
            _progress(83, "Inspecting registry and named-pipe indicators");
            ScanRegistry();
            ScanNamedPipes();
            _progress(96, "Finalizing evidence");
        });
        report.FinishedAt = DateTime.Now;
        report.Findings = _findings.OrderByDescending(x => SeverityRank(x.Severity)).ToList();
        _progress(100, "Scan complete");
        _log($"Finished. {_findings.Count} finding(s) recorded.");
        return report;
    }

    private static int SeverityRank(string s) => s switch { "Suspicious" => 2, "Clean" => 1, _ => 0 };

    private void Add(string severity, string category, string title, string evidence, string explanation,
        string advantage = "", string confidence = "Low", string action = "Review with the computer owner; do not treat this finding as proof.")
    {
        _findings.Add(new Finding { Severity = severity, Category = category, Title = title,
            Evidence = evidence, Explanation = explanation, AdvantageContext = advantage,
            Confidence = confidence, RecommendedAction = action });
        _log($"[{severity.ToUpperInvariant()} / {confidence} confidence] {category}: {title} — {Trim(evidence, 180)}");
    }

    private void ScanProcesses()
    {
        _log("Enumerating running processes.");
        int robloxCount = 0;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                string name = p.ProcessName;
                string path = "";
                try { path = p.MainModule?.FileName ?? ""; } catch { }
                string title = "";
                try { title = p.MainWindowTitle ?? ""; } catch { }
                bool isRoblox = name.Contains("Roblox", StringComparison.OrdinalIgnoreCase);
                if (isRoblox)
                {
                    robloxCount++;
                    Add("Clean", "Process", "Roblox-related process observed",
                        $"PID={p.Id}; Name={name}; Path={path}",
                        "A Roblox-named process is running. This observation alone is not evidence of tampering.");
                }

                string haystack = $"{name} {path} {title}";
                if (SuspiciousTerms.Any(t => haystack.Contains(t, StringComparison.OrdinalIgnoreCase)))
                {
                    Add("Suspicious", "Process", "Process metadata matches a broad tampering heuristic",
                        $"PID={p.Id}; Name={name}; Path={path}; Window={title}",
                        "The process name, path, or window title contains a term sometimes associated with modification tools. This is a weak lead: names and window titles are user-controlled and do not prove that the process interacted with Roblox.",
                        confidence: "Low", action: "Ask the owner what the program is and verify its publisher and origin. Do not treat the name match as proof.");
                }
            }
            catch (Exception ex) { _log($"Process enumeration limitation: {ex.GetType().Name}"); }
            finally { p.Dispose(); }
        }
        if (robloxCount == 0)
            Add("Clean", "Process", "No Roblox-named process found", "Process list snapshot",
                "No running process with Roblox in its name was visible during this scan.");
    }

    private void ScanRobloxModules()
    {
        foreach (var p in Process.GetProcesses().Where(x => x.ProcessName.Contains("Roblox", StringComparison.OrdinalIgnoreCase)))
        {
            using (p)
            {
                _log($"Inspecting accessible module list for PID {p.Id}.");
                try
                {
                    foreach (ProcessModule m in p.Modules)
                    {
                        string path = m.FileName ?? "";
                        if (string.IsNullOrWhiteSpace(path)) continue;
                        var signature = GetSignatureDescription(path);

                        if (signature.StartsWith("Unsigned", StringComparison.OrdinalIgnoreCase) ||
                            signature.StartsWith("Signed but untrusted", StringComparison.OrdinalIgnoreCase))
                        {
                            if (IsInKnownGoodDir(path))
                            {
                                Add("Clean", "Loaded module", "Unsigned module in a routine system/install path",
                                    $"PID={p.Id}; Module={m.ModuleName}; Path={path}; Signature={signature}",
                                    "An unsigned (or untrusted-chain) module is loaded from a path where unsigned components are common. This is informational; it is not evidence of tampering.",
                                    confidence: "Informational", action: "No action based on this observation alone.");
                            }
                            else
                            {
                                Add("Suspicious", "Loaded module", "Unsigned/untrusted module outside routine paths",
                                    $"PID={p.Id}; Module={m.ModuleName}; Path={path}; Signature={signature}",
                                    "Windows could not validate a trusted Authenticode chain for this module, and its path is outside the usual system/install directories. This can still be legitimate, but it is a stronger lead than signature absence alone.",
                                    confidence: "Low", action: "Ask the owner about the software, verify file origin, and confirm the signature with trusted Windows tools.");
                            }
                        }
                        else if (signature.StartsWith("Signed by non-Microsoft/Roblox publisher", StringComparison.OrdinalIgnoreCase))
                        {
                            Add("Clean", "Loaded module", "Third-party signed module observed",
                                $"PID={p.Id}; Module={m.ModuleName}; Path={path}; Signature={signature}",
                                "A third-party signed module is visible in the Roblox process. Overlays, accessibility tools, capture software, and drivers commonly use legitimate modules.",
                                confidence: "Informational", action: "No action based on this observation alone.");
                        }
                    }
                }
                catch (Exception ex)
                {
                    Add("Suspicious", "Visibility limitation", "Could not enumerate all Roblox modules",
                        $"PID={p.Id}; Error={ex.GetType().Name}: {ex.Message}",
                        "Windows access controls or process architecture may prevent complete module inspection. This is not evidence of cheating.");
                }
            }
        }
    }

    private static bool IsInKnownGoodDir(string path)
    {
        foreach (var dir in KnownGoodModuleDirs)
        {
            if (string.IsNullOrEmpty(dir)) continue;
            if (path.StartsWith(dir, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string GetSignatureDescription(string path)
    {
        try
        {
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));

            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            bool trusted = chain.Build(cert);

            string subject = cert.GetNameInfo(X509NameType.SimpleName, false);
            bool nameLooksTrusted = subject.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                                    subject.Contains("Roblox", StringComparison.OrdinalIgnoreCase);

            if (!trusted)
                return $"Signed but untrusted chain: {subject} (chain status: {DescribeChainStatus(chain)})";

            if (nameLooksTrusted)
                return $"Trusted publisher: {subject} (chain validated)";
            return $"Signed by non-Microsoft/Roblox publisher: {subject} (chain validated)";
        }
        catch { return "Unsigned or signature unavailable"; }
    }

    private static string DescribeChainStatus(X509Chain chain)
    {
        if (chain.ChainStatus.Length == 0) return "none";
        return string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct());
    }

    private void ScanRobloxFiles()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string root = Path.Combine(local, "Roblox");
        if (!Directory.Exists(root))
        {
            Add("Clean", "Roblox files", "Default Roblox data directory not found", root,
                "The standard per-user Roblox data directory was not present.");
            return;
        }

        string[] candidates;
        try { candidates = Directory.GetFiles(root, "ClientAppSettings.json", SearchOption.AllDirectories); }
        catch { candidates = Array.Empty<string>(); }

        foreach (string file in candidates)
        {
            try
            {
                string json = File.ReadAllText(file);
                using var doc = JsonDocument.Parse(json);
                var names = new List<string>();
                WalkJson(doc.RootElement, names);
                Add("Clean", "FastFlag override", "Client settings override file found",
                    $"Path={file}; SHA256={HashFile(file)}; Entries={names.Count}",
                    "A client settings override file exists. Its presence is not evidence of cheating; review individual values against a current, trusted policy if one exists.",
                    "Some settings may affect rendering or client behavior, but this scan does not determine whether any setting is permitted or provides an advantage.",
                    confidence: "Informational", action: "Preserve the hash and compare the exact settings with a current game-specific policy. Do not accuse based on file presence.");
                foreach (string n in names.Where(IsAdvantageLikeFlag).Take(20))
                    Add("Suspicious", "FastFlag review", "Setting name warrants manual review",
                        $"File={file}; Setting={n}",
                        "The setting name matched a narrow keyword that plausibly describes a cheat capability. The name alone does not establish the value, whether the setting is recognized, whether it is active, or whether it violates a game's rules.",
                        "Potential client behavior relevance is unknown without a current allowlist and game-specific testing.",
                        confidence: "Low", action: "Have a moderator compare the exact key and value against a current, game-specific policy before drawing conclusions.");
            }
            catch (Exception ex) { _log($"Could not parse {file}: {ex.Message}"); }
        }

        try
        {
            int seen = 0;
            foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.TopDirectoryOnly).Take(MaxTopLevelFiles + 1))
            {
                if (++seen > MaxTopLevelFiles)
                {
                    Add("Suspicious", "Scan coverage", "Roblox data directory scan was truncated",
                        $"Path={root}; Limit={MaxTopLevelFiles}",
                        "The top-level Roblox data directory contained more files than the scan cap, so some filenames were not inspected. This is a coverage limitation, not evidence of cheating.",
                        confidence: "Informational", action: "If complete coverage matters, review the remaining files manually with the owner.");
                    break;
                }

                string n = Path.GetFileName(f);
                if (SuspiciousTerms.Any(t => n.Contains(t, StringComparison.OrdinalIgnoreCase)))
                    Add("Suspicious", "Roblox data file", "Potentially relevant file name",
                        $"Path={f}; SHA256={SafeHash(f)}",
                        "The filename matches a broad heuristic. File contents and provenance require manual validation; a filename alone is not proof of execution or cheating.",
                        confidence: "Low", action: "Ask the owner about the file and verify its origin. Do not delete it based on this finding.");
            }
        }
        catch (Exception ex) { _log($"Roblox directory scan limitation: {ex.Message}"); }
    }

    private static void WalkJson(JsonElement e, List<string> names)
    {
        if (e.ValueKind == JsonValueKind.Object)
            foreach (var p in e.EnumerateObject()) { names.Add(p.Name); WalkJson(p.Value, names); }
        else if (e.ValueKind == JsonValueKind.Array)
            foreach (var x in e.EnumerateArray()) WalkJson(x, names);
    }

    private static bool IsAdvantageLikeFlag(string s) =>
        AdvantageFlagTerms.Any(t => s.Contains(t, StringComparison.OrdinalIgnoreCase));

    private void ScanRegistry()
    {
        string[] keys =
        [
            @"Software\Roblox",
            @"Software\Microsoft\Windows\CurrentVersion\Uninstall"
        ];
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        foreach (string key in keys)
        {
            try
            {
                using var k = hive.OpenSubKey(key);
                if (k == null) continue;
                foreach (string sub in k.GetSubKeyNames())
                    if (SuspiciousTerms.Any(t => sub.Contains(t, StringComparison.OrdinalIgnoreCase)))
                        Add("Suspicious", "Registry", "Registry subkey matches broad heuristic",
                            $@"Hive={hive.Name}; Key={key}\{sub}",
                            "The subkey name resembles a modification-tool keyword. Registry names are easily changed and can produce false positives.",
                            confidence: "Low", action: "Treat as a search lead only; inspect the associated application with the owner present.");
            }
            catch (Exception ex) { _log($"Registry read limitation: {ex.GetType().Name}"); }
        }
    }

    private void ScanNamedPipes()
    {
        try
        {
            foreach (string pipe in Directory.GetFiles(@"\\.\pipe\"))
            {
                string name = Path.GetFileName(pipe);
                if (SuspiciousTerms.Any(t => name.Contains(t, StringComparison.OrdinalIgnoreCase)))
                    Add("Suspicious", "Named pipe", "Pipe name matches broad heuristic",
                        $"Pipe={name}",
                        "A named pipe name matches a broad keyword. Pipe names are not authenticated identities and do not establish that a cheat is active.",
                        confidence: "Low", action: "Do not use this alone for a report or ban recommendation.");
            }
        }
        catch (UnauthorizedAccessException)
        {
            _log("Named-pipe enumeration skipped: this check may require elevation on some systems.");
        }
        catch (Exception ex) { _log($"Named-pipe enumeration unavailable: {ex.GetType().Name}"); }
    }

    private static string HashFile(string path)
    {
        using var sha = SHA256.Create();
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(sha.ComputeHash(stream));
    }
    private static string SafeHash(string path)
    {
        try { return HashFile(path); } catch { return "Unavailable"; }
    }
    private static string Trim(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
