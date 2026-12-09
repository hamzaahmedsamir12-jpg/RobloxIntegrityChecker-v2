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
    private readonly Action<Finding>? _findingAdded;
    private readonly bool _fullPcScan;
    private readonly List<Finding> _findings = new();
    private readonly HashSet<string> _signatureCheckedPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _findingKeys = new(StringComparer.Ordinal);
    private CancellationToken _cancellationToken;
    private int _filesVisited;
    private int _inaccessibleFolders;
    private int _keywordMatches;
    private int _detailedMatchesOmitted;
    private int _fixedDrivesInspected;

    // File/process-name indicators are intentionally treated as review leads only.
    // Avoid very short or common terms that create excessive false positives.
    private static readonly string[] SuspiciousTerms =
    [
        "script-executor", "lua-executor", "roblox-hack", "rbx-exploit",
        "silent-aim", "script-hub", "mod-menu", "speedhack", "flyhack",
        "wallhack", "autofarm", "aimbot", "executor", "exploit", "cheat",
        "noclip", "lua-mod"
    ];

    public Scanner(Action<string> log, Action<int, string> progress, Action<Finding>? findingAdded = null, bool fullPcScan = true)
    {
        _log = log;
        _progress = progress;
        _findingAdded = findingAdded;
        _fullPcScan = fullPcScan;
    }

    public async Task<ScanReport> RunAsync(CancellationToken cancellationToken = default)
    {
        _cancellationToken = cancellationToken;
        _cancellationToken.ThrowIfCancellationRequested();
        _findings.Clear();
        _findingKeys.Clear();
        _filesVisited = _inaccessibleFolders = _keywordMatches = _detailedMatchesOmitted = _fixedDrivesInspected = 0;
        var report = new ScanReport
        {
            StartedAt = DateTime.Now,
            SignatureCatalogVersion = VerifiedCheatSignatureCatalog.Version,
            SignatureCatalogEntryCount = VerifiedCheatSignatureCatalog.Count,
            ScanMode = _fullPcScan ? "Full PC scan" : "Roblox-focused scan",
            Scope = _fullPcScan
                ? "Read-only strict inspection of visible Roblox processes, accessible Roblox modules and local Roblox files. If a verified signature catalog is present, executable files on accessible fixed drives are checked for exact SHA-256 matches. Unverified keyword flags are ignored."
                : "Read-only strict inspection of visible Roblox processes, accessible Roblox modules and local Roblox client files. Broad keyword sweeps are not used as cheat detections."
        };
        _signatureCheckedPaths.Clear();
        if (VerifiedCheatSignatureCatalog.Count == 0)
            Add("Clean", "Detection status", "Strict detection catalog is not configured",
                $"Catalog version={VerifiedCheatSignatureCatalog.Version}; entries=0",
                "This build only counts exact matches against a verified SHA-256 catalog. The catalog currently has no entries, so no file can be confirmed by this build. Unverified names and suspicious-looking settings are ignored, not counted as cheats.",
                confidence: "Informational",
                action: "A zero count means no catalog match was made. It is not proof that no cheat is present.");
        await Task.Run(() =>
        {
            _cancellationToken.ThrowIfCancellationRequested();
            _log("Starting read-only inspection.");
            ScanProcesses();
            _cancellationToken.ThrowIfCancellationRequested();
            _progress(25, "Inspecting Roblox process modules");
            ScanRobloxModules();
            _cancellationToken.ThrowIfCancellationRequested();
            _progress(48, "Inspecting Roblox client files and FastFlag overrides");
            ScanRobloxFiles();
            _cancellationToken.ThrowIfCancellationRequested();
            if (_fullPcScan && VerifiedCheatSignatureCatalog.Count > 0)
            {
                _progress(55, "Checking executable files against verified cheat signatures");
                ScanWholePcFileNames();
            }
            else if (_fullPcScan)
            {
                _progress(88, "Strict scan complete; no broad keyword sweep was run");
                _log("Whole-PC filename, installed-app, startup, registry and named-pipe keyword sweeps are disabled in strict mode. They create leads, not confirmed cheat detections.");
            }
            else
            {
                _progress(88, "Roblox-focused checks complete; broad PC locations were skipped");
                _log("Roblox-focused scan selected. Whole-PC filename, installed-app, startup, and broad registry checks were skipped.");
            }
            _cancellationToken.ThrowIfCancellationRequested();
            _progress(96, "Finalizing evidence");
        });
        report.FilesVisited = _filesVisited;
        report.InaccessibleFolders = _inaccessibleFolders;
        report.KeywordMatches = _keywordMatches;
        report.DetailedMatchesOmitted = _detailedMatchesOmitted;
        report.FixedDrivesInspected = _fixedDrivesInspected;
        report.FinishedAt = DateTime.Now;
        report.Findings = _findings.OrderByDescending(x => SeverityRank(x.Severity)).ToList();
        _progress(100, "Scan complete");
        int confirmed = _findings.Count(x => DetectionPolicy.IsConfirmedCheat(x.Severity, x.IndicatorType));
        _log($"Finished. {confirmed:N0} confirmed cheat match(es); {_findings.Count:N0} scan note(s).");
        return report;
    }

    private static int SeverityRank(string s) => s switch { "Detected" => 3, "Suspicious" => 2, "Clean" => 1, _ => 0 };

    private static string GetMatchedTerms(string value) =>
        string.Join(", ", SuspiciousTerms.Where(term => value.Contains(term, StringComparison.OrdinalIgnoreCase)));

    private void Add(string severity, string category, string title, string evidence, string explanation,
        string advantage = "", string confidence = "Low", string action = "Review with the computer owner; do not treat this finding as proof.",
        string indicatorType = "Observation", string sourcePath = "", string matchedTerms = "", string reviewPriority = "Low")
    {
        // Strict mode: ignore every unverified flag. Only exact catalog matches
        // can appear as detections; normal scan notes remain informational.
        if (!DetectionPolicy.ShouldRecord(severity, indicatorType))
            return;

        string identityMaterial = string.Join("|", category, title, sourcePath, evidence);
        string evidenceKey = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(identityMaterial)));
        if (!_findingKeys.Add(evidenceKey))
            return;

        var finding = new Finding
        {
            EvidenceKey = evidenceKey,
            Severity = severity,
            Category = category,
            Title = title,
            Evidence = evidence,
            Explanation = explanation,
            AdvantageContext = advantage,
            Confidence = confidence,
            RecommendedAction = action,
            IndicatorType = indicatorType,
            ReviewPriority = indicatorType == "Verified cheat signature" ? "Exact match" : reviewPriority,
            SourcePath = sourcePath,
            MatchedTerms = matchedTerms
        };

        _findings.Add(finding);
        try { _findingAdded?.Invoke(finding); }
        catch (Exception ex) { _log($"Live finding update unavailable: {ex.GetType().Name}"); }

        _log($"[{severity.ToUpperInvariant()} / {confidence} confidence] {category}: {title} — {Trim(evidence, 180)}");
    }

    private void ScanProcesses()
    {
        _log("Enumerating running processes.");
        int robloxCount = 0;
        foreach (var p in Process.GetProcesses())
        {
            _cancellationToken.ThrowIfCancellationRequested();
            try
            {
                string name = p.ProcessName;
                string path = "";
                try { path = p.MainModule?.FileName ?? ""; } catch { }
                string title = "";
                CheckVerifiedSignature(path, "Running process image");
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
                        confidence: "Low", action: "Ask the owner what the program is and verify its publisher and origin. Do not treat the name match as proof.", indicatorType: "Review lead", sourcePath: path, matchedTerms: GetMatchedTerms(haystack), reviewPriority: "Medium");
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
            _cancellationToken.ThrowIfCancellationRequested();
            using (p)
            {
                _log($"Inspecting accessible module list for PID {p.Id}.");
                try
                {
                    foreach (ProcessModule m in p.Modules)
                    {
                        string path = m.FileName ?? "";
                        if (string.IsNullOrWhiteSpace(path)) continue;
                        string moduleName = m.ModuleName ?? Path.GetFileName(path);
                        CheckVerifiedSignature(path, $"Loaded Roblox module {moduleName}");

                        string moduleDescription = $"{moduleName} {Path.GetFileName(path)} {Path.GetDirectoryName(path)}";
                        string[] matchedTerms = SuspiciousTerms
                            .Where(term => moduleDescription.Contains(term, StringComparison.OrdinalIgnoreCase))
                            .ToArray();

                        // An unsigned or third-party module is common in overlays, capture tools,
                        // accessibility software, and drivers. Only a specific name/path match
                        // becomes a review lead; signature absence alone is not suspicious.
                        if (matchedTerms.Length > 0)
                        {
                            string signature = GetSignatureDescription(path);
                            Add("Suspicious", "Loaded Roblox module", "Loaded module name/path matches a review keyword",
                                $"PID={p.Id}; Module={moduleName}; Path={path}; Matched terms={string.Join(", ", matchedTerms)}; Certificate metadata={signature}",
                                "A module visible in the Roblox process has a name or path containing a review keyword. This is stronger context than a standalone filename on disk, but names remain user-controlled and do not prove the module altered gameplay. Certificate metadata is descriptive, not full trust validation.",
                                confidence: "Review required",
                                action: "Record the exact path and SHA-256 when available, then ask the computer owner to explain the module and have moderators review it. Do not delete or accuse based on this match alone.",
                                indicatorType: "Review lead", sourcePath: path, matchedTerms: string.Join(", ", matchedTerms), reviewPriority: "Elevated");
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

    private static string GetSignatureDescription(string path)
    {
        try
        {
            var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            string subject = cert.GetNameInfo(X509NameType.SimpleName, false);
            if (subject.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                subject.Contains("Roblox", StringComparison.OrdinalIgnoreCase))
                return $"Trusted-name publisher: {subject} (certificate presence only)";
            return $"Signed by non-Microsoft/Roblox publisher: {subject} (chain not fully validated)";
        }
        catch { return "Unsigned or signature unavailable"; }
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
            _cancellationToken.ThrowIfCancellationRequested();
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
                        "The setting name matched a broad keyword. Names alone do not establish the value, whether the setting is recognized, whether it is active, or whether it violates a game's rules.",
                        "Potential client behavior relevance is unknown without a current allowlist and game-specific testing.",
                        confidence: "Low", action: "Have a moderator compare the exact key and value against a current, game-specific policy before drawing conclusions.", indicatorType: "Review lead");
            }
            catch (Exception ex) { _log($"Could not parse {file}: {ex.Message}"); }
        }

        try
        {
            foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.TopDirectoryOnly).Take(2000))
            {
                string n = Path.GetFileName(f);
                if (SuspiciousTerms.Any(t => n.Contains(t, StringComparison.OrdinalIgnoreCase)))
                    Add("Suspicious", "Roblox data file", "Potentially relevant file name",
                        $"Path={f}; SHA256={SafeHash(f)}",
                        "The filename matches a broad heuristic. File contents and provenance require manual validation; a filename alone is not proof of execution or cheating.",
                        confidence: "Low", action: "Ask the owner about the file and verify its origin. Do not delete it based on this finding.", indicatorType: "Review lead", sourcePath: f, matchedTerms: GetMatchedTerms(n), reviewPriority: "Low");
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

    private static bool IsAdvantageLikeFlag(string s)
    {
        string[] terms = ["teleport", "speed", "fly", "hitbox", "noclip", "no_clip", "camera", "fps", "visual", "render", "physics"];
        return terms.Any(t => s.Contains(t, StringComparison.OrdinalIgnoreCase));
    }

    // Read-only filename and folder metadata sweep across accessible fixed drives.
    // Windows internals and protected system locations are intentionally excluded.
    private void ScanWholePcFileNames()
    {
        int filesVisited = 0;
        int matchesRecorded = 0;
        int inaccessibleFolders = 0;
        const int maxDetailedMatches = 250;

        string[] excludedDirectoryNames =
        [
            "Windows", "$Recycle.Bin", "System Volume Information", "Recovery",
            "PerfLogs", "Config.Msi", "MSOCache", "$WinREAgent"
        ];

        foreach (var drive in DriveInfo.GetDrives().Where(d =>
                     d.DriveType == DriveType.Fixed && d.IsReady))
        {
            _fixedDrivesInspected++;
            _log($"Scanning accessible filenames on {drive.Name} (read-only).");
            var pending = new Stack<string>();
            pending.Push(drive.RootDirectory.FullName);

            while (pending.Count > 0)
            {
                _cancellationToken.ThrowIfCancellationRequested();
                string directory = pending.Pop();
                try
                {
                    var info = new DirectoryInfo(directory);
                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                        continue;

                    foreach (var file in info.EnumerateFiles())
                    {
                        _cancellationToken.ThrowIfCancellationRequested();
                        filesVisited++;
                        CheckVerifiedSignature(file.FullName, "PC-wide executable candidate");
                        string fileName = file.Name;
                        string fileMatchedTerms = GetMatchedTerms(fileName);
                        if (!string.IsNullOrWhiteSpace(fileMatchedTerms))
                        {
                            matchesRecorded++;
                            if (matchesRecorded <= maxDetailedMatches)
                            {
                                string sha256 = SafeHash(file.FullName);
                                string versionInfo = "Unavailable";
                                string signatureInfo = "Not checked (non-executable file)";
                                try
                                {
                                    var version = FileVersionInfo.GetVersionInfo(file.FullName);
                                    versionInfo = $"Description={version.FileDescription}; Product={version.ProductName}; Company={version.CompanyName}; Version={version.FileVersion}";
                                }
                                catch (Exception ex) { versionInfo = $"Unavailable ({ex.GetType().Name})"; }

                                if (file.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                                    file.Extension.Equals(".dll", StringComparison.OrdinalIgnoreCase))
                                    signatureInfo = GetSignatureDescription(file.FullName);

                                Add("Suspicious", "PC-wide filename review", "Filename matches a broad review keyword",
                                    $"Path={file.FullName}; Size={file.Length} bytes; Created={file.CreationTime:g}; Modified={file.LastWriteTime:g}; SHA256={sha256}; {versionInfo}; Certificate metadata={signatureInfo}",
                                    "A filename contains a broad keyword sometimes associated with modification tools. The report now records a SHA-256 fingerprint and available file-version/certificate metadata to help a reviewer identify the exact file. These metadata fields do not establish that the file is a cheat, that it ran, or that it interacted with Roblox.",
                                    confidence: "Low",
                                    action: "Verify the SHA-256 against a trusted, current source and review the publisher and file origin with the computer owner. Do not delete or accuse based on a keyword match.",
                                    indicatorType: "Review lead", sourcePath: file.FullName, matchedTerms: fileMatchedTerms, reviewPriority: "Low");
                            }
                        }

                        if (filesVisited % 5000 == 0)
                            _progress(55, $"PC-wide metadata scan: {filesVisited:N0} files checked; {matchesRecorded:N0} filename matches");
                    }

                    foreach (var child in info.EnumerateDirectories())
                    {
                        _cancellationToken.ThrowIfCancellationRequested();
                        if (excludedDirectoryNames.Contains(child.Name, StringComparer.OrdinalIgnoreCase))
                            continue;
                        try
                        {
                            if ((child.Attributes & FileAttributes.ReparsePoint) != 0)
                                continue;

                            string folderMatchedTerms = GetMatchedTerms(child.Name);
                            if (!string.IsNullOrWhiteSpace(folderMatchedTerms))
                            {
                                matchesRecorded++;
                                if (matchesRecorded <= maxDetailedMatches)
                                {
                                    Add("Suspicious", "PC-wide folder review", "Folder name matches a broad review keyword",
                                        $"Path={child.FullName}; Created={child.CreationTime:g}; Modified={child.LastWriteTime:g}",
                                        "A folder name contains a broad keyword sometimes associated with modification tools. Folder names are user-controlled and do not establish that the folder contains a cheat or that any program ran.",
                                        confidence: "Low",
                                        action: "Review the folder contents with the computer owner. Do not delete it based on its name alone.",
                                        indicatorType: "Review lead", sourcePath: child.FullName, matchedTerms: folderMatchedTerms, reviewPriority: "Low");
                                }
                            }

                            pending.Push(child.FullName);
                        }
                        catch (UnauthorizedAccessException) { inaccessibleFolders++; }
                        catch (IOException) { inaccessibleFolders++; }
                    }
                }
                catch (UnauthorizedAccessException) { inaccessibleFolders++; }
                catch (IOException) { inaccessibleFolders++; }
                catch (System.Security.SecurityException) { inaccessibleFolders++; }
            }
        }

        _filesVisited = filesVisited;
        _inaccessibleFolders = inaccessibleFolders;
        _keywordMatches = matchesRecorded;
        _detailedMatchesOmitted = Math.Max(0, matchesRecorded - maxDetailedMatches);
        _log($"PC-wide filename scan finished: {filesVisited:N0} files visited, {matchesRecorded:N0} keyword matches, {inaccessibleFolders:N0} inaccessible folders.");
        if (matchesRecorded > maxDetailedMatches)
            Add("Suspicious", "PC-wide filename review", "Additional filename matches omitted from detailed list",
                $"{matchesRecorded - maxDetailedMatches} additional matches were found beyond the {maxDetailedMatches} detailed-result display limit.",
                "The scanner limits detailed filename findings to keep reports manageable. The scan continued through accessible folders.",
                confidence: "Informational",
                action: "Narrow the search by reviewing the detailed results and manually inspecting relevant folders.",
                indicatorType: "Review lead");

        Add("Clean", "PC-wide scan coverage", "Accessible local fixed-drive filename scan completed",
            $"Files visited={filesVisited:N0}; Keyword matches={matchesRecorded:N0}; Inaccessible folders={inaccessibleFolders:N0}; Protected OS/system folders excluded.",
            "The scanner reviewed accessible file and folder metadata across ready local fixed drives. It did not inspect file contents, arbitrary memory, or protected Windows internals. Network drives and removable drives are not included.",
            confidence: "Informational",
            action: "Treat filename matches as leads only. A clean filename scan cannot prove a computer is free of cheats.");
    }

    private void ScanInstalledApplications()
    {
        string[] uninstallPaths =
        [
            @"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        ];

        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        foreach (string keyPath in uninstallPaths)
        {
            try
            {
                using var root = hive.OpenSubKey(keyPath);
                if (root == null) continue;
                foreach (string subKeyName in root.GetSubKeyNames())
                {
                    _cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        using var app = root.OpenSubKey(subKeyName);
                        string displayName = app?.GetValue("DisplayName")?.ToString() ?? "";
                        string publisher = app?.GetValue("Publisher")?.ToString() ?? "";
                        string installLocation = app?.GetValue("InstallLocation")?.ToString() ?? "";
                        string combined = $"{displayName} {installLocation}";
                        if (string.IsNullOrWhiteSpace(displayName) ||
                            !SuspiciousTerms.Any(term => combined.Contains(term, StringComparison.OrdinalIgnoreCase)))
                            continue;

                        Add("Suspicious", "Installed application review", "Installed-app metadata matches a broad keyword",
                            $"Name={displayName}; Publisher={publisher}; InstallLocation={installLocation}; Registry={hive.Name}\\{keyPath}\\{subKeyName}",
                            "Installed-app metadata contains a broad keyword. This is not a verdict: application names and installation paths can be misleading, and legitimate developer or utility software may match.",
                            confidence: "Low",
                            action: "Ask the computer owner what the application is and verify its publisher and origin.",
                            indicatorType: "Review lead", sourcePath: installLocation, matchedTerms: GetMatchedTerms(combined), reviewPriority: "Low");
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
                    {
                        _log($"Could not inspect installed-app registry entry: {ex.GetType().Name}");
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            {
                _log($"Installed-app registry access limitation: {ex.GetType().Name}");
            }
        }
    }

    private void ScanStartupEntries()
    {
        string[] runKeys =
        [
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce"
        ];

        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        foreach (string keyPath in runKeys)
        {
            try
            {
                using var key = hive.OpenSubKey(keyPath);
                if (key == null) continue;
                foreach (string valueName in key.GetValueNames())
                {
                    _cancellationToken.ThrowIfCancellationRequested();
                    string command = key.GetValue(valueName)?.ToString() ?? "";
                    if (!SuspiciousTerms.Any(term =>
                            $"{valueName} {command}".Contains(term, StringComparison.OrdinalIgnoreCase)))
                        continue;

                    Add("Suspicious", "Startup entry review", "Startup metadata matches a broad keyword",
                        $"Hive={hive.Name}; Key={keyPath}; Name={valueName}; Command={command}",
                        "A Windows startup entry contains a broad keyword. Startup entries can belong to legitimate software; this does not prove that the program is malicious or cheats in Roblox.",
                        confidence: "Low",
                        action: "Review the entry with the computer owner and verify the referenced program before changing startup settings.",
                        indicatorType: "Review lead", sourcePath: command, matchedTerms: GetMatchedTerms($"{valueName} {command}"), reviewPriority: "Low");
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
            {
                _log($"Startup registry access limitation: {ex.GetType().Name}");
            }
        }

        string startupFolder = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        try
        {
            if (Directory.Exists(startupFolder))
            foreach (string file in Directory.EnumerateFiles(startupFolder))
            {
                string name = Path.GetFileName(file);
                if (!SuspiciousTerms.Any(term => name.Contains(term, StringComparison.OrdinalIgnoreCase)))
                    continue;
                Add("Suspicious", "Startup folder review", "Startup filename matches a broad keyword",
                    $"Path={file}",
                    "A file in the current user's Startup folder matches a broad keyword. The name alone does not establish its purpose or behavior.",
                    confidence: "Low",
                    action: "Ask the owner about the item and verify its publisher before taking action.",
                    indicatorType: "Review lead", sourcePath: file, matchedTerms: GetMatchedTerms(name), reviewPriority: "Low");
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            _log($"Startup folder access limitation: {ex.GetType().Name}");
        }
    }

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
                            confidence: "Low", action: "Treat as a search lead only; inspect the associated application with the owner present.", indicatorType: "Review lead");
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
                        confidence: "Low", action: "Do not use this alone for a report or ban recommendation.", indicatorType: "Review lead");
            }
        }
        catch (Exception ex) { _log($"Named-pipe enumeration unavailable: {ex.GetType().Name}"); }
    }

    private void CheckVerifiedSignature(string path, string source)
    {
        if (VerifiedCheatSignatureCatalog.Count == 0 ||
            !VerifiedCheatSignatureCatalog.IsCandidate(path) ||
            !_signatureCheckedPaths.Add(path) ||
            !File.Exists(path))
            return;

        try
        {
            string sha256 = HashFile(path);
            if (!VerifiedCheatSignatureCatalog.TryMatch(sha256, out var signature))
                return;

            Add("Detected", "Verified file signature", "Verified cheat-related file signature match",
                $"Path={path}; SHA256={sha256}; Match={signature.Name}; Catalog={VerifiedCheatSignatureCatalog.Version}; Source={signature.Source}; Reference={signature.Reference}; VerifiedOn={signature.VerifiedOn}; Scan source={source}",
                "The file's SHA-256 exactly matches an entry in the local curated signature catalog. This identifies the file bytes as a known catalogued artifact; it does not prove the file was executed or used to cheat in a Roblox session.",
                confidence: "Exact hash match",
                action: "Preserve the report and have moderators review the match and its provenance with the computer owner. Do not automatically ban or delete the file.",
                indicatorType: "Verified cheat signature");
        }
        catch (Exception ex) { _log($"Could not hash candidate {Path.GetFileName(path)}: {ex.GetType().Name}"); }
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
