using System.Diagnostics;
using System.Security.Cryptography;

namespace RobloxIntegrityChecker;

public sealed class Scanner
{
    private readonly Action<string> _log;
    private readonly Action<int, string> _progress;
    private readonly Action<Finding>? _findingAdded;
    private readonly bool _fullPcScan;
    private readonly List<Finding> _findings = new();
    private readonly HashSet<string> _signatureCheckedPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _robloxIntegrityCheckedPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _findingKeys = new(StringComparer.Ordinal);
    private CancellationToken _cancellationToken;
    private int _filesVisited;
    private int _inaccessibleFolders;
    private int _fixedDrivesInspected;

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
        _filesVisited = _inaccessibleFolders = _fixedDrivesInspected = 0;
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
        _robloxIntegrityCheckedPaths.Clear();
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
            _progress(48, "Checking Roblox files against verified signatures");
            ScanRobloxFiles();
            _cancellationToken.ThrowIfCancellationRequested();
            if (_fullPcScan && VerifiedCheatSignatureCatalog.Count > 0)
            {
                _progress(55, "Checking executable files against verified cheat signatures");
                ScanFixedDriveHashes();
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
        report.KeywordMatches = 0;
        report.DetailedMatchesOmitted = 0;
        report.FixedDrivesInspected = _fixedDrivesInspected;
        report.FinishedAt = DateTime.Now;
        report.Findings = _findings.OrderByDescending(x => SeverityRank(x.Severity)).ToList();
        _progress(100, "Scan complete");
        int confirmed = _findings.Count(x => DetectionPolicy.IsConfirmedCheat(x.Severity, x.IndicatorType));
        _log($"Finished. {confirmed:N0} confirmed cheat match(es); {_findings.Count:N0} scan note(s).");
        return report;
    }

    private static int SeverityRank(string s) => s == "Detected" ? 2 : s == "Clean" ? 1 : 0;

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
                CheckVerifiedSignature(path, "Running process image");
                if (name.Contains("Roblox", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(path))
                    CheckRobloxExecutableIntegrity(path, "Running Roblox process");
                bool isRoblox = name.Contains("Roblox", StringComparison.OrdinalIgnoreCase);
                if (isRoblox)
                {
                    robloxCount++;
                    Add("Clean", "Process", "Roblox-related process observed",
                        $"PID={p.Id}; Name={name}; Path={path}",
                        "A Roblox-named process is running. This observation alone is not evidence of tampering.");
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
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                _cancellationToken.ThrowIfCancellationRequested();
                if (!p.ProcessName.Contains("Roblox", StringComparison.OrdinalIgnoreCase))
                    continue;

                _log($"Checking visible modules for Roblox process PID {p.Id}.");
                try
                {
                    foreach (ProcessModule module in p.Modules)
                    {
                        _cancellationToken.ThrowIfCancellationRequested();
                        string path = module.FileName ?? "";
                        if (!string.IsNullOrWhiteSpace(path))
                            CheckVerifiedSignature(path, $"Loaded Roblox module {module.ModuleName}");
                    }
                }
                catch (Exception ex)
                {
                    _log($"Windows did not allow full module access for PID {p.Id}: {ex.GetType().Name}");
                }
            }
            catch (Exception ex)
            {
                _log($"Could not inspect a process: {ex.GetType().Name}");
            }
            finally
            {
                p.Dispose();
            }
        }
    }

    private void ScanRobloxFiles()
    {
        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string root = Path.Combine(local, "Roblox");
        if (!Directory.Exists(root))
        {
            Add("Clean", "Roblox files", "Roblox data folder was not found", root,
                "The usual local Roblox data folder was not present for this Windows account.",
                confidence: "Informational");
            return;
        }

        int visited = 0;
        int inaccessible = 0;
        var pending = new Stack<string>();
        pending.Push(root);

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
                    if (!IsRegularFile(file.FullName))
                        continue;

                    visited++;
                    CheckVerifiedSignature(file.FullName, "Roblox local data folder");
                    if (file.Name.Equals("RobloxPlayerBeta.exe", StringComparison.OrdinalIgnoreCase) ||
                        file.Name.Equals("RobloxPlayerLauncher.exe", StringComparison.OrdinalIgnoreCase))
                        CheckRobloxExecutableIntegrity(file.FullName, "Roblox installation folder");

                    if (file.Name.Equals("ClientAppSettings.json", StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            long size = new FileInfo(file.FullName).Length;
                            string settingsHash = HashFile(file.FullName, _cancellationToken);
                            Add("Clean", "Roblox settings", "Client settings file found",
                                $"Path={file.FullName}; Size={size:N0} bytes; SHA256={settingsHash}",
                                "A Roblox settings file is present. Its presence does not mean the file contains a cheat; settings names and values are not used as cheat detections.",
                                confidence: "Informational",
                                action: "No action is needed based on the file's presence alone.");
                        }
                        catch (OperationCanceledException) { throw; }
                        catch (Exception ex)
                        {
                            _log($"Could not record Roblox settings file metadata: {ex.GetType().Name}");
                        }
                    }
                }

                foreach (var child in info.EnumerateDirectories())
                {
                    _cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        if ((child.Attributes & FileAttributes.ReparsePoint) == 0)
                            pending.Push(child.FullName);
                    }
                    catch (UnauthorizedAccessException) { inaccessible++; }
                    catch (IOException) { inaccessible++; }
                }
            }
            catch (UnauthorizedAccessException) { inaccessible++; }
            catch (IOException) { inaccessible++; }
            catch (System.Security.SecurityException) { inaccessible++; }
        }

        _filesVisited += visited;
        _inaccessibleFolders += inaccessible;
        _log($"Roblox folder check complete: {visited:N0} files visited; {inaccessible:N0} folders unavailable.");
    }

    // Read-only executable hash scan. No names or folder labels are used as detections.
    private void ScanFixedDriveHashes()
    {
        int inaccessibleFolders = 0;
        int filesVisited = 0;
        string[] excludedDirectoryNames =
        [
            "Windows", "$Recycle.Bin", "System Volume Information", "Recovery",
            "PerfLogs", "Config.Msi", "MSOCache", "$WinREAgent"
        ];

        DriveInfo[] drives;
        try
        {
            drives = DriveInfo.GetDrives();
        }
        catch (Exception ex)
        {
            _log($"Could not enumerate fixed drives: {ex.GetType().Name}");
            return;
        }

        foreach (var drive in drives)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady)
                    continue;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                inaccessibleFolders++;
                _log($"Could not inspect drive readiness: {ex.GetType().Name}");
                continue;
            }

            _fixedDrivesInspected++;
            _log($"Checking executable hashes on {drive.Name}.");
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
                        if (!IsRegularFile(file.FullName))
                            continue;

                        filesVisited++;
                        CheckVerifiedSignature(file.FullName, "Full fixed-drive executable scan");
                        if (filesVisited % 5000 == 0)
                            _progress(55, $"Enumerating files for verified hash checks: {filesVisited:N0} files visited");
                    }

                    foreach (var child in info.EnumerateDirectories())
                    {
                        _cancellationToken.ThrowIfCancellationRequested();
                        if (excludedDirectoryNames.Contains(child.Name, StringComparer.OrdinalIgnoreCase))
                            continue;
                        try
                        {
                            if ((child.Attributes & FileAttributes.ReparsePoint) == 0)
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

        _filesVisited += filesVisited;
        _inaccessibleFolders += inaccessibleFolders;
        _log($"Exact-hash scan finished: {filesVisited:N0} files visited across {_fixedDrivesInspected} fixed drive(s); {inaccessibleFolders:N0} folders unavailable.");
        Add("Clean", "Scan coverage", "Executable hash scan completed",
            $"Files visited={filesVisited:N0}; Fixed drives={_fixedDrivesInspected}; Inaccessible folders={inaccessibleFolders:N0}",
            "The scanner checked accessible files against the loaded verified SHA-256 catalog. Files that did not match are not reported as cheats. This does not prove every file or running process is clean.",
            confidence: "Informational",
            action: "Use the confirmed match count as the result. A zero count is not a guarantee that no cheat is present.");
    }


    // Independently verifies the Windows Authenticode signature and expected
    // Roblox publisher for core client executables. This is an integrity
    // observation only; it is never treated as proof of cheating.
    private void CheckRobloxExecutableIntegrity(string path, string source)
    {
        if (string.IsNullOrWhiteSpace(path) ||\n            !(Path.GetFileName(path).Equals("RobloxPlayerBeta.exe", StringComparison.OrdinalIgnoreCase) ||\n              Path.GetFileName(path).Equals("RobloxPlayerLauncher.exe", StringComparison.OrdinalIgnoreCase)) ||\n            !_robloxIntegrityCheckedPaths.Add(Path.GetFullPath(path)))
            return;

        try
        {
            _cancellationToken.ThrowIfCancellationRequested();
            var result = RobloxAuthenticodeVerifier.Verify(path);
            string status = result.Status switch
            {
                RobloxAuthenticodeStatus.ValidRobloxPublisher => "Valid Roblox publisher signature",
                RobloxAuthenticodeStatus.PublisherMismatch => "Authenticode signature is valid, but publisher is not Roblox Corporation",
                RobloxAuthenticodeStatus.InvalidSignature => "Authenticode signature validation failed",
                RobloxAuthenticodeStatus.NoSignature => "No Authenticode signature was found",
                _ => "Signature could not be verified"
            };

            Add("Clean", "Roblox client integrity", status,
                $"Path={path}; Publisher={result.Publisher}; Status={result.Status}; Detail={result.Detail}; Source={source}",
                "This is a read-only Windows Authenticode integrity check of a core Roblox executable. A valid signature from Roblox Corporation supports file publisher authenticity, but does not prove the entire client is untampered or that a player did or did not cheat. Non-matching or unavailable signatures are review notes, not cheat detections.",
                confidence: result.Status == RobloxAuthenticodeStatus.ValidRobloxPublisher ? "Publisher verified" : "Needs review",
                action: result.Status == RobloxAuthenticodeStatus.ValidRobloxPublisher
                    ? "No action is needed based on this signature check alone."
                    : "Compare the file with a fresh Roblox installation from the official Roblox installer. Do not delete it based on this result.");
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _log($"Could not verify Roblox executable signature {Path.GetFileName(path)}: {ex.GetType().Name}");
        }
    }

    private void CheckVerifiedSignature(string path, string source)
    {
        if (VerifiedCheatSignatureCatalog.Count == 0 ||
            string.IsNullOrWhiteSpace(path) ||
            !VerifiedCheatSignatureCatalog.IsCandidate(path) ||
            !File.Exists(path))
            return;

        try
        {
            _cancellationToken.ThrowIfCancellationRequested();

            // Never follow file-level symbolic links/reparse points outside the scan scope.
            var attributes = File.GetAttributes(path);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                return;

            string fullPath = Path.GetFullPath(path);
            if (!_signatureCheckedPaths.Add(fullPath))
                return;

            string sha256 = HashFile(fullPath, _cancellationToken);
            if (!VerifiedCheatSignatureCatalog.TryMatch(sha256, out var signature))
                return;

            Add("Detected", "Verified file signature", "Verified cheat-related file signature match",
                $"Path={fullPath}; SHA256={sha256}; Match={signature.Name}; Catalog={VerifiedCheatSignatureCatalog.Version}; Source={signature.Source}; Reference={signature.Reference}; VerifiedOn={signature.VerifiedOn}; Scan source={source}",
                "The file's SHA-256 exactly matches an entry in the local curated signature catalog. This identifies the file bytes as a known catalogued artifact; it does not prove the file was executed or used to cheat in a Roblox session.",
                confidence: "Exact hash match",
                action: "Preserve the report and have moderators review the match and its provenance with the computer owner. Do not automatically ban or delete the file.",
                indicatorType: "Verified cheat signature");
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) { _log($"Could not hash candidate {Path.GetFileName(path)}: {ex.GetType().Name}"); }
    }

    private static bool IsRegularFile(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            return (attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
        catch (IOException) { return false; }
        catch (System.Security.SecurityException) { return false; }
    }

    private static string HashFile(string path, CancellationToken cancellationToken)
    {
        using var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 128 * 1024, FileOptions.SequentialScan);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[128 * 1024];

        int bytesRead;
        while ((bytesRead = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            hash.AppendData(buffer, 0, bytesRead);
        }

        cancellationToken.ThrowIfCancellationRequested();
        return Convert.ToHexString(hash.GetHashAndReset());
    }
    private static string Trim(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
