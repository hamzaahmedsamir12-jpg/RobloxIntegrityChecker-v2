# Roblox Integrity Checker 5.0

A read-only Windows desktop tool for checking Roblox-related files and visible running modules. Version 5.0 uses a strict detection rule: **only an exact SHA-256 match to an independently verified cheat-file signature is counted as a confirmed cheat.**

## Roblox client publisher integrity\n\nVersion 5.0 adds a read-only Windows Authenticode check for the core Roblox player and launcher executables. It asks Windows to validate the embedded signature, then checks that the signer subject identifies **Roblox Corporation**. Results are informational integrity observations, not cheat detections. A valid signature supports publisher authenticity but does not prove every client component is untouched. A missing, invalid, unavailable, or unexpected publisher signature should be checked against a fresh install from the official Roblox installer; the app never deletes or repairs files.\n\n## What counts as a cheat?

A result is counted only when all of these are true:

1. The file is an executable candidate.
2. Its SHA-256 hash is calculated.
3. That hash exactly matches an entry in `VerifiedCheatSignatureCatalog.cs`.
4. The catalog entry has a trusted source, reference, and verification date.

A filename containing words such as "hack", "executor", "aimbot" or "cheat" is **not** a detection. A suspicious-looking setting, unsigned module, third-party program, registry key or startup entry is also **not** a detection. Those checks are not used to label a computer as cheating, and unverified flags are ignored.

## Important catalog status

The bundled signature catalog is currently empty. That means this build cannot confirm known cheat files until trusted, independently checked entries are added. It will show **0 confirmed matches** and clearly report that no verified signatures are loaded.

This is deliberate. Fake or guessed hashes would make the app look stronger while making its results unreliable. A zero count is not proof that a computer is clean.

## What the scans check

### Full PC scan
- Visible running processes and their executable paths.
- Modules Windows allows the app to see inside Roblox processes.
- Roblox client settings files.
- If the verified signature catalog contains entries, supported executable files on accessible local fixed drives are checked against those exact hashes. The pass excludes Windows, Recovery, Recycle Bin, System Volume Information, and selected setup/recovery folders, and does not follow reparse-point files or directories.

### Roblox-focused scan
- Visible running processes and their executable paths.
- Modules Windows allows the app to see inside Roblox processes.
- Roblox client settings files.
- Does not walk every local fixed drive.

The app does not use keyword matches as detections. When the signature catalog is empty, the full scan skips the unnecessary whole-drive walk rather than scanning thousands of files without anything trustworthy to compare them against.

## Clear results

- The main count shows confirmed cheat-file matches only.
- Other scan notes are kept separate from confirmed matches.
- Every confirmed match shows the file path, SHA-256, catalog entry, source, reference and verification date.
- Search, scan history, report comparison, cancellation, and JSON, TXT and HTML exports are included.
- Reports state how many verified signatures were loaded and explain what a zero result means.

## Build and run

This is a .NET 8 WPF desktop app for Windows. GitHub Actions builds a self-contained Windows x64 executable. The computer running the published app does not need the .NET SDK installed.

1. Open the repository's **Actions** tab.
2. Open the latest successful **Build Roblox Integrity Checker 5.0** run for the `ui-redesign` branch.
3. Download the `RobloxIntegrityChecker-v5-Windows-x64` artifact.
4. Extract the ZIP and run `RobloxIntegrityChecker.exe`.

## Privacy and safety

- Run scans only on a computer you own or have clear permission to inspect.
- Scanning is read-only. The app does not delete files, change settings, upload scan data, accuse users, or issue bans.
- The app runs with normal Windows user permissions; it does not request administrator access.
- Reports can contain local file paths. Review them before sharing.

## Limits

This is a local file-checking tool, not a complete anti-cheat or forensic system. It does not inspect arbitrary process memory, remote handles, remote threads, manual-mapped images, hardware breakpoints, inline hooks, network traffic, or Roblox server-side gameplay. Windows access rules can hide some running modules. The full fixed-drive pass excludes Windows, Recovery, Recycle Bin, System Volume Information, PerfLogs, Config.Msi, MSOCache, and $WinREAgent; it also skips reparse points, inaccessible folders, network drives, and removable drives.

An exact hash match identifies the file bytes. It does not prove the file was launched or used during a Roblox session. Renamed files with unchanged bytes still match; modified files have different hashes and will not match.

## Development notes

- Target: .NET 8 WPF / Windows x64.
- Working branch: `ui-redesign`.
- `main` is not changed by this work.
- The self-test project checks strict detection classification, HTML escaping, report output, and JSON round-tripping.
