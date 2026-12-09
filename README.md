# Roblox Integrity Checker 3.0

A read-only Windows desktop investigation aid for voluntary, owner-authorized checks of Roblox-related local artifacts. It separates exact file-signature matches from weaker review leads. It does not determine whether a person cheated or issue bans.

## Strict detection policy

- **DETECTED CHEAT / Verified cheat signature** is reserved for an exact SHA-256 match against an entry in `VerifiedCheatSignatureCatalog.cs`.
- **REVIEW LEAD** is used for keyword, process, settings, folder, registry, and other heuristic observations. These never become confirmed detections just because a name looks suspicious.
- A hash match identifies the file bytes, not whether the file was executed or used during a Roblox session.
- The bundled signature catalog is intentionally empty until independently verified entries, provenance, and verification dates are added. Therefore this build cannot yet produce verified-cheat detections. Zero matches must not be interpreted as a clean PC.
- Never add a hash based only on a filename, an online claim, or an unverified report. Catalog entries need trusted provenance and independent validation.

## Live review workflow

- The app opens directly to the Cheat Review screen.
- Start a full scan from that screen; findings appear as they are discovered instead of waiting for the entire scan to finish.
- Cancel a scan, search the evidence, filter to review leads or verified file matches, and export JSON or TXT reports.
- The scan uses focused filename/process/module indicators such as executor, exploit, cheat, aimbot, wallhack, autofarm, speedhack, flyhack, and noclip. These are broad clues only and can match harmless files.
- An unsigned or third-party module is not a review lead by itself. A loaded module is listed as a lead only when its name or path matches a review keyword.

## What it checks

- Roblox-named processes and visible process metadata.
- Accessible module lists for Roblox-named processes, with name/path matching rather than treating every unsigned module as suspicious.
- Roblox `ClientAppSettings.json` files and setting-name review leads.
- Accessible file and folder metadata across ready local fixed drives.
- Exact SHA-256 checks for executable candidates when the verified catalog contains entries.
- Installed-app, startup, selected registry, and named-pipe metadata.
- Timestamped findings and JSON/TXT evidence reports.

## Build

This project targets .NET 8 WPF on Windows. The included GitHub Actions workflow builds a self-contained Windows x64 executable; no SDK is required on the computer running the finished EXE.

## Privacy and consent

Run checks only with the computer owner's informed permission. The scanner is read-only and does not upload data, automatically accuse, ban, or delete anything. Standard user permissions are used; administrator elevation is not required.

## Limitations

This is endpoint triage, not a forensic anti-cheat verdict. It does not inspect arbitrary Roblox process memory, remote process handles or threads, manual-mapped images, hardware breakpoints, inline hooks, encrypted network traffic, or gameplay/server telemetry. It cannot prove that a player cheated or did not cheat. Third-party and unsigned modules can be legitimate. Settings files and filenames can be benign. The PC-wide scan skips protected system locations, inaccessible folders, reparse-point targets, network drives, and removable drives. Hash signatures only cover exact known file bytes; renamed or modified builds will not match.

## Cloud build

1. Open **Actions** and run **Build portable Windows app**.
2. Download the `RobloxIntegrityChecker-v2-Windows-x64` artifact from the successful run.
3. Extract it and launch `RobloxIntegrityChecker.exe`.

## Live review and scan profiles (3.0)

The app opens on **Live review**. Start a scan from any page and the live-review results stay visible while new observations arrive. Results are ordered by review context: loaded Roblox-module name/path matches are marked **Elevated**, running-process metadata matches are **Medium**, and generic filename/folder/startup matches remain **Low**. These are triage priorities, not proof or cheat verdicts.

Two scan profiles are available:
- **Full PC scan**: read-only Roblox checks plus accessible fixed-drive filename/folder metadata, installed-app metadata, startup entries, selected registry locations, and named-pipe names.
- **Roblox-focused scan**: checks visible processes, accessible Roblox modules, and Roblox client configuration, while skipping the broad whole-PC, installed-app, startup, and registry sweeps.

The results table exposes review priority and matched terms; selecting a row shows the source location and supporting evidence. Exact-hash verified detections remain possible only when independently validated entries with provenance are added to the curated catalog. The catalog remains empty in this build, so heuristic matches will not be labelled as verified detections.


## Version 3.0 additions

- Added a standalone HTML investigation report with a responsive dark layout and print-friendly styling.
- HTML output escapes report-provided text before inserting it into markup, to prevent evidence strings from being interpreted as HTML.
- HTML reports include scan mode, timestamps, privacy-omitted computer name, catalog state, evidence summaries, individual observations, and known limitations.
- Added transparent fixed-drive filename-pass metrics: ready fixed drives inspected, files visited, filename keyword matches, inaccessible folders, and additional matches omitted from the detailed findings list.
- Coverage metrics are explicitly limited to the accessible fixed-drive filename/folder metadata pass. They are not a percentage of the whole computer and do not imply full forensic coverage.
- HTML, JSON and TXT exports are available after a completed scan. Review a report before sharing because evidence can include local paths and program metadata.

## Build artifact (3.0)

The GitHub Actions workflow publishes the self-contained Windows x64 application as `RobloxIntegrityChecker-v3-Windows-x64`.
