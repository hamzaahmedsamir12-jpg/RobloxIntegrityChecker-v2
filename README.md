# Roblox Integrity Checker v2

A read-only Windows desktop investigation aid for voluntary, owner-authorized checks of Roblox-related local artifacts. It separates exact file-signature matches from weaker review leads. It does not determine whether a person cheated or issue bans.

## Strict detection policy

- **DETECTED CHEAT / Verified cheat signature** is reserved for an exact SHA-256 match against an entry in `VerifiedCheatSignatureCatalog.cs`.
- **REVIEW LEAD** is used for keyword, process, settings, folder, registry, and other heuristic observations. These never become confirmed detections just because a name looks suspicious.
- A hash match identifies the file bytes, not whether the file was executed or used during a Roblox session.
- The bundled signature catalog is intentionally empty until independently verified entries, provenance, and verification dates are added. Therefore this build cannot yet produce verified-cheat detections. Zero matches must not be interpreted as a clean PC.
- Never add a hash based only on a filename, an online claim, or an unverified report. Catalog entries need trusted provenance and independent validation.

## What it checks

- Roblox-named processes and visible process metadata.
- Accessible module lists for Roblox-named processes.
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
