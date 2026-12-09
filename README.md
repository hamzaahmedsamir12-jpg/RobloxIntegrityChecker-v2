# Roblox Integrity Checker v2

A read-only Windows desktop triage tool for voluntary, owner-authorized checks of Roblox-related local artifacts. It is designed to help organize leads for human review, not to determine guilt or issue bans.

## Build

This project targets .NET 8 WPF on Windows. The included GitHub Actions workflow builds a self-contained Windows x64 executable; no SDK is required on the computer running the finished EXE.

## What it checks

- Roblox-named processes and visible process metadata.
- Accessible module lists for Roblox-named processes, with cautious signer/publisher triage.
- Roblox `ClientAppSettings.json` files, SHA-256 hashes, and setting-name keywords.
- Broad filename keywords inside the Roblox local data directory only.
- Limited Roblox-related registry and named-pipe name indicators.
- Timestamped findings with confidence labels and suggested manual follow-up.
- JSON and TXT evidence reports.

## Evidence policy

- `Clean` means only that the check did not produce a review lead; it does not certify a clean PC.
- `Suspicious` means a human should review the observation; it is not proof of cheating.
- Confidence describes the strength of the specific indicator, not the probability that a person cheated.
- No finding is marked as a confirmed cheat. The application never automatically accuses, bans, deletes, or uploads anything.

## Privacy and consent

Run checks only with the computer owner's informed permission. The scanner is read-only, does not upload data, and no longer searches the Desktop, Downloads, or general Temp folders. Reports are saved only when the user explicitly exports them. Standard user permissions are used; administrator elevation is not required.

## Limitations

This is endpoint triage, not a forensic anti-cheat verdict. It does not inspect arbitrary Roblox process memory, remote process handles or threads, manual-mapped images, hardware breakpoints, inline hooks, encrypted network traffic, or gameplay/server telemetry. It cannot prove that a player cheated or did not cheat. Third-party and unsigned modules can be legitimate. Settings files and filenames can be benign. Validate all findings with current game-specific rules and independent evidence before reporting.

## Cloud build

1. Upload the project contents to a GitHub repository, including `.github/workflows/build-windows.yml`.
2. Open **Actions** and run **Build portable Windows app**.
3. Download the `RobloxIntegrityChecker-Windows-x64` artifact from the successful run.
4. Extract it and launch `RobloxIntegrityChecker.exe`.


## Version 3 development branch

The `v3-rebuild` branch introduces a conservative inspection engine and a small self-test suite for its deterministic indicator rules. Version 3 focuses on explainable evidence and intentionally avoids treating unsigned modules, arbitrary registry names, or named-pipe names as standalone suspicious verdicts.

### Version 3 scope

- Read-only observation of Roblox-named process metadata.
- Read-only inspection of Roblox-local `ClientAppSettings.json` files, including SHA-256 evidence hashes.
- Conservative keyword rules that produce low-confidence review leads only.
- Self-tests for the deterministic rule layer, run by the Windows build workflow.

Version 3 is an initial rebuild milestone, not a claim of complete detection coverage. It does not inspect process memory, prove cheating, or automatically accuse, ban, or modify files. The existing `main` branch is unchanged; review and validate the v3 branch before merging.
