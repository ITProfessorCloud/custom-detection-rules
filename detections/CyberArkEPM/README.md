# CyberArkEPM

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CyberArkEPM/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| IdiraEPM - Attack attempt not blocked | High | every 10 minutes | [`idiraepm-attack-attempt-not-blocked.json`](idiraepm-attack-attempt-not-blocked.json) |
| IdiraEPM - MSBuild usage as LOLBin | Medium | every 30 minutes | [`idiraepm-msbuild-usage-as-lolbin.json`](idiraepm-msbuild-usage-as-lolbin.json) |
| IdiraEPM - Multiple attack types | High | every 10 minutes | [`idiraepm-multiple-attack-types.json`](idiraepm-multiple-attack-types.json) |
| IdiraEPM - Possible execution of Powershell Empire | High | every 10 minutes | [`idiraepm-possible-execution-of-powershell-empire.json`](idiraepm-possible-execution-of-powershell-empire.json) |
| IdiraEPM - Process started from different locations | Medium | every hour | [`idiraepm-process-started-from-different-locations.json`](idiraepm-process-started-from-different-locations.json) |
| IdiraEPM - Renamed Windows binary | High | every hour | [`idiraepm-renamed-windows-binary.json`](idiraepm-renamed-windows-binary.json) |
| IdiraEPM - Uncommon process Internet access | High | every 30 minutes | [`idiraepm-uncommon-process-internet-access.json`](idiraepm-uncommon-process-internet-access.json) |
| IdiraEPM - Uncommon Windows process started from System folder | Medium | every hour | [`idiraepm-uncommon-windows-process-started-from-system-folder.json`](idiraepm-uncommon-windows-process-started-from-system-folder.json) |
| IdiraEPM - Unexpected executable extension | Medium | every 30 minutes | [`idiraepm-unexpected-executable-extension.json`](idiraepm-unexpected-executable-extension.json) |
| IdiraEPM - Unexpected executable location | Medium | every 30 minutes | [`idiraepm-unexpected-executable-location.json`](idiraepm-unexpected-executable-location.json) |
