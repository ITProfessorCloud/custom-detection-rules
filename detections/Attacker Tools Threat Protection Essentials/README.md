# Attacker Tools Threat Protection Essentials

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Attacker%20Tools%20Threat%20Protection%20Essentials/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Credential Dumping Tools - File Artifacts | High | every hour | [`credential-dumping-tools-file-artifacts.json`](credential-dumping-tools-file-artifacts.json) |
| Credential Dumping Tools - Service Installation | High | every hour | [`credential-dumping-tools-service-installation.json`](credential-dumping-tools-service-installation.json) |
| Powershell Empire Cmdlets Executed in Command Line | Medium | every 12 hours | [`powershell-empire-cmdlets-executed-in-command-line.json`](powershell-empire-cmdlets-executed-in-command-line.json) |
| PowerShell Encoded Command Execution (Living off the Land) | Medium | every hour | [`powershell-encoded-command-execution-living-off-the-land.json`](powershell-encoded-command-execution-living-off-the-land.json) |
| Probable AdFind Recon Tool Usage | High | every hour | [`probable-adfind-recon-tool-usage.json`](probable-adfind-recon-tool-usage.json) |
