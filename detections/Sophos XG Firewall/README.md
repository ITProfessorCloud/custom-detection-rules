# Sophos XG Firewall

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Sophos%20XG%20Firewall/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Excessive Amount of Denied Connections from a Single Source | Medium | every hour | [`excessive-amount-of-denied-connections-from-a-single-source.json`](excessive-amount-of-denied-connections-from-a-single-source.json) |
| Port Scan Detected | Medium | every hour | [`port-scan-detected.json`](port-scan-detected.json) |
