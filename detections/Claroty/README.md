# Claroty

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Claroty/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Claroty - Asset Down | High | every hour | [`claroty-asset-down.json`](claroty-asset-down.json) |
| Claroty - Critical baseline deviation | High | every hour | [`claroty-critical-baseline-deviation.json`](claroty-critical-baseline-deviation.json) |
| Claroty - Login to uncommon location | Medium | every hour | [`claroty-login-to-uncommon-location.json`](claroty-login-to-uncommon-location.json) |
| Claroty - Multiple failed logins by user | High | every hour | [`claroty-multiple-failed-logins-by-user.json`](claroty-multiple-failed-logins-by-user.json) |
| Claroty - Multiple failed logins to same destinations | High | every hour | [`claroty-multiple-failed-logins-to-same-destinations.json`](claroty-multiple-failed-logins-to-same-destinations.json) |
| Claroty - New Asset | High | every hour | [`claroty-new-asset.json`](claroty-new-asset.json) |
| Claroty - Policy violation | High | every hour | [`claroty-policy-violation.json`](claroty-policy-violation.json) |
| Claroty - Suspicious activity | High | every hour | [`claroty-suspicious-activity.json`](claroty-suspicious-activity.json) |
| Claroty - Suspicious file transfer | High | every hour | [`claroty-suspicious-file-transfer.json`](claroty-suspicious-file-transfer.json) |
| Claroty - Threat detected | High | every hour | [`claroty-threat-detected.json`](claroty-threat-detected.json) |
