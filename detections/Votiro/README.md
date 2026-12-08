# Votiro

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Votiro/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Votiro - File Blocked from Connector | Low | every 10 minutes | [`votiro-file-blocked-from-connector.json`](votiro-file-blocked-from-connector.json) |
| Votiro - File Blocked in Email | Low | every 10 minutes | [`votiro-file-blocked-in-email.json`](votiro-file-blocked-in-email.json) |
