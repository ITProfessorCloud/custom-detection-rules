# Eset Security Management Center

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Eset%20Security%20Management%20Center/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Threats detected by Eset | Low | every 5 minutes | [`threats-detected-by-eset.json`](threats-detected-by-eset.json) |
| Web sites blocked by Eset | Low | every 5 minutes | [`web-sites-blocked-by-eset.json`](web-sites-blocked-by-eset.json) |
