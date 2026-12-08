# Zscaler Internet Access

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Zscaler%20Internet%20Access/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Discord CDN Risky File Download | Medium | every day | [`discord-cdn-risky-file-download.json`](discord-cdn-risky-file-download.json) |
| Request for single resource on domain | Low | every day | [`request-for-single-resource-on-domain.json`](request-for-single-resource-on-domain.json) |
