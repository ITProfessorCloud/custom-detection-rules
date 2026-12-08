# CrowdStrike Falcon Endpoint Protection

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CrowdStrike%20Falcon%20Endpoint%20Protection/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Common Event Format (CEF) via AMA - Critical or High Severity Detections by User | High | every hour | [`common-event-format-cef-via-ama-critical-or-high-severity-detect.json`](common-event-format-cef-via-ama-critical-or-high-severity-detect.json) |
| Common Event Format (CEF) via AMA - Critical Severity Detection | High | every hour | [`common-event-format-cef-via-ama-critical-severity-detection.json`](common-event-format-cef-via-ama-critical-severity-detection.json) |
