# Vectra AI Detect

7 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Vectra%20AI%20Detect/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Vectra Account's Behaviors | Informational | every 5 minutes | [`vectra-account-s-behaviors.json`](vectra-account-s-behaviors.json) |
| Vectra AI Detect - Detections with High Severity | High | every 5 minutes | [`vectra-ai-detect-detections-with-high-severity.json`](vectra-ai-detect-detections-with-high-severity.json) |
| Vectra AI Detect - New Campaign Detected | Medium | every 5 minutes | [`vectra-ai-detect-new-campaign-detected.json`](vectra-ai-detect-new-campaign-detected.json) |
| Vectra AI Detect - Suspected Compromised Account | Informational | every 5 minutes | [`vectra-ai-detect-suspected-compromised-account.json`](vectra-ai-detect-suspected-compromised-account.json) |
| Vectra AI Detect - Suspected Compromised Host | Informational | every 5 minutes | [`vectra-ai-detect-suspected-compromised-host.json`](vectra-ai-detect-suspected-compromised-host.json) |
| Vectra AI Detect - Suspicious Behaviors by Category | Informational | every 5 minutes | [`vectra-ai-detect-suspicious-behaviors-by-category.json`](vectra-ai-detect-suspicious-behaviors-by-category.json) |
| Vectra Host's Behaviors | Informational | every 5 minutes | [`vectra-host-s-behaviors.json`](vectra-host-s-behaviors.json) |
