# NetskopeAlertEvents

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/NetskopeAlertEvents/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Netskope - DLP Incident Spike | High | every hour | [`netskope-dlp-incident-spike.json`](netskope-dlp-incident-spike.json) |
| Netskope - High Severity Alert | High | every hour | [`netskope-high-severity-alert.json`](netskope-high-severity-alert.json) |
| Netskope - Suspicious Application Activity (Low Confidence / Risky App) | Medium | every hour | [`netskope-suspicious-application-activity-low-confidence-risky-ap.json`](netskope-suspicious-application-activity-low-confidence-risky-ap.json) |
