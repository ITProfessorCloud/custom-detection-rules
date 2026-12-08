# Check Point Cyberint Alerts

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Check%20Point%20Cyberint%20Alerts/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Check Point Exposure Management - Alert Ingestion Anomaly | Medium | every hour | [`check-point-exposure-management-alert-ingestion-anomaly.json`](check-point-exposure-management-alert-ingestion-anomaly.json) |
| Check Point Exposure Management - Argos alerts to incidents | Medium | every 5 minutes | [`check-point-exposure-management-argos-alerts-to-incidents.json`](check-point-exposure-management-argos-alerts-to-incidents.json) |

## Good to know

- **Check Point Exposure Management - Alert Ingestion Anomaly**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Check Point Exposure Management - Argos alerts to incidents**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
