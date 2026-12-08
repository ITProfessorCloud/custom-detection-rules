# Morphisec

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Morphisec/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Critical Severity Incident | High | every 10 minutes | [`critical-severity-incident.json`](critical-severity-incident.json) |
| Device Alert Surge | High | every hour | [`device-alert-surge.json`](device-alert-surge.json) |
| Process-Level Anomaly | Medium | every day | [`process-level-anomaly.json`](process-level-anomaly.json) |

## Good to know

- **Process-Level Anomaly**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
