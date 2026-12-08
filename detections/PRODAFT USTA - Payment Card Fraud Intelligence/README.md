# PRODAFT USTA - Payment Card Fraud Intelligence

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PRODAFT%20USTA%20-%20Payment%20Card%20Fraud%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| PRODAFT USTA - Non-expired payment card exposed | High | every hour | [`prodaft-usta-non-expired-payment-card-exposed.json`](prodaft-usta-non-expired-payment-card-exposed.json) |
| PRODAFT USTA - Payment card exposed | Medium | every hour | [`prodaft-usta-payment-card-exposed.json`](prodaft-usta-payment-card-exposed.json) |

## Good to know

- **PRODAFT USTA - Non-expired payment card exposed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **PRODAFT USTA - Payment card exposed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
