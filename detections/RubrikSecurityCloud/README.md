# RubrikSecurityCloud

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/RubrikSecurityCloud/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Create Incident for Classification events for non DSPM license users | Medium | every 5 minutes | [`create-incident-for-classification-events-for-non-dspm-license-u.json`](create-incident-for-classification-events-for-non-dspm-license-u.json) |
| Create Incident for Data Security Violation events for DSPM license users | Medium | every 5 minutes | [`create-incident-for-data-security-violation-events-for-dspm-lice.json`](create-incident-for-data-security-violation-events-for-dspm-lice.json) |
| Create Incident for Identity Security Violation and Identity Alerts events for IR violations | Medium | every 5 minutes | [`create-incident-for-identity-security-violation-and-identity-ale.json`](create-incident-for-identity-security-violation-and-identity-ale.json) |
| Rubrik Critical Anomaly | Medium | every 10 minutes | [`rubrik-critical-anomaly.json`](rubrik-critical-anomaly.json) |
| Rubrik Threat Monitoring | Medium | every 10 minutes | [`rubrik-threat-monitoring.json`](rubrik-threat-monitoring.json) |

## Good to know

- **Create Incident for Classification events for non DSPM license users**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Create Incident for Data Security Violation events for DSPM license users**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Create Incident for Identity Security Violation and Identity Alerts events for IR violations**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Rubrik Critical Anomaly**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Rubrik Threat Monitoring**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
