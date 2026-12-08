# Google Threat Intelligence

14 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Google%20Threat%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Google Threat Intelligence - Threat Hunting Domain | Medium | every 30 minutes | [`google-threat-intelligence-threat-hunting-domain.json`](google-threat-intelligence-threat-hunting-domain.json) |
| Google Threat Intelligence - Threat Hunting Hash | Medium | every 30 minutes | [`google-threat-intelligence-threat-hunting-hash.json`](google-threat-intelligence-threat-hunting-hash.json) |
| Google Threat Intelligence - Threat Hunting IP | Medium | every 30 minutes | [`google-threat-intelligence-threat-hunting-ip.json`](google-threat-intelligence-threat-hunting-ip.json) |
| Google Threat Intelligence - Threat Hunting Url | Medium | every 30 minutes | [`google-threat-intelligence-threat-hunting-url.json`](google-threat-intelligence-threat-hunting-url.json) |
| GTI - Actively Exploited Vulnerability Detected | High | every 10 minutes | [`gti-actively-exploited-vulnerability-detected.json`](gti-actively-exploited-vulnerability-detected.json) |
| GTI - CISA Known Exploited Vulnerability Detected | High | every 10 minutes | [`gti-cisa-known-exploited-vulnerability-detected.json`](gti-cisa-known-exploited-vulnerability-detected.json) |
| GTI - Critical CVSS Score Vulnerability Detected | High | every 10 minutes | [`gti-critical-cvss-score-vulnerability-detected.json`](gti-critical-cvss-score-vulnerability-detected.json) |
| GTI - Data Leak Alert Detected | High | every 5 minutes | [`gti-data-leak-alert-detected.json`](gti-data-leak-alert-detected.json) |
| GTI - High and Critical Priority Alerts | High | every 5 minutes | [`gti-high-and-critical-priority-alerts.json`](gti-high-and-critical-priority-alerts.json) |
| GTI - High Relevance Alert Detected | High | every 5 minutes | [`gti-high-relevance-alert-detected.json`](gti-high-relevance-alert-detected.json) |
| GTI - Initial Access Broker Alert Detected | High | every 5 minutes | [`gti-initial-access-broker-alert-detected.json`](gti-initial-access-broker-alert-detected.json) |
| GTI - Insider Threat Alert Detected | High | every 5 minutes | [`gti-insider-threat-alert-detected.json`](gti-insider-threat-alert-detected.json) |
| GTI - Zero-Day Vulnerability Detected | High | every 10 minutes | [`gti-zero-day-vulnerability-detected.json`](gti-zero-day-vulnerability-detected.json) |
| GTI Relevance System Alert - Incident by Alert ID | Medium | every 5 minutes | [`gti-relevance-system-alert-incident-by-alert-id.json`](gti-relevance-system-alert-incident-by-alert-id.json) |

## Good to know

- **Google Threat Intelligence - Threat Hunting Hash**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **GTI - Data Leak Alert Detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **GTI - High and Critical Priority Alerts**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **GTI - High Relevance Alert Detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **GTI - Initial Access Broker Alert Detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **GTI - Insider Threat Alert Detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **GTI Relevance System Alert - Incident by Alert ID**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
