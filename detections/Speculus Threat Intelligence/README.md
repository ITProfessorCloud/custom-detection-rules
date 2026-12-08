# Speculus Threat Intelligence

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Speculus%20Threat%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Speculus - Network traffic to or from high-risk IP indicator | High | every hour | [`speculus-network-traffic-to-or-from-high-risk-ip-indicator.json`](speculus-network-traffic-to-or-from-high-risk-ip-indicator.json) |
| Speculus - Sign-in attempt from high-risk IP indicator | High | every hour | [`speculus-sign-in-attempt-from-high-risk-ip-indicator.json`](speculus-sign-in-attempt-from-high-risk-ip-indicator.json) |
| Speculus - Threat intelligence feed outage | Informational | every 6 hours | [`speculus-threat-intelligence-feed-outage.json`](speculus-threat-intelligence-feed-outage.json) |

## Good to know

- **Speculus - Threat intelligence feed outage**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
