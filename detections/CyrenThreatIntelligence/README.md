# CyrenThreatIntelligence

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CyrenThreatIntelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cyren Feed Outage Detection | Medium | every hour | [`cyren-feed-outage-detection.json`](cyren-feed-outage-detection.json) |
| Cyren High-Risk IP Indicators | High | every hour | [`cyren-high-risk-ip-indicators.json`](cyren-high-risk-ip-indicators.json) |
| Cyren High-Risk URL Indicators | High | every hour | [`cyren-high-risk-url-indicators.json`](cyren-high-risk-url-indicators.json) |

## Good to know

- **Cyren Feed Outage Detection**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
