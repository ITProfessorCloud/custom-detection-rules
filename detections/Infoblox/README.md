# Infoblox

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Infoblox/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Infoblox - IQ for TD Detected Insights - API Source | Medium | every day | [`infoblox-iq-for-td-detected-insights-api-source.json`](infoblox-iq-for-td-detected-insights-api-source.json) |
| Infoblox - IQ for TD Insight Detected - CDC Source | Medium | every day | [`infoblox-iq-for-td-insight-detected-cdc-source.json`](infoblox-iq-for-td-insight-detected-cdc-source.json) |

## Good to know

- **Infoblox - IQ for TD Detected Insights - API Source**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
