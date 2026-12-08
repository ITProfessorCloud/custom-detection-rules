# Jamf Protect

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Jamf%20Protect/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Jamf Protect - Alerts | High | every 5 minutes | [`jamf-protect-alerts.json`](jamf-protect-alerts.json) |
| Jamf Protect - Network Threats | Informational | every 5 minutes | [`jamf-protect-network-threats.json`](jamf-protect-network-threats.json) |
| Jamf Protect - Unified Logs | Informational | every 5 minutes | [`jamf-protect-unified-logs.json`](jamf-protect-unified-logs.json) |

## Good to know

- **Jamf Protect - Alerts**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Jamf Protect - Network Threats**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Jamf Protect - Unified Logs**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
