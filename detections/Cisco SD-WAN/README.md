# Cisco SD-WAN

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cisco%20SD-WAN/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cisco SDWAN - Intrusion Events | High | every 3 hours | [`cisco-sdwan-intrusion-events.json`](cisco-sdwan-intrusion-events.json) |
| Cisco SDWAN - IPS Event Threshold | High | every 3 hours | [`cisco-sdwan-ips-event-threshold.json`](cisco-sdwan-ips-event-threshold.json) |
| Cisco SDWAN - Maleware Events | High | every 3 hours | [`cisco-sdwan-maleware-events.json`](cisco-sdwan-maleware-events.json) |
| Cisco SDWAN - Monitor Critical IPs | High | every 3 hours | [`cisco-sdwan-monitor-critical-ips.json`](cisco-sdwan-monitor-critical-ips.json) |

## Good to know

- **Cisco SDWAN - IPS Event Threshold**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
