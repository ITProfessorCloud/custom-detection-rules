# Cisco SD-WAN

3 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#cisco-sd-wan).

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
| Cisco SDWAN - Maleware Events | High | every 3 hours | [`cisco-sdwan-maleware-events.json`](cisco-sdwan-maleware-events.json) |
| Cisco SDWAN - Monitor Critical IPs | High | every 3 hours | [`cisco-sdwan-monitor-critical-ips.json`](cisco-sdwan-monitor-critical-ips.json) |
