# Network Session Essentials

5 rules, ready for Defender. 4 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#network-session-essentials).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Network%20Session%20Essentials/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Anomaly found in Network Session Traffic (ASIM Network Session schema) | Medium | every day | [`anomaly-found-in-network-session-traffic-asim-network-session-sc.json`](anomaly-found-in-network-session-traffic-asim-network-session-sc.json) |
| Anomaly in SMB Traffic(ASIM Network Session schema) | Medium | every day | [`anomaly-in-smb-traffic-asim-network-session-schema.json`](anomaly-in-smb-traffic-asim-network-session-schema.json) |
| Network Port Sweep from External Network (ASIM Network Session schema) | High | every hour | [`network-port-sweep-from-external-network-asim-network-session-sc.json`](network-port-sweep-from-external-network-asim-network-session-sc.json) |
| Port scan detected (ASIM Network Session schema) | Medium | every hour | [`port-scan-detected-asim-network-session-schema.json`](port-scan-detected-asim-network-session-schema.json) |
| Remote Desktop Network Brute force (ASIM Network Session schema) | Medium | every hour | [`remote-desktop-network-brute-force-asim-network-session-schema.json`](remote-desktop-network-brute-force-asim-network-session-schema.json) |

## Good to know

- **Anomaly found in Network Session Traffic (ASIM Network Session schema)**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Network Port Sweep from External Network (ASIM Network Session schema)**: The alert’s IP address comes from `SrcIpAddr`. Sentinel didn’t map one, so the converter picked the obvious column.
