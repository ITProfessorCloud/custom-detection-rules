# Azure Firewall

9 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#azure-firewall).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Azure%20Firewall/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Abnormal Port to Protocol | Medium | every hour | [`abnormal-port-to-protocol.json`](abnormal-port-to-protocol.json) |
| DDoS attack detected | High | every hour | [`ddos-attack-detected.json`](ddos-attack-detected.json) |
| Elevation of Privilege attempt detected | High | every hour | [`elevation-of-privilege-attempt-detected.json`](elevation-of-privilege-attempt-detected.json) |
| High severity malicious activity detected | High | every hour | [`high-severity-malicious-activity-detected.json`](high-severity-malicious-activity-detected.json) |
| Medium severity malicious activity detected | Medium | every hour | [`medium-severity-malicious-activity-detected.json`](medium-severity-malicious-activity-detected.json) |
| Port Scan | Medium | every day | [`port-scan.json`](port-scan.json) |
| Port Sweep | Medium | every hour | [`port-sweep.json`](port-sweep.json) |
| Several deny actions registered | Medium | every hour | [`several-deny-actions-registered.json`](several-deny-actions-registered.json) |
| Web Application attack detected | High | every hour | [`web-application-attack-detected.json`](web-application-attack-detected.json) |

## Good to know

- **Port Sweep**: Its event time comes from `BinTime`.
