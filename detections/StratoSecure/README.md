# StratoSecure

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/StratoSecure/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| BOLA Finding with API Traffic Anomaly | High | every hour | [`bola-finding-with-api-traffic-anomaly.json`](bola-finding-with-api-traffic-anomaly.json) |
| Critical Finding Overdue on Internet-Facing App | High | every day | [`critical-finding-overdue-on-internet-facing-app.json`](critical-finding-overdue-on-internet-facing-app.json) |
| PCI App with Open Findings Before Audit Window | High | every day | [`pci-app-with-open-findings-before-audit-window.json`](pci-app-with-open-findings-before-audit-window.json) |
| SAST Auth Finding Correlated with Brute Force | High | every hour | [`sast-auth-finding-correlated-with-brute-force.json`](sast-auth-finding-correlated-with-brute-force.json) |
| Secret Exposure with Anomalous SPN Sign-In | High | every hour | [`secret-exposure-with-anomalous-spn-sign-in.json`](secret-exposure-with-anomalous-spn-sign-in.json) |
| Unauthenticated API Endpoint with Sensitive Data | High | every 3 hours | [`unauthenticated-api-endpoint-with-sensitive-data.json`](unauthenticated-api-endpoint-with-sensitive-data.json) |

## Good to know

- **Critical Finding Overdue on Internet-Facing App**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **PCI App with Open Findings Before Audit Window**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
