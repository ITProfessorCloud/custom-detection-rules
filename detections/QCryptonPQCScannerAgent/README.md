# QCryptonPQCScannerAgent

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/QCryptonPQCScannerAgent/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Appliance certificate expiring within 30 days with classical algorithm | Medium | every day | [`appliance-certificate-expiring-within-30-days-with-classical-alg.json`](appliance-certificate-expiring-within-30-days-with-classical-alg.json) |
| High-risk internal endpoint with critical quantum vulnerability | High | every hour | [`high-risk-internal-endpoint-with-critical-quantum-vulnerability.json`](high-risk-internal-endpoint-with-critical-quantum-vulnerability.json) |
| Internal endpoint using TLS protocol below 1.3 | Medium | every day | [`internal-endpoint-using-tls-protocol-below-1-3.json`](internal-endpoint-using-tls-protocol-below-1-3.json) |
| Network appliance serving quantum-vulnerable certificate | High | every hour | [`network-appliance-serving-quantum-vulnerable-certificate.json`](network-appliance-serving-quantum-vulnerable-certificate.json) |
| New quantum-vulnerable appliance or internal resource appeared | Informational | every day | [`new-quantum-vulnerable-appliance-or-internal-resource-appeared.json`](new-quantum-vulnerable-appliance-or-internal-resource-appeared.json) |
| PQC-ready appliance detected -- quantum-safe posture confirmed | Informational | every day | [`pqc-ready-appliance-detected-quantum-safe-posture-confirmed.json`](pqc-ready-appliance-detected-quantum-safe-posture-confirmed.json) |
