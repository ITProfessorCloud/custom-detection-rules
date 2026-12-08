# Cyfirma Attack Surface

11 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#cyfirma-attack-surface).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyfirma%20Attack%20Surface/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CYFIRMA - Attack Surface - Cloud Weakness High Rule | High | every 5 minutes | [`cyfirma-attack-surface-cloud-weakness-high-rule.json`](cyfirma-attack-surface-cloud-weakness-high-rule.json) |
| CYFIRMA - Attack Surface - Cloud Weakness Medium Rule | Medium | every 5 minutes | [`cyfirma-attack-surface-cloud-weakness-medium-rule.json`](cyfirma-attack-surface-cloud-weakness-medium-rule.json) |
| CYFIRMA - Attack Surface - Configuration High Rule | High | every 5 minutes | [`cyfirma-attack-surface-configuration-high-rule.json`](cyfirma-attack-surface-configuration-high-rule.json) |
| CYFIRMA - Attack Surface - Configuration Medium Rule | Medium | every 5 minutes | [`cyfirma-attack-surface-configuration-medium-rule.json`](cyfirma-attack-surface-configuration-medium-rule.json) |
| CYFIRMA - Attack Surface - Domain/IP Vulnerability Exposure High Rule | High | every 5 minutes | [`cyfirma-attack-surface-domain-ip-vulnerability-exposure-high-rul.json`](cyfirma-attack-surface-domain-ip-vulnerability-exposure-high-rul.json) |
| CYFIRMA - Attack Surface - Domain/IP Vulnerability Exposure Medium Rule | Medium | every 5 minutes | [`cyfirma-attack-surface-domain-ip-vulnerability-exposure-medium-r.json`](cyfirma-attack-surface-domain-ip-vulnerability-exposure-medium-r.json) |
| CYFIRMA - Attack Surface - Malicious Domain/IP Reputation High Rule | High | every 5 minutes | [`cyfirma-attack-surface-malicious-domain-ip-reputation-high-rule.json`](cyfirma-attack-surface-malicious-domain-ip-reputation-high-rule.json) |
| CYFIRMA - Attack Surface - Malicious Domain/IP Reputation Medium Rule | Medium | every 5 minutes | [`cyfirma-attack-surface-malicious-domain-ip-reputation-medium-rul.json`](cyfirma-attack-surface-malicious-domain-ip-reputation-medium-rul.json) |
| CYFIRMA - Attack Surface - Open Ports High Rule | High | every 5 minutes | [`cyfirma-attack-surface-open-ports-high-rule.json`](cyfirma-attack-surface-open-ports-high-rule.json) |
| CYFIRMA - Attack Surface - Open Ports Medium Rule | Medium | every 5 minutes | [`cyfirma-attack-surface-open-ports-medium-rule.json`](cyfirma-attack-surface-open-ports-medium-rule.json) |
| CYFIRMA - Attack Surface - Weak Certificate Exposure - High Rule | High | every 5 minutes | [`cyfirma-attack-surface-weak-certificate-exposure-high-rule.json`](cyfirma-attack-surface-weak-certificate-exposure-high-rule.json) |
