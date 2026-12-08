# ContrastADR

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ContrastADR/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Contrast ADR - DLP SQL Injection Correlation | High | every 5 minutes | [`contrast-adr-dlp-sql-injection-correlation.json`](contrast-adr-dlp-sql-injection-correlation.json) |
| Contrast ADR - EDR Alert Correlation | Medium | every 5 minutes | [`contrast-adr-edr-alert-correlation.json`](contrast-adr-edr-alert-correlation.json) |
| Contrast ADR - Exploited Attack Event | High | every 5 minutes | [`contrast-adr-exploited-attack-event.json`](contrast-adr-exploited-attack-event.json) |
| Contrast ADR - Exploited Attack in Production | High | every 5 minutes | [`contrast-adr-exploited-attack-in-production.json`](contrast-adr-exploited-attack-in-production.json) |
| Contrast ADR - Security Incident Alert | Medium | every 5 minutes | [`contrast-adr-security-incident-alert.json`](contrast-adr-security-incident-alert.json) |
| Contrast ADR - WAF Alert Correlation | Medium | every 5 minutes | [`contrast-adr-waf-alert-correlation.json`](contrast-adr-waf-alert-correlation.json) |
