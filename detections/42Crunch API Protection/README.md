# 42Crunch API Protection

11 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/42Crunch%20API%20Protection/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| API - Account Takeover | High | every 5 minutes | [`api-account-takeover.json`](api-account-takeover.json) |
| API - Anomaly Detection | Low | every 5 minutes | [`api-anomaly-detection.json`](api-anomaly-detection.json) |
| API - API Scraping | High | every 5 minutes | [`api-api-scraping.json`](api-api-scraping.json) |
| API - BOLA | Medium | every 5 minutes | [`api-bola.json`](api-bola.json) |
| API - Invalid host access | Low | every 5 minutes | [`api-invalid-host-access.json`](api-invalid-host-access.json) |
| API - JWT validation | Low | every 5 minutes | [`api-jwt-validation.json`](api-jwt-validation.json) |
| API - Kiterunner detection | Medium | every 5 minutes | [`api-kiterunner-detection.json`](api-kiterunner-detection.json) |
| API - Password Cracking | High | every 5 minutes | [`api-password-cracking.json`](api-password-cracking.json) |
| API - Rate limiting | Low | every day | [`api-rate-limiting.json`](api-rate-limiting.json) |
| API - Rate limiting | Medium | every 5 minutes | [`api-rate-limiting-2.json`](api-rate-limiting-2.json) |
| API - Suspicious Login | High | every 5 minutes | [`api-suspicious-login.json`](api-suspicious-login.json) |
