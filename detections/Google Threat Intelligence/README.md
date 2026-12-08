# Google Threat Intelligence

7 rules, ready for Defender. 7 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#google-threat-intelligence).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Google%20Threat%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Google Threat Intelligence - Threat Hunting Domain | Medium | every 30 minutes | [`google-threat-intelligence-threat-hunting-domain.json`](google-threat-intelligence-threat-hunting-domain.json) |
| Google Threat Intelligence - Threat Hunting IP | Medium | every 30 minutes | [`google-threat-intelligence-threat-hunting-ip.json`](google-threat-intelligence-threat-hunting-ip.json) |
| Google Threat Intelligence - Threat Hunting Url | Medium | every 30 minutes | [`google-threat-intelligence-threat-hunting-url.json`](google-threat-intelligence-threat-hunting-url.json) |
| GTI - Actively Exploited Vulnerability Detected | High | every 10 minutes | [`gti-actively-exploited-vulnerability-detected.json`](gti-actively-exploited-vulnerability-detected.json) |
| GTI - CISA Known Exploited Vulnerability Detected | High | every 10 minutes | [`gti-cisa-known-exploited-vulnerability-detected.json`](gti-cisa-known-exploited-vulnerability-detected.json) |
| GTI - Critical CVSS Score Vulnerability Detected | High | every 10 minutes | [`gti-critical-cvss-score-vulnerability-detected.json`](gti-critical-cvss-score-vulnerability-detected.json) |
| GTI - Zero-Day Vulnerability Detected | High | every 10 minutes | [`gti-zero-day-vulnerability-detected.json`](gti-zero-day-vulnerability-detected.json) |
