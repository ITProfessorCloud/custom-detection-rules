# Trend Micro Cloud App Security

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Trend%20Micro%20Cloud%20App%20Security/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Trend Micro CAS - DLP violation | High | every 15 minutes | [`trend-micro-cas-dlp-violation.json`](trend-micro-cas-dlp-violation.json) |
| Trend Micro CAS - Infected user | High | every 10 minutes | [`trend-micro-cas-infected-user.json`](trend-micro-cas-infected-user.json) |
| Trend Micro CAS - Multiple infected users | High | every hour | [`trend-micro-cas-multiple-infected-users.json`](trend-micro-cas-multiple-infected-users.json) |
| Trend Micro CAS - Possible phishing mail | Medium | every hour | [`trend-micro-cas-possible-phishing-mail.json`](trend-micro-cas-possible-phishing-mail.json) |
| Trend Micro CAS - Ransomware infection | High | every 5 minutes | [`trend-micro-cas-ransomware-infection.json`](trend-micro-cas-ransomware-infection.json) |
| Trend Micro CAS - Ransomware outbreak | High | every 10 minutes | [`trend-micro-cas-ransomware-outbreak.json`](trend-micro-cas-ransomware-outbreak.json) |
| Trend Micro CAS - Suspicious filename | Medium | every hour | [`trend-micro-cas-suspicious-filename.json`](trend-micro-cas-suspicious-filename.json) |
| Trend Micro CAS - Threat detected and not blocked | High | every 10 minutes | [`trend-micro-cas-threat-detected-and-not-blocked.json`](trend-micro-cas-threat-detected-and-not-blocked.json) |
| Trend Micro CAS - Unexpected file on file share | Medium | every hour | [`trend-micro-cas-unexpected-file-on-file-share.json`](trend-micro-cas-unexpected-file-on-file-share.json) |
| Trend Micro CAS - Unexpected file via mail | Medium | every hour | [`trend-micro-cas-unexpected-file-via-mail.json`](trend-micro-cas-unexpected-file-via-mail.json) |
