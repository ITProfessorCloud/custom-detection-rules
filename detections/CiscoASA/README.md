# CiscoASA

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CiscoASA/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cisco ASA - average attack detection rate increase | Low | every hour | [`cisco-asa-average-attack-detection-rate-increase.json`](cisco-asa-average-attack-detection-rate-increase.json) |
| Cisco ASA - Possible Data Exfiltration Detection | Medium | every hour | [`cisco-asa-possible-data-exfiltration-detection.json`](cisco-asa-possible-data-exfiltration-detection.json) |
| Cisco ASA - threat detection message fired | Medium | every hour | [`cisco-asa-threat-detection-message-fired.json`](cisco-asa-threat-detection-message-fired.json) |
