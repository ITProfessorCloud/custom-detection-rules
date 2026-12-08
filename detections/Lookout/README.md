# Lookout

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Lookout/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Lookout - Critical Audit and Policy Changes (v2) | Medium | every 15 minutes | [`lookout-critical-audit-and-policy-changes-v2.json`](lookout-critical-audit-and-policy-changes-v2.json) |
| Lookout - Critical Smishing and Phishing Alerts (v2) | High | every 5 minutes | [`lookout-critical-smishing-and-phishing-alerts-v2.json`](lookout-critical-smishing-and-phishing-alerts-v2.json) |
| Lookout - Device Compliance and Security Status Changes (v2) | Medium | every 10 minutes | [`lookout-device-compliance-and-security-status-changes-v2.json`](lookout-device-compliance-and-security-status-changes-v2.json) |
| Lookout - High Severity Mobile Threats Detected (v2) | High | every 5 minutes | [`lookout-high-severity-mobile-threats-detected-v2.json`](lookout-high-severity-mobile-threats-detected-v2.json) |
| Lookout - New Threat events found. | High | every hour | [`lookout-new-threat-events-found.json`](lookout-new-threat-events-found.json) |
