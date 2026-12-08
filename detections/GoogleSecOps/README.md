# GoogleSecOps

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/GoogleSecOps/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Google SecOps - Detection Alerts | Medium | every 10 minutes | [`google-secops-detection-alerts.json`](google-secops-detection-alerts.json) |
| Google SecOps - GCTI Threat Intelligence Finding | High | every 10 minutes | [`google-secops-gcti-threat-intelligence-finding.json`](google-secops-gcti-threat-intelligence-finding.json) |
| Google SecOps - Multi-Event Correlated Alert | High | every 10 minutes | [`google-secops-multi-event-correlated-alert.json`](google-secops-multi-event-correlated-alert.json) |
| Google SecOps - Single-Event Alert | High | every 10 minutes | [`google-secops-single-event-alert.json`](google-secops-single-event-alert.json) |
