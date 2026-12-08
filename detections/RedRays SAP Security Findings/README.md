# RedRays SAP Security Findings

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/RedRays%20SAP%20Security%20Findings/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| RedRays - ABAP Code Security | High | every 15 minutes | [`redrays-abap-code-security.json`](redrays-abap-code-security.json) |
| RedRays - Cloud Security | High | every 15 minutes | [`redrays-cloud-security.json`](redrays-cloud-security.json) |
| RedRays - Password Security | High | every 15 minutes | [`redrays-password-security.json`](redrays-password-security.json) |
| RedRays - Profile Parameters | Medium | every 15 minutes | [`redrays-profile-parameters.json`](redrays-profile-parameters.json) |
| RedRays - SoD | High | every 15 minutes | [`redrays-sod.json`](redrays-sod.json) |
| RedRays - Vulnerability Assessment | High | every 15 minutes | [`redrays-vulnerability-assessment.json`](redrays-vulnerability-assessment.json) |
