# Palo Alto Cortex XDR

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Palo%20Alto%20Cortex%20XDR/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cortex XDR Incident - High | High | every 5 minutes | [`cortex-xdr-incident-high-2.json`](cortex-xdr-incident-high-2.json) |
| Cortex XDR Incident - Low | Low | every 5 minutes | [`cortex-xdr-incident-low-2.json`](cortex-xdr-incident-low-2.json) |
| Cortex XDR Incident - Medium | Medium | every 5 minutes | [`cortex-xdr-incident-medium-2.json`](cortex-xdr-incident-medium-2.json) |
