# Vaikora-Sentinel

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Vaikora-Sentinel/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Vaikora - Agent policy violation | Medium | every 15 minutes | [`vaikora-agent-policy-violation.json`](vaikora-agent-policy-violation.json) |
| Vaikora - Behavioral anomaly detected | Medium | every 30 minutes | [`vaikora-behavioral-anomaly-detected.json`](vaikora-behavioral-anomaly-detected.json) |
| Vaikora - High severity AI agent action detected | High | every hour | [`vaikora-high-severity-ai-agent-action-detected.json`](vaikora-high-severity-ai-agent-action-detected.json) |
