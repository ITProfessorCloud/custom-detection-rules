# PRODAFT USTA - Account Takeover Prevention

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PRODAFT%20USTA%20-%20Account%20Takeover%20Prevention/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| PRODAFT USTA - Compromised credential used in successful sign-in | High | every hour | [`prodaft-usta-compromised-credential-used-in-successful-sign-in.json`](prodaft-usta-compromised-credential-used-in-successful-sign-in.json) |
| PRODAFT USTA - Corporate credential compromised | High | every hour | [`prodaft-usta-corporate-credential-compromised.json`](prodaft-usta-corporate-credential-compromised.json) |
