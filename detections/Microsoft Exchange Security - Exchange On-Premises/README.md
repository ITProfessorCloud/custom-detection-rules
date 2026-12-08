# Microsoft Exchange Security - Exchange On-Premises

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Exchange%20Security%20-%20Exchange%20On-Premises/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Server Oriented Cmdlet And User Oriented Cmdlet used | High | every day | [`server-oriented-cmdlet-and-user-oriented-cmdlet-used.json`](server-oriented-cmdlet-and-user-oriented-cmdlet-used.json) |
| VIP Mailbox manipulation | Medium | every 30 minutes | [`vip-mailbox-manipulation.json`](vip-mailbox-manipulation.json) |
