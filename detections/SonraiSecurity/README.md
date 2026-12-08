# SonraiSecurity

9 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SonraiSecurity/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| New Sonrai Ticket | Medium | every 5 minutes | [`new-sonrai-ticket.json`](new-sonrai-ticket.json) |
| Sonrai Ticket Assigned | Medium | every 5 minutes | [`sonrai-ticket-assigned.json`](sonrai-ticket-assigned.json) |
| Sonrai Ticket Closed | Low | every 5 minutes | [`sonrai-ticket-closed.json`](sonrai-ticket-closed.json) |
| Sonrai Ticket Escalation Executed | Medium | every 5 minutes | [`sonrai-ticket-escalation-executed.json`](sonrai-ticket-escalation-executed.json) |
| Sonrai Ticket Escalation Executed | Medium | every 5 minutes | [`sonrai-ticket-escalation-executed-2.json`](sonrai-ticket-escalation-executed-2.json) |
| Sonrai Ticket Reopened | Medium | every 5 minutes | [`sonrai-ticket-reopened.json`](sonrai-ticket-reopened.json) |
| Sonrai Ticket Risk Accepted | Medium | every 5 minutes | [`sonrai-ticket-risk-accepted.json`](sonrai-ticket-risk-accepted.json) |
| Sonrai Ticket Snoozed | Medium | every 5 minutes | [`sonrai-ticket-snoozed.json`](sonrai-ticket-snoozed.json) |
| Sonrai Ticket Updated | Medium | every 5 minutes | [`sonrai-ticket-updated.json`](sonrai-ticket-updated.json) |
