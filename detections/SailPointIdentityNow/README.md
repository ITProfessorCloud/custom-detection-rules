# SailPointIdentityNow

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SailPointIdentityNow/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| SailPointIdentityNowAlertForTriggers | Informational | every day | [`sailpointidentitynowalertfortriggers.json`](sailpointidentitynowalertfortriggers.json) |
| SailPointIdentityNowEventType | High | every day | [`sailpointidentitynoweventtype.json`](sailpointidentitynoweventtype.json) |
| SailPointIdentityNowEventTypeTechnicalName | High | every day | [`sailpointidentitynoweventtypetechnicalname.json`](sailpointidentitynoweventtypetechnicalname.json) |
| SailPointIdentityNowFailedEvents | High | every day | [`sailpointidentitynowfailedevents.json`](sailpointidentitynowfailedevents.json) |
| SailPointIdentityNowFailedEventsBasedOnTime | High | every day | [`sailpointidentitynowfailedeventsbasedontime.json`](sailpointidentitynowfailedeventsbasedontime.json) |
| SailPointIdentityNowUserWithFailedEvent | High | every day | [`sailpointidentitynowuserwithfailedevent.json`](sailpointidentitynowuserwithfailedevent.json) |
