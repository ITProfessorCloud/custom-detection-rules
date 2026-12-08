# MaturityModelForEventLogManagementM2131

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/MaturityModelForEventLogManagementM2131/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| M2131_AssetStoppedLogging | Medium | every day | [`m2131-assetstoppedlogging.json`](m2131-assetstoppedlogging.json) |
| M2131_DataConnectorAddedChangedRemoved | Medium | every day | [`m2131-dataconnectoraddedchangedremoved.json`](m2131-dataconnectoraddedchangedremoved.json) |
| M2131_EventLogManagementPostureChanged_EL0 | Medium | every day | [`m2131-eventlogmanagementposturechanged-el0.json`](m2131-eventlogmanagementposturechanged-el0.json) |
| M2131_EventLogManagementPostureChanged_EL1 | Medium | every day | [`m2131-eventlogmanagementposturechanged-el1.json`](m2131-eventlogmanagementposturechanged-el1.json) |
| M2131_EventLogManagementPostureChanged_EL2 | Medium | every day | [`m2131-eventlogmanagementposturechanged-el2.json`](m2131-eventlogmanagementposturechanged-el2.json) |
| M2131_EventLogManagementPostureChanged_EL3 | Medium | every day | [`m2131-eventlogmanagementposturechanged-el3.json`](m2131-eventlogmanagementposturechanged-el3.json) |
| M2131_LogRetentionLessThan1Year | Medium | every day | [`m2131-logretentionlessthan1year.json`](m2131-logretentionlessthan1year.json) |
| M2131_RecommendedDatatableUnhealthy | Medium | every day | [`m2131-recommendeddatatableunhealthy.json`](m2131-recommendeddatatableunhealthy.json) |
