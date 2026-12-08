# Azure SQL Database solution for sentinel

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Azure%20SQL%20Database%20solution%20for%20sentinel/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Affected rows stateful anomaly on database | Medium | every hour | [`affected-rows-stateful-anomaly-on-database.json`](affected-rows-stateful-anomaly-on-database.json) |
| Credential errors stateful anomaly on database | Medium | every hour | [`credential-errors-stateful-anomaly-on-database.json`](credential-errors-stateful-anomaly-on-database.json) |
| Drop attempts stateful anomaly on database | Medium | every hour | [`drop-attempts-stateful-anomaly-on-database.json`](drop-attempts-stateful-anomaly-on-database.json) |
| Execution attempts stateful anomaly on database | Medium | every hour | [`execution-attempts-stateful-anomaly-on-database.json`](execution-attempts-stateful-anomaly-on-database.json) |
| Firewall errors stateful anomaly on database | Medium | every hour | [`firewall-errors-stateful-anomaly-on-database.json`](firewall-errors-stateful-anomaly-on-database.json) |
| Firewall rule manipulation attempts stateful anomaly on database | Medium | every hour | [`firewall-rule-manipulation-attempts-stateful-anomaly-on-database.json`](firewall-rule-manipulation-attempts-stateful-anomaly-on-database.json) |
| OLE object manipulation attempts stateful anomaly on database | Medium | every hour | [`ole-object-manipulation-attempts-stateful-anomaly-on-database.json`](ole-object-manipulation-attempts-stateful-anomaly-on-database.json) |
| Outgoing connection attempts stateful anomaly on database | Medium | every hour | [`outgoing-connection-attempts-stateful-anomaly-on-database.json`](outgoing-connection-attempts-stateful-anomaly-on-database.json) |
| Response rows stateful anomaly on database | Medium | every hour | [`response-rows-stateful-anomaly-on-database.json`](response-rows-stateful-anomaly-on-database.json) |
| Syntax errors stateful anomaly on database | Medium | every hour | [`syntax-errors-stateful-anomaly-on-database.json`](syntax-errors-stateful-anomaly-on-database.json) |
