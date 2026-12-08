# OracleDatabaseAudit

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/OracleDatabaseAudit/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| OracleDBAudit - Connection to database from external IP | Medium | every 30 minutes | [`oracledbaudit-connection-to-database-from-external-ip.json`](oracledbaudit-connection-to-database-from-external-ip.json) |
| OracleDBAudit - Connection to database from unknown IP | Medium | every hour | [`oracledbaudit-connection-to-database-from-unknown-ip.json`](oracledbaudit-connection-to-database-from-unknown-ip.json) |
| OracleDBAudit - Multiple tables dropped in short time | Medium | every 30 minutes | [`oracledbaudit-multiple-tables-dropped-in-short-time.json`](oracledbaudit-multiple-tables-dropped-in-short-time.json) |
| OracleDBAudit - New user account | Low | every 3 hours | [`oracledbaudit-new-user-account.json`](oracledbaudit-new-user-account.json) |
| OracleDBAudit - Query on Sensitive Table | Medium | every 30 minutes | [`oracledbaudit-query-on-sensitive-table.json`](oracledbaudit-query-on-sensitive-table.json) |
| OracleDBAudit - Shutdown Server | Medium | every hour | [`oracledbaudit-shutdown-server.json`](oracledbaudit-shutdown-server.json) |
| OracleDBAudit - SQL injection patterns | Medium | every hour | [`oracledbaudit-sql-injection-patterns.json`](oracledbaudit-sql-injection-patterns.json) |
| OracleDBAudit - Unusual user activity on multiple tables | Medium | every hour | [`oracledbaudit-unusual-user-activity-on-multiple-tables.json`](oracledbaudit-unusual-user-activity-on-multiple-tables.json) |
| OracleDBAudit - User activity after long inactivity time | Medium | every hour | [`oracledbaudit-user-activity-after-long-inactivity-time.json`](oracledbaudit-user-activity-after-long-inactivity-time.json) |
| OracleDBAudit - User connected to database from new IP | Low | every hour | [`oracledbaudit-user-connected-to-database-from-new-ip.json`](oracledbaudit-user-connected-to-database-from-new-ip.json) |
