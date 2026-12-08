# Snowflake

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Snowflake/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Snowflake - Abnormal query process time | Medium | every hour | [`snowflake-abnormal-query-process-time.json`](snowflake-abnormal-query-process-time.json) |
| Snowflake - Multiple failed queries | High | every hour | [`snowflake-multiple-failed-queries.json`](snowflake-multiple-failed-queries.json) |
| Snowflake - Multiple login failures by user | High | every hour | [`snowflake-multiple-login-failures-by-user.json`](snowflake-multiple-login-failures-by-user.json) |
| Snowflake - Multiple login failures from single IP | High | every hour | [`snowflake-multiple-login-failures-from-single-ip.json`](snowflake-multiple-login-failures-from-single-ip.json) |
| Snowflake - Possible data destraction | Medium | every hour | [`snowflake-possible-data-destraction.json`](snowflake-possible-data-destraction.json) |
| Snowflake - Possible discovery activity | Medium | every hour | [`snowflake-possible-discovery-activity.json`](snowflake-possible-discovery-activity.json) |
| Snowflake - Possible privileges discovery activity | Medium | every hour | [`snowflake-possible-privileges-discovery-activity.json`](snowflake-possible-privileges-discovery-activity.json) |
| Snowflake - Query on sensitive or restricted table | Medium | every hour | [`snowflake-query-on-sensitive-or-restricted-table.json`](snowflake-query-on-sensitive-or-restricted-table.json) |
| Snowflake - Unusual query | Medium | every hour | [`snowflake-unusual-query.json`](snowflake-unusual-query.json) |
| Snowflake - User granted admin privileges | Medium | every hour | [`snowflake-user-granted-admin-privileges.json`](snowflake-user-granted-admin-privileges.json) |
