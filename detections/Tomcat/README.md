# Tomcat

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Tomcat/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Tomcat - Commands in URI | High | every hour | [`tomcat-commands-in-uri.json`](tomcat-commands-in-uri.json) |
| Tomcat - Known malicious user agent | High | every hour | [`tomcat-known-malicious-user-agent.json`](tomcat-known-malicious-user-agent.json) |
| Tomcat - Multiple client errors from single IP address | Medium | every hour | [`tomcat-multiple-client-errors-from-single-ip-address.json`](tomcat-multiple-client-errors-from-single-ip-address.json) |
| Tomcat - Multiple empty requests from same IP | Medium | every hour | [`tomcat-multiple-empty-requests-from-same-ip.json`](tomcat-multiple-empty-requests-from-same-ip.json) |
| Tomcat - Multiple server errors from single IP address | Medium | every hour | [`tomcat-multiple-server-errors-from-single-ip-address.json`](tomcat-multiple-server-errors-from-single-ip-address.json) |
| Tomcat - Put file and get file from same IP address | Medium | every hour | [`tomcat-put-file-and-get-file-from-same-ip-address.json`](tomcat-put-file-and-get-file-from-same-ip-address.json) |
| Tomcat - Request from localhost IP address | Medium | every hour | [`tomcat-request-from-localhost-ip-address.json`](tomcat-request-from-localhost-ip-address.json) |
| Tomcat - Request to sensitive files | High | every hour | [`tomcat-request-to-sensitive-files.json`](tomcat-request-to-sensitive-files.json) |
| Tomcat - Server errors after multiple requests from same IP | Medium | every hour | [`tomcat-server-errors-after-multiple-requests-from-same-ip.json`](tomcat-server-errors-after-multiple-requests-from-same-ip.json) |
| Tomcat - Sql injection patterns | High | every hour | [`tomcat-sql-injection-patterns.json`](tomcat-sql-injection-patterns.json) |

## Good to know

- **Tomcat - Known malicious user agent**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
