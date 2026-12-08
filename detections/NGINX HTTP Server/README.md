# NGINX HTTP Server

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/NGINX%20HTTP%20Server/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| NGINX - Command in URI | High | every 10 minutes | [`nginx-command-in-uri.json`](nginx-command-in-uri.json) |
| NGINX - Core Dump | High | every 10 minutes | [`nginx-core-dump.json`](nginx-core-dump.json) |
| NGINX - Known malicious user agent | High | every 10 minutes | [`nginx-known-malicious-user-agent.json`](nginx-known-malicious-user-agent.json) |
| NGINX - Multiple client errors from single IP address | Medium | every hour | [`nginx-multiple-client-errors-from-single-ip-address.json`](nginx-multiple-client-errors-from-single-ip-address.json) |
| NGINX - Multiple server errors from single IP address | Medium | every hour | [`nginx-multiple-server-errors-from-single-ip-address.json`](nginx-multiple-server-errors-from-single-ip-address.json) |
| NGINX - Multiple user agents for single source | Medium | every hour | [`nginx-multiple-user-agents-for-single-source.json`](nginx-multiple-user-agents-for-single-source.json) |
| NGINX - Private IP address in URL | Medium | every hour | [`nginx-private-ip-address-in-url.json`](nginx-private-ip-address-in-url.json) |
| NGINX - Put file and get file from same IP address | Medium | every hour | [`nginx-put-file-and-get-file-from-same-ip-address.json`](nginx-put-file-and-get-file-from-same-ip-address.json) |
| NGINX - Request to sensitive files | Medium | every hour | [`nginx-request-to-sensitive-files.json`](nginx-request-to-sensitive-files.json) |
| NGINX - Sql injection patterns | High | every 10 minutes | [`nginx-sql-injection-patterns.json`](nginx-sql-injection-patterns.json) |

## Good to know

- **NGINX - Core Dump**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
