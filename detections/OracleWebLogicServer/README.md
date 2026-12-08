# OracleWebLogicServer

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/OracleWebLogicServer/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Oracle - Command in URI | High | every 15 minutes | [`oracle-command-in-uri.json`](oracle-command-in-uri.json) |
| Oracle - Malicious user agent | High | every 15 minutes | [`oracle-malicious-user-agent.json`](oracle-malicious-user-agent.json) |
| Oracle - Multiple client errors from single IP | Medium | every hour | [`oracle-multiple-client-errors-from-single-ip.json`](oracle-multiple-client-errors-from-single-ip.json) |
| Oracle - Multiple server errors from single IP | Medium | every hour | [`oracle-multiple-server-errors-from-single-ip.json`](oracle-multiple-server-errors-from-single-ip.json) |
| Oracle - Multiple user agents for single source | Medium | every hour | [`oracle-multiple-user-agents-for-single-source.json`](oracle-multiple-user-agents-for-single-source.json) |
| Oracle - Oracle WebLogic Exploit CVE-2021-2109 | High | every 10 minutes | [`oracle-oracle-weblogic-exploit-cve-2021-2109.json`](oracle-oracle-weblogic-exploit-cve-2021-2109.json) |
| Oracle - Private IP in URL | Medium | every hour | [`oracle-private-ip-in-url.json`](oracle-private-ip-in-url.json) |
| Oracle - Put file and get file from same IP address | Medium | every hour | [`oracle-put-file-and-get-file-from-same-ip-address.json`](oracle-put-file-and-get-file-from-same-ip-address.json) |
| Oracle - Put suspicious file | Medium | every hour | [`oracle-put-suspicious-file.json`](oracle-put-suspicious-file.json) |
| Oracle - Request to sensitive files | High | every 15 minutes | [`oracle-request-to-sensitive-files.json`](oracle-request-to-sensitive-files.json) |
