# ApacheHTTPServer

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ApacheHTTPServer/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Apache - Apache 2.4.49 flaw CVE-2021-41773 | High | every 10 minutes | [`apache-apache-2-4-49-flaw-cve-2021-41773.json`](apache-apache-2-4-49-flaw-cve-2021-41773.json) |
| Apache - Command in URI | High | every 15 minutes | [`apache-command-in-uri.json`](apache-command-in-uri.json) |
| Apache - Known malicious user agent | High | every 10 minutes | [`apache-known-malicious-user-agent.json`](apache-known-malicious-user-agent.json) |
| Apache - Multiple client errors from single IP | Medium | every hour | [`apache-multiple-client-errors-from-single-ip.json`](apache-multiple-client-errors-from-single-ip.json) |
| Apache - Multiple server errors from single IP | Medium | every hour | [`apache-multiple-server-errors-from-single-ip.json`](apache-multiple-server-errors-from-single-ip.json) |
| Apache - Private IP in URL | Medium | every hour | [`apache-private-ip-in-url.json`](apache-private-ip-in-url.json) |
| Apache - Put suspicious file | Medium | every hour | [`apache-put-suspicious-file.json`](apache-put-suspicious-file.json) |
| Apache - Request from private IP | Medium | every hour | [`apache-request-from-private-ip.json`](apache-request-from-private-ip.json) |
| Apache - Request to sensitive files | Medium | every hour | [`apache-request-to-sensitive-files.json`](apache-request-to-sensitive-files.json) |
| Apache - Requests to rare files | Medium | every hour | [`apache-requests-to-rare-files.json`](apache-requests-to-rare-files.json) |
