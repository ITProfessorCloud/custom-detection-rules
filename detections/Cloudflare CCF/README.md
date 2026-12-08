# Cloudflare CCF

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cloudflare%20CCF/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cloudflare - Bad client IP | Medium | every hour | [`cloudflare-bad-client-ip-2.json`](cloudflare-bad-client-ip-2.json) |
| Cloudflare - Client request from country in blocklist | Medium | every hour | [`cloudflare-client-request-from-country-in-blocklist-2.json`](cloudflare-client-request-from-country-in-blocklist-2.json) |
| Cloudflare - Empty user agent | Medium | every hour | [`cloudflare-empty-user-agent-2.json`](cloudflare-empty-user-agent-2.json) |
| Cloudflare - Multiple error requests from single source | Low | every hour | [`cloudflare-multiple-error-requests-from-single-source-2.json`](cloudflare-multiple-error-requests-from-single-source-2.json) |
| Cloudflare - Multiple user agents for single source | Medium | every hour | [`cloudflare-multiple-user-agents-for-single-source-2.json`](cloudflare-multiple-user-agents-for-single-source-2.json) |
| Cloudflare - Unexpected client request | Medium | every hour | [`cloudflare-unexpected-client-request-2.json`](cloudflare-unexpected-client-request-2.json) |
| Cloudflare - Unexpected POST requests | Medium | every hour | [`cloudflare-unexpected-post-requests-2.json`](cloudflare-unexpected-post-requests-2.json) |
| Cloudflare - Unexpected URI | Medium | every hour | [`cloudflare-unexpected-uri-2.json`](cloudflare-unexpected-uri-2.json) |
| Cloudflare - WAF Allowed threat | High | every hour | [`cloudflare-waf-allowed-threat-2.json`](cloudflare-waf-allowed-threat-2.json) |
| Cloudflare - XSS probing pattern in request | Medium | every hour | [`cloudflare-xss-probing-pattern-in-request-2.json`](cloudflare-xss-probing-pattern-in-request-2.json) |
