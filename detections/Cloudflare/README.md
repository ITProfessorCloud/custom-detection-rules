# Cloudflare

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cloudflare/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cloudflare - Bad client IP | Medium | every hour | [`cloudflare-bad-client-ip.json`](cloudflare-bad-client-ip.json) |
| Cloudflare - Client request from country in blocklist | Medium | every hour | [`cloudflare-client-request-from-country-in-blocklist.json`](cloudflare-client-request-from-country-in-blocklist.json) |
| Cloudflare - Empty user agent | Medium | every hour | [`cloudflare-empty-user-agent.json`](cloudflare-empty-user-agent.json) |
| Cloudflare - Multiple error requests from single source | Low | every hour | [`cloudflare-multiple-error-requests-from-single-source.json`](cloudflare-multiple-error-requests-from-single-source.json) |
| Cloudflare - Multiple user agents for single source | Medium | every hour | [`cloudflare-multiple-user-agents-for-single-source.json`](cloudflare-multiple-user-agents-for-single-source.json) |
| Cloudflare - Unexpected client request | Medium | every hour | [`cloudflare-unexpected-client-request.json`](cloudflare-unexpected-client-request.json) |
| Cloudflare - Unexpected POST requests | Medium | every hour | [`cloudflare-unexpected-post-requests.json`](cloudflare-unexpected-post-requests.json) |
| Cloudflare - Unexpected URI | Medium | every hour | [`cloudflare-unexpected-uri.json`](cloudflare-unexpected-uri.json) |
| Cloudflare - WAF Allowed threat | High | every hour | [`cloudflare-waf-allowed-threat.json`](cloudflare-waf-allowed-threat.json) |
| Cloudflare - XSS probing pattern in request | Medium | every hour | [`cloudflare-xss-probing-pattern-in-request.json`](cloudflare-xss-probing-pattern-in-request.json) |
