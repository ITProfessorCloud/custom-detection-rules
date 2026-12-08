# WhoisXML API

3 rules, ready for Defender. 3 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#whoisxml-api).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/WhoisXML%20API/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| WhoisXML API - Lookalike of your brand resolved by internal host | High | every hour | [`whoisxml-api-lookalike-of-your-brand-resolved-by-internal-host.json`](whoisxml-api-lookalike-of-your-brand-resolved-by-internal-host.json) |
| WhoisXML API - Newly registered domain resolved by internal host | Medium | every hour | [`whoisxml-api-newly-registered-domain-resolved-by-internal-host.json`](whoisxml-api-newly-registered-domain-resolved-by-internal-host.json) |
| WhoisXML API - Threat intelligence domain resolved by internal host | Medium | every hour | [`whoisxml-api-threat-intelligence-domain-resolved-by-internal-hos.json`](whoisxml-api-threat-intelligence-domain-resolved-by-internal-hos.json) |

## Good to know

- **WhoisXML API - Lookalike of your brand resolved by internal host**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **WhoisXML API - Newly registered domain resolved by internal host**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **WhoisXML API - Threat intelligence domain resolved by internal host**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
