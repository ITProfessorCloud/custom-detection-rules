# WhoisFreaks

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/WhoisFreaks/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| WhoisFreaks - burst of newly registered domains | Low | every day | [`whoisfreaks-burst-of-newly-registered-domains.json`](whoisfreaks-burst-of-newly-registered-domains.json) |
| WhoisFreaks - high confidence threat domains | High | every hour | [`whoisfreaks-high-confidence-threat-domains.json`](whoisfreaks-high-confidence-threat-domains.json) |
| WhoisFreaks - newly registered domain seen in threat feed | High | every hour | [`whoisfreaks-newly-registered-domain-seen-in-threat-feed.json`](whoisfreaks-newly-registered-domain-seen-in-threat-feed.json) |
| WhoisFreaks - parked threat domains | Medium | every 3 hours | [`whoisfreaks-parked-threat-domains.json`](whoisfreaks-parked-threat-domains.json) |

## Good to know

- **WhoisFreaks - burst of newly registered domains**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
