# Malanta Pre-Attack Intelligence & Prevention

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Malanta - Defender for Endpoint connection with Malanta infrastructure | Medium | every day | [`malanta-defender-for-endpoint-connection-with-malanta-infrastruc.json`](malanta-defender-for-endpoint-connection-with-malanta-infrastruc.json) |
| Malanta - DNS query for an active Malanta domain | Medium | every hour | [`malanta-dns-query-for-an-active-malanta-domain.json`](malanta-dns-query-for-an-active-malanta-domain.json) |
| Malanta - Email containing a Malanta domain or URL | Medium | every day | [`malanta-email-containing-a-malanta-domain-or-url.json`](malanta-email-containing-a-malanta-domain-or-url.json) |
| Malanta - IoPA contact not blocked within 24 hours | Medium | every hour | [`malanta-iopa-contact-not-blocked-within-24-hours.json`](malanta-iopa-contact-not-blocked-within-24-hours.json) |
| Malanta - Network or web session with Malanta infrastructure | Medium | every hour | [`malanta-network-or-web-session-with-malanta-infrastructure.json`](malanta-network-or-web-session-with-malanta-infrastructure.json) |
| Malanta - Several domains of one Malanta cluster contacted | Medium | every day | [`malanta-several-domains-of-one-malanta-cluster-contacted.json`](malanta-several-domains-of-one-malanta-cluster-contacted.json) |
| Malanta - Sign-in from a Malanta-flagged IP address | Medium | every hour | [`malanta-sign-in-from-a-malanta-flagged-ip-address.json`](malanta-sign-in-from-a-malanta-flagged-ip-address.json) |
| Malanta - TAXII connector stopped receiving Malanta data | Medium | every 6 hours | [`malanta-taxii-connector-stopped-receiving-malanta-data.json`](malanta-taxii-connector-stopped-receiving-malanta-data.json) |

## Good to know

- **Malanta - Defender for Endpoint connection with Malanta infrastructure**: It needs more history than an hourly rule gets, so it runs every day. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malanta - DNS query for an active Malanta domain**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malanta - Email containing a Malanta domain or URL**: It needs more history than an hourly rule gets, so it runs every day. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malanta - Network or web session with Malanta infrastructure**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malanta - Several domains of one Malanta cluster contacted**: It needs more history than an hourly rule gets, so it runs every day. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malanta - Sign-in from a Malanta-flagged IP address**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malanta - TAXII connector stopped receiving Malanta data**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
