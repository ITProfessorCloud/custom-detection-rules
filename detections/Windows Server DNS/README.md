# Windows Server DNS

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Windows%20Server%20DNS/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| DNS events related to mining pools | Low | every day | [`dns-events-related-to-mining-pools.json`](dns-events-related-to-mining-pools.json) |
| DNS events related to ToR proxies | Low | every day | [`dns-events-related-to-tor-proxies.json`](dns-events-related-to-tor-proxies.json) |
| NRT DNS events related to mining pools | Low | every 5 minutes | [`nrt-dns-events-related-to-mining-pools.json`](nrt-dns-events-related-to-mining-pools.json) |
| Potential DGA detected | Medium | every day | [`potential-dga-detected.json`](potential-dga-detected.json) |
| Rare client observed with high reverse DNS lookup count | Medium | every day | [`rare-client-observed-with-high-reverse-dns-lookup-count.json`](rare-client-observed-with-high-reverse-dns-lookup-count.json) |

## Good to know

- **NRT DNS events related to mining pools**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
