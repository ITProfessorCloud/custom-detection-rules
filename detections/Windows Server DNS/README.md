# Windows Server DNS

4 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#windows-server-dns).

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
| Potential DGA detected | Medium | every day | [`potential-dga-detected.json`](potential-dga-detected.json) |
| Rare client observed with high reverse DNS lookup count | Medium | every day | [`rare-client-observed-with-high-reverse-dns-lookup-count.json`](rare-client-observed-with-high-reverse-dns-lookup-count.json) |
