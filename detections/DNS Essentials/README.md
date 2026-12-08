# DNS Essentials

5 rules, ready for Defender. 4 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#dns-essentials).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/DNS%20Essentials/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Detect DNS queries reporting multiple errors from different clients - Static threshold based (ASIM DNS Solution) | Medium | every hour | [`detect-dns-queries-reporting-multiple-errors-from-different-clie.json`](detect-dns-queries-reporting-multiple-errors-from-different-clie.json) |
| Detect excessive NXDOMAIN DNS queries - Static threshold based (ASIM DNS Solution) | Medium | every hour | [`detect-excessive-nxdomain-dns-queries-static-threshold-based-asi.json`](detect-excessive-nxdomain-dns-queries-static-threshold-based-asi.json) |
| Ngrok Reverse Proxy on Network (ASIM DNS Solution) | Medium | every hour | [`ngrok-reverse-proxy-on-network-asim-dns-solution.json`](ngrok-reverse-proxy-on-network-asim-dns-solution.json) |
| Potential DGA(Domain Generation Algorithm) detected via Repetitive Failures - Static threshold based (ASIM DNS Solution) | Medium | every day | [`potential-dga-domain-generation-algorithm-detected-via-repetitiv.json`](potential-dga-domain-generation-algorithm-detected-via-repetitiv.json) |
| Rare client observed with high reverse DNS lookup count - Static threshold based (ASIM DNS Solution) | Medium | every day | [`rare-client-observed-with-high-reverse-dns-lookup-count-static-t.json`](rare-client-observed-with-high-reverse-dns-lookup-count-static-t.json) |
