# DomainTools CCF

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/DomainTools%20CCF/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| DomainTools New Domain Discovery Indicators Ingested | Medium | every hour | [`domaintools-new-domain-discovery-indicators-ingested.json`](domaintools-new-domain-discovery-indicators-ingested.json) |
| DomainTools Newly Added Domains Feeds Ingested | Medium | every hour | [`domaintools-newly-added-domains-feeds-ingested.json`](domaintools-newly-added-domains-feeds-ingested.json) |
| DomainTools Newly Observed Domains Feeds Ingested | Medium | every hour | [`domaintools-newly-observed-domains-feeds-ingested.json`](domaintools-newly-observed-domains-feeds-ingested.json) |
| DomainTools Newly Observed Hostnames Feeds Ingested | Medium | every hour | [`domaintools-newly-observed-hostnames-feeds-ingested.json`](domaintools-newly-observed-hostnames-feeds-ingested.json) |
