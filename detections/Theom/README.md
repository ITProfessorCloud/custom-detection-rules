# Theom

20 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Theom/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Theom - Critical data in API headers or body | High | every 5 minutes | [`theom-critical-data-in-api-headers-or-body.json`](theom-critical-data-in-api-headers-or-body.json) |
| Theom - Dark Data with large fin value | High | every 5 minutes | [`theom-dark-data-with-large-fin-value.json`](theom-dark-data-with-large-fin-value.json) |
| Theom - Dev secrets exposed | High | every 5 minutes | [`theom-dev-secrets-exposed.json`](theom-dev-secrets-exposed.json) |
| Theom - Dev secrets unencrypted | High | every 5 minutes | [`theom-dev-secrets-unencrypted.json`](theom-dev-secrets-unencrypted.json) |
| Theom - Financial data exposed | High | every 5 minutes | [`theom-financial-data-exposed.json`](theom-financial-data-exposed.json) |
| Theom - Financial data unencrypted | High | every 5 minutes | [`theom-financial-data-unencrypted.json`](theom-financial-data-unencrypted.json) |
| Theom - Healthcare data exposed | High | every 5 minutes | [`theom-healthcare-data-exposed.json`](theom-healthcare-data-exposed.json) |
| Theom - Healthcare data unencrypted | High | every 5 minutes | [`theom-healthcare-data-unencrypted.json`](theom-healthcare-data-unencrypted.json) |
| Theom - Least priv large value shadow DB | High | every 5 minutes | [`theom-least-priv-large-value-shadow-db.json`](theom-least-priv-large-value-shadow-db.json) |
| Theom - National IDs exposed | High | every 5 minutes | [`theom-national-ids-exposed.json`](theom-national-ids-exposed.json) |
| Theom - National IDs unencrypted | High | every 5 minutes | [`theom-national-ids-unencrypted.json`](theom-national-ids-unencrypted.json) |
| Theom - Overprovisioned Roles Shadow DB | High | every 5 minutes | [`theom-overprovisioned-roles-shadow-db.json`](theom-overprovisioned-roles-shadow-db.json) |
| Theom - Shadow DB large datastore value | High | every 5 minutes | [`theom-shadow-db-large-datastore-value.json`](theom-shadow-db-large-datastore-value.json) |
| Theom - Shadow DB with atypical accesses | High | every 5 minutes | [`theom-shadow-db-with-atypical-accesses.json`](theom-shadow-db-with-atypical-accesses.json) |
| Theom - Unencrypted public data stores | High | every 5 minutes | [`theom-unencrypted-public-data-stores.json`](theom-unencrypted-public-data-stores.json) |
| Theom Critical Risks | High | every 5 minutes | [`theom-critical-risks.json`](theom-critical-risks.json) |
| Theom High Risks | High | every 5 minutes | [`theom-high-risks.json`](theom-high-risks.json) |
| Theom Insights | Low | every 5 minutes | [`theom-insights.json`](theom-insights.json) |
| Theom Low Risks | High | every 5 minutes | [`theom-low-risks.json`](theom-low-risks.json) |
| Theom Medium Risks | High | every 5 minutes | [`theom-medium-risks.json`](theom-medium-risks.json) |
