# MicrosoftPurviewInsiderRiskManagement

4 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#microsoftpurviewinsiderriskmanagement).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/MicrosoftPurviewInsiderRiskManagement/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Insider Risk_High User Security Alert Correlations | Medium | every day | [`insider-risk-high-user-security-alert-correlations.json`](insider-risk-high-user-security-alert-correlations.json) |
| Insider Risk_High User Security Incidents Correlation | High | every day | [`insider-risk-high-user-security-incidents-correlation.json`](insider-risk-high-user-security-incidents-correlation.json) |
| Insider Risk_Microsoft Purview Insider Risk Management Alert Observed | High | every 3 hours | [`insider-risk-microsoft-purview-insider-risk-management-alert-obs.json`](insider-risk-microsoft-purview-insider-risk-management-alert-obs.json) |
| Insider Risk_Sensitive Data Access Outside Organizational Geo-location | High | every 3 hours | [`insider-risk-sensitive-data-access-outside-organizational-geo-lo.json`](insider-risk-sensitive-data-access-outside-organizational-geo-lo.json) |
