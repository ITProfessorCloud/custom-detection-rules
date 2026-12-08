# Cognni

15 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cognni/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cognni Incidents for Highly Sensitive Business Information | High | every 3 hours | [`cognni-incidents-for-highly-sensitive-business-information.json`](cognni-incidents-for-highly-sensitive-business-information.json) |
| Cognni Incidents for Highly Sensitive Financial Information | High | every 3 hours | [`cognni-incidents-for-highly-sensitive-financial-information.json`](cognni-incidents-for-highly-sensitive-financial-information.json) |
| Cognni Incidents for Highly Sensitive Governance Information | High | every 3 hours | [`cognni-incidents-for-highly-sensitive-governance-information.json`](cognni-incidents-for-highly-sensitive-governance-information.json) |
| Cognni Incidents for Highly Sensitive HR Information | High | every 3 hours | [`cognni-incidents-for-highly-sensitive-hr-information.json`](cognni-incidents-for-highly-sensitive-hr-information.json) |
| Cognni Incidents for Highly Sensitive Legal Information | High | every 3 hours | [`cognni-incidents-for-highly-sensitive-legal-information.json`](cognni-incidents-for-highly-sensitive-legal-information.json) |
| Cognni Incidents for Low Sensitivity Business Information | Low | every 3 hours | [`cognni-incidents-for-low-sensitivity-business-information.json`](cognni-incidents-for-low-sensitivity-business-information.json) |
| Cognni Incidents for Low Sensitivity Financial Information | Low | every 3 hours | [`cognni-incidents-for-low-sensitivity-financial-information.json`](cognni-incidents-for-low-sensitivity-financial-information.json) |
| Cognni Incidents for Low Sensitivity Governance Information | Low | every 3 hours | [`cognni-incidents-for-low-sensitivity-governance-information.json`](cognni-incidents-for-low-sensitivity-governance-information.json) |
| Cognni Incidents for Low Sensitivity HR Information | Low | every 3 hours | [`cognni-incidents-for-low-sensitivity-hr-information.json`](cognni-incidents-for-low-sensitivity-hr-information.json) |
| Cognni Incidents for Low Sensitivity Legal Information | Low | every 3 hours | [`cognni-incidents-for-low-sensitivity-legal-information.json`](cognni-incidents-for-low-sensitivity-legal-information.json) |
| Cognni Incidents for Medium Sensitivity Business Information | Medium | every 3 hours | [`cognni-incidents-for-medium-sensitivity-business-information.json`](cognni-incidents-for-medium-sensitivity-business-information.json) |
| Cognni Incidents for Medium Sensitivity Financial Information | Medium | every 3 hours | [`cognni-incidents-for-medium-sensitivity-financial-information.json`](cognni-incidents-for-medium-sensitivity-financial-information.json) |
| Cognni Incidents for Medium Sensitivity Governance Information | Medium | every 3 hours | [`cognni-incidents-for-medium-sensitivity-governance-information.json`](cognni-incidents-for-medium-sensitivity-governance-information.json) |
| Cognni Incidents for Medium Sensitivity HR Information | Medium | every 3 hours | [`cognni-incidents-for-medium-sensitivity-hr-information.json`](cognni-incidents-for-medium-sensitivity-hr-information.json) |
| Cognni Incidents for Medium Sensitivity Legal Information | Medium | every 3 hours | [`cognni-incidents-for-medium-sensitivity-legal-information.json`](cognni-incidents-for-medium-sensitivity-legal-information.json) |
