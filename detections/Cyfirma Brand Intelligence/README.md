# Cyfirma Brand Intelligence

2 rules, ready for Defender. 8 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#cyfirma-brand-intelligence).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyfirma%20Brand%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CYFIRMA - Brand Intelligence - Domain Impersonation High Rule | High | every 5 minutes | [`cyfirma-brand-intelligence-domain-impersonation-high-rule.json`](cyfirma-brand-intelligence-domain-impersonation-high-rule.json) |
| CYFIRMA - Brand Intelligence - Domain Impersonation Medium Rule | Medium | every 5 minutes | [`cyfirma-brand-intelligence-domain-impersonation-medium-rule.json`](cyfirma-brand-intelligence-domain-impersonation-medium-rule.json) |
