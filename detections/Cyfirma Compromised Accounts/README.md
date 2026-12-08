# Cyfirma Compromised Accounts

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyfirma%20Compromised%20Accounts/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CYFIRMA - Compromised Employees Detection Rule | High | every 5 minutes | [`cyfirma-compromised-employees-detection-rule.json`](cyfirma-compromised-employees-detection-rule.json) |
| CYFIRMA - Customer Accounts Leaks Detection Rule | High | every 5 minutes | [`cyfirma-customer-accounts-leaks-detection-rule.json`](cyfirma-customer-accounts-leaks-detection-rule.json) |
| CYFIRMA - Public Accounts Leaks Detection Rule | High | every 5 minutes | [`cyfirma-public-accounts-leaks-detection-rule.json`](cyfirma-public-accounts-leaks-detection-rule.json) |
