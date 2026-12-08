# Salesforce Service Cloud

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Salesforce%20Service%20Cloud/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Brute force attack against user credentials | Medium | every hour | [`brute-force-attack-against-user-credentials.json`](brute-force-attack-against-user-credentials.json) |
| Potential Password Spray Attack | Medium | every hour | [`potential-password-spray-attack-2.json`](potential-password-spray-attack-2.json) |
| User Sign in from different countries | Medium | every hour | [`user-sign-in-from-different-countries.json`](user-sign-in-from-different-countries.json) |
