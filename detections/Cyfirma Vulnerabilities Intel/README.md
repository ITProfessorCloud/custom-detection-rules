# Cyfirma Vulnerabilities Intel

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyfirma%20Vulnerabilities%20Intel/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CYFIRMA - High Severity Asset based Vulnerabilities Rule Alert | High | every 5 minutes | [`cyfirma-high-severity-asset-based-vulnerabilities-rule-alert.json`](cyfirma-high-severity-asset-based-vulnerabilities-rule-alert.json) |
| CYFIRMA - High Severity Attack Surface based Vulnerabilities Rule Alert | High | every 5 minutes | [`cyfirma-high-severity-attack-surface-based-vulnerabilities-rule.json`](cyfirma-high-severity-attack-surface-based-vulnerabilities-rule.json) |
| CYFIRMA - Medium Severity Asset based Vulnerabilities Rule Alert | Medium | every 5 minutes | [`cyfirma-medium-severity-asset-based-vulnerabilities-rule-alert.json`](cyfirma-medium-severity-asset-based-vulnerabilities-rule-alert.json) |
| CYFIRMA - Medium Severity Attack Surface based Vulnerabilities Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-attack-surface-based-vulnerabilities-rul.json`](cyfirma-medium-severity-attack-surface-based-vulnerabilities-rul.json) |

## Good to know

- **CYFIRMA - High Severity Asset based Vulnerabilities Rule Alert**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - High Severity Attack Surface based Vulnerabilities Rule Alert**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Medium Severity Asset based Vulnerabilities Rule Alert**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Medium Severity Attack Surface based Vulnerabilities Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
