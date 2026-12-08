# IllumioSaaS

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/IllumioSaaS/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Illumio Enforcement Change Analytic Rule | Medium | every hour | [`illumio-enforcement-change-analytic-rule.json`](illumio-enforcement-change-analytic-rule.json) |
| Illumio Firewall Tampering Analytic Rule | Medium | every hour | [`illumio-firewall-tampering-analytic-rule.json`](illumio-firewall-tampering-analytic-rule.json) |
| Illumio VEN Clone Detection Rule | High | every hour | [`illumio-ven-clone-detection-rule.json`](illumio-ven-clone-detection-rule.json) |
| Illumio VEN Deactivated Detection Rule | High | every hour | [`illumio-ven-deactivated-detection-rule.json`](illumio-ven-deactivated-detection-rule.json) |
| Illumio VEN Offline Detection Rule | High | every hour | [`illumio-ven-offline-detection-rule.json`](illumio-ven-offline-detection-rule.json) |
| Illumio VEN Suspend Detection Rule | High | every hour | [`illumio-ven-suspend-detection-rule.json`](illumio-ven-suspend-detection-rule.json) |
