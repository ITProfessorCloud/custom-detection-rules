# Dynatrace

3 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#dynatrace).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Dynatrace/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Dynatrace Application Security - Attack detection | High | every day | [`dynatrace-application-security-attack-detection.json`](dynatrace-application-security-attack-detection.json) |
| Dynatrace Application Security - Code-Level runtime vulnerability detection | Medium | every day | [`dynatrace-application-security-code-level-runtime-vulnerability.json`](dynatrace-application-security-code-level-runtime-vulnerability.json) |
| Dynatrace Application Security - Third-Party runtime vulnerability detection | Medium | every day | [`dynatrace-application-security-third-party-runtime-vulnerability.json`](dynatrace-application-security-third-party-runtime-vulnerability.json) |
