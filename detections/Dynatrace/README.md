# Dynatrace

5 rules, ready for Defender.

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
| Dynatrace - Problem detection | Informational | every day | [`dynatrace-problem-detection.json`](dynatrace-problem-detection.json) |
| Dynatrace Application Security - Attack detection | High | every day | [`dynatrace-application-security-attack-detection.json`](dynatrace-application-security-attack-detection.json) |
| Dynatrace Application Security - Code-Level runtime vulnerability detection | Medium | every day | [`dynatrace-application-security-code-level-runtime-vulnerability.json`](dynatrace-application-security-code-level-runtime-vulnerability.json) |
| Dynatrace Application Security - Non-critical runtime vulnerability detection | Informational | every day | [`dynatrace-application-security-non-critical-runtime-vulnerabilit.json`](dynatrace-application-security-non-critical-runtime-vulnerabilit.json) |
| Dynatrace Application Security - Third-Party runtime vulnerability detection | Medium | every day | [`dynatrace-application-security-third-party-runtime-vulnerability.json`](dynatrace-application-security-third-party-runtime-vulnerability.json) |

## Good to know

- **Dynatrace - Problem detection**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Dynatrace Application Security - Non-critical runtime vulnerability detection**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
