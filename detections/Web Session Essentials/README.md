# Web Session Essentials

15 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Web%20Session%20Essentials/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Detect instances of multiple client errors occurring within a brief period of time (ASIM Web Session) | Medium | every hour | [`detect-instances-of-multiple-client-errors-occurring-within-a-br.json`](detect-instances-of-multiple-client-errors-occurring-within-a-br.json) |
| Detect instances of multiple server errors occurring within a brief period of time (ASIM Web Session) | Medium | every hour | [`detect-instances-of-multiple-server-errors-occurring-within-a-br.json`](detect-instances-of-multiple-server-errors-occurring-within-a-br.json) |
| Detect known risky user agents (ASIM Web Session) | Medium | every 5 minutes | [`detect-known-risky-user-agents-asim-web-session.json`](detect-known-risky-user-agents-asim-web-session.json) |
| Detect Local File Inclusion(LFI) in web requests (ASIM Web Session) | High | every 5 minutes | [`detect-local-file-inclusion-lfi-in-web-requests-asim-web-session.json`](detect-local-file-inclusion-lfi-in-web-requests-asim-web-session.json) |
| Detect potential file enumeration activity (ASIM Web Session) | Medium | every hour | [`detect-potential-file-enumeration-activity-asim-web-session.json`](detect-potential-file-enumeration-activity-asim-web-session.json) |
| Detect potential presence of a malicious file with a double extension (ASIM Web Session) | Medium | every hour | [`detect-potential-presence-of-a-malicious-file-with-a-double-exte.json`](detect-potential-presence-of-a-malicious-file-with-a-double-exte.json) |
| Detect presence of private IP addresses in URLs (ASIM Web Session) | Medium | every hour | [`detect-presence-of-private-ip-addresses-in-urls-asim-web-session.json`](detect-presence-of-private-ip-addresses-in-urls-asim-web-session.json) |
| Detect presence of uncommon user agents in web requests (ASIM Web Session) | Medium | every hour | [`detect-presence-of-uncommon-user-agents-in-web-requests-asim-web.json`](detect-presence-of-uncommon-user-agents-in-web-requests-asim-web.json) |
| Detect requests for an uncommon resources on the web (ASIM Web Session) | Low | every day | [`detect-requests-for-an-uncommon-resources-on-the-web-asim-web-se.json`](detect-requests-for-an-uncommon-resources-on-the-web-asim-web-se.json) |
| Detect threat information in web requests (ASIM Web Session) | High | every 5 minutes | [`detect-threat-information-in-web-requests-asim-web-session.json`](detect-threat-information-in-web-requests-asim-web-session.json) |
| Detect unauthorized data transfers using timeseries anomaly (ASIM Web Session) | Medium | every day | [`detect-unauthorized-data-transfers-using-timeseries-anomaly-asim.json`](detect-unauthorized-data-transfers-using-timeseries-anomaly-asim.json) |
| Detect URLs containing known malicious keywords or commands (ASIM Web Session) | High | every 5 minutes | [`detect-urls-containing-known-malicious-keywords-or-commands-asim.json`](detect-urls-containing-known-malicious-keywords-or-commands-asim.json) |
| Detect web requests to potentially harmful files (ASIM Web Session) | Medium | every 5 minutes | [`detect-web-requests-to-potentially-harmful-files-asim-web-sessio.json`](detect-web-requests-to-potentially-harmful-files-asim-web-sessio.json) |
| Identify instances where a single source is observed using multiple user agents (ASIM Web Session) | Medium | every hour | [`identify-instances-where-a-single-source-is-observed-using-multi.json`](identify-instances-where-a-single-source-is-observed-using-multi.json) |
| The download of potentially risky files from the Discord Content Delivery Network (CDN) (ASIM Web Session) | Medium | every day | [`the-download-of-potentially-risky-files-from-the-discord-content.json`](the-download-of-potentially-risky-files-from-the-discord-content.json) |

## Good to know

- **Detect unauthorized data transfers using timeseries anomaly (ASIM Web Session)**: Its event time comes from `AnomalyHour`.
