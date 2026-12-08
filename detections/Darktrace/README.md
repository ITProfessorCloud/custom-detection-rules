# Darktrace

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Darktrace/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Darktrace AI Analyst (Legacy) | High | every 5 minutes | [`darktrace-ai-analyst-legacy.json`](darktrace-ai-analyst-legacy.json) |
| Darktrace Incident Event | High | every 5 minutes | [`darktrace-incident-event.json`](darktrace-incident-event.json) |
| Darktrace Model Alert | High | every 5 minutes | [`darktrace-model-alert.json`](darktrace-model-alert.json) |
| Darktrace Model Breach (Legacy) | Medium | every 5 minutes | [`darktrace-model-breach-legacy.json`](darktrace-model-breach-legacy.json) |
| Darktrace System Status (Legacy) | Informational | every 5 minutes | [`darktrace-system-status-legacy.json`](darktrace-system-status-legacy.json) |

## Good to know

- **Darktrace AI Analyst (Legacy)**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Darktrace Incident Event**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Darktrace Model Alert**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Darktrace Model Breach (Legacy)**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
