# Trend Micro Apex One

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Trend%20Micro%20Apex%20One/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| ApexOne - Attack Discovery Detection | High | every hour | [`apexone-attack-discovery-detection.json`](apexone-attack-discovery-detection.json) |
| ApexOne - C&C callback events | High | every hour | [`apexone-c-c-callback-events.json`](apexone-c-c-callback-events.json) |
| ApexOne - Commands in Url | High | every hour | [`apexone-commands-in-url.json`](apexone-commands-in-url.json) |
| ApexOne - Device access permissions was changed | Medium | every hour | [`apexone-device-access-permissions-was-changed.json`](apexone-device-access-permissions-was-changed.json) |
| ApexOne - Inbound remote access connection | High | every hour | [`apexone-inbound-remote-access-connection.json`](apexone-inbound-remote-access-connection.json) |
| ApexOne - Multiple deny or terminate actions on single IP | High | every hour | [`apexone-multiple-deny-or-terminate-actions-on-single-ip.json`](apexone-multiple-deny-or-terminate-actions-on-single-ip.json) |
| ApexOne - Possible exploit or execute operation | High | every hour | [`apexone-possible-exploit-or-execute-operation.json`](apexone-possible-exploit-or-execute-operation.json) |
| ApexOne - Spyware with failed response | High | every hour | [`apexone-spyware-with-failed-response.json`](apexone-spyware-with-failed-response.json) |
| ApexOne - Suspicious commandline arguments | High | every hour | [`apexone-suspicious-commandline-arguments.json`](apexone-suspicious-commandline-arguments.json) |
| ApexOne - Suspicious connections | High | every hour | [`apexone-suspicious-connections.json`](apexone-suspicious-connections.json) |
