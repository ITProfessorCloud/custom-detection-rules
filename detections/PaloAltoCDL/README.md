# PaloAltoCDL

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PaloAltoCDL/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| PaloAlto - Dropping or denying session with traffic | Medium | every hour | [`paloalto-dropping-or-denying-session-with-traffic.json`](paloalto-dropping-or-denying-session-with-traffic.json) |
| PaloAlto - File type changed | Medium | every hour | [`paloalto-file-type-changed.json`](paloalto-file-type-changed.json) |
| PaloAlto - Forbidden countries | Medium | every hour | [`paloalto-forbidden-countries.json`](paloalto-forbidden-countries.json) |
| PaloAlto - Inbound connection to high risk ports | Medium | every hour | [`paloalto-inbound-connection-to-high-risk-ports.json`](paloalto-inbound-connection-to-high-risk-ports.json) |
| PaloAlto - MAC address conflict | Low | every hour | [`paloalto-mac-address-conflict.json`](paloalto-mac-address-conflict.json) |
| PaloAlto - Possible attack without response | High | every hour | [`paloalto-possible-attack-without-response.json`](paloalto-possible-attack-without-response.json) |
| PaloAlto - Possible flooding | Medium | every hour | [`paloalto-possible-flooding.json`](paloalto-possible-flooding.json) |
| PaloAlto - Possible port scan | High | every hour | [`paloalto-possible-port-scan.json`](paloalto-possible-port-scan.json) |
| PaloAlto - Put and post method request in high risk file type | High | every hour | [`paloalto-put-and-post-method-request-in-high-risk-file-type.json`](paloalto-put-and-post-method-request-in-high-risk-file-type.json) |
| PaloAlto - User privileges was changed | Medium | every hour | [`paloalto-user-privileges-was-changed.json`](paloalto-user-privileges-was-changed.json) |
