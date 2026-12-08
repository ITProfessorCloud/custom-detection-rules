# ImpervaCloudWAF

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ImpervaCloudWAF/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Imperva - Abnormal protocol usage | Medium | every hour | [`imperva-abnormal-protocol-usage.json`](imperva-abnormal-protocol-usage.json) |
| Imperva - Critical severity event not blocked | High | every 10 minutes | [`imperva-critical-severity-event-not-blocked.json`](imperva-critical-severity-event-not-blocked.json) |
| Imperva - Forbidden HTTP request method in request | Medium | every hour | [`imperva-forbidden-http-request-method-in-request.json`](imperva-forbidden-http-request-method-in-request.json) |
| Imperva - Malicious Client | High | every 10 minutes | [`imperva-malicious-client.json`](imperva-malicious-client.json) |
| Imperva - Malicious user agent | High | every 10 minutes | [`imperva-malicious-user-agent.json`](imperva-malicious-user-agent.json) |
| Imperva - Multiple user agents from same source | Medium | every hour | [`imperva-multiple-user-agents-from-same-source.json`](imperva-multiple-user-agents-from-same-source.json) |
| Imperva - Possible command injection | High | every 10 minutes | [`imperva-possible-command-injection.json`](imperva-possible-command-injection.json) |
| Imperva - Request from unexpected countries | High | every hour | [`imperva-request-from-unexpected-countries.json`](imperva-request-from-unexpected-countries.json) |
| Imperva - Request from unexpected IP address to admin panel | High | every 10 minutes | [`imperva-request-from-unexpected-ip-address-to-admin-panel.json`](imperva-request-from-unexpected-ip-address-to-admin-panel.json) |
| Imperva - Request to unexpected destination port | High | every 10 minutes | [`imperva-request-to-unexpected-destination-port.json`](imperva-request-to-unexpected-destination-port.json) |
