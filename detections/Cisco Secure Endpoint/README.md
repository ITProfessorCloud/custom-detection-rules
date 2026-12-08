# Cisco Secure Endpoint

9 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#cisco-secure-endpoint).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cisco%20Secure%20Endpoint/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cisco SE - Connection to known C2 server | High | every 15 minutes | [`cisco-se-connection-to-known-c2-server.json`](cisco-se-connection-to-known-c2-server.json) |
| Cisco SE - Dropper activity on host | High | every 15 minutes | [`cisco-se-dropper-activity-on-host.json`](cisco-se-dropper-activity-on-host.json) |
| Cisco SE - Generic IOC | High | every 15 minutes | [`cisco-se-generic-ioc.json`](cisco-se-generic-ioc.json) |
| Cisco SE - Malware execusion on host | High | every 15 minutes | [`cisco-se-malware-execusion-on-host.json`](cisco-se-malware-execusion-on-host.json) |
| Cisco SE - Multiple malware on host | High | every hour | [`cisco-se-multiple-malware-on-host.json`](cisco-se-multiple-malware-on-host.json) |
| Cisco SE - Policy update failure | Medium | every hour | [`cisco-se-policy-update-failure.json`](cisco-se-policy-update-failure.json) |
| Cisco SE - Possible webshell | High | every 15 minutes | [`cisco-se-possible-webshell.json`](cisco-se-possible-webshell.json) |
| Cisco SE - Ransomware Activity | High | every 15 minutes | [`cisco-se-ransomware-activity.json`](cisco-se-ransomware-activity.json) |
| Cisco SE - Unexpected binary file | Medium | every hour | [`cisco-se-unexpected-binary-file.json`](cisco-se-unexpected-binary-file.json) |
