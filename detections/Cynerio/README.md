# Cynerio

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cynerio/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cynerio - Exploitation Attempt of IoT device | High | every 3 hours | [`cynerio-exploitation-attempt-of-iot-device.json`](cynerio-exploitation-attempt-of-iot-device.json) |
| Cynerio - IoT - Default password | High | every 3 hours | [`cynerio-iot-default-password.json`](cynerio-iot-default-password.json) |
| Cynerio - IoT - Weak password | High | every 3 hours | [`cynerio-iot-weak-password.json`](cynerio-iot-weak-password.json) |
| Cynerio - Medical device scanning | Medium | every 3 hours | [`cynerio-medical-device-scanning.json`](cynerio-medical-device-scanning.json) |
| Cynerio - Suspicious Connection to External Address | High | every 3 hours | [`cynerio-suspicious-connection-to-external-address.json`](cynerio-suspicious-connection-to-external-address.json) |
