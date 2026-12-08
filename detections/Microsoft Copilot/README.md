# Microsoft Copilot

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Copilot/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Copilot - File Uploads Disabled | High | every hour | [`copilot-file-uploads-disabled.json`](copilot-file-uploads-disabled.json) |
| Copilot - Jailbreak Attempt Detected | High | every 5 minutes | [`copilot-jailbreak-attempt-detected.json`](copilot-jailbreak-attempt-detected.json) |
| Copilot - Plugin Created by Non-Admin User | High | every hour | [`copilot-plugin-created-by-non-admin-user.json`](copilot-plugin-created-by-non-admin-user.json) |
| Copilot - Plugin Tampering (Enable and Disable Within 5 Minutes) | Medium | every 5 minutes | [`copilot-plugin-tampering-enable-and-disable-within-5-minutes.json`](copilot-plugin-tampering-enable-and-disable-within-5-minutes.json) |
