# StealthTalk

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/StealthTalk/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| StealthTalk - After hours work | Low | every hour | [`stealthtalk-after-hours-work.json`](stealthtalk-after-hours-work.json) |
| StealthTalk - Login outside work zone | High | every 15 minutes | [`stealthtalk-login-outside-work-zone.json`](stealthtalk-login-outside-work-zone.json) |
| StealthTalk - Multi new devices registration | Medium | every 30 minutes | [`stealthtalk-multi-new-devices-registration.json`](stealthtalk-multi-new-devices-registration.json) |
| StealthTalk - Password brute force | High | every 15 minutes | [`stealthtalk-password-brute-force.json`](stealthtalk-password-brute-force.json) |
