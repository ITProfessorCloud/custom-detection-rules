# Utimaco Enterprise Secure Key Manager

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Utimaco%20Enterprise%20Secure%20Key%20Manager/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Utimaco ESKM - Burst of KMIP DESTROY operations by a single user | High | every 10 minutes | [`utimaco-eskm-burst-of-kmip-destroy-operations-by-a-single-user.json`](utimaco-eskm-burst-of-kmip-destroy-operations-by-a-single-user.json) |
| Utimaco ESKM - Multiple KMIP authentication failures from same IP | Medium | every 15 minutes | [`utimaco-eskm-multiple-kmip-authentication-failures-from-same-ip.json`](utimaco-eskm-multiple-kmip-authentication-failures-from-same-ip.json) |
| Utimaco ESKM - PERMISSION_DENIED burst for a KMIP user | Medium | every 30 minutes | [`utimaco-eskm-permission-denied-burst-for-a-kmip-user.json`](utimaco-eskm-permission-denied-burst-for-a-kmip-user.json) |
