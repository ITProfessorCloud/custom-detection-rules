# Windows Forwarded Events

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Windows%20Forwarded%20Events/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Caramel Tsunami Actor IOC - July 2021 | High | every 3 hours | [`caramel-tsunami-actor-ioc-july-2021.json`](caramel-tsunami-actor-ioc-july-2021.json) |
| Chia_Crypto_Mining IOC - June 2021 | Low | every 3 hours | [`chia-crypto-mining-ioc-june-2021.json`](chia-crypto-mining-ioc-june-2021.json) |
| Progress MOVEIt File transfer above threshold | Medium | every 15 minutes | [`progress-moveit-file-transfer-above-threshold.json`](progress-moveit-file-transfer-above-threshold.json) |
| Progress MOVEIt File transfer folder count above threshold | Medium | every 15 minutes | [`progress-moveit-file-transfer-folder-count-above-threshold.json`](progress-moveit-file-transfer-folder-count-above-threshold.json) |
