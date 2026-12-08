# Contrast Protect

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Contrast%20Protect/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Contrast Blocks | Low | every 5 minutes | [`contrast-blocks.json`](contrast-blocks.json) |
| Contrast Exploits | High | every 5 minutes | [`contrast-exploits.json`](contrast-exploits.json) |
| Contrast Probes | Informational | every 5 minutes | [`contrast-probes.json`](contrast-probes.json) |
| Contrast Suspicious | Medium | every 5 minutes | [`contrast-suspicious.json`](contrast-suspicious.json) |
