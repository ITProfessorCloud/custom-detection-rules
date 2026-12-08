# Veeam

2 rules, ready for Defender. 130 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#veeam).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Veeam/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Hypervisor Host Deleted | Informational | every day | [`hypervisor-host-deleted.json`](hypervisor-host-deleted.json) |
| Malware Event Detected | Medium | every 5 minutes | [`malware-event-detected.json`](malware-event-detected.json) |
