# Recorded Future

3 rules, ready for Defender. 5 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#recorded-future).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Recorded%20Future/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| RecordedFuture Threat Hunting Domain All Actors | Medium | every 15 minutes | [`recordedfuture-threat-hunting-domain-all-actors.json`](recordedfuture-threat-hunting-domain-all-actors.json) |
| RecordedFuture Threat Hunting IP All Actors | Medium | every 15 minutes | [`recordedfuture-threat-hunting-ip-all-actors.json`](recordedfuture-threat-hunting-ip-all-actors.json) |
| RecordedFuture Threat Hunting Url All Actors | Medium | every 15 minutes | [`recordedfuture-threat-hunting-url-all-actors.json`](recordedfuture-threat-hunting-url-all-actors.json) |
