# Semperis Directory Services Protector

6 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#semperis-directory-services-protector).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Semperis%20Directory%20Services%20Protector/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Semperis DSP Failed Logons | Medium | every 30 minutes | [`semperis-dsp-failed-logons.json`](semperis-dsp-failed-logons.json) |
| Semperis DSP Kerberos krbtgt account with old password | Medium | every hour | [`semperis-dsp-kerberos-krbtgt-account-with-old-password.json`](semperis-dsp-kerberos-krbtgt-account-with-old-password.json) |
| Semperis DSP Mimikatz's DCShadow Alert | High | every hour | [`semperis-dsp-mimikatz-s-dcshadow-alert.json`](semperis-dsp-mimikatz-s-dcshadow-alert.json) |
| Semperis DSP Recent sIDHistory changes on AD objects | High | every hour | [`semperis-dsp-recent-sidhistory-changes-on-ad-objects.json`](semperis-dsp-recent-sidhistory-changes-on-ad-objects.json) |
| Semperis DSP Well-known privileged SIDs in sIDHistory | Medium | every hour | [`semperis-dsp-well-known-privileged-sids-in-sidhistory.json`](semperis-dsp-well-known-privileged-sids-in-sidhistory.json) |
| Semperis DSP Zerologon vulnerability | Medium | every hour | [`semperis-dsp-zerologon-vulnerability.json`](semperis-dsp-zerologon-vulnerability.json) |
