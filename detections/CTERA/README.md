# CTERA

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CTERA/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Antivirus Detected an Infected File | High | every 5 minutes | [`antivirus-detected-an-infected-file.json`](antivirus-detected-an-infected-file.json) |
| CTERA Mass Access Denied Detection Analytic | High | every 5 minutes | [`ctera-mass-access-denied-detection-analytic.json`](ctera-mass-access-denied-detection-analytic.json) |
| CTERA Mass Deletions Detection Analytic | High | every 5 minutes | [`ctera-mass-deletions-detection-analytic.json`](ctera-mass-deletions-detection-analytic.json) |
| CTERA Mass Permissions Changes Detection Analytic | High | every 5 minutes | [`ctera-mass-permissions-changes-detection-analytic.json`](ctera-mass-permissions-changes-detection-analytic.json) |
| Ransom Protect Detected a Ransomware Attack | High | every 5 minutes | [`ransom-protect-detected-a-ransomware-attack.json`](ransom-protect-detected-a-ransomware-attack.json) |
| Ransom Protect User Blocked | High | every 5 minutes | [`ransom-protect-user-blocked.json`](ransom-protect-user-blocked.json) |

## Good to know

- **Antivirus Detected an Infected File**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Ransom Protect Detected a Ransomware Attack**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Ransom Protect User Blocked**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
