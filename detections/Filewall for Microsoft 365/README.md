# Filewall for Microsoft 365

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Filewall%20for%20Microsoft%20365/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Filewall - File Filewall blocked as malicious or suspicious seen on a device | High | every day | [`filewall-file-filewall-blocked-as-malicious-or-suspicious-seen-o.json`](filewall-file-filewall-blocked-as-malicious-or-suspicious-seen-o.json) |
| Filewall - Malicious or suspicious email attachment blocked | High | every 5 minutes | [`filewall-malicious-or-suspicious-email-attachment-blocked.json`](filewall-malicious-or-suspicious-email-attachment-blocked.json) |
| Filewall - Malicious or suspicious file blocked in SharePoint, OneDrive or Teams | High | every 5 minutes | [`filewall-malicious-or-suspicious-file-blocked-in-sharepoint-oned.json`](filewall-malicious-or-suspicious-file-blocked-in-sharepoint-oned.json) |

## Good to know

- **Filewall - File Filewall blocked as malicious or suspicious seen on a device**: It needs more history than an hourly rule gets, so it runs every day.
