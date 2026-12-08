# MimecastTTP

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/MimecastTTP/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Mimecast Targeted Threat Protection - Attachment Protect | High | every 5 minutes | [`mimecast-targeted-threat-protection-attachment-protect-2.json`](mimecast-targeted-threat-protection-attachment-protect-2.json) |
| Mimecast Targeted Threat Protection - Impersonation Protect | High | every 5 minutes | [`mimecast-targeted-threat-protection-impersonation-protect-2.json`](mimecast-targeted-threat-protection-impersonation-protect-2.json) |
| Mimecast Targeted Threat Protection - URL Protect | High | every 5 minutes | [`mimecast-targeted-threat-protection-url-protect-2.json`](mimecast-targeted-threat-protection-url-protect-2.json) |
