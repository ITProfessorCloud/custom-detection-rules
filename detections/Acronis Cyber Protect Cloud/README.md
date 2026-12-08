# Acronis Cyber Protect Cloud

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Acronis%20Cyber%20Protect%20Cloud/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Acronis - Login from Abnormal IP - Low Occurrence | Medium | every day | [`acronis-login-from-abnormal-ip-low-occurrence.json`](acronis-login-from-abnormal-ip-low-occurrence.json) |
| Acronis - Multiple Endpoints Accessing Malicious URLs | Medium | every hour | [`acronis-multiple-endpoints-accessing-malicious-urls.json`](acronis-multiple-endpoints-accessing-malicious-urls.json) |
| Acronis - Multiple Endpoints Infected by Ransomware | High | every hour | [`acronis-multiple-endpoints-infected-by-ransomware.json`](acronis-multiple-endpoints-infected-by-ransomware.json) |
| Acronis - Multiple Inboxes with Malicious Content Detected | Medium | every hour | [`acronis-multiple-inboxes-with-malicious-content-detected.json`](acronis-multiple-inboxes-with-malicious-content-detected.json) |
