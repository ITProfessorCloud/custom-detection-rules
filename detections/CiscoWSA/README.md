# CiscoWSA

11 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CiscoWSA/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cisco WSA - Access to unwanted site | High | every hour | [`cisco-wsa-access-to-unwanted-site.json`](cisco-wsa-access-to-unwanted-site.json) |
| Cisco WSA - Internet access from public IP | Medium | every hour | [`cisco-wsa-internet-access-from-public-ip.json`](cisco-wsa-internet-access-from-public-ip.json) |
| Cisco WSA - Multiple attempts to download unwanted file | Medium | every hour | [`cisco-wsa-multiple-attempts-to-download-unwanted-file.json`](cisco-wsa-multiple-attempts-to-download-unwanted-file.json) |
| Cisco WSA - Multiple errors to resource from risky category | Medium | every hour | [`cisco-wsa-multiple-errors-to-resource-from-risky-category.json`](cisco-wsa-multiple-errors-to-resource-from-risky-category.json) |
| Cisco WSA - Multiple errors to URL | Medium | every hour | [`cisco-wsa-multiple-errors-to-url.json`](cisco-wsa-multiple-errors-to-url.json) |
| Cisco WSA - Multiple infected files | High | every hour | [`cisco-wsa-multiple-infected-files.json`](cisco-wsa-multiple-infected-files.json) |
| Cisco WSA - Suspected protocol abuse | Medium | every hour | [`cisco-wsa-suspected-protocol-abuse.json`](cisco-wsa-suspected-protocol-abuse.json) |
| Cisco WSA - Unexpected file type | Medium | every hour | [`cisco-wsa-unexpected-file-type.json`](cisco-wsa-unexpected-file-type.json) |
| Cisco WSA - Unexpected uploads | High | every hour | [`cisco-wsa-unexpected-uploads.json`](cisco-wsa-unexpected-uploads.json) |
| Cisco WSA - Unexpected URL | Medium | every hour | [`cisco-wsa-unexpected-url.json`](cisco-wsa-unexpected-url.json) |
| Cisco WSA - Unscannable file or scan error | Medium | every hour | [`cisco-wsa-unscannable-file-or-scan-error.json`](cisco-wsa-unscannable-file-or-scan-error.json) |
