# Global Secure Access

4 rules, ready for Defender. 3 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#global-secure-access).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Global%20Secure%20Access/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GSA - Detect Abnormal Deny Rate for Source to Destination IP | Medium | every hour | [`gsa-detect-abnormal-deny-rate-for-source-to-destination-ip.json`](gsa-detect-abnormal-deny-rate-for-source-to-destination-ip.json) |
| GSA - Detect Connections Outside Operational Hours | High | every hour | [`gsa-detect-connections-outside-operational-hours.json`](gsa-detect-connections-outside-operational-hours.json) |
| GSA - Detect Protocol Changes for Destination Ports | Medium | every hour | [`gsa-detect-protocol-changes-for-destination-ports.json`](gsa-detect-protocol-changes-for-destination-ports.json) |
| GSA - Detect Source IP Scanning Multiple Open Ports | Medium | every day | [`gsa-detect-source-ip-scanning-multiple-open-ports.json`](gsa-detect-source-ip-scanning-multiple-open-ports.json) |
