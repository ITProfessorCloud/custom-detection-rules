# Oracle Cloud Infrastructure

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Oracle%20Cloud%20Infrastructure/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| OCI - Discovery activity | Medium | every hour | [`oci-discovery-activity.json`](oci-discovery-activity.json) |
| OCI - Event rule deleted | High | every hour | [`oci-event-rule-deleted.json`](oci-event-rule-deleted.json) |
| OCI - Inbound SSH connection | Medium | every hour | [`oci-inbound-ssh-connection.json`](oci-inbound-ssh-connection.json) |
| OCI - Insecure metadata endpoint | High | every hour | [`oci-insecure-metadata-endpoint.json`](oci-insecure-metadata-endpoint.json) |
| OCI - Instance metadata access | Medium | every hour | [`oci-instance-metadata-access.json`](oci-instance-metadata-access.json) |
| OCI - Multiple instances launched | Medium | every hour | [`oci-multiple-instances-launched.json`](oci-multiple-instances-launched.json) |
| OCI - Multiple instances terminated | High | every hour | [`oci-multiple-instances-terminated.json`](oci-multiple-instances-terminated.json) |
| OCI - Multiple rejects on rare ports | Medium | every hour | [`oci-multiple-rejects-on-rare-ports.json`](oci-multiple-rejects-on-rare-ports.json) |
| OCI - SSH scanner | High | every hour | [`oci-ssh-scanner.json`](oci-ssh-scanner.json) |
| OCI - Unexpected user agent | Medium | every hour | [`oci-unexpected-user-agent.json`](oci-unexpected-user-agent.json) |
