# Privara Unmask

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Privara%20Unmask/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Privara Unmask - Android malware sample with a recovered C2 seen on a device (ASIM File Event) | High | every hour | [`privara-unmask-android-malware-sample-with-a-recovered-c2-seen-o.json`](privara-unmask-android-malware-sample-with-a-recovered-c2-seen-o.json) |
| Privara Unmask - DNS query for a recovered Android C2 domain (ASIM DNS) | Medium | every hour | [`privara-unmask-dns-query-for-a-recovered-android-c2-domain-asim.json`](privara-unmask-dns-query-for-a-recovered-android-c2-domain-asim.json) |
| Privara Unmask - Network connection to a recovered Android C2 IP address (ASIM Network Session) | Medium | every hour | [`privara-unmask-network-connection-to-a-recovered-android-c2-ip-a.json`](privara-unmask-network-connection-to-a-recovered-android-c2-ip-a.json) |
| Privara Unmask - New live Android C2 server recovered | Informational | every hour | [`privara-unmask-new-live-android-c2-server-recovered.json`](privara-unmask-new-live-android-c2-server-recovered.json) |
| Privara Unmask - Web request to a recovered Android C2 host (ASIM Web Session) | Medium | every hour | [`privara-unmask-web-request-to-a-recovered-android-c2-host-asim-w.json`](privara-unmask-web-request-to-a-recovered-android-c2-host-asim-w.json) |
