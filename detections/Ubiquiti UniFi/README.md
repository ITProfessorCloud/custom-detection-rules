# Ubiquiti UniFi

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Ubiquiti%20UniFi/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Ubiquiti - Connection to known malicious IP or C2 | Medium | every hour | [`ubiquiti-connection-to-known-malicious-ip-or-c2.json`](ubiquiti-connection-to-known-malicious-ip-or-c2.json) |
| Ubiquiti - connection to non-corporate DNS server | Medium | every hour | [`ubiquiti-connection-to-non-corporate-dns-server.json`](ubiquiti-connection-to-non-corporate-dns-server.json) |
| Ubiquiti - Large ICMP to external server | Medium | every hour | [`ubiquiti-large-icmp-to-external-server.json`](ubiquiti-large-icmp-to-external-server.json) |
| Ubiquiti - Possible connection to cryptominning pool | Medium | every hour | [`ubiquiti-possible-connection-to-cryptominning-pool.json`](ubiquiti-possible-connection-to-cryptominning-pool.json) |
| Ubiquiti - RDP from external source | Medium | every hour | [`ubiquiti-rdp-from-external-source.json`](ubiquiti-rdp-from-external-source.json) |
| Ubiquiti - SSH from external source | Medium | every hour | [`ubiquiti-ssh-from-external-source.json`](ubiquiti-ssh-from-external-source.json) |
| Ubiquiti - Unknown MAC Joined AP | Medium | every hour | [`ubiquiti-unknown-mac-joined-ap.json`](ubiquiti-unknown-mac-joined-ap.json) |
| Ubiquiti - Unusual DNS connection | Medium | every hour | [`ubiquiti-unusual-dns-connection.json`](ubiquiti-unusual-dns-connection.json) |
| Ubiquiti - Unusual FTP connection to external server | Medium | every hour | [`ubiquiti-unusual-ftp-connection-to-external-server.json`](ubiquiti-unusual-ftp-connection-to-external-server.json) |
| Ubiquiti - Unusual traffic | Medium | every hour | [`ubiquiti-unusual-traffic.json`](ubiquiti-unusual-traffic.json) |
