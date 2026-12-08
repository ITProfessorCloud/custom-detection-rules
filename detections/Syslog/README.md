# Syslog

7 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Syslog/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Failed logon attempts in authpriv | Medium | every day | [`failed-logon-attempts-in-authpriv.json`](failed-logon-attempts-in-authpriv.json) |
| NRT Squid proxy events related to mining pools | Low | every 5 minutes | [`nrt-squid-proxy-events-related-to-mining-pools.json`](nrt-squid-proxy-events-related-to-mining-pools.json) |
| SFTP File transfer above threshold | Medium | every 15 minutes | [`sftp-file-transfer-above-threshold.json`](sftp-file-transfer-above-threshold.json) |
| SFTP File transfer folder count above threshold | Medium | every 15 minutes | [`sftp-file-transfer-folder-count-above-threshold.json`](sftp-file-transfer-folder-count-above-threshold.json) |
| Squid proxy events for ToR proxies | Low | every day | [`squid-proxy-events-for-tor-proxies.json`](squid-proxy-events-for-tor-proxies.json) |
| Squid proxy events related to mining pools | Low | every day | [`squid-proxy-events-related-to-mining-pools.json`](squid-proxy-events-related-to-mining-pools.json) |
| SSH - Potential Brute Force | Low | every day | [`ssh-potential-brute-force.json`](ssh-potential-brute-force.json) |

## Good to know

- **NRT Squid proxy events related to mining pools**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
