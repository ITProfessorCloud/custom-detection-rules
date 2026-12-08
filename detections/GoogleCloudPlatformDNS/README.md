# GoogleCloudPlatformDNS

11 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/GoogleCloudPlatformDNS/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Google DNS - CVE-2020-1350 (SIGRED) exploitation pattern | High | every 15 minutes | [`google-dns-cve-2020-1350-sigred-exploitation-pattern.json`](google-dns-cve-2020-1350-sigred-exploitation-pattern.json) |
| Google DNS - CVE-2021-34527 (PrintNightmare) external exploit | High | every 15 minutes | [`google-dns-cve-2021-34527-printnightmare-external-exploit.json`](google-dns-cve-2021-34527-printnightmare-external-exploit.json) |
| Google DNS - CVE-2021-40444 exploitation | High | every 15 minutes | [`google-dns-cve-2021-40444-exploitation.json`](google-dns-cve-2021-40444-exploitation.json) |
| Google DNS - Exchange online autodiscover abuse | Medium | every hour | [`google-dns-exchange-online-autodiscover-abuse.json`](google-dns-exchange-online-autodiscover-abuse.json) |
| Google DNS - IP check activity | Medium | every hour | [`google-dns-ip-check-activity.json`](google-dns-ip-check-activity.json) |
| Google DNS - Malicous Python packages | High | every 15 minutes | [`google-dns-malicous-python-packages.json`](google-dns-malicous-python-packages.json) |
| Google DNS - Multiple errors for source | Medium | every hour | [`google-dns-multiple-errors-for-source.json`](google-dns-multiple-errors-for-source.json) |
| Google DNS - Multiple errors to same domain | Medium | every hour | [`google-dns-multiple-errors-to-same-domain.json`](google-dns-multiple-errors-to-same-domain.json) |
| Google DNS - Possible data exfiltration | High | every 15 minutes | [`google-dns-possible-data-exfiltration.json`](google-dns-possible-data-exfiltration.json) |
| Google DNS - Request to dynamic DNS service | Medium | every hour | [`google-dns-request-to-dynamic-dns-service.json`](google-dns-request-to-dynamic-dns-service.json) |
| Google DNS - UNC2452 (Nobelium) APT Group activity | High | every 15 minutes | [`google-dns-unc2452-nobelium-apt-group-activity.json`](google-dns-unc2452-nobelium-apt-group-activity.json) |
