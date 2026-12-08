# Google Cloud Platform Security Command Center

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Google%20Cloud%20Platform%20Security%20Command%20Center/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GCP Security Command Center - Detect DNSSEC disabled for DNS zones | Medium | every hour | [`gcp-security-command-center-detect-dnssec-disabled-for-dns-zones.json`](gcp-security-command-center-detect-dnssec-disabled-for-dns-zones.json) |
| GCP Security Command Center - Detect Firewall rules allowing unrestricted high-risk ports | High | every hour | [`gcp-security-command-center-detect-firewall-rules-allowing-unres.json`](gcp-security-command-center-detect-firewall-rules-allowing-unres.json) |
| GCP Security Command Center - Detect Open/Unrestricted API Keys | Medium | every hour | [`gcp-security-command-center-detect-open-unrestricted-api-keys.json`](gcp-security-command-center-detect-open-unrestricted-api-keys.json) |
| GCP Security Command Center - Detect projects with API Keys present | Medium | every hour | [`gcp-security-command-center-detect-projects-with-api-keys-presen.json`](gcp-security-command-center-detect-projects-with-api-keys-presen.json) |
| GCP Security Command Center - Detect Resources with Logging Disabled | Medium | every hour | [`gcp-security-command-center-detect-resources-with-logging-disabl.json`](gcp-security-command-center-detect-resources-with-logging-disabl.json) |
