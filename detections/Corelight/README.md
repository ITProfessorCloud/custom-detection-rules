# Corelight

8 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#corelight).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Corelight/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Corelight - C2 DGA Detected Via Repetitive Failures | Medium | every hour | [`corelight-c2-dga-detected-via-repetitive-failures.json`](corelight-c2-dga-detected-via-repetitive-failures.json) |
| Corelight - External Proxy Detected | Low | every hour | [`corelight-external-proxy-detected.json`](corelight-external-proxy-detected.json) |
| Corelight - Forced External Outbound SMB | Medium | every hour | [`corelight-forced-external-outbound-smb.json`](corelight-forced-external-outbound-smb.json) |
| Corelight - Multiple Compressed Files Transferred over HTTP | Medium | every hour | [`corelight-multiple-compressed-files-transferred-over-http.json`](corelight-multiple-compressed-files-transferred-over-http.json) |
| Corelight - Multiple files sent over HTTP with abnormal requests | Medium | every hour | [`corelight-multiple-files-sent-over-http-with-abnormal-requests.json`](corelight-multiple-files-sent-over-http-with-abnormal-requests.json) |
| Corelight - Network Service Scanning Multiple IP Addresses | Medium | every hour | [`corelight-network-service-scanning-multiple-ip-addresses.json`](corelight-network-service-scanning-multiple-ip-addresses.json) |
| Corelight - Possible Typo Squatting or Punycode Phishing HTTP Request | Medium | every hour | [`corelight-possible-typo-squatting-or-punycode-phishing-http-requ.json`](corelight-possible-typo-squatting-or-punycode-phishing-http-requ.json) |
| Corelight - Possible Webshell | Medium | every hour | [`corelight-possible-webshell.json`](corelight-possible-webshell.json) |
