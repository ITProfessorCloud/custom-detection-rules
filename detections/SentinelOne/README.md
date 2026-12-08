# SentinelOne

11 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SentinelOne/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Sentinel One - Admin login from new location | High | every hour | [`sentinel-one-admin-login-from-new-location.json`](sentinel-one-admin-login-from-new-location.json) |
| Sentinel One - Agent uninstalled from multiple hosts | High | every hour | [`sentinel-one-agent-uninstalled-from-multiple-hosts.json`](sentinel-one-agent-uninstalled-from-multiple-hosts.json) |
| Sentinel One - Alert from custom rule | High | every hour | [`sentinel-one-alert-from-custom-rule.json`](sentinel-one-alert-from-custom-rule.json) |
| Sentinel One - Blacklist hash deleted | Medium | every hour | [`sentinel-one-blacklist-hash-deleted.json`](sentinel-one-blacklist-hash-deleted.json) |
| Sentinel One - Exclusion added | Medium | every hour | [`sentinel-one-exclusion-added.json`](sentinel-one-exclusion-added.json) |
| Sentinel One - Multiple alerts on host | High | every hour | [`sentinel-one-multiple-alerts-on-host.json`](sentinel-one-multiple-alerts-on-host.json) |
| Sentinel One - New admin created | Medium | every hour | [`sentinel-one-new-admin-created.json`](sentinel-one-new-admin-created.json) |
| Sentinel One - Rule deleted | Medium | every hour | [`sentinel-one-rule-deleted.json`](sentinel-one-rule-deleted.json) |
| Sentinel One - Rule disabled | Medium | every hour | [`sentinel-one-rule-disabled.json`](sentinel-one-rule-disabled.json) |
| Sentinel One - Same custom rule triggered on different hosts | High | every hour | [`sentinel-one-same-custom-rule-triggered-on-different-hosts.json`](sentinel-one-same-custom-rule-triggered-on-different-hosts.json) |
| Sentinel One - User viewed agent's passphrase | Medium | every hour | [`sentinel-one-user-viewed-agent-s-passphrase.json`](sentinel-one-user-viewed-agent-s-passphrase.json) |
