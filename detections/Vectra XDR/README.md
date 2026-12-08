# Vectra XDR

9 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Vectra%20XDR/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Defender Alert Evidence | High | every hour | [`defender-alert-evidence.json`](defender-alert-evidence.json) |
| Vectra Create Detection Alert for Accounts | Medium | every 10 minutes | [`vectra-create-detection-alert-for-accounts.json`](vectra-create-detection-alert-for-accounts.json) |
| Vectra Create Detection Alert for Hosts | Medium | every 10 minutes | [`vectra-create-detection-alert-for-hosts.json`](vectra-create-detection-alert-for-hosts.json) |
| Vectra Create Incident Based on Priority for Accounts | Medium | every 10 minutes | [`vectra-create-incident-based-on-priority-for-accounts.json`](vectra-create-incident-based-on-priority-for-accounts.json) |
| Vectra Create Incident Based on Priority for Hosts | Medium | every 10 minutes | [`vectra-create-incident-based-on-priority-for-hosts.json`](vectra-create-incident-based-on-priority-for-hosts.json) |
| Vectra Create Incident Based on Tag for Accounts | High | every 10 minutes | [`vectra-create-incident-based-on-tag-for-accounts.json`](vectra-create-incident-based-on-tag-for-accounts.json) |
| Vectra Create Incident Based on Tag for Hosts | High | every 10 minutes | [`vectra-create-incident-based-on-tag-for-hosts.json`](vectra-create-incident-based-on-tag-for-hosts.json) |
| Vectra RUX - Create Incident for Escalated Account Detection or Unresolved Priority Account | High | every 10 minutes | [`vectra-rux-create-incident-for-escalated-account-detection-or-un.json`](vectra-rux-create-incident-for-escalated-account-detection-or-un.json) |
| Vectra RUX - Create Incident for Escalated Host Detection or Unresolved Priority Host | High | every 10 minutes | [`vectra-rux-create-incident-for-escalated-host-detection-or-unres.json`](vectra-rux-create-incident-for-escalated-host-detection-or-unres.json) |
