# ValimailEnforce

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ValimailEnforce/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Valimail Enforce - DMARC Policy Weakened to None | High | every hour | [`valimail-enforce-dmarc-policy-weakened-to-none.json`](valimail-enforce-dmarc-policy-weakened-to-none.json) |
| Valimail Enforce - Email Authentication Key Deleted | Medium | every hour | [`valimail-enforce-email-authentication-key-deleted.json`](valimail-enforce-email-authentication-key-deleted.json) |
| Valimail Enforce - High-Value User Management Event | High | every hour | [`valimail-enforce-high-value-user-management-event.json`](valimail-enforce-high-value-user-management-event.json) |
| Valimail Enforce - Unusual Rate of Configuration Changes or User Additions | Medium | every hour | [`valimail-enforce-unusual-rate-of-configuration-changes-or-user-a.json`](valimail-enforce-unusual-rate-of-configuration-changes-or-user-a.json) |
