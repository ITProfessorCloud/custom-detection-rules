# SAP LogServ

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SAP%20LogServ/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| SAP LogServ - HANA DB - Assign Admin Authorizations | High | every 10 minutes | [`sap-logserv-hana-db-assign-admin-authorizations.json`](sap-logserv-hana-db-assign-admin-authorizations.json) |
| SAP LogServ - HANA DB - Audit Trail Policy Changes | High | every 10 minutes | [`sap-logserv-hana-db-audit-trail-policy-changes.json`](sap-logserv-hana-db-audit-trail-policy-changes.json) |
| SAP LogServ - HANA DB - Deactivation of Audit Trail | High | every 10 minutes | [`sap-logserv-hana-db-deactivation-of-audit-trail.json`](sap-logserv-hana-db-deactivation-of-audit-trail.json) |
| SAP LogServ - HANA DB - User Admin actions | High | every 10 minutes | [`sap-logserv-hana-db-user-admin-actions.json`](sap-logserv-hana-db-user-admin-actions.json) |
