# eDCRule

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/eDCRule/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| [AzureSubscription] Suspicious Azure VM Run Command Execution Detected | High | every day | [`azuresubscription-suspicious-azure-vm-run-command-execution-dete.json`](azuresubscription-suspicious-azure-vm-run-command-execution-dete.json) |
| [Entra ID] Application Assigned Administrator Permissions Immediately After Obtaining Role Management Permissions | High | every hour | [`entra-id-application-assigned-administrator-permissions-immediat.json`](entra-id-application-assigned-administrator-permissions-immediat.json) |
| [Entra ID] Application Granted Administrative Permission to Assign Microsoft Entra ID Roles | High | every hour | [`entra-id-application-granted-administrative-permission-to-assign.json`](entra-id-application-granted-administrative-permission-to-assign.json) |
| [Entra ID] Authentication Method Changed for Privileged Account | High | every day | [`entra-id-authentication-method-changed-for-privileged-account.json`](entra-id-authentication-method-changed-for-privileged-account.json) |
| [Entra ID] Domain Federation Trust Settings Modified | High | every day | [`entra-id-domain-federation-trust-settings-modified.json`](entra-id-domain-federation-trust-settings-modified.json) |
| [Entra ID] Mass Privileged Role Change Activity Detected | High | every hour | [`entra-id-mass-privileged-role-change-activity-detected.json`](entra-id-mass-privileged-role-change-activity-detected.json) |
| [Entra ID] Privilege Elevation Request Denied | High | every hour | [`entra-id-privilege-elevation-request-denied.json`](entra-id-privilege-elevation-request-denied.json) |
| [Entra ID] Privileged Role Assigned to a New User | High | every hour | [`entra-id-privileged-role-assigned-to-a-new-user.json`](entra-id-privileged-role-assigned-to-a-new-user.json) |
| [Entra ID] Privileged Role Assigned to User | High | every hour | [`entra-id-privileged-role-assigned-to-user.json`](entra-id-privileged-role-assigned-to-user.json) |
| [Entra ID] Suspicious Continuous OAuth Token Usage | High | every day | [`entra-id-suspicious-continuous-oauth-token-usage.json`](entra-id-suspicious-continuous-oauth-token-usage.json) |
