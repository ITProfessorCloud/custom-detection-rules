# Microsoft Business Applications

46 rules, ready for Defender. 3 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#microsoft-business-applications).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Business%20Applications/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Dataverse - Anomalous application user activity | Medium | every 5 hours | [`dataverse-anomalous-application-user-activity.json`](dataverse-anomalous-application-user-activity.json) |
| Dataverse - Audit log data deletion | Low | every hour | [`dataverse-audit-log-data-deletion.json`](dataverse-audit-log-data-deletion.json) |
| Dataverse - Audit logging disabled | Low | every hour | [`dataverse-audit-logging-disabled.json`](dataverse-audit-logging-disabled.json) |
| Dataverse - Bulk record ownership re-assignment or sharing | Medium | every hour | [`dataverse-bulk-record-ownership-re-assignment-or-sharing.json`](dataverse-bulk-record-ownership-re-assignment-or-sharing.json) |
| Dataverse - Executable uploaded to SharePoint document management site | Low | every hour | [`dataverse-executable-uploaded-to-sharepoint-document-management.json`](dataverse-executable-uploaded-to-sharepoint-document-management.json) |
| Dataverse - Export activity from terminated or notified employee | Medium | every hour | [`dataverse-export-activity-from-terminated-or-notified-employee.json`](dataverse-export-activity-from-terminated-or-notified-employee.json) |
| Dataverse - Guest user exfiltration following Power Platform defense impairment | High | every hour | [`dataverse-guest-user-exfiltration-following-power-platform-defen.json`](dataverse-guest-user-exfiltration-following-power-platform-defen.json) |
| Dataverse - Hierarchy security manipulation | Medium | every hour | [`dataverse-hierarchy-security-manipulation.json`](dataverse-hierarchy-security-manipulation.json) |
| Dataverse - Honeypot instance activity | Medium | every hour | [`dataverse-honeypot-instance-activity.json`](dataverse-honeypot-instance-activity.json) |
| Dataverse - Login by a sensitive privileged user | High | every hour | [`dataverse-login-by-a-sensitive-privileged-user.json`](dataverse-login-by-a-sensitive-privileged-user.json) |
| Dataverse - Login from IP in the block list | High | every hour | [`dataverse-login-from-ip-in-the-block-list.json`](dataverse-login-from-ip-in-the-block-list.json) |
| Dataverse - Login from IP not in the allow list | High | every hour | [`dataverse-login-from-ip-not-in-the-allow-list.json`](dataverse-login-from-ip-not-in-the-allow-list.json) |
| Dataverse - Malware found in SharePoint document management site | Medium | every hour | [`dataverse-malware-found-in-sharepoint-document-management-site.json`](dataverse-malware-found-in-sharepoint-document-management-site.json) |
| Dataverse - Mass deletion of records | Medium | every hour | [`dataverse-mass-deletion-of-records.json`](dataverse-mass-deletion-of-records.json) |
| Dataverse - Mass download from SharePoint document management | Low | every hour | [`dataverse-mass-download-from-sharepoint-document-management.json`](dataverse-mass-download-from-sharepoint-document-management.json) |
| Dataverse - Mass export of records to Excel | Low | every hour | [`dataverse-mass-export-of-records-to-excel.json`](dataverse-mass-export-of-records-to-excel.json) |
| Dataverse - Mass record updates | Medium | every hour | [`dataverse-mass-record-updates.json`](dataverse-mass-record-updates.json) |
| Dataverse - New Dataverse application user activity type | Medium | every hour | [`dataverse-new-dataverse-application-user-activity-type.json`](dataverse-new-dataverse-application-user-activity-type.json) |
| Dataverse - New non-interactive identity granted access | Informational | every hour | [`dataverse-new-non-interactive-identity-granted-access.json`](dataverse-new-non-interactive-identity-granted-access.json) |
| Dataverse - New sign-in from an unauthorized domain | Medium | every hour | [`dataverse-new-sign-in-from-an-unauthorized-domain.json`](dataverse-new-sign-in-from-an-unauthorized-domain.json) |
| Dataverse - New user agent type that was not used before | Low | every hour | [`dataverse-new-user-agent-type-that-was-not-used-before.json`](dataverse-new-user-agent-type-that-was-not-used-before.json) |
| Dataverse - New user agent type that was not used with Office 365 | Low | every hour | [`dataverse-new-user-agent-type-that-was-not-used-with-office-365.json`](dataverse-new-user-agent-type-that-was-not-used-with-office-365.json) |
| Dataverse - Organization settings modified | Informational | every hour | [`dataverse-organization-settings-modified.json`](dataverse-organization-settings-modified.json) |
| Dataverse - Removal of blocked file extensions | Medium | every hour | [`dataverse-removal-of-blocked-file-extensions.json`](dataverse-removal-of-blocked-file-extensions.json) |
| Dataverse - SharePoint document management site added or updated | Informational | every hour | [`dataverse-sharepoint-document-management-site-added-or-updated.json`](dataverse-sharepoint-document-management-site-added-or-updated.json) |
| Dataverse - Suspicious security role modifications | Medium | every hour | [`dataverse-suspicious-security-role-modifications.json`](dataverse-suspicious-security-role-modifications.json) |
| Dataverse - Suspicious use of TDS endpoint | Low | every hour | [`dataverse-suspicious-use-of-tds-endpoint.json`](dataverse-suspicious-use-of-tds-endpoint.json) |
| Dataverse - Suspicious use of Web API | Medium | every hour | [`dataverse-suspicious-use-of-web-api.json`](dataverse-suspicious-use-of-web-api.json) |
| Dataverse - TI map IP to DataverseActivity | Medium | every hour | [`dataverse-ti-map-ip-to-dataverseactivity.json`](dataverse-ti-map-ip-to-dataverseactivity.json) |
| Dataverse - TI map URL to DataverseActivity | Medium | every hour | [`dataverse-ti-map-url-to-dataverseactivity.json`](dataverse-ti-map-url-to-dataverseactivity.json) |
| Dataverse - Unusual sign-in following disabled IP address-based cookie binding protection | Medium | every hour | [`dataverse-unusual-sign-in-following-disabled-ip-address-based-co.json`](dataverse-unusual-sign-in-following-disabled-ip-address-based-co.json) |
| Dataverse - User bulk retrieval outside normal activity | Low | every day | [`dataverse-user-bulk-retrieval-outside-normal-activity.json`](dataverse-user-bulk-retrieval-outside-normal-activity.json) |
| F&O - Bank account change following network alias reassignment | Low | every 15 minutes | [`f-o-bank-account-change-following-network-alias-reassignment.json`](f-o-bank-account-change-following-network-alias-reassignment.json) |
| F&O - Mass update or deletion of user records | Medium | every hour | [`f-o-mass-update-or-deletion-of-user-records.json`](f-o-mass-update-or-deletion-of-user-records.json) |
| F&O - Non-interactive account mapped to self or sensitive privileged user | Medium | every 15 minutes | [`f-o-non-interactive-account-mapped-to-self-or-sensitive-privileg.json`](f-o-non-interactive-account-mapped-to-self-or-sensitive-privileg.json) |
| F&O - Reverted bank account number modifications | Low | every 15 minutes | [`f-o-reverted-bank-account-number-modifications.json`](f-o-reverted-bank-account-number-modifications.json) |
| F&O - Unusual sign-in activity using single factor authentication | Low | every hour | [`f-o-unusual-sign-in-activity-using-single-factor-authentication.json`](f-o-unusual-sign-in-activity-using-single-factor-authentication.json) |
| Power Apps - App activity from unauthorized geo | Low | every hour | [`power-apps-app-activity-from-unauthorized-geo.json`](power-apps-app-activity-from-unauthorized-geo.json) |
| Power Apps - Bulk sharing of Power Apps to newly created guest users | Medium | every hour | [`power-apps-bulk-sharing-of-power-apps-to-newly-created-guest-use.json`](power-apps-bulk-sharing-of-power-apps-to-newly-created-guest-use.json) |
| Power Apps - Multiple apps deleted | Medium | every hour | [`power-apps-multiple-apps-deleted.json`](power-apps-multiple-apps-deleted.json) |
| Power Automate - Departing employee flow activity | High | every hour | [`power-automate-departing-employee-flow-activity.json`](power-automate-departing-employee-flow-activity.json) |
| Power Automate - Unusual bulk deletion of flow resources | Medium | every hour | [`power-automate-unusual-bulk-deletion-of-flow-resources.json`](power-automate-unusual-bulk-deletion-of-flow-resources.json) |
| Power Platform - Account added to privileged Microsoft Entra roles | Low | every hour | [`power-platform-account-added-to-privileged-microsoft-entra-roles.json`](power-platform-account-added-to-privileged-microsoft-entra-roles.json) |
| Power Platform - Connector added to a sensitive environment | Low | every hour | [`power-platform-connector-added-to-a-sensitive-environment.json`](power-platform-connector-added-to-a-sensitive-environment.json) |
| Power Platform - DLP policy updated or removed | Low | every hour | [`power-platform-dlp-policy-updated-or-removed.json`](power-platform-dlp-policy-updated-or-removed.json) |
| Power Platform - Possibly compromised user accesses Power Platform services | High | every hour | [`power-platform-possibly-compromised-user-accesses-power-platform.json`](power-platform-possibly-compromised-user-accesses-power-platform.json) |
