# Microsoft Entra ID

72 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#microsoft-entra-id).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Entra%20ID/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Account Created and Deleted in Short Timeframe | High | every hour | [`account-created-and-deleted-in-short-timeframe.json`](account-created-and-deleted-in-short-timeframe.json) |
| Account created or deleted by non-approved user | Medium | every day | [`account-created-or-deleted-by-non-approved-user.json`](account-created-or-deleted-by-non-approved-user.json) |
| Admin promotion after Role Management Application Permission Grant | High | every hour | [`admin-promotion-after-role-management-application-permission-gra.json`](admin-promotion-after-role-management-application-permission-gra.json) |
| Anomalous sign-in location by user account and authenticating application | Medium | every day | [`anomalous-sign-in-location-by-user-account-and-authenticating-ap.json`](anomalous-sign-in-location-by-user-account-and-authenticating-ap.json) |
| Attempt to bypass conditional access rule in Microsoft Entra ID | Low | every day | [`attempt-to-bypass-conditional-access-rule-in-microsoft-entra-id.json`](attempt-to-bypass-conditional-access-rule-in-microsoft-entra-id.json) |
| Attempts to sign in to disabled accounts | Medium | every day | [`attempts-to-sign-in-to-disabled-accounts.json`](attempts-to-sign-in-to-disabled-accounts.json) |
| Authentication Methods Changed for Privileged Account | High | every 2 hours | [`authentication-methods-changed-for-privileged-account.json`](authentication-methods-changed-for-privileged-account.json) |
| Azure Portal sign in from another Azure Tenant | Medium | every hour | [`azure-portal-sign-in-from-another-azure-tenant.json`](azure-portal-sign-in-from-another-azure-tenant.json) |
| Azure RBAC (Elevate Access) | High | every hour | [`azure-rbac-elevate-access.json`](azure-rbac-elevate-access.json) |
| Brute force attack against an Entra-authenticated Windows device | Medium | every day | [`brute-force-attack-against-an-entra-authenticated-windows-device.json`](brute-force-attack-against-an-entra-authenticated-windows-device.json) |
| Brute force attack against Azure Portal | Medium | every day | [`brute-force-attack-against-azure-portal.json`](brute-force-attack-against-azure-portal.json) |
| Brute Force Attack against GitHub Account | Medium | every hour | [`brute-force-attack-against-github-account.json`](brute-force-attack-against-github-account.json) |
| Bulk Changes to Privileged Account Permissions | High | every hour | [`bulk-changes-to-privileged-account-permissions.json`](bulk-changes-to-privileged-account-permissions.json) |
| Conditional Access - A Conditional Access app exclusion has changed | Low | every 5 minutes | [`conditional-access-a-conditional-access-app-exclusion-has-change.json`](conditional-access-a-conditional-access-app-exclusion-has-change.json) |
| Conditional Access - A Conditional Access Device platforms condition has changed (the Device platforms condition can be spoofed) | Low | every 5 minutes | [`conditional-access-a-conditional-access-device-platforms-conditi.json`](conditional-access-a-conditional-access-device-platforms-conditi.json) |
| Conditional Access - A Conditional Access policy was deleted | Low | every 5 minutes | [`conditional-access-a-conditional-access-policy-was-deleted.json`](conditional-access-a-conditional-access-policy-was-deleted.json) |
| Conditional Access - A Conditional Access policy was disabled | Low | every 5 minutes | [`conditional-access-a-conditional-access-policy-was-disabled.json`](conditional-access-a-conditional-access-policy-was-disabled.json) |
| Conditional Access - A Conditional Access policy was put into report-only mode | Low | every 5 minutes | [`conditional-access-a-conditional-access-policy-was-put-into-repo.json`](conditional-access-a-conditional-access-policy-was-put-into-repo.json) |
| Conditional Access - A Conditional Access policy was updated | Informational | every 5 minutes | [`conditional-access-a-conditional-access-policy-was-updated.json`](conditional-access-a-conditional-access-policy-was-updated.json) |
| Conditional Access - A Conditional Access user/group/role exclusion has changed | High | every 5 minutes | [`conditional-access-a-conditional-access-user-group-role-exclusio.json`](conditional-access-a-conditional-access-user-group-role-exclusio.json) |
| Conditional Access - A new Conditional Access policy was created | Informational | every 5 minutes | [`conditional-access-a-new-conditional-access-policy-was-created.json`](conditional-access-a-new-conditional-access-policy-was-created.json) |
| Conditional Access - Dynamic Group Exclusion Changes | High | every 5 minutes | [`conditional-access-dynamic-group-exclusion-changes.json`](conditional-access-dynamic-group-exclusion-changes.json) |
| Credential added after admin consented to Application | Medium | every day | [`credential-added-after-admin-consented-to-application.json`](credential-added-after-admin-consented-to-application.json) |
| Cross-tenant Access Settings Organization Added | Medium | every day | [`cross-tenant-access-settings-organization-added.json`](cross-tenant-access-settings-organization-added.json) |
| Cross-tenant Access Settings Organization Deleted | Medium | every day | [`cross-tenant-access-settings-organization-deleted.json`](cross-tenant-access-settings-organization-deleted.json) |
| Cross-tenant Access Settings Organization Inbound Collaboration Settings Changed | Medium | every day | [`cross-tenant-access-settings-organization-inbound-collaboration.json`](cross-tenant-access-settings-organization-inbound-collaboration.json) |
| Cross-tenant Access Settings Organization Inbound Direct Settings Changed | Medium | every day | [`cross-tenant-access-settings-organization-inbound-direct-setting.json`](cross-tenant-access-settings-organization-inbound-direct-setting.json) |
| Cross-tenant Access Settings Organization Outbound Collaboration Settings Changed | Medium | every day | [`cross-tenant-access-settings-organization-outbound-collaboration.json`](cross-tenant-access-settings-organization-outbound-collaboration.json) |
| Cross-tenant Access Settings Organization Outbound Direct Settings Changed | Medium | every day | [`cross-tenant-access-settings-organization-outbound-direct-settin.json`](cross-tenant-access-settings-organization-outbound-direct-settin.json) |
| Distributed Password cracking attempts in Microsoft Entra ID | Medium | every day | [`distributed-password-cracking-attempts-in-microsoft-entra-id.json`](distributed-password-cracking-attempts-in-microsoft-entra-id.json) |
| End-user consent to app with mailbox and offline access delegated scopes | High | every day | [`end-user-consent-to-app-with-mailbox-and-offline-access-delegate.json`](end-user-consent-to-app-with-mailbox-and-offline-access-delegate.json) |
| External guest invitation followed by Microsoft Entra ID PowerShell signin | Medium | every hour | [`external-guest-invitation-followed-by-microsoft-entra-id-powersh.json`](external-guest-invitation-followed-by-microsoft-entra-id-powersh.json) |
| Failed login attempts to Azure Portal | Low | every day | [`failed-login-attempts-to-azure-portal.json`](failed-login-attempts-to-azure-portal.json) |
| First access credential added to Application or Service Principal where no credential was present | High | every hour | [`first-access-credential-added-to-application-or-service-principa.json`](first-access-credential-added-to-application-or-service-principa.json) |
| full_access_as_app Granted To Application | Medium | every hour | [`full-access-as-app-granted-to-application.json`](full-access-as-app-granted-to-application.json) |
| GitHub Signin Burst from Multiple Locations | Medium | every hour | [`github-signin-burst-from-multiple-locations.json`](github-signin-burst-from-multiple-locations.json) |
| Guest accounts added in Entra ID Groups other than the ones specified | High | every hour | [`guest-accounts-added-in-entra-id-groups-other-than-the-ones-spec.json`](guest-accounts-added-in-entra-id-groups-other-than-the-ones-spec.json) |
| Mail.Read Permissions Granted to Application | Medium | every day | [`mail-read-permissions-granted-to-application.json`](mail-read-permissions-granted-to-application.json) |
| MFA Rejected by User | Medium | every hour | [`mfa-rejected-by-user.json`](mfa-rejected-by-user.json) |
| MFA Spamming followed by Successful login | High | every day | [`mfa-spamming-followed-by-successful-login.json`](mfa-spamming-followed-by-successful-login.json) |
| Microsoft Entra ID PowerShell accessing non-Entra ID resources | Low | every hour | [`microsoft-entra-id-powershell-accessing-non-entra-id-resources.json`](microsoft-entra-id-powershell-accessing-non-entra-id-resources.json) |
| Microsoft Entra ID Role Management Permission Grant | High | every hour | [`microsoft-entra-id-role-management-permission-grant.json`](microsoft-entra-id-role-management-permission-grant.json) |
| Modified domain federation trust settings | High | every day | [`modified-domain-federation-trust-settings.json`](modified-domain-federation-trust-settings.json) |
| Multiple admin membership removals from newly created admin. | Medium | every hour | [`multiple-admin-membership-removals-from-newly-created-admin.json`](multiple-admin-membership-removals-from-newly-created-admin.json) |
| New access credential added to Application or Service Principal | Medium | every hour | [`new-access-credential-added-to-application-or-service-principal.json`](new-access-credential-added-to-application-or-service-principal.json) |
| New onmicrosoft domain added to tenant | Medium | every hour | [`new-onmicrosoft-domain-added-to-tenant.json`](new-onmicrosoft-domain-added-to-tenant.json) |
| New User Assigned to Privileged Role | High | every hour | [`new-user-assigned-to-privileged-role.json`](new-user-assigned-to-privileged-role.json) |
| NRT Authentication Methods Changed for VIP Users | Medium | every 5 minutes | [`nrt-authentication-methods-changed-for-vip-users.json`](nrt-authentication-methods-changed-for-vip-users.json) |
| NRT First access credential added to Application or Service Principal where no credential was present | Medium | every hour | [`nrt-first-access-credential-added-to-application-or-service-prin.json`](nrt-first-access-credential-added-to-application-or-service-prin.json) |
| NRT Modified domain federation trust settings | High | every hour | [`nrt-modified-domain-federation-trust-settings.json`](nrt-modified-domain-federation-trust-settings.json) |
| NRT New access credential added to Application or Service Principal | Medium | every hour | [`nrt-new-access-credential-added-to-application-or-service-princi.json`](nrt-new-access-credential-added-to-application-or-service-princi.json) |
| NRT PIM Elevation Request Rejected | High | every hour | [`nrt-pim-elevation-request-rejected.json`](nrt-pim-elevation-request-rejected.json) |
| NRT Privileged Role Assigned Outside PIM | Low | every hour | [`nrt-privileged-role-assigned-outside-pim.json`](nrt-privileged-role-assigned-outside-pim.json) |
| NRT User added to Microsoft Entra ID Privileged Groups | Medium | every 5 minutes | [`nrt-user-added-to-microsoft-entra-id-privileged-groups.json`](nrt-user-added-to-microsoft-entra-id-privileged-groups.json) |
| Password spray attack against ADFSSignInLogs | Medium | every 30 minutes | [`password-spray-attack-against-adfssigninlogs.json`](password-spray-attack-against-adfssigninlogs.json) |
| Password spray attack against Microsoft Entra ID application | Medium | every day | [`password-spray-attack-against-microsoft-entra-id-application.json`](password-spray-attack-against-microsoft-entra-id-application.json) |
| PIM Elevation Request Rejected | High | every hour | [`pim-elevation-request-rejected.json`](pim-elevation-request-rejected.json) |
| Possible SignIn from Azure Backdoor | Medium | every hour | [`possible-signin-from-azure-backdoor.json`](possible-signin-from-azure-backdoor.json) |
| Privileged Accounts - Sign in Failure Spikes | High | every day | [`privileged-accounts-sign-in-failure-spikes.json`](privileged-accounts-sign-in-failure-spikes.json) |
| Privileged Role Assigned Outside PIM | Low | every day | [`privileged-role-assigned-outside-pim.json`](privileged-role-assigned-outside-pim.json) |
| Rare application consent | Medium | every day | [`rare-application-consent.json`](rare-application-consent.json) |
| Sign-ins from IPs that attempt sign-ins to disabled accounts | Medium | every day | [`sign-ins-from-ips-that-attempt-sign-ins-to-disabled-accounts.json`](sign-ins-from-ips-that-attempt-sign-ins-to-disabled-accounts.json) |
| Successful logon from IP and failure from a different IP | Medium | every day | [`successful-logon-from-ip-and-failure-from-a-different-ip.json`](successful-logon-from-ip-and-failure-from-a-different-ip.json) |
| Suspicious application consent for offline access | Low | every day | [`suspicious-application-consent-for-offline-access.json`](suspicious-application-consent-for-offline-access.json) |
| Suspicious application consent similar to O365 Attack Toolkit | High | every day | [`suspicious-application-consent-similar-to-o365-attack-toolkit.json`](suspicious-application-consent-similar-to-o365-attack-toolkit.json) |
| Suspicious application consent similar to PwnAuth | Medium | every day | [`suspicious-application-consent-similar-to-pwnauth.json`](suspicious-application-consent-similar-to-pwnauth.json) |
| Suspicious Entra ID Joined Device Update | Medium | every day | [`suspicious-entra-id-joined-device-update.json`](suspicious-entra-id-joined-device-update.json) |
| Suspicious Service Principal creation activity | Low | every hour | [`suspicious-service-principal-creation-activity.json`](suspicious-service-principal-creation-activity.json) |
| Suspicious Sign In Followed by MFA Modification | Medium | every day | [`suspicious-sign-in-followed-by-mfa-modification.json`](suspicious-sign-in-followed-by-mfa-modification.json) |
| User Accounts - Sign in Failure due to CA Spikes | Medium | every day | [`user-accounts-sign-in-failure-due-to-ca-spikes.json`](user-accounts-sign-in-failure-due-to-ca-spikes.json) |
| User added to Microsoft Entra ID Privileged Groups | Medium | every hour | [`user-added-to-microsoft-entra-id-privileged-groups.json`](user-added-to-microsoft-entra-id-privileged-groups.json) |
| User Assigned New Privileged Role | High | every hour | [`user-assigned-new-privileged-role.json`](user-assigned-new-privileged-role.json) |

## Good to know

- **NRT Authentication Methods Changed for VIP Users**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **NRT User added to Microsoft Entra ID Privileged Groups**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
