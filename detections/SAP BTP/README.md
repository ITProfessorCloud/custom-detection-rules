# SAP BTP

17 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SAP%20BTP/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| SAP BTP - Audit log service unavailable | High | every hour | [`sap-btp-audit-log-service-unavailable.json`](sap-btp-audit-log-service-unavailable.json) |
| SAP BTP - Build Work Zone unauthorized access and role tampering | High | every 15 minutes | [`sap-btp-build-work-zone-unauthorized-access-and-role-tampering.json`](sap-btp-build-work-zone-unauthorized-access-and-role-tampering.json) |
| SAP BTP - Cloud Identity Service application configuration monitor | Medium | every 15 minutes | [`sap-btp-cloud-identity-service-application-configuration-monitor.json`](sap-btp-cloud-identity-service-application-configuration-monitor.json) |
| SAP BTP - Cloud Integration access policy tampering | High | every 15 minutes | [`sap-btp-cloud-integration-access-policy-tampering.json`](sap-btp-cloud-integration-access-policy-tampering.json) |
| SAP BTP - Cloud Integration artifact deployment | High | every 15 minutes | [`sap-btp-cloud-integration-artifact-deployment.json`](sap-btp-cloud-integration-artifact-deployment.json) |
| SAP BTP - Cloud Integration JDBC data source changes | High | every 15 minutes | [`sap-btp-cloud-integration-jdbc-data-source-changes.json`](sap-btp-cloud-integration-jdbc-data-source-changes.json) |
| SAP BTP - Cloud Integration package import or transport | Medium | every 15 minutes | [`sap-btp-cloud-integration-package-import-or-transport.json`](sap-btp-cloud-integration-package-import-or-transport.json) |
| SAP BTP - Cloud Integration tampering with security material | Medium | every 15 minutes | [`sap-btp-cloud-integration-tampering-with-security-material.json`](sap-btp-cloud-integration-tampering-with-security-material.json) |
| SAP BTP - Failed access attempts across multiple BAS subaccounts | Medium | every hour | [`sap-btp-failed-access-attempts-across-multiple-bas-subaccounts.json`](sap-btp-failed-access-attempts-across-multiple-bas-subaccounts.json) |
| SAP BTP - Malware detected in BAS dev space | Medium | every 15 minutes | [`sap-btp-malware-detected-in-bas-dev-space.json`](sap-btp-malware-detected-in-bas-dev-space.json) |
| SAP BTP - Mass user deletion in a sub account | Medium | every hour | [`sap-btp-mass-user-deletion-in-a-sub-account.json`](sap-btp-mass-user-deletion-in-a-sub-account.json) |
| SAP BTP - Mass user deletion in Cloud Identity Service | Medium | every hour | [`sap-btp-mass-user-deletion-in-cloud-identity-service.json`](sap-btp-mass-user-deletion-in-cloud-identity-service.json) |
| SAP BTP - Trust and authorization Identity Provider monitor | Medium | every 15 minutes | [`sap-btp-trust-and-authorization-identity-provider-monitor.json`](sap-btp-trust-and-authorization-identity-provider-monitor.json) |
| SAP BTP - Unaudited custom app with login-only activity | Medium | every hour | [`sap-btp-unaudited-custom-app-with-login-only-activity.json`](sap-btp-unaudited-custom-app-with-login-only-activity.json) |
| SAP BTP - Use of custom app with high or critical vulnerability | Medium | every hour | [`sap-btp-use-of-custom-app-with-high-or-critical-vulnerability.json`](sap-btp-use-of-custom-app-with-high-or-critical-vulnerability.json) |
| SAP BTP - User added to Cloud Identity Service privileged Administrators list | High | every 15 minutes | [`sap-btp-user-added-to-cloud-identity-service-privileged-administ.json`](sap-btp-user-added-to-cloud-identity-service-privileged-administ.json) |
| SAP BTP - User added to sensitive privileged role collection | Low | every 15 minutes | [`sap-btp-user-added-to-sensitive-privileged-role-collection.json`](sap-btp-user-added-to-sensitive-privileged-role-collection.json) |
