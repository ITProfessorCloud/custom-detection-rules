# Pathlock_TDnR

77 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Pathlock_TDnR/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Pathlock TDnR - ABAP Runtime Dumps | Medium | every hour | [`pathlock-tdnr-abap-runtime-dumps.json`](pathlock-tdnr-abap-runtime-dumps.json) |
| Pathlock TDnR - ABAP Source Code Changes | High | every hour | [`pathlock-tdnr-abap-source-code-changes.json`](pathlock-tdnr-abap-source-code-changes.json) |
| Pathlock TDnR - Authorization Check Value Changes (SU24) | High | every hour | [`pathlock-tdnr-authorization-check-value-changes-su24.json`](pathlock-tdnr-authorization-check-value-changes-su24.json) |
| Pathlock TDnR - Authorization Profile Changes | High | every hour | [`pathlock-tdnr-authorization-profile-changes.json`](pathlock-tdnr-authorization-profile-changes.json) |
| Pathlock TDnR - Authorization Role Changes | High | every hour | [`pathlock-tdnr-authorization-role-changes.json`](pathlock-tdnr-authorization-role-changes.json) |
| Pathlock TDnR - Bank Master Data Changes | High | every hour | [`pathlock-tdnr-bank-master-data-changes.json`](pathlock-tdnr-bank-master-data-changes.json) |
| Pathlock TDnR - Business Partner Bank Data Changes | High | every hour | [`pathlock-tdnr-business-partner-bank-data-changes.json`](pathlock-tdnr-business-partner-bank-data-changes.json) |
| Pathlock TDnR - Credit Card Data Changes | High | every hour | [`pathlock-tdnr-credit-card-data-changes.json`](pathlock-tdnr-credit-card-data-changes.json) |
| Pathlock TDnR - Critical File Integrity Changes | High | every hour | [`pathlock-tdnr-critical-file-integrity-changes.json`](pathlock-tdnr-critical-file-integrity-changes.json) |
| Pathlock TDnR - CUA Settings Changes | Medium | every hour | [`pathlock-tdnr-cua-settings-changes.json`](pathlock-tdnr-cua-settings-changes.json) |
| Pathlock TDnR - Database Cockpit Audit Events | Medium | every hour | [`pathlock-tdnr-database-cockpit-audit-events.json`](pathlock-tdnr-database-cockpit-audit-events.json) |
| Pathlock TDnR - DDIC Table Utility Changes (SE14) | High | every hour | [`pathlock-tdnr-ddic-table-utility-changes-se14.json`](pathlock-tdnr-ddic-table-utility-changes-se14.json) |
| Pathlock TDnR - Debitor Change Documents | Medium | every hour | [`pathlock-tdnr-debitor-change-documents.json`](pathlock-tdnr-debitor-change-documents.json) |
| Pathlock TDnR - Dynamic Access Control Events | High | every hour | [`pathlock-tdnr-dynamic-access-control-events.json`](pathlock-tdnr-dynamic-access-control-events.json) |
| Pathlock TDnR - Emergency User (AdminTrack) Activity | High | every hour | [`pathlock-tdnr-emergency-user-admintrack-activity.json`](pathlock-tdnr-emergency-user-admintrack-activity.json) |
| Pathlock TDnR - Function Module Tested in Production | High | every hour | [`pathlock-tdnr-function-module-tested-in-production.json`](pathlock-tdnr-function-module-tested-in-production.json) |
| Pathlock TDnR - G/L Account Changes | Medium | every hour | [`pathlock-tdnr-g-l-account-changes.json`](pathlock-tdnr-g-l-account-changes.json) |
| Pathlock TDnR - Generic SAP Change Documents | Medium | every hour | [`pathlock-tdnr-generic-sap-change-documents.json`](pathlock-tdnr-generic-sap-change-documents.json) |
| Pathlock TDnR - Generic Table Content Changes | High | every hour | [`pathlock-tdnr-generic-table-content-changes.json`](pathlock-tdnr-generic-table-content-changes.json) |
| Pathlock TDnR - Global System Change Setting Events | High | every hour | [`pathlock-tdnr-global-system-change-setting-events.json`](pathlock-tdnr-global-system-change-setting-events.json) |
| Pathlock TDnR - GRC Access Control Change Documents | Medium | every hour | [`pathlock-tdnr-grc-access-control-change-documents.json`](pathlock-tdnr-grc-access-control-change-documents.json) |
| Pathlock TDnR - HANA Standalone DB Connection Events | Medium | every hour | [`pathlock-tdnr-hana-standalone-db-connection-events.json`](pathlock-tdnr-hana-standalone-db-connection-events.json) |
| Pathlock TDnR - HR User Master Change Requests | Medium | every hour | [`pathlock-tdnr-hr-user-master-change-requests.json`](pathlock-tdnr-hr-user-master-change-requests.json) |
| Pathlock TDnR - IBAN Change Documents | High | every hour | [`pathlock-tdnr-iban-change-documents.json`](pathlock-tdnr-iban-change-documents.json) |
| Pathlock TDnR - ICF Web Service Changes | High | every hour | [`pathlock-tdnr-icf-web-service-changes.json`](pathlock-tdnr-icf-web-service-changes.json) |
| Pathlock TDnR - ICM Security Events | Medium | every hour | [`pathlock-tdnr-icm-security-events.json`](pathlock-tdnr-icm-security-events.json) |
| Pathlock TDnR - J2EE Security Audit Events | Medium | every hour | [`pathlock-tdnr-j2ee-security-audit-events.json`](pathlock-tdnr-j2ee-security-audit-events.json) |
| Pathlock TDnR - J2EE Security Events | Medium | every hour | [`pathlock-tdnr-j2ee-security-events.json`](pathlock-tdnr-j2ee-security-events.json) |
| Pathlock TDnR - Kerberos Keytab Changes | High | every hour | [`pathlock-tdnr-kerberos-keytab-changes.json`](pathlock-tdnr-kerberos-keytab-changes.json) |
| Pathlock TDnR - LDAP Synchronization Application Log Events | Medium | every hour | [`pathlock-tdnr-ldap-synchronization-application-log-events.json`](pathlock-tdnr-ldap-synchronization-application-log-events.json) |
| Pathlock TDnR - Logical OS Command Changes | High | every hour | [`pathlock-tdnr-logical-os-command-changes.json`](pathlock-tdnr-logical-os-command-changes.json) |
| Pathlock TDnR - Missing SAP Security Notes | Medium | every hour | [`pathlock-tdnr-missing-sap-security-notes.json`](pathlock-tdnr-missing-sap-security-notes.json) |
| Pathlock TDnR - Multiple Login Sessions Detected | Medium | every hour | [`pathlock-tdnr-multiple-login-sessions-detected.json`](pathlock-tdnr-multiple-login-sessions-detected.json) |
| Pathlock TDnR - OData Application Log Events | Medium | every hour | [`pathlock-tdnr-odata-application-log-events.json`](pathlock-tdnr-odata-application-log-events.json) |
| Pathlock TDnR - Outbound SAP SMTP Email | Medium | every hour | [`pathlock-tdnr-outbound-sap-smtp-email.json`](pathlock-tdnr-outbound-sap-smtp-email.json) |
| Pathlock TDnR - Outgoing Spool Print Job Events | Medium | every hour | [`pathlock-tdnr-outgoing-spool-print-job-events.json`](pathlock-tdnr-outgoing-spool-print-job-events.json) |
| Pathlock TDnR - Pathlock Security Radar Internal Events | Medium | every hour | [`pathlock-tdnr-pathlock-security-radar-internal-events.json`](pathlock-tdnr-pathlock-security-radar-internal-events.json) |
| Pathlock TDnR - Payment Request Changes | Medium | every hour | [`pathlock-tdnr-payment-request-changes.json`](pathlock-tdnr-payment-request-changes.json) |
| Pathlock TDnR - RFC Connection Changes | High | every hour | [`pathlock-tdnr-rfc-connection-changes.json`](pathlock-tdnr-rfc-connection-changes.json) |
| Pathlock TDnR - RiskTrack Audit Results | High | every hour | [`pathlock-tdnr-risktrack-audit-results.json`](pathlock-tdnr-risktrack-audit-results.json) |
| Pathlock TDnR - SAP Authorization Changes | High | every hour | [`pathlock-tdnr-sap-authorization-changes.json`](pathlock-tdnr-sap-authorization-changes.json) |
| Pathlock TDnR - SAP Batch Job Events | Medium | every hour | [`pathlock-tdnr-sap-batch-job-events.json`](pathlock-tdnr-sap-batch-job-events.json) |
| Pathlock TDnR - SAP BTP Cloud Foundry Events | Medium | every hour | [`pathlock-tdnr-sap-btp-cloud-foundry-events.json`](pathlock-tdnr-sap-btp-cloud-foundry-events.json) |
| Pathlock TDnR - SAP Client Configuration Changes | High | every hour | [`pathlock-tdnr-sap-client-configuration-changes.json`](pathlock-tdnr-sap-client-configuration-changes.json) |
| Pathlock TDnR - SAP Cloud Account Administration Events | Medium | every hour | [`pathlock-tdnr-sap-cloud-account-administration-events.json`](pathlock-tdnr-sap-cloud-account-administration-events.json) |
| Pathlock TDnR - SAP Cloud Connector Events | Medium | every hour | [`pathlock-tdnr-sap-cloud-connector-events.json`](pathlock-tdnr-sap-cloud-connector-events.json) |
| Pathlock TDnR - SAP Download Observer Events | Medium | every hour | [`pathlock-tdnr-sap-download-observer-events.json`](pathlock-tdnr-sap-download-observer-events.json) |
| Pathlock TDnR - SAP HANA Database Audit Trail | Medium | every hour | [`pathlock-tdnr-sap-hana-database-audit-trail.json`](pathlock-tdnr-sap-hana-database-audit-trail.json) |
| Pathlock TDnR - SAP HANA Parameter Changes | Medium | every hour | [`pathlock-tdnr-sap-hana-parameter-changes.json`](pathlock-tdnr-sap-hana-parameter-changes.json) |
| Pathlock TDnR - SAP HTTP Webserver Events | Medium | every hour | [`pathlock-tdnr-sap-http-webserver-events.json`](pathlock-tdnr-sap-http-webserver-events.json) |
| Pathlock TDnR - SAP Instance Profile Changes | High | every hour | [`pathlock-tdnr-sap-instance-profile-changes.json`](pathlock-tdnr-sap-instance-profile-changes.json) |
| Pathlock TDnR - SAP Public Cloud Security Audit Events | Medium | every hour | [`pathlock-tdnr-sap-public-cloud-security-audit-events.json`](pathlock-tdnr-sap-public-cloud-security-audit-events.json) |
| Pathlock TDnR - SAP Read Access Logging Audit | Medium | every hour | [`pathlock-tdnr-sap-read-access-logging-audit.json`](pathlock-tdnr-sap-read-access-logging-audit.json) |
| Pathlock TDnR - SAP Read Access Logging Data | Medium | every hour | [`pathlock-tdnr-sap-read-access-logging-data.json`](pathlock-tdnr-sap-read-access-logging-data.json) |
| Pathlock TDnR - SAP RFC Gateway Events | Medium | every hour | [`pathlock-tdnr-sap-rfc-gateway-events.json`](pathlock-tdnr-sap-rfc-gateway-events.json) |
| Pathlock TDnR - SAP Router Log Events | Medium | every hour | [`pathlock-tdnr-sap-router-log-events.json`](pathlock-tdnr-sap-router-log-events.json) |
| Pathlock TDnR - SAP Security Audit Log Events | High | every hour | [`pathlock-tdnr-sap-security-audit-log-events.json`](pathlock-tdnr-sap-security-audit-log-events.json) |
| Pathlock TDnR - SAP System Job Monitoring Events | Medium | every hour | [`pathlock-tdnr-sap-system-job-monitoring-events.json`](pathlock-tdnr-sap-system-job-monitoring-events.json) |
| Pathlock TDnR - SAP System Log Events | Medium | every hour | [`pathlock-tdnr-sap-system-log-events.json`](pathlock-tdnr-sap-system-log-events.json) |
| Pathlock TDnR - SAP Web Dispatcher HTTP Events | Medium | every hour | [`pathlock-tdnr-sap-web-dispatcher-http-events.json`](pathlock-tdnr-sap-web-dispatcher-http-events.json) |
| Pathlock TDnR - SE16N Direct Table Change Documents | High | every hour | [`pathlock-tdnr-se16n-direct-table-change-documents.json`](pathlock-tdnr-se16n-direct-table-change-documents.json) |
| Pathlock TDnR - Spool Job Changes | Medium | every hour | [`pathlock-tdnr-spool-job-changes.json`](pathlock-tdnr-spool-job-changes.json) |
| Pathlock TDnR - STRUST PSE Certificate Changes | High | every hour | [`pathlock-tdnr-strust-pse-certificate-changes.json`](pathlock-tdnr-strust-pse-certificate-changes.json) |
| Pathlock TDnR - SU24 Table USOBT_C Changes | Medium | every hour | [`pathlock-tdnr-su24-table-usobt-c-changes.json`](pathlock-tdnr-su24-table-usobt-c-changes.json) |
| Pathlock TDnR - SU24 Table USOBX_C Changes | Medium | every hour | [`pathlock-tdnr-su24-table-usobx-c-changes.json`](pathlock-tdnr-su24-table-usobx-c-changes.json) |
| Pathlock TDnR - Switchable Authorization Design Changes | High | every hour | [`pathlock-tdnr-switchable-authorization-design-changes.json`](pathlock-tdnr-switchable-authorization-design-changes.json) |
| Pathlock TDnR - Switchable Authorization Runtime Changes | High | every hour | [`pathlock-tdnr-switchable-authorization-runtime-changes.json`](pathlock-tdnr-switchable-authorization-runtime-changes.json) |
| Pathlock TDnR - System Security Policy Changes | High | every hour | [`pathlock-tdnr-system-security-policy-changes.json`](pathlock-tdnr-system-security-policy-changes.json) |
| Pathlock TDnR - Table Parameter Setting Changes | High | every hour | [`pathlock-tdnr-table-parameter-setting-changes.json`](pathlock-tdnr-table-parameter-setting-changes.json) |
| Pathlock TDnR - TMS Transport and Import Events | High | every hour | [`pathlock-tdnr-tms-transport-and-import-events.json`](pathlock-tdnr-tms-transport-and-import-events.json) |
| Pathlock TDnR - Transaction and Report Statistics | Medium | every hour | [`pathlock-tdnr-transaction-and-report-statistics.json`](pathlock-tdnr-transaction-and-report-statistics.json) |
| Pathlock TDnR - User Access Management Password Resets | Medium | every hour | [`pathlock-tdnr-user-access-management-password-resets.json`](pathlock-tdnr-user-access-management-password-resets.json) |
| Pathlock TDnR - User Authorization Buffer Manipulation | High | every hour | [`pathlock-tdnr-user-authorization-buffer-manipulation.json`](pathlock-tdnr-user-authorization-buffer-manipulation.json) |
| Pathlock TDnR - User Master Data Changes | High | every hour | [`pathlock-tdnr-user-master-data-changes.json`](pathlock-tdnr-user-master-data-changes.json) |
| Pathlock TDnR - User-Profile Assignment Changes | High | every hour | [`pathlock-tdnr-user-profile-assignment-changes.json`](pathlock-tdnr-user-profile-assignment-changes.json) |
| Pathlock TDnR - User-Role Assignment Changes | High | every hour | [`pathlock-tdnr-user-role-assignment-changes.json`](pathlock-tdnr-user-role-assignment-changes.json) |
| Pathlock TDnR - Vendor Change Documents | Medium | every hour | [`pathlock-tdnr-vendor-change-documents.json`](pathlock-tdnr-vendor-change-documents.json) |
