# Threat Intelligence (NEW)

39 rules, ready for Defender. 13 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#threat-intelligence-new).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Threat%20Intelligence%20(NEW)/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| TI Map Domain entity to Dns Events (ASIM DNS Schema) | Medium | every hour | [`ti-map-domain-entity-to-dns-events-asim-dns-schema-2.json`](ti-map-domain-entity-to-dns-events-asim-dns-schema-2.json) |
| TI Map Domain entity to DnsEvents | Medium | every hour | [`ti-map-domain-entity-to-dnsevents-2.json`](ti-map-domain-entity-to-dnsevents-2.json) |
| TI Map Domain entity to PaloAlto | Medium | every hour | [`ti-map-domain-entity-to-paloalto-2.json`](ti-map-domain-entity-to-paloalto-2.json) |
| TI Map Domain entity to PaloAlto CommonSecurityLog | Medium | every hour | [`ti-map-domain-entity-to-paloalto-commonsecuritylog-2.json`](ti-map-domain-entity-to-paloalto-commonsecuritylog-2.json) |
| TI Map Domain entity to SecurityAlert | Medium | every hour | [`ti-map-domain-entity-to-securityalert-2.json`](ti-map-domain-entity-to-securityalert-2.json) |
| TI Map Domain entity to Syslog | Medium | every hour | [`ti-map-domain-entity-to-syslog-2.json`](ti-map-domain-entity-to-syslog-2.json) |
| TI Map Domain entity to Web Session Events (ASIM Web Session schema) | Medium | every hour | [`ti-map-domain-entity-to-web-session-events-asim-web-session-sche-2.json`](ti-map-domain-entity-to-web-session-events-asim-web-session-sche-2.json) |
| TI Map Email entity to AzureActivity | Medium | every hour | [`ti-map-email-entity-to-azureactivity-2.json`](ti-map-email-entity-to-azureactivity-2.json) |
| TI Map Email entity to OfficeActivity | Medium | every hour | [`ti-map-email-entity-to-officeactivity-2.json`](ti-map-email-entity-to-officeactivity-2.json) |
| TI Map Email entity to PaloAlto CommonSecurityLog | Medium | every hour | [`ti-map-email-entity-to-paloalto-commonsecuritylog-2.json`](ti-map-email-entity-to-paloalto-commonsecuritylog-2.json) |
| TI Map Email entity to SecurityAlert | Medium | every hour | [`ti-map-email-entity-to-securityalert-2.json`](ti-map-email-entity-to-securityalert-2.json) |
| TI Map Email entity to SecurityEvent | Medium | every hour | [`ti-map-email-entity-to-securityevent-2.json`](ti-map-email-entity-to-securityevent-2.json) |
| TI Map Email entity to SigninLogs | Medium | every hour | [`ti-map-email-entity-to-signinlogs-2.json`](ti-map-email-entity-to-signinlogs-2.json) |
| TI Map File Hash to CommonSecurityLog Event | Medium | every hour | [`ti-map-file-hash-to-commonsecuritylog-event-2.json`](ti-map-file-hash-to-commonsecuritylog-event-2.json) |
| TI Map File Hash to Security Event | Medium | every hour | [`ti-map-file-hash-to-security-event-2.json`](ti-map-file-hash-to-security-event-2.json) |
| TI Map IP entity to AppServiceHTTPLogs | Medium | every hour | [`ti-map-ip-entity-to-appservicehttplogs-2.json`](ti-map-ip-entity-to-appservicehttplogs-2.json) |
| TI Map IP entity to AWSCloudTrail | Medium | every hour | [`ti-map-ip-entity-to-awscloudtrail-2.json`](ti-map-ip-entity-to-awscloudtrail-2.json) |
| TI Map IP entity to Azure Key Vault logs | Medium | every hour | [`ti-map-ip-entity-to-azure-key-vault-logs-2.json`](ti-map-ip-entity-to-azure-key-vault-logs-2.json) |
| TI Map IP Entity to Azure SQL Security Audit Events | Medium | every hour | [`ti-map-ip-entity-to-azure-sql-security-audit-events-2.json`](ti-map-ip-entity-to-azure-sql-security-audit-events-2.json) |
| TI Map IP Entity to AzureActivity | Medium | every hour | [`ti-map-ip-entity-to-azureactivity-2.json`](ti-map-ip-entity-to-azureactivity-2.json) |
| TI Map IP entity to AzureFirewall | Medium | every hour | [`ti-map-ip-entity-to-azurefirewall-2.json`](ti-map-ip-entity-to-azurefirewall-2.json) |
| TI Map IP Entity to CommonSecurityLog | Medium | every hour | [`ti-map-ip-entity-to-commonsecuritylog-2.json`](ti-map-ip-entity-to-commonsecuritylog-2.json) |
| TI Map IP entity to DNS Events (ASIM DNS schema) | Medium | every hour | [`ti-map-ip-entity-to-dns-events-asim-dns-schema-2.json`](ti-map-ip-entity-to-dns-events-asim-dns-schema-2.json) |
| TI Map IP Entity to DnsEvents | Medium | every hour | [`ti-map-ip-entity-to-dnsevents-2.json`](ti-map-ip-entity-to-dnsevents-2.json) |
| TI Map IP Entity to Duo Security | Medium | every hour | [`ti-map-ip-entity-to-duo-security-2.json`](ti-map-ip-entity-to-duo-security-2.json) |
| TI Map IP entity to GitHub_CL | Medium | every hour | [`ti-map-ip-entity-to-github-cl-2.json`](ti-map-ip-entity-to-github-cl-2.json) |
| TI Map IP entity to Network Session Events (ASIM Network Session schema) | Medium | every hour | [`ti-map-ip-entity-to-network-session-events-asim-network-session-2.json`](ti-map-ip-entity-to-network-session-events-asim-network-session-2.json) |
| TI Map IP entity to OfficeActivity | Medium | every hour | [`ti-map-ip-entity-to-officeactivity-2.json`](ti-map-ip-entity-to-officeactivity-2.json) |
| TI Map IP Entity to SigninLogs | Medium | every hour | [`ti-map-ip-entity-to-signinlogs-2.json`](ti-map-ip-entity-to-signinlogs-2.json) |
| TI Map IP Entity to VMConnection | Medium | every hour | [`ti-map-ip-entity-to-vmconnection-2.json`](ti-map-ip-entity-to-vmconnection-2.json) |
| TI Map IP Entity to W3CIISLog | Medium | every hour | [`ti-map-ip-entity-to-w3ciislog-2.json`](ti-map-ip-entity-to-w3ciislog-2.json) |
| TI Map IP entity to Web Session Events (ASIM Web Session schema) | Medium | every hour | [`ti-map-ip-entity-to-web-session-events-asim-web-session-schema-2.json`](ti-map-ip-entity-to-web-session-events-asim-web-session-schema-2.json) |
| TI Map IP entity to Workday(ASimAuditEventLogs) | Medium | every hour | [`ti-map-ip-entity-to-workday-asimauditeventlogs-2.json`](ti-map-ip-entity-to-workday-asimauditeventlogs-2.json) |
| TI Map URL Entity to AuditLogs | Medium | every hour | [`ti-map-url-entity-to-auditlogs-2.json`](ti-map-url-entity-to-auditlogs-2.json) |
| TI Map URL Entity to PaloAlto Data | Medium | every hour | [`ti-map-url-entity-to-paloalto-data-2.json`](ti-map-url-entity-to-paloalto-data-2.json) |
| TI Map URL Entity to SecurityAlert Data | Medium | every hour | [`ti-map-url-entity-to-securityalert-data-2.json`](ti-map-url-entity-to-securityalert-data-2.json) |
| TI Map URL Entity to Syslog Data | Medium | every hour | [`ti-map-url-entity-to-syslog-data-2.json`](ti-map-url-entity-to-syslog-data-2.json) |
| TI Map URL Entity to UrlClickEvents | Medium | every day | [`ti-map-url-entity-to-urlclickevents-2.json`](ti-map-url-entity-to-urlclickevents-2.json) |
| TI Map URL entity to Web Session Events (ASIM Web Session schema) | Medium | every hour | [`ti-map-url-entity-to-web-session-events-asim-web-session-schema.json`](ti-map-url-entity-to-web-session-events-asim-web-session-schema.json) |

## Good to know

- **TI Map URL Entity to UrlClickEvents**: It needs more history than an hourly rule gets, so it runs every day.
