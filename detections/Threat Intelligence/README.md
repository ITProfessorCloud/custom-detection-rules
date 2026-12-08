# Threat Intelligence

39 rules, ready for Defender. 12 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#threat-intelligence).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Threat%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| TI map Domain entity to Dns Events (ASIM DNS Schema) | Medium | every hour | [`ti-map-domain-entity-to-dns-events-asim-dns-schema.json`](ti-map-domain-entity-to-dns-events-asim-dns-schema.json) |
| TI map Domain entity to DnsEvents | Medium | every hour | [`ti-map-domain-entity-to-dnsevents.json`](ti-map-domain-entity-to-dnsevents.json) |
| TI map Domain entity to PaloAlto | Medium | every hour | [`ti-map-domain-entity-to-paloalto.json`](ti-map-domain-entity-to-paloalto.json) |
| TI map Domain entity to PaloAlto CommonSecurityLog | Medium | every hour | [`ti-map-domain-entity-to-paloalto-commonsecuritylog.json`](ti-map-domain-entity-to-paloalto-commonsecuritylog.json) |
| TI map Domain entity to SecurityAlert | Medium | every hour | [`ti-map-domain-entity-to-securityalert.json`](ti-map-domain-entity-to-securityalert.json) |
| TI map Domain entity to Syslog | Medium | every hour | [`ti-map-domain-entity-to-syslog.json`](ti-map-domain-entity-to-syslog.json) |
| TI map Domain entity to Web Session Events (ASIM Web Session schema) | Medium | every hour | [`ti-map-domain-entity-to-web-session-events-asim-web-session-sche.json`](ti-map-domain-entity-to-web-session-events-asim-web-session-sche.json) |
| TI map Email entity to AzureActivity | Medium | every hour | [`ti-map-email-entity-to-azureactivity.json`](ti-map-email-entity-to-azureactivity.json) |
| TI map Email entity to OfficeActivity | Medium | every hour | [`ti-map-email-entity-to-officeactivity.json`](ti-map-email-entity-to-officeactivity.json) |
| TI map Email entity to PaloAlto CommonSecurityLog | Medium | every hour | [`ti-map-email-entity-to-paloalto-commonsecuritylog.json`](ti-map-email-entity-to-paloalto-commonsecuritylog.json) |
| TI map Email entity to SecurityAlert | Medium | every hour | [`ti-map-email-entity-to-securityalert.json`](ti-map-email-entity-to-securityalert.json) |
| TI map Email entity to SecurityEvent | Medium | every hour | [`ti-map-email-entity-to-securityevent.json`](ti-map-email-entity-to-securityevent.json) |
| TI map Email entity to SigninLogs | Medium | every hour | [`ti-map-email-entity-to-signinlogs.json`](ti-map-email-entity-to-signinlogs.json) |
| TI map File Hash to CommonSecurityLog Event | Medium | every hour | [`ti-map-file-hash-to-commonsecuritylog-event.json`](ti-map-file-hash-to-commonsecuritylog-event.json) |
| TI map File Hash to Security Event | Medium | every hour | [`ti-map-file-hash-to-security-event.json`](ti-map-file-hash-to-security-event.json) |
| TI map IP entity to AppServiceHTTPLogs | Medium | every hour | [`ti-map-ip-entity-to-appservicehttplogs.json`](ti-map-ip-entity-to-appservicehttplogs.json) |
| TI map IP entity to AWSCloudTrail | Medium | every hour | [`ti-map-ip-entity-to-awscloudtrail.json`](ti-map-ip-entity-to-awscloudtrail.json) |
| TI map IP entity to Azure Key Vault logs | Medium | every hour | [`ti-map-ip-entity-to-azure-key-vault-logs.json`](ti-map-ip-entity-to-azure-key-vault-logs.json) |
| TI Map IP Entity to Azure SQL Security Audit Events | Medium | every hour | [`ti-map-ip-entity-to-azure-sql-security-audit-events.json`](ti-map-ip-entity-to-azure-sql-security-audit-events.json) |
| TI Map IP Entity to AzureActivity | Medium | every hour | [`ti-map-ip-entity-to-azureactivity.json`](ti-map-ip-entity-to-azureactivity.json) |
| TI map IP entity to AzureFirewall | Medium | every hour | [`ti-map-ip-entity-to-azurefirewall.json`](ti-map-ip-entity-to-azurefirewall.json) |
| TI map IP entity to AzureNetworkAnalytics_CL (NSG Flow Logs) | Medium | every hour | [`ti-map-ip-entity-to-azurenetworkanalytics-cl-nsg-flow-logs.json`](ti-map-ip-entity-to-azurenetworkanalytics-cl-nsg-flow-logs.json) |
| TI Map IP Entity to CommonSecurityLog | Medium | every hour | [`ti-map-ip-entity-to-commonsecuritylog.json`](ti-map-ip-entity-to-commonsecuritylog.json) |
| TI map IP entity to DNS Events (ASIM DNS schema) | Medium | every hour | [`ti-map-ip-entity-to-dns-events-asim-dns-schema.json`](ti-map-ip-entity-to-dns-events-asim-dns-schema.json) |
| TI Map IP Entity to DnsEvents | Medium | every hour | [`ti-map-ip-entity-to-dnsevents.json`](ti-map-ip-entity-to-dnsevents.json) |
| TI Map IP Entity to Duo Security | Medium | every hour | [`ti-map-ip-entity-to-duo-security.json`](ti-map-ip-entity-to-duo-security.json) |
| TI map IP entity to GitHub_CL | Medium | every hour | [`ti-map-ip-entity-to-github-cl.json`](ti-map-ip-entity-to-github-cl.json) |
| TI map IP entity to Network Session Events (ASIM Network Session schema) | Medium | every hour | [`ti-map-ip-entity-to-network-session-events-asim-network-session.json`](ti-map-ip-entity-to-network-session-events-asim-network-session.json) |
| TI map IP entity to OfficeActivity | Medium | every hour | [`ti-map-ip-entity-to-officeactivity.json`](ti-map-ip-entity-to-officeactivity.json) |
| TI Map IP Entity to SigninLogs | Medium | every hour | [`ti-map-ip-entity-to-signinlogs.json`](ti-map-ip-entity-to-signinlogs.json) |
| TI Map IP Entity to VMConnection | Medium | every hour | [`ti-map-ip-entity-to-vmconnection.json`](ti-map-ip-entity-to-vmconnection.json) |
| TI Map IP Entity to W3CIISLog | Medium | every hour | [`ti-map-ip-entity-to-w3ciislog.json`](ti-map-ip-entity-to-w3ciislog.json) |
| TI map IP entity to Web Session Events (ASIM Web Session schema) | Medium | every hour | [`ti-map-ip-entity-to-web-session-events-asim-web-session-schema.json`](ti-map-ip-entity-to-web-session-events-asim-web-session-schema.json) |
| TI map IP entity to Workday(ASimAuditEventLogs) | Medium | every hour | [`ti-map-ip-entity-to-workday-asimauditeventlogs.json`](ti-map-ip-entity-to-workday-asimauditeventlogs.json) |
| TI Map URL Entity to AuditLogs | Medium | every hour | [`ti-map-url-entity-to-auditlogs.json`](ti-map-url-entity-to-auditlogs.json) |
| TI Map URL Entity to PaloAlto Data | Medium | every hour | [`ti-map-url-entity-to-paloalto-data.json`](ti-map-url-entity-to-paloalto-data.json) |
| TI Map URL Entity to SecurityAlert Data | Medium | every hour | [`ti-map-url-entity-to-securityalert-data.json`](ti-map-url-entity-to-securityalert-data.json) |
| TI Map URL Entity to Syslog Data | Medium | every hour | [`ti-map-url-entity-to-syslog-data.json`](ti-map-url-entity-to-syslog-data.json) |
| TI Map URL Entity to UrlClickEvents | Medium | every day | [`ti-map-url-entity-to-urlclickevents.json`](ti-map-url-entity-to-urlclickevents.json) |

## Good to know

- **TI Map URL Entity to UrlClickEvents**: It needs more history than an hourly rule gets, so it runs every day.
