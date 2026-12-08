# Other detections

143 rules, ready for Defender. 24 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#other-detections).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Other%20detections/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| A host is potentially running a crypto miner (ASIM Web Session schema) | Medium | every 15 minutes | [`a-host-is-potentially-running-a-crypto-miner-asim-web-session-sc.json`](a-host-is-potentially-running-a-crypto-miner-asim-web-session-sc.json) |
| A host is potentially running a hacking tool (ASIM Web Session schema) | Medium | every 15 minutes | [`a-host-is-potentially-running-a-hacking-tool-asim-web-session-sc.json`](a-host-is-potentially-running-a-hacking-tool-asim-web-session-sc.json) |
| A host is potentially running PowerShell to send HTTP(S) requests (ASIM Web Session schema) | Medium | every 15 minutes | [`a-host-is-potentially-running-powershell-to-send-http-s-requests.json`](a-host-is-potentially-running-powershell-to-send-http-s-requests.json) |
| Account added and removed from privileged groups | Low | every day | [`account-added-and-removed-from-privileged-groups.json`](account-added-and-removed-from-privileged-groups.json) |
| Account created from non-approved sources | Medium | every day | [`account-created-from-non-approved-sources.json`](account-created-from-non-approved-sources.json) |
| AD account with Don't Expire Password | Low | every day | [`ad-account-with-don-t-expire-password.json`](ad-account-with-don-t-expire-password.json) |
| AD FS Abnormal EKU object identifier attribute | High | every hour | [`ad-fs-abnormal-eku-object-identifier-attribute.json`](ad-fs-abnormal-eku-object-identifier-attribute.json) |
| Addition of a Temporary Access Pass to a Privileged Account | High | every day | [`addition-of-a-temporary-access-pass-to-a-privileged-account.json`](addition-of-a-temporary-access-pass-to-a-privileged-account.json) |
| AdminSDHolder Modifications | High | every hour | [`adminsdholder-modifications.json`](adminsdholder-modifications.json) |
| Anomalous Single Factor Signin | Low | every day | [`anomalous-single-factor-signin.json`](anomalous-single-factor-signin.json) |
| Anomalous User Agent connection attempt | Low | every day | [`anomalous-user-agent-connection-attempt.json`](anomalous-user-agent-connection-attempt.json) |
| Anomaly Sign In Event from an IP | Medium | every hour | [`anomaly-sign-in-event-from-an-ip.json`](anomaly-sign-in-event-from-an-ip.json) |
| Application Gateway WAF - SQLi Detection | High | every 3 hours | [`application-gateway-waf-sqli-detection.json`](application-gateway-waf-sqli-detection.json) |
| Application Gateway WAF - XSS Detection | High | every 3 hours | [`application-gateway-waf-xss-detection.json`](application-gateway-waf-xss-detection.json) |
| Application ID URI Changed | Medium | every day | [`application-id-uri-changed.json`](application-id-uri-changed.json) |
| Application Redirect URL Update | Medium | every day | [`application-redirect-url-update.json`](application-redirect-url-update.json) |
| AppServices AV Scan Failure | Informational | every day | [`appservices-av-scan-failure.json`](appservices-av-scan-failure.json) |
| AppServices AV Scan with Infected Files | Informational | every day | [`appservices-av-scan-with-infected-files.json`](appservices-av-scan-with-infected-files.json) |
| Authentications of Privileged Accounts Outside of Expected Controls | Medium | every day | [`authentications-of-privileged-accounts-outside-of-expected-contr.json`](authentications-of-privileged-accounts-outside-of-expected-contr.json) |
| AV detections related to Europium actors | High | every day | [`av-detections-related-to-europium-actors.json`](av-detections-related-to-europium-actors.json) |
| AV detections related to Hive Ransomware | High | every day | [`av-detections-related-to-hive-ransomware.json`](av-detections-related-to-hive-ransomware.json) |
| Azure Diagnostic settings removed from a resource | Medium | every hour | [`azure-diagnostic-settings-removed-from-a-resource.json`](azure-diagnostic-settings-removed-from-a-resource.json) |
| Azure VM Run Command operation executed during suspicious login window | High | every day | [`azure-vm-run-command-operation-executed-during-suspicious-login.json`](azure-vm-run-command-operation-executed-during-suspicious-login.json) |
| Base64 encoded Windows process command-lines (Normalized Process Events) | Medium | every day | [`base64-encoded-windows-process-command-lines-normalized-process.json`](base64-encoded-windows-process-command-lines-normalized-process.json) |
| Brute force attack against user credentials (Uses Authentication Normalization) | Medium | every 20 minutes | [`brute-force-attack-against-user-credentials-uses-authentication.json`](brute-force-attack-against-user-credentials-uses-authentication.json) |
| Changes to Application Logout URL | Low | every day | [`changes-to-application-logout-url.json`](changes-to-application-logout-url.json) |
| Changes to Application Ownership | Medium | every hour | [`changes-to-application-ownership.json`](changes-to-application-ownership.json) |
| Changes to PIM Settings | High | every day | [`changes-to-pim-settings.json`](changes-to-pim-settings.json) |
| Cisco - firewall block but success logon to Microsoft Entra ID | Medium | every day | [`cisco-firewall-block-but-success-logon-to-microsoft-entra-id.json`](cisco-firewall-block-but-success-logon-to-microsoft-entra-id.json) |
| COM Event System Loading New DLL | Medium | every day | [`com-event-system-loading-new-dll.json`](com-event-system-loading-new-dll.json) |
| COM Registry Key Modified to Point to File in Color Profile Folder | Medium | every day | [`com-registry-key-modified-to-point-to-file-in-color-profile-fold.json`](com-registry-key-modified-to-point-to-file-in-color-profile-fold.json) |
| Conditional Access Policy Modified by New User | Medium | every day | [`conditional-access-policy-modified-by-new-user.json`](conditional-access-policy-modified-by-new-user.json) |
| CreepyDrive URLs | High | every day | [`creepydrive-urls.json`](creepydrive-urls.json) |
| Detect PIM Alert Disabling activity | Medium | every day | [`detect-pim-alert-disabling-activity.json`](detect-pim-alert-disabling-activity.json) |
| Detecting Impossible travel with mailbox permission tampering & Privilege Escalation attempt | Medium | every day | [`detecting-impossible-travel-with-mailbox-permission-tampering-pr.json`](detecting-impossible-travel-with-mailbox-permission-tampering-pr.json) |
| Dev-0228 File Path Hashes November 2021 | High | every 3 hours | [`dev-0228-file-path-hashes-november-2021.json`](dev-0228-file-path-hashes-november-2021.json) |
| Dev-0228 File Path Hashes November 2021 (ASIM Version) | High | every 3 hours | [`dev-0228-file-path-hashes-november-2021-asim-version.json`](dev-0228-file-path-hashes-november-2021-asim-version.json) |
| Dev-0530 File Extension Rename | High | every day | [`dev-0530-file-extension-rename.json`](dev-0530-file-extension-rename.json) |
| Discord CDN Risky File Download (ASIM Web Session Schema) | Medium | every day | [`discord-cdn-risky-file-download-asim-web-session-schema.json`](discord-cdn-risky-file-download-asim-web-session-schema.json) |
| DNS events related to mining pools (ASIM DNS Schema) | Low | every day | [`dns-events-related-to-mining-pools-asim-dns-schema.json`](dns-events-related-to-mining-pools-asim-dns-schema.json) |
| DNS events related to ToR proxies (ASIM DNS Schema) | Low | every day | [`dns-events-related-to-tor-proxies-asim-dns-schema.json`](dns-events-related-to-tor-proxies-asim-dns-schema.json) |
| DSRM Account Abuse | High | every hour | [`dsrm-account-abuse.json`](dsrm-account-abuse.json) |
| End-user consent stopped due to risk-based consent | Medium | every day | [`end-user-consent-stopped-due-to-risk-based-consent.json`](end-user-consent-stopped-due-to-risk-based-consent.json) |
| Entra ID agent identity blueprint created by user | Medium | every hour | [`entra-id-agent-identity-blueprint-created-by-user.json`](entra-id-agent-identity-blueprint-created-by-user.json) |
| Entra ID authentication strength change | Medium | every hour | [`entra-id-authentication-strength-change.json`](entra-id-authentication-strength-change.json) |
| Entra ID cross-tenant identity sync allowed | Medium | every hour | [`entra-id-cross-tenant-identity-sync-allowed.json`](entra-id-cross-tenant-identity-sync-allowed.json) |
| Entra ID security defaults disabled | Medium | every hour | [`entra-id-security-defaults-disabled.json`](entra-id-security-defaults-disabled.json) |
| Excessive number of HTTP authentication failures from a source (ASIM Web Session schema) | Low | every day | [`excessive-number-of-http-authentication-failures-from-a-source-a.json`](excessive-number-of-http-authentication-failures-from-a-source-a.json) |
| Excessive NXDOMAIN DNS Queries (ASIM DNS Schema) | Medium | every hour | [`excessive-nxdomain-dns-queries-asim-dns-schema.json`](excessive-nxdomain-dns-queries-asim-dns-schema.json) |
| Exchange Server Suspicious File Downloads. | Medium | every day | [`exchange-server-suspicious-file-downloads.json`](exchange-server-suspicious-file-downloads.json) |
| Exchange SSRF Autodiscover ProxyShell - Detection | High | every 12 hours | [`exchange-ssrf-autodiscover-proxyshell-detection.json`](exchange-ssrf-autodiscover-proxyshell-detection.json) |
| Exchange Worker Process Making Remote Call | Medium | every day | [`exchange-worker-process-making-remote-call.json`](exchange-worker-process-making-remote-call.json) |
| Failed AWS Console logons but success logon to AzureAD | Medium | every day | [`failed-aws-console-logons-but-success-logon-to-azuread.json`](failed-aws-console-logons-but-success-logon-to-azuread.json) |
| Failed AzureAD logons but success logon to AWS Console | Medium | every day | [`failed-azuread-logons-but-success-logon-to-aws-console.json`](failed-azuread-logons-but-success-logon-to-aws-console.json) |
| Failed AzureAD logons but success logon to host | Medium | every day | [`failed-azuread-logons-but-success-logon-to-host.json`](failed-azuread-logons-but-success-logon-to-host.json) |
| Failed host logons but success logon to AzureAD | Medium | every day | [`failed-host-logons-but-success-logon-to-azuread.json`](failed-host-logons-but-success-logon-to-azuread.json) |
| Failed logon attempts by valid accounts within 10 mins | Low | every 10 minutes | [`failed-logon-attempts-by-valid-accounts-within-10-mins.json`](failed-logon-attempts-by-valid-accounts-within-10-mins.json) |
| Fake computer account created | Medium | every hour | [`fake-computer-account-created.json`](fake-computer-account-created.json) |
| Fortinet - Beacon pattern detected | Low | every day | [`fortinet-beacon-pattern-detected.json`](fortinet-beacon-pattern-detected.json) |
| Gain Code Execution on ADFS Server via Remote WMI Execution | Medium | every day | [`gain-code-execution-on-adfs-server-via-remote-wmi-execution.json`](gain-code-execution-on-adfs-server-via-remote-wmi-execution.json) |
| Group created then added to built in domain local or global group | Medium | every hour | [`group-created-then-added-to-built-in-domain-local-or-global-grou.json`](group-created-then-added-to-built-in-domain-local-or-global-grou.json) |
| Guest Users Invited to Tenant by New Inviters | Medium | every day | [`guest-users-invited-to-tenant-by-new-inviters.json`](guest-users-invited-to-tenant-by-new-inviters.json) |
| High count of connections by client IP on many ports | Medium | every day | [`high-count-of-connections-by-client-ip-on-many-ports.json`](high-count-of-connections-by-client-ip-on-many-ports.json) |
| High count of failed attempts from same client IP | Medium | every day | [`high-count-of-failed-attempts-from-same-client-ip.json`](high-count-of-failed-attempts-from-same-client-ip.json) |
| High count of failed logons by a user | Medium | every day | [`high-count-of-failed-logons-by-a-user.json`](high-count-of-failed-logons-by-a-user.json) |
| High risk Office operation conducted by IP Address that recently attempted to log into a disabled account | Medium | every day | [`high-risk-office-operation-conducted-by-ip-address-that-recently.json`](high-risk-office-operation-conducted-by-ip-address-that-recently.json) |
| IP with multiple failed Microsoft Entra ID logins successfully logs in to Palo Alto VPN | Medium | every day | [`ip-with-multiple-failed-microsoft-entra-id-logins-successfully-l.json`](ip-with-multiple-failed-microsoft-entra-id-logins-successfully-l.json) |
| Known Forest Blizzard group domains - July 2019 | High | every day | [`known-forest-blizzard-group-domains-july-2019.json`](known-forest-blizzard-group-domains-july-2019.json) |
| M365D Alerts Correlation to non-Microsoft Network device network activity involved in successful sign-in Activity | Medium | every day | [`m365d-alerts-correlation-to-non-microsoft-network-device-network.json`](m365d-alerts-correlation-to-non-microsoft-network-device-network.json) |
| Malformed user agent | Medium | every day | [`malformed-user-agent.json`](malformed-user-agent.json) |
| Malware in the recycle bin (Normalized Process Events) | Medium | every day | [`malware-in-the-recycle-bin-normalized-process-events.json`](malware-in-the-recycle-bin-normalized-process-events.json) |
| Microsoft Defender for Endpoint (MDE) signatures for Azure Synapse pipelines and Azure Data Factory | High | every day | [`microsoft-defender-for-endpoint-mde-signatures-for-azure-synapse.json`](microsoft-defender-for-endpoint-mde-signatures-for-azure-synapse.json) |
| Microsoft Entra ID Health Monitoring Agent Registry Keys Access | Medium | every day | [`microsoft-entra-id-health-monitoring-agent-registry-keys-access.json`](microsoft-entra-id-health-monitoring-agent-registry-keys-access.json) |
| Microsoft Entra ID Health Service Agents Registry Keys Access | Medium | every day | [`microsoft-entra-id-health-service-agents-registry-keys-access.json`](microsoft-entra-id-health-service-agents-registry-keys-access.json) |
| Midnight Blizzard - Script payload stored in Registry | Medium | every day | [`midnight-blizzard-script-payload-stored-in-registry.json`](midnight-blizzard-script-payload-stored-in-registry.json) |
| Midnight Blizzard - suspicious rundll32.exe execution of vbscript | Medium | every day | [`midnight-blizzard-suspicious-rundll32-exe-execution-of-vbscript.json`](midnight-blizzard-suspicious-rundll32-exe-execution-of-vbscript.json) |
| Midnight Blizzard - suspicious rundll32.exe execution of vbscript (Normalized Process Events) | Medium | every day | [`midnight-blizzard-suspicious-rundll32-exe-execution-of-vbscript-2.json`](midnight-blizzard-suspicious-rundll32-exe-execution-of-vbscript-2.json) |
| Missing Domain Controller Heartbeat | High | every 15 minutes | [`missing-domain-controller-heartbeat.json`](missing-domain-controller-heartbeat.json) |
| Modification of Accessibility Features | Medium | every hour | [`modification-of-accessibility-features.json`](modification-of-accessibility-features.json) |
| Multiple Password Reset by user | Low | every day | [`multiple-password-reset-by-user.json`](multiple-password-reset-by-user.json) |
| Multiple RDP connections from Single System | Low | every day | [`multiple-rdp-connections-from-single-system.json`](multiple-rdp-connections-from-single-system.json) |
| New country signIn with correct password | Medium | every day | [`new-country-signin-with-correct-password.json`](new-country-signin-with-correct-password.json) |
| New EXE deployed via Default Domain or Default Domain Controller Policies (ASIM Version) | High | every day | [`new-exe-deployed-via-default-domain-or-default-domain-controller-2.json`](new-exe-deployed-via-default-domain-or-default-domain-controller-2.json) |
| New user created and added to the built-in administrators group | Low | every day | [`new-user-created-and-added-to-the-built-in-administrators-group.json`](new-user-created-and-added-to-the-built-in-administrators-group.json) |
| NRT Malicious Inbox Rule | Medium | every 5 minutes | [`nrt-malicious-inbox-rule.json`](nrt-malicious-inbox-rule.json) |
| OMI Vulnerability Exploitation | Medium | every day | [`omi-vulnerability-exploitation.json`](omi-vulnerability-exploitation.json) |
| PE file dropped in Color Profile Folder | Medium | every day | [`pe-file-dropped-in-color-profile-folder.json`](pe-file-dropped-in-color-profile-folder.json) |
| Phishing link click observed in Network Traffic | Medium | every day | [`phishing-link-click-observed-in-network-traffic.json`](phishing-link-click-observed-in-network-traffic.json) |
| PHP Worker Process Spawning Shell/Recon Tool | High | every hour | [`php-worker-process-spawning-shell-recon-tool.json`](php-worker-process-spawning-shell-recon-tool.json) |
| Possible contact with a domain generated by a DGA | Medium | every 3 hours | [`possible-contact-with-a-domain-generated-by-a-dga.json`](possible-contact-with-a-domain-generated-by-a-dga.json) |
| Possible Resource-Based Constrained Delegation Abuse | Medium | every hour | [`possible-resource-based-constrained-delegation-abuse.json`](possible-resource-based-constrained-delegation-abuse.json) |
| Potential Build Process Compromise | Medium | every day | [`potential-build-process-compromise.json`](potential-build-process-compromise.json) |
| Potential communication with a Domain Generation Algorithm (DGA) based hostname (ASIM Web Session schema) | Medium | every 3 hours | [`potential-communication-with-a-domain-generation-algorithm-dga-b.json`](potential-communication-with-a-domain-generation-algorithm-dga-b.json) |
| Potential DGA detected (ASIM DNS Schema) | Medium | every day | [`potential-dga-detected-asim-dns-schema.json`](potential-dga-detected-asim-dns-schema.json) |
| Potential Fodhelper UAC Bypass (ASIM Version) | Medium | every hour | [`potential-fodhelper-uac-bypass-asim-version.json`](potential-fodhelper-uac-bypass-asim-version.json) |
| Potential Kerberoasting | Medium | every hour | [`potential-kerberoasting.json`](potential-kerberoasting.json) |
| Potential Password Spray Attack (Uses Authentication Normalization) | Medium | every hour | [`potential-password-spray-attack-uses-authentication-normalizatio.json`](potential-password-spray-attack-uses-authentication-normalizatio.json) |
| Potential re-named sdelete usage (ASIM Version) | Low | every hour | [`potential-re-named-sdelete-usage-asim-version.json`](potential-re-named-sdelete-usage-asim-version.json) |
| Privileged User Logon from new ASN | Medium | every day | [`privileged-user-logon-from-new-asn.json`](privileged-user-logon-from-new-asn.json) |
| Probable AdFind Recon Tool Usage (Normalized Process Events) | High | every hour | [`probable-adfind-recon-tool-usage-normalized-process-events.json`](probable-adfind-recon-tool-usage-normalized-process-events.json) |
| PulseConnectSecure - CVE-2021-22893 Possible Pulse Connect Secure RCE Vulnerability Attack | High | every hour | [`pulseconnectsecure-cve-2021-22893-possible-pulse-connect-secure.json`](pulseconnectsecure-cve-2021-22893-possible-pulse-connect-secure.json) |
| Rare RDP Connections | Medium | every day | [`rare-rdp-connections.json`](rare-rdp-connections.json) |
| Repeated failed MFA challenges for one user from one IP (AADSTS50074 / AADSTS500121) | Medium | every hour | [`repeated-failed-mfa-challenges-for-one-user-from-one-ip-aadsts50.json`](repeated-failed-mfa-challenges-for-one-user-from-one-ip-aadsts50.json) |
| Risky user signin observed in non-Microsoft network device | Medium | every day | [`risky-user-signin-observed-in-non-microsoft-network-device.json`](risky-user-signin-observed-in-non-microsoft-network-device.json) |
| RunningRAT request parameters | High | every day | [`runningrat-request-parameters.json`](runningrat-request-parameters.json) |
| Service Principal Assigned App Role With Sensitive Access | Medium | every day | [`service-principal-assigned-app-role-with-sensitive-access.json`](service-principal-assigned-app-role-with-sensitive-access.json) |
| Service Principal Assigned Privileged Role | Medium | every day | [`service-principal-assigned-privileged-role.json`](service-principal-assigned-privileged-role.json) |
| Service Principal Authentication Attempt from New Country | Medium | every day | [`service-principal-authentication-attempt-from-new-country.json`](service-principal-authentication-attempt-from-new-country.json) |
| Service Principal Name (SPN) Assigned to User Account | Medium | every hour | [`service-principal-name-spn-assigned-to-user-account.json`](service-principal-name-spn-assigned-to-user-account.json) |
| Sign-ins from IPs that attempt sign-ins to disabled accounts (Uses Authentication Normalization) | Medium | every day | [`sign-ins-from-ips-that-attempt-sign-ins-to-disabled-accounts-use.json`](sign-ins-from-ips-that-attempt-sign-ins-to-disabled-accounts-use.json) |
| Silk Typhoon New UM Service Child Process | Medium | every day | [`silk-typhoon-new-um-service-child-process.json`](silk-typhoon-new-um-service-child-process.json) |
| Silk Typhoon Suspicious Exchange Request | Medium | every day | [`silk-typhoon-suspicious-exchange-request.json`](silk-typhoon-suspicious-exchange-request.json) |
| Silk Typhoon Suspicious File Downloads. | Medium | every day | [`silk-typhoon-suspicious-file-downloads.json`](silk-typhoon-suspicious-file-downloads.json) |
| Silk Typhoon Suspicious UM Service Error | Low | every day | [`silk-typhoon-suspicious-um-service-error.json`](silk-typhoon-suspicious-um-service-error.json) |
| Solorigate Defender Detections | High | every day | [`solorigate-defender-detections.json`](solorigate-defender-detections.json) |
| Solorigate Named Pipe | High | every day | [`solorigate-named-pipe.json`](solorigate-named-pipe.json) |
| SUNBURST and SUPERNOVA backdoor hashes (Normalized File Events) | High | every day | [`sunburst-and-supernova-backdoor-hashes-normalized-file-events.json`](sunburst-and-supernova-backdoor-hashes-normalized-file-events.json) |
| SUNBURST suspicious SolarWinds child processes | Medium | every day | [`sunburst-suspicious-solarwinds-child-processes.json`](sunburst-suspicious-solarwinds-child-processes.json) |
| SUNBURST suspicious SolarWinds child processes (Normalized Process Events) | Medium | every day | [`sunburst-suspicious-solarwinds-child-processes-normalized-proces.json`](sunburst-suspicious-solarwinds-child-processes-normalized-proces.json) |
| Suspicious linking of existing user to external User | Medium | every day | [`suspicious-linking-of-existing-user-to-external-user.json`](suspicious-linking-of-existing-user-to-external-user.json) |
| Suspicious Login from deleted guest account | Medium | every hour | [`suspicious-login-from-deleted-guest-account.json`](suspicious-login-from-deleted-guest-account.json) |
| Suspicious modification of Global Administrator user properties | Medium | every hour | [`suspicious-modification-of-global-administrator-user-properties.json`](suspicious-modification-of-global-administrator-user-properties.json) |
| Suspicious Sign In by Entra ID Connect Sync Account | Medium | every hour | [`suspicious-sign-in-by-entra-id-connect-sync-account.json`](suspicious-sign-in-by-entra-id-connect-sync-account.json) |
| Suspicious VM Instance Creation Activity Detected | Medium | every day | [`suspicious-vm-instance-creation-activity-detected.json`](suspicious-vm-instance-creation-activity-detected.json) |
| Time series anomaly detection for total volume of traffic | Medium | every day | [`time-series-anomaly-detection-for-total-volume-of-traffic.json`](time-series-anomaly-detection-for-total-volume-of-traffic.json) |
| Time series anomaly for data size transferred to public internet | Medium | every day | [`time-series-anomaly-for-data-size-transferred-to-public-internet.json`](time-series-anomaly-for-data-size-transferred-to-public-internet.json) |
| Trust Monitor Event | Medium | every 5 minutes | [`trust-monitor-event.json`](trust-monitor-event.json) |
| Uncommon package loaded by LSA or SAM | Medium | every hour | [`uncommon-package-loaded-by-lsa-or-sam.json`](uncommon-package-loaded-by-lsa-or-sam.json) |
| Unusual Anomaly | Medium | every hour | [`unusual-anomaly.json`](unusual-anomaly.json) |
| URL Added to Application from Unknown Domain | High | every hour | [`url-added-to-application-from-unknown-domain.json`](url-added-to-application-from-unknown-domain.json) |
| User account added to built in domain local or global group | Low | every day | [`user-account-added-to-built-in-domain-local-or-global-group.json`](user-account-added-to-built-in-domain-local-or-global-group.json) |
| User account created and deleted within 10 mins | Medium | every day | [`user-account-created-and-deleted-within-10-mins.json`](user-account-created-and-deleted-within-10-mins.json) |
| User Account Created Using Incorrect Naming Format | Low | every day | [`user-account-created-using-incorrect-naming-format.json`](user-account-created-using-incorrect-naming-format.json) |
| User account created without expected attributes defined | Low | every day | [`user-account-created-without-expected-attributes-defined.json`](user-account-created-without-expected-attributes-defined.json) |
| User account enabled and disabled within 10 mins | Medium | every day | [`user-account-enabled-and-disabled-within-10-mins.json`](user-account-enabled-and-disabled-within-10-mins.json) |
| User joining Zoom meeting from suspicious timezone | Low | every day | [`user-joining-zoom-meeting-from-suspicious-timezone.json`](user-joining-zoom-meeting-from-suspicious-timezone.json) |
| User login from different countries within 3 hours (Uses Authentication Normalization) | High | every 3 hours | [`user-login-from-different-countries-within-3-hours-uses-authenti.json`](user-login-from-different-countries-within-3-hours-uses-authenti.json) |
| User State changed from Guest to Member | Medium | every day | [`user-state-changed-from-guest-to-member.json`](user-state-changed-from-guest-to-member.json) |
| Users searching for VIP user activity | Low | every day | [`users-searching-for-vip-user-activity.json`](users-searching-for-vip-user-activity.json) |
| Vulnerable Machines related to OMIGOD CVE-2021-38647 | High | every day | [`vulnerable-machines-related-to-omigod-cve-2021-38647.json`](vulnerable-machines-related-to-omigod-cve-2021-38647.json) |
| Wazuh - Large Number of Web errors from an IP | Low | every day | [`wazuh-large-number-of-web-errors-from-an-ip.json`](wazuh-large-number-of-web-errors-from-an-ip.json) |
| Windows host username encoded in base64 web request | Medium | every day | [`windows-host-username-encoded-in-base64-web-request.json`](windows-host-username-encoded-in-base64-web-request.json) |
| Workspace deletion activity from an infected device | Medium | every day | [`workspace-deletion-activity-from-an-infected-device.json`](workspace-deletion-activity-from-an-infected-device.json) |

## Good to know

- **A host is potentially running a crypto miner (ASIM Web Session schema)**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **A host is potentially running a hacking tool (ASIM Web Session schema)**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **A host is potentially running PowerShell to send HTTP(S) requests (ASIM Web Session schema)**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **AppServices AV Scan Failure**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **AppServices AV Scan with Infected Files**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **NRT Malicious Inbox Rule**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Potential Kerberoasting**: Its event time comes from `EndTime`.
- **Sign-ins from IPs that attempt sign-ins to disabled accounts (Uses Authentication Normalization)**: Its event time comes from `EndTime`.
