# Veeam

130 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#veeam).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Veeam/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Adding User or Group Failed | Low | every 3 hours | [`adding-user-or-group-failed.json`](adding-user-or-group-failed.json) |
| Application Group Deleted | Informational | every day | [`application-group-deleted.json`](application-group-deleted.json) |
| Application Group Settings Updated | Informational | every day | [`application-group-settings-updated.json`](application-group-settings-updated.json) |
| Archive Repository Deleted | High | every 5 minutes | [`archive-repository-deleted.json`](archive-repository-deleted.json) |
| Archive Repository Settings Updated | Low | every 3 hours | [`archive-repository-settings-updated.json`](archive-repository-settings-updated.json) |
| Attempt to Delete Backup Failed | High | every 5 minutes | [`attempt-to-delete-backup-failed.json`](attempt-to-delete-backup-failed.json) |
| Attempt to Update Security Object Failed | High | every 5 minutes | [`attempt-to-update-security-object-failed.json`](attempt-to-update-security-object-failed.json) |
| Backup Proxy Deleted | Informational | every day | [`backup-proxy-deleted.json`](backup-proxy-deleted.json) |
| Backup Repository Deleted | High | every 5 minutes | [`backup-repository-deleted.json`](backup-repository-deleted.json) |
| Backup Repository Settings Updated | Low | every 3 hours | [`backup-repository-settings-updated.json`](backup-repository-settings-updated.json) |
| Best Practice Compliance Check Not Passed | Medium | every 5 minutes | [`best-practice-compliance-check-not-passed.json`](best-practice-compliance-check-not-passed.json) |
| Cloud Gateway Deleted | Informational | every day | [`cloud-gateway-deleted.json`](cloud-gateway-deleted.json) |
| Cloud Gateway Pool Deleted | Informational | every day | [`cloud-gateway-pool-deleted.json`](cloud-gateway-pool-deleted.json) |
| Cloud Gateway Pool Settings Updated | Informational | every day | [`cloud-gateway-pool-settings-updated.json`](cloud-gateway-pool-settings-updated.json) |
| Cloud Gateway Settings Updated | Informational | every day | [`cloud-gateway-settings-updated.json`](cloud-gateway-settings-updated.json) |
| Cloud Replica Permanent Failover Performed by Tenant | High | every 5 minutes | [`cloud-replica-permanent-failover-performed-by-tenant.json`](cloud-replica-permanent-failover-performed-by-tenant.json) |
| Configuration Backup Failed | High | every 5 minutes | [`configuration-backup-failed.json`](configuration-backup-failed.json) |
| Configuration Backup Job Settings Updated | Informational | every day | [`configuration-backup-job-settings-updated.json`](configuration-backup-job-settings-updated.json) |
| Connection to Backup Repository Lost | High | every 5 minutes | [`connection-to-backup-repository-lost.json`](connection-to-backup-repository-lost.json) |
| Credential Record Updated | High | every 5 minutes | [`credential-record-updated.json`](credential-record-updated.json) |
| Detaching Backups Started | Informational | every day | [`detaching-backups-started.json`](detaching-backups-started.json) |
| Encryption Password Added | Informational | every day | [`encryption-password-added.json`](encryption-password-added.json) |
| Encryption Password Changed | High | every 5 minutes | [`encryption-password-changed.json`](encryption-password-changed.json) |
| Encryption Password Deleted | High | every 5 minutes | [`encryption-password-deleted.json`](encryption-password-deleted.json) |
| External Repository Deleted | High | every 5 minutes | [`external-repository-deleted.json`](external-repository-deleted.json) |
| External Repository Settings Updated | Informational | every day | [`external-repository-settings-updated.json`](external-repository-settings-updated.json) |
| Failover Plan Deleted | Low | every 3 hours | [`failover-plan-deleted.json`](failover-plan-deleted.json) |
| Failover Plan Failed | Low | every 3 hours | [`failover-plan-failed.json`](failover-plan-failed.json) |
| Failover Plan Settings Updated | Informational | every day | [`failover-plan-settings-updated.json`](failover-plan-settings-updated.json) |
| Failover Plan Started | High | every 5 minutes | [`failover-plan-started.json`](failover-plan-started.json) |
| Failover Plan Stopped | Medium | every 3 hours | [`failover-plan-stopped.json`](failover-plan-stopped.json) |
| File Server Deleted | High | every 5 minutes | [`file-server-deleted.json`](file-server-deleted.json) |
| File Server Settings Updated | Informational | every day | [`file-server-settings-updated.json`](file-server-settings-updated.json) |
| File Share Deleted | High | every 5 minutes | [`file-share-deleted.json`](file-share-deleted.json) |
| Four-Eyes Authorization Disabled | High | every 5 minutes | [`four-eyes-authorization-disabled.json`](four-eyes-authorization-disabled.json) |
| Four-Eyes Authorization Request Created | High | every 5 minutes | [`four-eyes-authorization-request-created.json`](four-eyes-authorization-request-created.json) |
| Four-Eyes Authorization Request Expired | Medium | every 5 minutes | [`four-eyes-authorization-request-expired.json`](four-eyes-authorization-request-expired.json) |
| Four-Eyes Authorization Request Rejected | Informational | every day | [`four-eyes-authorization-request-rejected.json`](four-eyes-authorization-request-rejected.json) |
| General Settings Updated | Informational | every day | [`general-settings-updated.json`](general-settings-updated.json) |
| Global Network Traffic Rules Deleted | Low | every day | [`global-network-traffic-rules-deleted.json`](global-network-traffic-rules-deleted.json) |
| Global VM Exclusions Added | High | every 5 minutes | [`global-vm-exclusions-added.json`](global-vm-exclusions-added.json) |
| Global VM Exclusions Changed | High | every 5 minutes | [`global-vm-exclusions-changed.json`](global-vm-exclusions-changed.json) |
| Global VM Exclusions Deleted | Low | every 3 hours | [`global-vm-exclusions-deleted.json`](global-vm-exclusions-deleted.json) |
| Host Deleted | Low | every 5 minutes | [`host-deleted.json`](host-deleted.json) |
| Host Settings Updated | Informational | every day | [`host-settings-updated.json`](host-settings-updated.json) |
| Hypervisor Host Deleted | Informational | every day | [`hypervisor-host-deleted.json`](hypervisor-host-deleted.json) |
| Hypervisor Host Settings Updated | Informational | every day | [`hypervisor-host-settings-updated.json`](hypervisor-host-settings-updated.json) |
| Invalid Code for Multi-Factor Authentication Entered | High | every 5 minutes | [`invalid-code-for-multi-factor-authentication-entered.json`](invalid-code-for-multi-factor-authentication-entered.json) |
| Job Deleted | High | every 5 minutes | [`job-deleted.json`](job-deleted.json) |
| Job No Longer Used as Second Destination | High | every 5 minutes | [`job-no-longer-used-as-second-destination.json`](job-no-longer-used-as-second-destination.json) |
| KMS Key Rotation Job Finished | Informational | every day | [`kms-key-rotation-job-finished.json`](kms-key-rotation-job-finished.json) |
| KMS Server Deleted | High | every 5 minutes | [`kms-server-deleted.json`](kms-server-deleted.json) |
| KMS Server Settings Updated | High | every 5 minutes | [`kms-server-settings-updated.json`](kms-server-settings-updated.json) |
| License Expired | High | every 5 minutes | [`license-expired.json`](license-expired.json) |
| License Expiring | Informational | every day | [`license-expiring.json`](license-expiring.json) |
| License Grace Period Started | High | every 3 hours | [`license-grace-period-started.json`](license-grace-period-started.json) |
| License Limit Exceeded | Medium | every 3 hours | [`license-limit-exceeded.json`](license-limit-exceeded.json) |
| License Removed | High | every 5 minutes | [`license-removed.json`](license-removed.json) |
| License Support Expired | High | every 5 minutes | [`license-support-expired.json`](license-support-expired.json) |
| License Support Expiring | Low | every 3 hours | [`license-support-expiring.json`](license-support-expiring.json) |
| Malware Activity Detected | High | every 5 minutes | [`malware-activity-detected.json`](malware-activity-detected.json) |
| Malware Detection Exclusions List Updated | Medium | every 5 minutes | [`malware-detection-exclusions-list-updated.json`](malware-detection-exclusions-list-updated.json) |
| Malware Detection Session Finished | Informational | every 3 hours | [`malware-detection-session-finished.json`](malware-detection-session-finished.json) |
| Malware Detection Settings Updated | High | every 5 minutes | [`malware-detection-settings-updated.json`](malware-detection-settings-updated.json) |
| Malware Event Detected | Medium | every 5 minutes | [`malware-event-detected.json`](malware-event-detected.json) |
| Multi-Factor Authentication Disabled | High | every 5 minutes | [`multi-factor-authentication-disabled.json`](multi-factor-authentication-disabled.json) |
| Multi-Factor Authentication for User Disabled | High | every 5 minutes | [`multi-factor-authentication-for-user-disabled.json`](multi-factor-authentication-for-user-disabled.json) |
| Multi-Factor Authentication Token Revoked | Medium | every hour | [`multi-factor-authentication-token-revoked.json`](multi-factor-authentication-token-revoked.json) |
| Multi-Factor Authentication User Locked | High | every 5 minutes | [`multi-factor-authentication-user-locked.json`](multi-factor-authentication-user-locked.json) |
| NDMP Server Deleted | Informational | every day | [`ndmp-server-deleted.json`](ndmp-server-deleted.json) |
| Object Marked as Clean | Informational | every day | [`object-marked-as-clean.json`](object-marked-as-clean.json) |
| Object Storage Deleted | High | every 5 minutes | [`object-storage-deleted.json`](object-storage-deleted.json) |
| Object Storage Settings Updated | Low | every 3 hours | [`object-storage-settings-updated.json`](object-storage-settings-updated.json) |
| Objects Added to Malware Detection Exclusions | High | every 5 minutes | [`objects-added-to-malware-detection-exclusions.json`](objects-added-to-malware-detection-exclusions.json) |
| Objects Deleted from Malware Detection Exclusions | Informational | every day | [`objects-deleted-from-malware-detection-exclusions.json`](objects-deleted-from-malware-detection-exclusions.json) |
| Objects for Job Deleted | High | every 5 minutes | [`objects-for-job-deleted.json`](objects-for-job-deleted.json) |
| Objects for Protection Group Changed | Informational | every day | [`objects-for-protection-group-changed.json`](objects-for-protection-group-changed.json) |
| Objects for Protection Group Deleted | High | every 5 minutes | [`objects-for-protection-group-deleted.json`](objects-for-protection-group-deleted.json) |
| Preferred Networks Deleted | Informational | every day | [`preferred-networks-deleted.json`](preferred-networks-deleted.json) |
| Protection Group Deleted | High | every 5 minutes | [`protection-group-deleted.json`](protection-group-deleted.json) |
| Protection Group Settings Updated | Informational | every day | [`protection-group-settings-updated.json`](protection-group-settings-updated.json) |
| Recovery Token Deleted | Low | every 3 hours | [`recovery-token-deleted.json`](recovery-token-deleted.json) |
| Restore Point Marked as Clean | Informational | every day | [`restore-point-marked-as-clean.json`](restore-point-marked-as-clean.json) |
| Restore Point Marked as Infected | High | every 5 minutes | [`restore-point-marked-as-infected.json`](restore-point-marked-as-infected.json) |
| Scale-Out Backup Repository Deleted | High | every 5 minutes | [`scale-out-backup-repository-deleted.json`](scale-out-backup-repository-deleted.json) |
| Scale-Out Backup Repository Settings Updated | Low | every 5 minutes | [`scale-out-backup-repository-settings-updated.json`](scale-out-backup-repository-settings-updated.json) |
| Service Provider Deleted | Informational | every day | [`service-provider-deleted.json`](service-provider-deleted.json) |
| Service Provider Updated | Informational | every day | [`service-provider-updated.json`](service-provider-updated.json) |
| SSH Credentials Changed | High | every 5 minutes | [`ssh-credentials-changed.json`](ssh-credentials-changed.json) |
| Storage Deleted | High | every 5 minutes | [`storage-deleted.json`](storage-deleted.json) |
| Storage Settings Updated | Informational | every day | [`storage-settings-updated.json`](storage-settings-updated.json) |
| Subtenant Deleted | High | every 5 minutes | [`subtenant-deleted.json`](subtenant-deleted.json) |
| Subtenant Updated | Informational | every day | [`subtenant-updated.json`](subtenant-updated.json) |
| SureBackup Job Failed | High | every 3 hours | [`surebackup-job-failed.json`](surebackup-job-failed.json) |
| Tape Erase Job Started | High | every 5 minutes | [`tape-erase-job-started.json`](tape-erase-job-started.json) |
| Tape Library Deleted | Informational | every day | [`tape-library-deleted.json`](tape-library-deleted.json) |
| Tape Media Pool Deleted | Informational | every day | [`tape-media-pool-deleted.json`](tape-media-pool-deleted.json) |
| Tape Media Vault Deleted | Informational | every day | [`tape-media-vault-deleted.json`](tape-media-vault-deleted.json) |
| Tape Medium Deleted | High | every 5 minutes | [`tape-medium-deleted.json`](tape-medium-deleted.json) |
| Tape Server Deleted | Informational | every day | [`tape-server-deleted.json`](tape-server-deleted.json) |
| Tenant Password Changed | High | every hour | [`tenant-password-changed.json`](tenant-password-changed.json) |
| Tenant Quota Changed | Informational | every day | [`tenant-quota-changed.json`](tenant-quota-changed.json) |
| Tenant Quota Deleted | Informational | every day | [`tenant-quota-deleted.json`](tenant-quota-deleted.json) |
| Tenant Replica Started | Informational | every day | [`tenant-replica-started.json`](tenant-replica-started.json) |
| Tenant Replica Stopped | High | every 5 minutes | [`tenant-replica-stopped.json`](tenant-replica-stopped.json) |
| Tenant State Changed | Informational | every day | [`tenant-state-changed.json`](tenant-state-changed.json) |
| User or Group Added | High | every 5 minutes | [`user-or-group-added.json`](user-or-group-added.json) |
| User or Group Deleted | High | every 5 minutes | [`user-or-group-deleted.json`](user-or-group-deleted.json) |
| Veeam ONE Application with No Recent Data Backup Sessions | High | every 5 minutes | [`veeam-one-application-with-no-recent-data-backup-sessions.json`](veeam-one-application-with-no-recent-data-backup-sessions.json) |
| Veeam ONE Backup Copy RPO | High | every 5 minutes | [`veeam-one-backup-copy-rpo.json`](veeam-one-backup-copy-rpo.json) |
| Veeam ONE Backup Server Security and Compliance State | Medium | every 3 hours | [`veeam-one-backup-server-security-and-compliance-state.json`](veeam-one-backup-server-security-and-compliance-state.json) |
| Veeam ONE Computer with No Backup | High | every 5 minutes | [`veeam-one-computer-with-no-backup.json`](veeam-one-computer-with-no-backup.json) |
| Veeam ONE Immutability Change Tracking | Medium | every 3 hours | [`veeam-one-immutability-change-tracking.json`](veeam-one-immutability-change-tracking.json) |
| Veeam ONE Immutability State | Medium | every 3 hours | [`veeam-one-immutability-state.json`](veeam-one-immutability-state.json) |
| Veeam ONE Job Disabled | Medium | every 3 hours | [`veeam-one-job-disabled.json`](veeam-one-job-disabled.json) |
| Veeam ONE Job Disabled (Veeam Backup for Microsoft 365) | Medium | every 3 hours | [`veeam-one-job-disabled-veeam-backup-for-microsoft-365.json`](veeam-one-job-disabled-veeam-backup-for-microsoft-365.json) |
| Veeam ONE Malware Detection Change Tracking | High | every 5 minutes | [`veeam-one-malware-detection-change-tracking.json`](veeam-one-malware-detection-change-tracking.json) |
| Veeam ONE Possible Ransomware Activity (Hyper-V) | High | every 5 minutes | [`veeam-one-possible-ransomware-activity-hyper-v.json`](veeam-one-possible-ransomware-activity-hyper-v.json) |
| Veeam ONE Possible Ransomware Activity (vSphere) | High | every 5 minutes | [`veeam-one-possible-ransomware-activity-vsphere.json`](veeam-one-possible-ransomware-activity-vsphere.json) |
| Veeam ONE Suspicious Incremental Backup Size | High | every 5 minutes | [`veeam-one-suspicious-incremental-backup-size.json`](veeam-one-suspicious-incremental-backup-size.json) |
| Veeam ONE Unusual Job Duration | Medium | every 3 hours | [`veeam-one-unusual-job-duration.json`](veeam-one-unusual-job-duration.json) |
| Veeam ONE Unusual Job Duration (Veeam Backup for Microsoft 365) | Medium | every 3 hours | [`veeam-one-unusual-job-duration-veeam-backup-for-microsoft-365.json`](veeam-one-unusual-job-duration-veeam-backup-for-microsoft-365.json) |
| Veeam ONE VM with No Backup | High | every 5 minutes | [`veeam-one-vm-with-no-backup.json`](veeam-one-vm-with-no-backup.json) |
| Veeam ONE VM with No Backup (Hyper-V) | High | every 5 minutes | [`veeam-one-vm-with-no-backup-hyper-v.json`](veeam-one-vm-with-no-backup-hyper-v.json) |
| Veeam ONE VM with No Replica | High | every 5 minutes | [`veeam-one-vm-with-no-replica.json`](veeam-one-vm-with-no-replica.json) |
| Veeam ONE VM with No Replica (Hyper-V) | High | every 5 minutes | [`veeam-one-vm-with-no-replica-hyper-v.json`](veeam-one-vm-with-no-replica-hyper-v.json) |
| Virtual Lab Deleted | Low | every day | [`virtual-lab-deleted.json`](virtual-lab-deleted.json) |
| Virtual Lab Settings Updated | Low | every day | [`virtual-lab-settings-updated.json`](virtual-lab-settings-updated.json) |
| WAN Accelerator Deleted | Informational | every day | [`wan-accelerator-deleted.json`](wan-accelerator-deleted.json) |
| WAN Accelerator Settings Updated | Informational | every day | [`wan-accelerator-settings-updated.json`](wan-accelerator-settings-updated.json) |

## Good to know

- **Adding User or Group Failed**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Application Group Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Application Group Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Archive Repository Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Archive Repository Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Attempt to Delete Backup Failed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Attempt to Update Security Object Failed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Backup Proxy Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Backup Repository Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Backup Repository Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Best Practice Compliance Check Not Passed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Cloud Gateway Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Cloud Gateway Pool Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Cloud Gateway Pool Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Cloud Gateway Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Cloud Replica Permanent Failover Performed by Tenant**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Configuration Backup Failed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Configuration Backup Job Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Connection to Backup Repository Lost**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Credential Record Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Detaching Backups Started**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Encryption Password Added**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Encryption Password Changed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Encryption Password Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **External Repository Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **External Repository Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Failover Plan Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Failover Plan Failed**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Failover Plan Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Failover Plan Started**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Failover Plan Stopped**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **File Server Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **File Server Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **File Share Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Four-Eyes Authorization Disabled**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Four-Eyes Authorization Request Created**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Four-Eyes Authorization Request Expired**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Four-Eyes Authorization Request Rejected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **General Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Global Network Traffic Rules Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Global VM Exclusions Added**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Global VM Exclusions Changed**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Global VM Exclusions Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Host Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Host Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Hypervisor Host Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Invalid Code for Multi-Factor Authentication Entered**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Job Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Job No Longer Used as Second Destination**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **KMS Key Rotation Job Finished**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **KMS Server Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **KMS Server Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **License Expired**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **License Expiring**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **License Grace Period Started**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **License Limit Exceeded**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **License Removed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **License Support Expired**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **License Support Expiring**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malware Activity Detected**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Malware Detection Exclusions List Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Malware Detection Session Finished**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
- **Malware Detection Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Multi-Factor Authentication Disabled**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Multi-Factor Authentication for User Disabled**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Multi-Factor Authentication Token Revoked**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Multi-Factor Authentication User Locked**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **NDMP Server Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Object Marked as Clean**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Object Storage Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Object Storage Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Objects Added to Malware Detection Exclusions**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Objects Deleted from Malware Detection Exclusions**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Objects for Job Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Objects for Protection Group Changed**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Objects for Protection Group Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Preferred Networks Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Protection Group Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Protection Group Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Recovery Token Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Restore Point Marked as Clean**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Restore Point Marked as Infected**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Scale-Out Backup Repository Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Scale-Out Backup Repository Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Service Provider Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Service Provider Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **SSH Credentials Changed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Storage Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Storage Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Subtenant Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Subtenant Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **SureBackup Job Failed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tape Erase Job Started**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tape Library Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tape Media Pool Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tape Media Vault Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tape Medium Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Tape Server Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Tenant Password Changed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tenant Quota Changed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tenant Quota Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tenant Replica Started**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Tenant Replica Stopped**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Tenant State Changed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **User or Group Added**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **User or Group Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Application with No Recent Data Backup Sessions**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Backup Copy RPO**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Backup Server Security and Compliance State**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Computer with No Backup**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Immutability Change Tracking**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Immutability State**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Job Disabled**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Job Disabled (Veeam Backup for Microsoft 365)**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Malware Detection Change Tracking**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Possible Ransomware Activity (Hyper-V)**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Possible Ransomware Activity (vSphere)**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Suspicious Incremental Backup Size**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Unusual Job Duration**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE Unusual Job Duration (Veeam Backup for Microsoft 365)**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE VM with No Backup**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE VM with No Backup (Hyper-V)**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE VM with No Replica**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Veeam ONE VM with No Replica (Hyper-V)**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Virtual Lab Deleted**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Virtual Lab Settings Updated**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **WAN Accelerator Deleted**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **WAN Accelerator Settings Updated**: The alert’s user comes from `UserName`. Sentinel didn’t map one, so the converter picked the obvious column.
