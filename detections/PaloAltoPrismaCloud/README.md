# PaloAltoPrismaCloud

11 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PaloAltoPrismaCloud/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Palo Alto Prisma Cloud - Access keys are not rotated for 90 days | Medium | every day | [`palo-alto-prisma-cloud-access-keys-are-not-rotated-for-90-days.json`](palo-alto-prisma-cloud-access-keys-are-not-rotated-for-90-days.json) |
| Palo Alto Prisma Cloud - Anomalous access key usage | Medium | every hour | [`palo-alto-prisma-cloud-anomalous-access-key-usage.json`](palo-alto-prisma-cloud-anomalous-access-key-usage.json) |
| Palo Alto Prisma Cloud - High risk score alert | Medium | every hour | [`palo-alto-prisma-cloud-high-risk-score-alert.json`](palo-alto-prisma-cloud-high-risk-score-alert.json) |
| Palo Alto Prisma Cloud - High severity alert opened for several days | Medium | every day | [`palo-alto-prisma-cloud-high-severity-alert-opened-for-several-da.json`](palo-alto-prisma-cloud-high-severity-alert-opened-for-several-da.json) |
| Palo Alto Prisma Cloud - IAM Group with Administrator Access Permissions | Medium | every hour | [`palo-alto-prisma-cloud-iam-group-with-administrator-access-permi.json`](palo-alto-prisma-cloud-iam-group-with-administrator-access-permi.json) |
| Palo Alto Prisma Cloud - Inactive user | Low | every day | [`palo-alto-prisma-cloud-inactive-user.json`](palo-alto-prisma-cloud-inactive-user.json) |
| Palo Alto Prisma Cloud - Maximum risk score alert | Medium | every hour | [`palo-alto-prisma-cloud-maximum-risk-score-alert.json`](palo-alto-prisma-cloud-maximum-risk-score-alert.json) |
| Palo Alto Prisma Cloud - Multiple failed logins for user | Medium | every hour | [`palo-alto-prisma-cloud-multiple-failed-logins-for-user.json`](palo-alto-prisma-cloud-multiple-failed-logins-for-user.json) |
| Palo Alto Prisma Cloud - Network ACL allow all outbound traffic | Medium | every hour | [`palo-alto-prisma-cloud-network-acl-allow-all-outbound-traffic.json`](palo-alto-prisma-cloud-network-acl-allow-all-outbound-traffic.json) |
| Palo Alto Prisma Cloud - Network ACL allow ingress traffic to server administration ports | Medium | every hour | [`palo-alto-prisma-cloud-network-acl-allow-ingress-traffic-to-serv.json`](palo-alto-prisma-cloud-network-acl-allow-ingress-traffic-to-serv.json) |
| Palo Alto Prisma Cloud - Network ACLs Inbound rule to allow All Traffic | Medium | every hour | [`palo-alto-prisma-cloud-network-acls-inbound-rule-to-allow-all-tr.json`](palo-alto-prisma-cloud-network-acls-inbound-rule-to-allow-all-tr.json) |
