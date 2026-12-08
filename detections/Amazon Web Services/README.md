# Amazon Web Services

56 rules, ready for Defender. 5 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#amazon-web-services).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Amazon%20Web%20Services/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| AWSCloudTrail - Amazon ECR image scanning disabled | Medium | every day | [`awscloudtrail-amazon-ecr-image-scanning-disabled.json`](awscloudtrail-amazon-ecr-image-scanning-disabled.json) |
| AWSCloudTrail - AWS GuardDuty detector disabled or suspended | High | every day | [`awscloudtrail-aws-guardduty-detector-disabled-or-suspended.json`](awscloudtrail-aws-guardduty-detector-disabled-or-suspended.json) |
| AWSCloudTrail - Changes to Amazon VPC settings | Low | every day | [`awscloudtrail-changes-to-amazon-vpc-settings.json`](awscloudtrail-changes-to-amazon-vpc-settings.json) |
| AWSCloudTrail - Changes to AWS Elastic Load Balancer security groups | Low | every day | [`awscloudtrail-changes-to-aws-elastic-load-balancer-security-grou.json`](awscloudtrail-changes-to-aws-elastic-load-balancer-security-grou.json) |
| AWSCloudTrail - Changes to internet facing AWS RDS Database instances | Low | every day | [`awscloudtrail-changes-to-internet-facing-aws-rds-database-instan.json`](awscloudtrail-changes-to-internet-facing-aws-rds-database-instan.json) |
| AWSCloudTrail - CloudFormation policy created then used for privilege escalation | High | every day | [`awscloudtrail-cloudformation-policy-created-then-used-for-privil.json`](awscloudtrail-cloudformation-policy-created-then-used-for-privil.json) |
| AWSCloudTrail - Created CRUD S3 policy and then privilege escalation | Medium | every day | [`awscloudtrail-created-crud-s3-policy-and-then-privilege-escalati.json`](awscloudtrail-created-crud-s3-policy-and-then-privilege-escalati.json) |
| AWSCloudTrail - Creating keys with encrypt policy without MFA | Medium | every day | [`awscloudtrail-creating-keys-with-encrypt-policy-without-mfa.json`](awscloudtrail-creating-keys-with-encrypt-policy-without-mfa.json) |
| AWSCloudTrail - Creation of Access Key for IAM User | Medium | every 15 minutes | [`awscloudtrail-creation-of-access-key-for-iam-user.json`](awscloudtrail-creation-of-access-key-for-iam-user.json) |
| AWSCloudTrail - Creation of CRUD DynamoDB policy and then privilege escalation | Medium | every day | [`awscloudtrail-creation-of-crud-dynamodb-policy-and-then-privileg.json`](awscloudtrail-creation-of-crud-dynamodb-policy-and-then-privileg.json) |
| AWSCloudTrail - Creation of CRUD KMS policy and then privilege escalation | Medium | every day | [`awscloudtrail-creation-of-crud-kms-policy-and-then-privilege-esc.json`](awscloudtrail-creation-of-crud-kms-policy-and-then-privilege-esc.json) |
| AWSCloudTrail - Creation of CRUD Lambda policy and then privilege escalation | Medium | every day | [`awscloudtrail-creation-of-crud-lambda-policy-and-then-privilege.json`](awscloudtrail-creation-of-crud-lambda-policy-and-then-privilege.json) |
| AWSCloudTrail - Creation of DataPipeline policy and then privilege escalation | High | every day | [`awscloudtrail-creation-of-datapipeline-policy-and-then-privilege.json`](awscloudtrail-creation-of-datapipeline-policy-and-then-privilege.json) |
| AWSCloudTrail - Creation of EC2 policy and then privilege escalation | High | every day | [`awscloudtrail-creation-of-ec2-policy-and-then-privilege-escalati.json`](awscloudtrail-creation-of-ec2-policy-and-then-privilege-escalati.json) |
| AWSCloudTrail - Creation of Glue policy and then privilege escalation | Medium | every day | [`awscloudtrail-creation-of-glue-policy-and-then-privilege-escalat.json`](awscloudtrail-creation-of-glue-policy-and-then-privilege-escalat.json) |
| AWSCloudTrail - Creation of new CRUD IAM policy and then privilege escalation | Medium | every day | [`awscloudtrail-creation-of-new-crud-iam-policy-and-then-privilege.json`](awscloudtrail-creation-of-new-crud-iam-policy-and-then-privilege.json) |
| AWSCloudTrail - EC2 Startup Shell Script Changed | Medium | every 15 minutes | [`awscloudtrail-ec2-startup-shell-script-changed.json`](awscloudtrail-ec2-startup-shell-script-changed.json) |
| AWSCloudTrail - ECR image scan findings high or critical | High | every day | [`awscloudtrail-ecr-image-scan-findings-high-or-critical.json`](awscloudtrail-ecr-image-scan-findings-high-or-critical.json) |
| AWSCloudTrail - Failed Attempts to Change AWS CloudTrail Logs | Low | every day | [`awscloudtrail-failed-attempts-to-change-aws-cloudtrail-logs.json`](awscloudtrail-failed-attempts-to-change-aws-cloudtrail-logs.json) |
| AWSCloudTrail - Full Admin policy created and then attached to Roles, Users or Groups | Medium | every day | [`awscloudtrail-full-admin-policy-created-and-then-attached-to-rol.json`](awscloudtrail-full-admin-policy-created-and-then-attached-to-rol.json) |
| AWSCloudTrail - Login to AWS Management Console without MFA | Low | every day | [`awscloudtrail-login-to-aws-management-console-without-mfa.json`](awscloudtrail-login-to-aws-management-console-without-mfa.json) |
| AWSCloudTrail - Monitor AWS Credential abuse or hijacking | Low | every day | [`awscloudtrail-monitor-aws-credential-abuse-or-hijacking.json`](awscloudtrail-monitor-aws-credential-abuse-or-hijacking.json) |
| AWSCloudTrail - Network ACL with all the open ports to a specified CIDR | High | every day | [`awscloudtrail-network-acl-with-all-the-open-ports-to-a-specified.json`](awscloudtrail-network-acl-with-all-the-open-ports-to-a-specified.json) |
| AWSCloudTrail - NRT Login to AWS Management Console without MFA | Low | every hour | [`awscloudtrail-nrt-login-to-aws-management-console-without-mfa.json`](awscloudtrail-nrt-login-to-aws-management-console-without-mfa.json) |
| AWSCloudTrail - Policy version set to default | Medium | every hour | [`awscloudtrail-policy-version-set-to-default.json`](awscloudtrail-policy-version-set-to-default.json) |
| AWSCloudTrail - Privilege escalation via CloudFormation policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-cloudformation-policy.json`](awscloudtrail-privilege-escalation-via-cloudformation-policy.json) |
| AWSCloudTrail - Privilege escalation via CRUD DynamoDB policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-crud-dynamodb-policy.json`](awscloudtrail-privilege-escalation-via-crud-dynamodb-policy.json) |
| AWSCloudTrail - Privilege escalation via CRUD IAM policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-crud-iam-policy.json`](awscloudtrail-privilege-escalation-via-crud-iam-policy.json) |
| AWSCloudTrail - Privilege escalation via CRUD KMS policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-crud-kms-policy.json`](awscloudtrail-privilege-escalation-via-crud-kms-policy.json) |
| AWSCloudTrail - Privilege escalation via CRUD Lambda policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-crud-lambda-policy.json`](awscloudtrail-privilege-escalation-via-crud-lambda-policy.json) |
| AWSCloudTrail - Privilege escalation via CRUD S3 policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-crud-s3-policy.json`](awscloudtrail-privilege-escalation-via-crud-s3-policy.json) |
| AWSCloudTrail - Privilege escalation via DataPipeline policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-datapipeline-policy.json`](awscloudtrail-privilege-escalation-via-datapipeline-policy.json) |
| AWSCloudTrail - Privilege escalation via EC2 policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-ec2-policy.json`](awscloudtrail-privilege-escalation-via-ec2-policy.json) |
| AWSCloudTrail - Privilege escalation via Glue policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-glue-policy.json`](awscloudtrail-privilege-escalation-via-glue-policy.json) |
| AWSCloudTrail - Privilege escalation via Lambda policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-lambda-policy.json`](awscloudtrail-privilege-escalation-via-lambda-policy.json) |
| AWSCloudTrail - Privilege escalation via SSM policy | Medium | every day | [`awscloudtrail-privilege-escalation-via-ssm-policy.json`](awscloudtrail-privilege-escalation-via-ssm-policy.json) |
| AWSCloudTrail - Privilege escalation with admin managed policy | Medium | every day | [`awscloudtrail-privilege-escalation-with-admin-managed-policy.json`](awscloudtrail-privilege-escalation-with-admin-managed-policy.json) |
| AWSCloudTrail - Privilege escalation with AdministratorAccess managed policy | Medium | every day | [`awscloudtrail-privilege-escalation-with-administratoraccess-mana.json`](awscloudtrail-privilege-escalation-with-administratoraccess-mana.json) |
| AWSCloudTrail - Privilege escalation with FullAccess managed policy | Medium | every day | [`awscloudtrail-privilege-escalation-with-fullaccess-managed-polic.json`](awscloudtrail-privilege-escalation-with-fullaccess-managed-polic.json) |
| AWSCloudTrail - RDS instance publicly exposed | Medium | every hour | [`awscloudtrail-rds-instance-publicly-exposed.json`](awscloudtrail-rds-instance-publicly-exposed.json) |
| AWSCloudTrail - S3 bucket access point publicly exposed | Medium | every hour | [`awscloudtrail-s3-bucket-access-point-publicly-exposed.json`](awscloudtrail-s3-bucket-access-point-publicly-exposed.json) |
| AWSCloudTrail - S3 bucket exposed via ACL | Medium | every hour | [`awscloudtrail-s3-bucket-exposed-via-acl.json`](awscloudtrail-s3-bucket-exposed-via-acl.json) |
| AWSCloudTrail - S3 bucket exposed via policy | Medium | every hour | [`awscloudtrail-s3-bucket-exposed-via-policy.json`](awscloudtrail-s3-bucket-exposed-via-policy.json) |
| AWSCloudTrail - S3 bucket suspicious ransomware activity | High | every hour | [`awscloudtrail-s3-bucket-suspicious-ransomware-activity.json`](awscloudtrail-s3-bucket-suspicious-ransomware-activity.json) |
| AWSCloudTrail - S3 Object Exfiltration from Anonymous User | Medium | every 5 minutes | [`awscloudtrail-s3-object-exfiltration-from-anonymous-user.json`](awscloudtrail-s3-object-exfiltration-from-anonymous-user.json) |
| AWSCloudTrail - S3 object publicly exposed | Medium | every hour | [`awscloudtrail-s3-object-publicly-exposed.json`](awscloudtrail-s3-object-publicly-exposed.json) |
| AWSCloudTrail - SAML update identity provider | High | every day | [`awscloudtrail-saml-update-identity-provider.json`](awscloudtrail-saml-update-identity-provider.json) |
| AWSCloudTrail - SSM document is publicly exposed | Medium | every day | [`awscloudtrail-ssm-document-is-publicly-exposed.json`](awscloudtrail-ssm-document-is-publicly-exposed.json) |
| AWSCloudTrail - Successful API executed from a Tor exit node | High | every day | [`awscloudtrail-successful-api-executed-from-a-tor-exit-node.json`](awscloudtrail-successful-api-executed-from-a-tor-exit-node.json) |
| AWSCloudTrail - Successful Tampering with AWS CloudTrail Logs | High | every day | [`awscloudtrail-successful-tampering-with-aws-cloudtrail-logs.json`](awscloudtrail-successful-tampering-with-aws-cloudtrail-logs.json) |
| AWSCloudTrail - Suspicious AWS CLI Command Execution | Medium | every day | [`awscloudtrail-suspicious-aws-cli-command-execution.json`](awscloudtrail-suspicious-aws-cli-command-execution.json) |
| AWSCloudTrail - Suspicious AWS EC2 Compute Resource Deployments | Medium | every day | [`awscloudtrail-suspicious-aws-ec2-compute-resource-deployments.json`](awscloudtrail-suspicious-aws-ec2-compute-resource-deployments.json) |
| AWSCloudTrail - Suspicious command sent to EC2 | High | every day | [`awscloudtrail-suspicious-command-sent-to-ec2.json`](awscloudtrail-suspicious-command-sent-to-ec2.json) |
| AWSCloudTrail - Suspicious overly permissive KMS key policy created | High | every day | [`awscloudtrail-suspicious-overly-permissive-kms-key-policy-create.json`](awscloudtrail-suspicious-overly-permissive-kms-key-policy-create.json) |
| AWSCloudTrail - Unauthorized EC2 Instance Setup Attempt | Medium | every 10 minutes | [`awscloudtrail-unauthorized-ec2-instance-setup-attempt.json`](awscloudtrail-unauthorized-ec2-instance-setup-attempt.json) |
| AWSCloudTrail - User IAM Enumeration | Medium | every 10 minutes | [`awscloudtrail-user-iam-enumeration.json`](awscloudtrail-user-iam-enumeration.json) |
