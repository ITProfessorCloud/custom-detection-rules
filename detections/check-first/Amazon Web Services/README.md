# Amazon Web Services: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## AWSCloudTrail - Changes to AWS Security Group ingress and egress settings

`awscloudtrail-changes-to-aws-security-group-ingress-and-egress-s.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Amazon%20Web%20Services/Analytic%20Rules/AWS_IngressEgressSecurityGroupChange.yaml)

- The rule uses UserIdentityArn (custom details), UserIdentityUserName (custom details), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.

## AWSCloudTrail - Creation of Lambda policy and then privilege escalation

`awscloudtrail-creation-of-lambda-policy-and-then-privilege-escal.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Amazon%20Web%20Services/Analytic%20Rules/AWS_CreatedLambdaPolicytoPrivilegeEscalation.yaml)

- Not fixed: the query drops TimeGenerated at “| project-rename” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## AWSCloudTrail - Creation of SSM policy and then privilege escalation

`awscloudtrail-creation-of-ssm-policy-and-then-privilege-escalati.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Amazon%20Web%20Services/Analytic%20Rules/AWS_CreatedSSMPolicytoPrivilegeEscalation.yaml)

- Not fixed: the query drops TimeGenerated at “| project-rename” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## AWSCloudTrail - NRT Login to AWS Management Console without MFA

`awscloudtrail-nrt-login-to-aws-management-console-without-mfa.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Amazon%20Web%20Services/Analytic%20Rules/NRT_AWS_ConsoleLogonWithoutMFA.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## AWSCloudTrail - Successful brute force attack on S3 Bucket

`awscloudtrail-successful-brute-force-attack-on-s3-bucket.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Amazon%20Web%20Services/Analytic%20Rules/AWS_S3BruteForce.yaml)

- Not fixed: the query drops TimeGenerated at “| summarize” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## AWSGuardDuty - GuardDuty Alert

`awsguardduty-guardduty-alert.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Amazon%20Web%20Services/Analytic%20Rules/AWS_GuardDuty_template.yaml)

- Not fixed: the query drops TimeGenerated at “| project-away” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).
