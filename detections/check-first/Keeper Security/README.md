# Keeper Security: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Keeper Security - Password Changed

`keeper-security-password-changed.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Keeper%20Security/Analytic%20Rules/Keeper%20Security%20-%20Alternate%20Master%20Password.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because KeeperSecurityEventNewLogs_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Keeper Security - User MFA Changed

`keeper-security-user-mfa-changed.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Keeper%20Security/Analytic%20Rules/Keeper%20Security%20-%20User%20MFA%20Changed.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because KeeperSecurityEventNewLogs_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
