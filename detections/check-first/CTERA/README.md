# CTERA: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Antivirus Detected an Infected File

`antivirus-detected-an-infected-file.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/CTERA/Analytic%20Rules/InfectedFileDetected.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Syslog can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Ransom Protect Detected a Ransomware Attack

`ransom-protect-detected-a-ransomware-attack.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/CTERA/Analytic%20Rules/RansomwareDetected.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Syslog can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Ransom Protect User Blocked

`ransom-protect-user-blocked.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/CTERA/Analytic%20Rules/RansomwareUserBlocked.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Syslog can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
