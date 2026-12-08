# Veritas NetBackup: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Alarming number of anomalies generated in NetBackup

`alarming-number-of-anomalies-generated-in-netbackup.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Veritas%20NetBackup/Analytic%20Rules/NetBackup_many_Anomalies.yaml)

- The rule uses clientName (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.

## Multiple failed attempts of NetBackup login

`multiple-failed-attempts-of-netbackup-login.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Veritas%20NetBackup/Analytic%20Rules/NetBackup_many_login_fail.yaml)

- The rule uses host (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.
