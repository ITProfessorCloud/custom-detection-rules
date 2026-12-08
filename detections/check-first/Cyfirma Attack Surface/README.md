# Cyfirma Attack Surface: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## CYFIRMA - Attack Surface - Weak Certificate Exposure - Medium Rule

`cyfirma-attack-surface-weak-certificate-exposure-medium-rule.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Cyfirma%20Attack%20Surface/Analytic%20Rules/ASCertificatesMediumRule.yaml)

- The rule uses HostName (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.
