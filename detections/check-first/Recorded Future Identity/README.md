# Recorded Future Identity: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Recorded Future Identity - Credential Exposure Detected

`recorded-future-identity-credential-exposure-detected.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Recorded%20Future%20Identity/Analytic%20Rules/IncidentCreation/RecordedFutureIdentityExposure.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because RFI_PlaybookAlertResults_V2_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
