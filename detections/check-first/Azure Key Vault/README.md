# Azure Key Vault: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Azure Key Vault access TimeSeries anomaly

`azure-key-vault-access-timeseries-anomaly.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Azure%20Key%20Vault/Analytic%20Rules/TimeSeriesKeyvaultAccessAnomaly.yaml)

- The rule uses CallerIPAddress (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.

## NRT Sensitive Azure Key Vault operations

`nrt-sensitive-azure-key-vault-operations.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Azure%20Key%20Vault/Analytic%20Rules/NRT_KeyVaultSensitiveOperations.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because AzureDiagnostics can’t run continuously, it uses let, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
