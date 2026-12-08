# Global Secure Access: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## GSA - TI Domain Entity

`gsa-ti-domain-entity.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Global%20Secure%20Access/Analytic%20Rules/GSA%20-%20TI%20Domain%20Entity.yaml)

- The rule uses UserPrincipalName (who the alert is about), SourceIp (who the alert is about), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.

## GSA - TI IP Entity

`gsa-ti-ip-entity.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Global%20Secure%20Access/Analytic%20Rules/GSA%20-%20TI%20IP%20Entity.yaml)

- The rule uses UserPrincipalName (who the alert is about), SourceIp (who the alert is about), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.

## GSA - TI URL Entity

`gsa-ti-url-entity.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Global%20Secure%20Access/Analytic%20Rules/GSA%20-%20TI%20URL%20Entity.yaml)

- The rule uses UserPrincipalName (who the alert is about), SourceIp (who the alert is about), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.
