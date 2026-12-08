# SecurityThreatEssentialSolution: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Threat Essentials - NRT User added to Microsoft Entra ID Privileged Groups

`threat-essentials-nrt-user-added-to-microsoft-entra-id-privilege.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/SecurityThreatEssentialSolution/Analytic%20Rules/Threat_Essentials_NRT_UseraddedtoPrivilgedGroups.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it uses let, so it runs every hour instead. Alerts can come up to 1 hour later.
