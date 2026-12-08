# Azure Activity: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## NRT Creation of expensive computes in Azure

`nrt-creation-of-expensive-computes-in-azure.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Azure%20Activity/Analytic%20Rules/NRT_Creation_of_Expensive_Computes_in_Azure.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it uses let, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## NRT Microsoft Entra ID Hybrid Health AD FS New Server

`nrt-microsoft-entra-id-hybrid-health-ad-fs-new-server.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Azure%20Activity/Analytic%20Rules/NRT-AADHybridHealthADFSNewServer.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.
