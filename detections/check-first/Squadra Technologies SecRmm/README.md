# Squadra Technologies SecRmm: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Removable storage ONLINE event from secRMM

`removable-storage-online-event-from-secrmm.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Squadra%20Technologies%20SecRmm/Analytic%20Rules/Removable_Storage_ONLINE.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because secRMM_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
