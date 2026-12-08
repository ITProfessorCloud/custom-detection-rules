# Zscaler Private Access (ZPA): check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Zscaler - Unexpected update operation

`zscaler-unexpected-update-operation.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Zscaler%20Private%20Access%20(ZPA)/Analytic%20Rules/ZscalerUnexpectedUpdateOperation.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
