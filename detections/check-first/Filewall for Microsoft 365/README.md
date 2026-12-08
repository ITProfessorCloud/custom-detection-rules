# Filewall for Microsoft 365: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Filewall - File Filewall blocked as malicious or suspicious seen on a device

`filewall-file-filewall-blocked-as-malicious-or-suspicious-seen-o.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Filewall%20for%20Microsoft%20365/Analytic%20Rules/BlockedFileSeenOnDevice.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
