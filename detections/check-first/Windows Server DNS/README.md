# Windows Server DNS: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## NRT DNS events related to mining pools

`nrt-dns-events-related-to-mining-pools.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Server%20DNS/Analytic%20Rules/NRT_DNS_Related_To_Mining_Pools.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because DnsEvents can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
