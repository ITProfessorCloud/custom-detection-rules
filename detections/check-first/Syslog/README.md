# Syslog: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## NRT Squid proxy events related to mining pools

`nrt-squid-proxy-events-related-to-mining-pools.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Syslog/Analytic%20Rules/NRT_squid_events_for_mining_pools.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Syslog can’t run continuously, it uses let, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
