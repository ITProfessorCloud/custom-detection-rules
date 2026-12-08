# VMware SD-WAN and SASE: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## VMware Cloud Web Security - Policy Change Detected

`vmware-cloud-web-security-policy-change-detected.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sase-cws-policychange.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## VMware Cloud Web Security - Policy Publish Event

`vmware-cloud-web-security-policy-publish-event.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sase-cws-policy-publish.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## VMware Edge Cloud Orchestrator - New LAN-Side Client Device Detected

`vmware-edge-cloud-orchestrator-new-lan-side-client-device-detect.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sdwan-lanside-devicedetect.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## VMware SD-WAN - Orchestrator Audit Event

`vmware-sd-wan-orchestrator-audit-event.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sdwan-orchestrator-config-change.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## VMware SD-WAN Edge - All Cloud Security Service Tunnels DOWN

`vmware-sd-wan-edge-all-cloud-security-service-tunnels-down.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sdwan-nsd-cssdown.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## VMware SD-WAN Edge - Device Congestion Alert - Packet Drops

`vmware-sd-wan-edge-device-congestion-alert-packet-drops.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sdwan-device-congestion.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## VMware SD-WAN Edge - IDS/IPS Signature Update Failed

`vmware-sd-wan-edge-ids-ips-signature-update-failed.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sdwan-idps-updatefailed.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## VMware SD-WAN Edge - IDS/IPS Signature Update Succeeded

`vmware-sd-wan-edge-ids-ips-signature-update-succeeded.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/VMware%20SD-WAN%20and%20SASE/Analytic%20Rules/vmw-sdwan-idps-update-success.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
