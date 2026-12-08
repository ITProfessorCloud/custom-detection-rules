# StratoSecure: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Critical Finding Overdue on Internet-Facing App

`critical-finding-overdue-on-internet-facing-app.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/StratoSecure/Analytic%20Rules/S6_CriticalFinding_Overdue.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## PCI App with Open Findings Before Audit Window

`pci-app-with-open-findings-before-audit-window.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/StratoSecure/Analytic%20Rules/S11_PCI_AuditWindow.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
