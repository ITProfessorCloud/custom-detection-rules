# McAfee ePolicy Orchestrator

14 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/McAfee%20ePolicy%20Orchestrator/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| McAfee ePO - Agent Handler down | Medium | every hour | [`mcafee-epo-agent-handler-down.json`](mcafee-epo-agent-handler-down.json) |
| McAfee ePO - Attempt uninstall McAfee agent | Medium | every hour | [`mcafee-epo-attempt-uninstall-mcafee-agent.json`](mcafee-epo-attempt-uninstall-mcafee-agent.json) |
| McAfee ePO - Deployment failed | High | every 3 hours | [`mcafee-epo-deployment-failed.json`](mcafee-epo-deployment-failed.json) |
| McAfee ePO - Error sending alert | Medium | every hour | [`mcafee-epo-error-sending-alert.json`](mcafee-epo-error-sending-alert.json) |
| McAfee ePO - File added to exceptions | Medium | every hour | [`mcafee-epo-file-added-to-exceptions.json`](mcafee-epo-file-added-to-exceptions.json) |
| McAfee ePO - Firewall disabled | Medium | every hour | [`mcafee-epo-firewall-disabled.json`](mcafee-epo-firewall-disabled.json) |
| McAfee ePO - Logging error occurred | Medium | every hour | [`mcafee-epo-logging-error-occurred.json`](mcafee-epo-logging-error-occurred.json) |
| McAfee ePO - Multiple threats on same host | Medium | every hour | [`mcafee-epo-multiple-threats-on-same-host.json`](mcafee-epo-multiple-threats-on-same-host.json) |
| McAfee ePO - Scanning engine disabled | Low | every hour | [`mcafee-epo-scanning-engine-disabled.json`](mcafee-epo-scanning-engine-disabled.json) |
| McAfee ePO - Spam Email detected | Medium | every hour | [`mcafee-epo-spam-email-detected.json`](mcafee-epo-spam-email-detected.json) |
| McAfee ePO - Task error | Medium | every hour | [`mcafee-epo-task-error.json`](mcafee-epo-task-error.json) |
| McAfee ePO - Threat was not blocked | High | every 15 minutes | [`mcafee-epo-threat-was-not-blocked.json`](mcafee-epo-threat-was-not-blocked.json) |
| McAfee ePO - Unable to clean or delete infected file | High | every hour | [`mcafee-epo-unable-to-clean-or-delete-infected-file.json`](mcafee-epo-unable-to-clean-or-delete-infected-file.json) |
| McAfee ePO - Update failed | Medium | every hour | [`mcafee-epo-update-failed.json`](mcafee-epo-update-failed.json) |
