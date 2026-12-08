# SlackAudit: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## SlackAudit - Public link created for file which can contain sensitive information.

`slackaudit-public-link-created-for-file-which-can-contain-sensit.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/SlackAudit/Analytic%20Rules/SlackAuditSensitiveFile.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
