# KnowBe4 Defend: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## KnowBe4 Defend - Dangerous Attachment Detected

`knowbe4-defend-dangerous-attachment-detected.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/KnowBe4%20Defend/Analytic%20Rules/KnowBe4DangerousAttachmentReceived.yaml)

- The rule uses Attachments_name (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.
