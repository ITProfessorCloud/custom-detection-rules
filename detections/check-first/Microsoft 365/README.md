# Microsoft 365: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Multiple users email forwarded to same destination

`multiple-users-email-forwarded-to-same-destination.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20365/Analytic%20Rules/Office_MailForwarding.yaml)

- UserId (mapped as the alert’s user) is built with make_set or make_list, so it holds a list such as ["a","b"], not one value. An entity needs one value, so that user most likely won’t show on the alert (it didn’t in Sentinel either). To fix it, map a column that holds one user, or add it to the summarize’s “by” so each row has one.

## New executable via Office FileUploaded Operation

`new-executable-via-office-fileuploaded-operation.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20365/Analytic%20Rules/Office_Uploaded_Executables.yaml)

- UserId (mapped as the alert’s user) is built with make_set or make_list, so it holds a list such as ["a","b"], not one value. An entity needs one value, so that user most likely won’t show on the alert (it didn’t in Sentinel either). To fix it, map a column that holds one user, or add it to the summarize’s “by” so each row has one.
