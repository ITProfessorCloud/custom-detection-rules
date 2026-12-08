# Windows Security Events: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## AD FS Remote HTTP Network Connection

`ad-fs-remote-http-network-connection.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/ADFSRemoteHTTPNetworkConnection.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## AD user enabled and password not set within 48 hours

`ad-user-enabled-and-password-not-set-within-48-hours.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/password_not_set.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## ADFS Database Named Pipe Connection

`adfs-database-named-pipe-connection.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/ADFSDBNamedPipeConnection.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Exchange OAB Virtual Directory Attribute Containing Potential Webshell

`exchange-oab-virtual-directory-attribute-containing-potential-we.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/ExchangeOABVirtualDirectoryAttributeContainingPotentialWebshell.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## NRT Base64 Encoded Windows Process Command-lines

`nrt-base64-encoded-windows-process-command-lines.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/NRT_base64_encoded_pefile.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## NRT Process executed from binary hidden in Base64 encoded file

`nrt-process-executed-from-binary-hidden-in-base64-encoded-file.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/NRT_execute_base64_decodedpayload.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## NRT Security Event log cleared

`nrt-security-event-log-cleared.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/NRT_SecurityEventLogCleared.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.

## Scheduled Task Hide

`scheduled-task-hide.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Windows%20Security%20Events/Analytic%20Rules/ScheduleTaskHide.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).
