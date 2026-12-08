# Corelight: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Corelight - Possible Webshell (Rare PUT or POST)

`corelight-possible-webshell-rare-put-or-post.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Corelight/Analytic%20Rules/CorelightPossibleWebshellRarePOST.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Corelight - SMTP Email containing NON Ascii Characters within the Subject

`corelight-smtp-email-containing-non-ascii-characters-within-the.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Corelight/Analytic%20Rules/CorelightSMTPEmailSubjectNonAsciiCharacters.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).
