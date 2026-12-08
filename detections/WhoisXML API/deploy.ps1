# IT Professor rule converter: 3 custom detection rules for Microsoft Defender XDR.
# Paste all of it into PowerShell. It tests every rule first, then asks before it creates or changes anything.
# Needs the Graph module once: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
#
# Where the rules go: into the Defender XDR tenant you sign in to (Investigation & response > Hunting > Custom detection rules).
# They are not tied to one workspace. Sentinel tables are read from the primary workspace connected to the Defender portal.
# Several tenants (MSSP)? Run it once per tenant.
# When it finishes it saves a report (a CSV for Excel) of what happened to every rule in your Downloads folder.
& {
$Mode = 'Ask'   # Ask = test, then ask before creating.  TestOnly = never create.  Create = test, then create without asking.

# Optional: once a rule is created (or updated) and switched on in Defender, turn off the Sentinel rule it came from,
# so the same detection doesn't raise two alerts. Needs the Az.Accounts module and Microsoft Sentinel Contributor.
$TurnOffInSentinel = $false

# Switch the rules on as they're created? Leave it empty and the script asks. $true or $false skips the question.
# A new rule checks the last 30 days straight away, so a noisy one alerts at once.
$SwitchOn = ''

# Optional: sign in as an app registration with a certificate instead of yourself, so there's no sign-in prompt at all.
# The app needs the CustomDetection.ReadWrite.All and ThreatHunting.Read.All application permissions, with admin consent.
$AppId = ''; $TenantId = ''; $CertificateThumbprint = ''

$uri = '/beta/security/rules/detectionRules'
function Connect-Cd([string[]]$Need) {
  $ctx = Get-MgContext
  if ($AppId) {
    if (-not $ctx -or $ctx.ClientId -ne $AppId) { Connect-MgGraph -ClientId $AppId -TenantId $TenantId -CertificateThumbprint $CertificateThumbprint -NoWelcome }
    return
  }
  # Signs in only if this PowerShell window isn't already signed in with these permissions.
  if ($ctx -and -not @($Need | Where-Object { $ctx.Scopes -notcontains $_ }).Count) { return }
  # Ask for everything the run may need at once, so there's only one sign-in
  if ($Mode -ne 'TestOnly') { $Need = @($Need + 'CustomDetection.ReadWrite.All' | Sort-Object -Unique) }
  # The Graph module's own sign-in fails in Windows PowerShell 5.1 (it crashes or says "An error occurred when writing to a listener"),
  # so there it signs in with a code instead and hands the token to the module. PowerShell 7 uses the normal sign-in.
  if ($PSVersionTable.PSVersion.Major -ge 6) {
    try { if ($TenantId) { Connect-MgGraph -Scopes $Need -TenantId $TenantId -NoWelcome -ErrorAction Stop } else { Connect-MgGraph -Scopes $Need -NoWelcome -ErrorAction Stop }; return }
    catch { Write-Host "The normal sign-in didn't work ($($_.Exception.Message)). Signing in with a code instead." -ForegroundColor Yellow }
  }
  $tok = Get-CdCodeToken $Need
  Connect-MgGraph -AccessToken (ConvertTo-SecureString $tok -AsPlainText -Force) -NoWelcome
}
# Sign-in with a code (the device code flow) for the Microsoft Graph Command Line Tools app, the same app Connect-MgGraph uses
function Get-CdCodeToken([string[]]$Need) {
  $cid = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; $ten = if ($TenantId) { $TenantId } else { 'organizations' }
  $scope = (@($Need | ForEach-Object { "https://graph.microsoft.com/$_" }) + 'offline_access') -join ' '
  $dc = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$ten/oauth2/v2.0/devicecode" -Body @{ client_id = $cid; scope = $scope }
  Write-Host ''
  Write-Host "Sign in: open $($dc.verification_uri) in a browser and enter the code $($dc.user_code)" -ForegroundColor Yellow
  try { Set-Clipboard -Value $dc.user_code; Write-Host '(the code is on your clipboard)' } catch {}
  $end = (Get-Date).AddSeconds([int]$dc.expires_in)
  while ((Get-Date) -lt $end) {
    Start-Sleep -Seconds ([Math]::Max(2, [int]$dc.interval))
    try {
      $t = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$ten/oauth2/v2.0/token" -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $cid; device_code = $dc.device_code }
      Write-Host 'Signed in.' -ForegroundColor Green
      return $t.access_token
    } catch {
      $e = try { ($_.ErrorDetails.Message | ConvertFrom-Json).error } catch { '' }
      if ($e -eq 'authorization_pending' -or $e -eq 'slow_down') { continue }
      if ($e) { throw "Sign-in failed: $e. If your organisation blocks sign-in with a code, run this script in PowerShell 7 (pwsh) instead." }
      throw
    }
  }
  throw 'The sign-in code expired. Paste the script again.'
}
function Get-CdRules { $all = @(); $next = $uri; while ($next) { $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject; $all += @($page.value); $next = $page.'@odata.nextLink' }; $all }
function Get-CdError($e) { if ($e.ErrorDetails -and $e.ErrorDetails.Message) { $e.ErrorDetails.Message } else { $e.Exception.Message } }
# Runs a query in Advanced Hunting. Defender allows only so many queries a minute, so when it says slow down (429),
# wait as long as it asks (or a bit longer each time) and try again, instead of failing the rule.
function Invoke-CdHunt([string]$Query) {
  $body = @{ Query = $Query } | ConvertTo-Json
  for ($try = 1; ; $try++) {
    try { return Invoke-MgGraphRequest -Method POST -Uri '/v1.0/security/runHuntingQuery' -Body $body -ContentType 'application/json' -OutputType PSObject }
    catch {
      $msg = "$(Get-CdError $_) $($_.Exception.Message)"
      if ($try -ge 6 -or $msg -notmatch '429|TooManyRequests|throttl|Too Many Requests') { throw }
      $wait = 30 * $try; $ra = $_.Exception.Response.Headers.RetryAfter
      if ($ra -and $ra.Delta) { $wait = [Math]::Max(5, [int]$ra.Delta.TotalSeconds) }
      Write-Host "      Defender asked the script to slow down. Waiting $wait seconds, then trying again..." -ForegroundColor DarkYellow
      Start-Sleep -Seconds $wait
    }
  }
}

# The report: one row per rule, saved to Downloads when the script ends (also if it stops early)
function Get-CdDownloads {
  try { $p = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}'; if ($p -and (Test-Path $p)) { return $p } } catch {}
  $p = Join-Path $HOME 'Downloads'; if (Test-Path $p) { return $p }
  (Get-Location).Path
}
$report = [ordered]@{}
function Save-CdReport {
  if (-not $report.Count) { return }
  $file = Join-Path (Get-CdDownloads) ('custom-detections-report-{0:yyyy-MM-dd-HHmmss}.csv' -f (Get-Date))
  $enc = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
  try {
    @($report.Values) | Export-Csv -Path $file -NoTypeInformation -Encoding $enc
    Write-Host ""
    Write-Host "Report saved: $file" -ForegroundColor Cyan
  } catch { Write-Host "Couldn't save the report: $($_.Exception.Message)" -ForegroundColor Yellow }
  Save-CdUndo
}

# The undo script: everything this run changed, so one paste puts it back
$undo = New-Object System.Collections.ArrayList
$undoScript = @'
# IT Professor rule converter: undoes the run of __WHEN__. Paste all of it into PowerShell.
# It lists what it will do and asks first. Rules this run created are switched off (or deleted, if you set
# $Delete = $true), rules it updated get their earlier version back, and Sentinel rules it turned off go back on.
& {
$Delete = $false
$items = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__DATA__')) | ConvertFrom-Json
$items = @($items)
$uri = '/beta/security/rules/detectionRules'
$TenantId = '__TENANT__'   # the tenant the run changed
function Get-CdError($e) { if ($e.ErrorDetails -and $e.ErrorDetails.Message) { $e.ErrorDetails.Message } else { $e.Exception.Message } }
Write-Host 'This will:'
foreach ($i in $items) {
  $what = switch ($i.kind) { 'created' { if ($Delete) { 'Delete the Defender rule' } else { 'Switch off the Defender rule' } } 'updated' { 'Put back the earlier version of the Defender rule' } 'sentinel' { 'Turn the Sentinel rule back on' } }
  Write-Host "  $what  $($i.name)"
}
if ((Read-Host 'Go ahead? Type y for yes') -notmatch '^\s*y(es)?\s*$') { Write-Host 'Nothing was changed.'; return }
if (@($items | Where-Object { $_.kind -ne 'sentinel' }).Count) {
  if (-not (Get-Command Connect-MgGraph -ErrorAction SilentlyContinue)) { Write-Host 'Needs the Microsoft Graph module: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' -ForegroundColor Yellow; return }
  $ctx = Get-MgContext
  if (-not $ctx -or $ctx.Scopes -notcontains 'CustomDetection.ReadWrite.All') {
    $ok = $false
    if ($PSVersionTable.PSVersion.Major -ge 6) { try { if ($TenantId) { Connect-MgGraph -Scopes 'CustomDetection.ReadWrite.All' -TenantId $TenantId -NoWelcome -ErrorAction Stop } else { Connect-MgGraph -Scopes 'CustomDetection.ReadWrite.All' -NoWelcome -ErrorAction Stop }; $ok = $true } catch {} }
    if (-not $ok) {
      # Windows PowerShell 5.1: the Graph module's own sign-in fails there, so sign in with a code
      $cid = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
      $dc = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$(if ($TenantId) { $TenantId } else { 'organizations' })/oauth2/v2.0/devicecode" -Body @{ client_id = $cid; scope = 'https://graph.microsoft.com/CustomDetection.ReadWrite.All offline_access' }
      Write-Host "Sign in: open $($dc.verification_uri) in a browser and enter the code $($dc.user_code)" -ForegroundColor Yellow
      try { Set-Clipboard -Value $dc.user_code; Write-Host '(the code is on your clipboard)' } catch {}
      $tok = $null; $end = (Get-Date).AddSeconds([int]$dc.expires_in)
      while (-not $tok -and (Get-Date) -lt $end) {
        Start-Sleep -Seconds ([Math]::Max(2, [int]$dc.interval))
        try { $tok = (Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$(if ($TenantId) { $TenantId } else { 'organizations' })/oauth2/v2.0/token" -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $cid; device_code = $dc.device_code }).access_token }
        catch { $e = try { ($_.ErrorDetails.Message | ConvertFrom-Json).error } catch { '' }; if ($e -ne 'authorization_pending' -and $e -ne 'slow_down') { Write-Host "Sign-in failed: $e $($_.Exception.Message)" -ForegroundColor Red; return } }
      }
      if (-not $tok) { Write-Host 'The sign-in code expired. Paste the script again.' -ForegroundColor Red; return }
      Connect-MgGraph -AccessToken (ConvertTo-SecureString $tok -AsPlainText -Force) -NoWelcome
    }
  }
}
if (@($items | Where-Object { $_.kind -eq 'sentinel' }).Count) {
  if (-not (Get-Module -ListAvailable Az.Accounts)) { Write-Host 'Turning the Sentinel rules back on needs Az.Accounts: Install-Module Az.Accounts -Scope CurrentUser' -ForegroundColor Yellow }
  else { Import-Module Az.Accounts; if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null } }
}
foreach ($i in $items) {
  try {
    switch ($i.kind) {
      'created' {
        if ($Delete) { Invoke-MgGraphRequest -Method DELETE -Uri "$uri/$($i.id)" | Out-Null; Write-Host "Deleted       $($i.name)" -ForegroundColor Green }
        else { Invoke-MgGraphRequest -Method PATCH -Uri "$uri/$($i.id)" -Body '{"status":"disabled"}' -ContentType 'application/json' | Out-Null; Write-Host "Switched off  $($i.name)" -ForegroundColor Green }
      }
      'updated' {
        $b = $i.before; $body = [ordered]@{ displayName = $b.displayName; queryCondition = @{ queryText = $b.queryCondition.queryText }; detectionAction = $b.detectionAction }
        if ($b.description) { $body.description = $b.description }
        if ($b.status) { $body.status = $b.status }
        $sc = [ordered]@{}; foreach ($k in 'frequency', 'lookback') { if ($b.schedule.$k) { $sc[$k] = $b.schedule.$k } }
        if (-not $sc.Count -and $b.schedule.period) { $sc.period = $b.schedule.period }
        $body.schedule = $sc
        Invoke-MgGraphRequest -Method PATCH -Uri "$uri/$($i.id)" -Body ($body | ConvertTo-Json -Depth 30) -ContentType 'application/json' | Out-Null
        Write-Host "Put back      $($i.name)" -ForegroundColor Green
      }
      'sentinel' {
        $api = 'api-version=2024-03-01'
        $s = (Invoke-AzRestMethod -Method GET -Path "$($i.id)?$api").Content | ConvertFrom-Json
        $s.properties.enabled = $true; $s.properties.PSObject.Properties.Remove('lastModifiedUtc')
        $p = Invoke-AzRestMethod -Method PUT -Path "$($i.id)?$api" -Payload ([ordered]@{ kind = $s.kind; etag = $s.etag; properties = $s.properties } | ConvertTo-Json -Depth 30)
        if ($p.StatusCode -in 200, 201) { Write-Host "Back on       $($i.name) (Sentinel)" -ForegroundColor Green } else { throw "Sentinel said $($p.StatusCode): $($p.Content)" }
      }
    }
  } catch {
    Write-Host "Couldn't undo $($i.name): $(Get-CdError $_)" -ForegroundColor Red
    if ($i.kind -eq 'updated') { Write-Host '      Its earlier version, to restore by hand:'; $i.before | ConvertTo-Json -Depth 30 | Write-Host }
  }
}
}
'@
function Save-CdUndo {
  if (-not $undo.Count) { return }
  $file = Join-Path (Get-CdDownloads) ('undo-custom-detections-{0:yyyy-MM-dd-HHmmss}.ps1' -f (Get-Date))
  try {
    $data = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($undo) -Depth 30 -Compress)))
    $ten = try { "$((Get-MgContext).TenantId)" } catch { '' }
    $undoScript.Replace('__WHEN__', (Get-Date -Format 'yyyy-MM-dd HH:mm')).Replace('__TENANT__', $ten).Replace('__DATA__', $data) | Set-Content -Path $file -Encoding UTF8
    $cmd = "Get-Content -Raw '$file' | Invoke-Expression"
    Write-Host "Undo script saved: $file" -ForegroundColor Cyan
    Write-Host "To undo this run, paste this line into PowerShell (it's on your clipboard now): $cmd"
    try { Set-Clipboard -Value $cmd } catch {}
  } catch { Write-Host "Couldn't save the undo script: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# Turning off the Sentinel rule each one came from (only with $TurnOffInSentinel = $true)
$sentinelApi = 'api-version=2024-03-01'
$script:cdIdx = $null; $script:cdAuto = @{}
function Connect-CdAzure {
  if (-not (Get-Module -ListAvailable Az.Accounts)) { Write-Host 'Turning off the Sentinel rules needs the Az.Accounts module once: Install-Module Az.Accounts -Scope CurrentUser. Skipping that step.' -ForegroundColor Yellow; return $false }
  Import-Module Az.Accounts -ErrorAction SilentlyContinue
  if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
  [bool](Get-AzContext)
}
function Find-CdSentinelRule($o) {
  if ($o.id) { return $o.id }
  if (-not $o.guid) { return $null }
  # Sentinel's Export has only the rule's GUID, and rules deployed from the same template share it across workspaces.
  # So list the rules of every workspace you can see once, and only act when the GUID is in exactly one of them.
  if ($null -eq $script:cdIdx) {
    $script:cdIdx = @{}
    Write-Host 'Finding the Sentinel rules in the workspaces you can see...'
    $ws = @(); $skip = $null
    do {
      $q = @{ query = "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project id" }
      if ($skip) { $q.options = @{ '$skipToken' = $skip } }
      $r = Invoke-AzRestMethod -Method POST -Path '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01' -Payload ($q | ConvertTo-Json -Depth 5)
      $page = $r.Content | ConvertFrom-Json; $ws += @($page.data | ForEach-Object { $_.id }); $skip = $page.'$skipToken'
    } while ($skip)
    foreach ($w in $ws) {
      $next = "$w/providers/Microsoft.SecurityInsights/alertRules?$sentinelApi"
      while ($next) {
        $r = Invoke-AzRestMethod -Method GET -Path $next
        if ($r.StatusCode -ne 200) { break }
        $page = $r.Content | ConvertFrom-Json
        foreach ($x in @($page.value)) { $k = "$($x.name)".ToLower(); if (-not $script:cdIdx[$k]) { $script:cdIdx[$k] = @() }; $script:cdIdx[$k] += $x.id }
        $next = if ($page.nextLink) { $page.nextLink -replace '^https://management\.azure\.com', '' } else { $null }
      }
    }
  }
  $hits = @($script:cdIdx["$($o.guid)".ToLower()])
  if ($hits.Count -gt 1) { return "many:$($hits.Count)" }
  if ($hits.Count -eq 1) { return $hits[0] }
  $null
}
function Disable-CdSentinelRule($o) {
  $id = Find-CdSentinelRule $o
  if (-not $id) { return 'Not found in any workspace you can see' }
  if ($id -like 'many:*') { return "Left on: a rule with this ID is in $($id.Substring(5)) workspaces, so the script can't tell which. Use the files from Get-SentinelRules.ps1, which name the workspace, or turn it off yourself" }
  $r = Invoke-AzRestMethod -Method GET -Path "$($id)?$sentinelApi"
  if ($r.StatusCode -ne 200) { return "Couldn't read it ($($r.StatusCode))" }
  $s = $r.Content | ConvertFrom-Json
  if ($s.properties.enabled -eq $false) { return 'Was already off' }
  # An automation rule that runs only on this rule's incidents would stop working, so leave the rule on and say which
  $ws = $id -replace '/providers/Microsoft\.SecurityInsights/.*$', ''
  if (-not $script:cdAuto.ContainsKey($ws)) {
    $list = @(); $next = "$ws/providers/Microsoft.SecurityInsights/automationRules?$sentinelApi"
    while ($next) {
      $a = Invoke-AzRestMethod -Method GET -Path $next
      if ($a.StatusCode -ne 200) { break }
      $page = $a.Content | ConvertFrom-Json; $list += @($page.value)
      $next = if ($page.nextLink) { $page.nextLink -replace '^https://management\.azure\.com', '' } else { $null }
    }
    $script:cdAuto[$ws] = $list
  }
  $key = 'alertrules/' + ($id -split '/')[-1].ToLower() + '"'
  $uses = @($script:cdAuto[$ws] | Where-Object { $_.properties.triggeringLogic.isEnabled -ne $false -and ($_.properties.triggeringLogic | ConvertTo-Json -Depth 30 -Compress).ToLower().Contains($key) } | ForEach-Object { $_.properties.displayName })
  if ($uses.Count) { return "Left on: automation rule '$($uses -join "', '")' runs only on this rule's incidents. Change its conditions, then turn this rule off" }
  $s.properties.enabled = $false
  $s.properties.PSObject.Properties.Remove('lastModifiedUtc')   # read-only: Sentinel refuses the PUT if it's sent back
  $body = [ordered]@{ kind = $s.kind; etag = $s.etag; properties = $s.properties }
  $p = Invoke-AzRestMethod -Method PUT -Path "$($id)?$sentinelApi" -Payload ($body | ConvertTo-Json -Depth 30)
  if ($p.StatusCode -in 200, 201) { $script:cdLastOff = $id; return 'Turned off' }
  "Couldn't turn it off ($($p.StatusCode)): $($p.Content)"
}

$rules = @(
@'
{"id":"whoisxml-api-lookalike-of-your-brand-resolved-by-internal-host","displayName":"WhoisXML API - Lookalike of your brand resolved by internal host","status":"enabled","queryCondition":{"queryText":"let ingestion_delay = 30m;\nlet rule_lookback = 1h;\nlet feed_lookback = 14d;\n// A domain this rule alerted on is not alerted on again for this long\nlet dedupe_lookback = 7d;\n// Keywords from the shipped list (placeholders) and the customer's own list; SearchKey is the Keyword column.\n// Placeholder rows start with \"example\" and are ignored.\nlet BrandKeywords = toscalar(\n    union\n        (_GetWatchlist('WhoisXMLBrandKeywords') | project SearchKey),\n        (_GetWatchlist('WhoisXMLBrandKeywordsCustom') | project SearchKey)\n    | extend Keyword = tolower(trim(@\"\\s\", tostring(SearchKey)))\n    | where strlen(Keyword) >= 4 and Keyword !startswith \"example\"\n    | summarize make_set(Keyword, 200)\n);\nlet Allowlisted = union\n    (_GetWatchlist('WhoisXMLDomainAllowlist') | project Domain = tolower(tostring(SearchKey))),\n    (_GetWatchlist('WhoisXMLDomainAllowlistCustom') | project Domain = tolower(tostring(SearchKey)));\nlet AlreadyAlerted = SecurityAlert\n    | where TimeGenerated >= ago(dedupe_lookback)\n    | where ProviderName == \"ASI Scheduled Alerts\"\n    | extend Details = todynamic(tostring(todynamic(ExtendedProperties)[\"Custom Details\"]))\n    | where tostring(Details.WxaRule[0]) == \"R6\"\n    | project Domain = tostring(Details.WxaDomain[0]);\n// The hour's lookups, read twice: once for every queried name, then again for the clients of the names that matched\nlet DnsRows = _Im_Dns(starttime=ago(ingestion_delay + rule_lookback))\n    | where isnotempty(DnsQuery)\n    | where coalesce(ingestion_time(), TimeGenerated) > ago(rule_lookback)\n    | extend Fqdn = tolower(trim_end(@\"\\.\", DnsQuery));\n// One row per queried name with only its time span and count, summarised before materialize: per-client detail\n// for every name would exhaust the query's memory in estates that query millions of names an hour\nlet DnsByName = materialize(\n    DnsRows\n    | summarize\n        StartTime = min(TimeGenerated),\n        EndTime = max(TimeGenerated),\n        Queries = count()\n        by Fqdn\n    | extend Labels = split(Fqdn, \".\")\n    | extend LabelCount = array_length(Labels)\n    | extend Cand2 = iff(LabelCount >= 2, strcat(tostring(Labels[LabelCount - 2]), \".\", tostring(Labels[LabelCount - 1])), \"\")\n    | extend Cand3 = iff(LabelCount >= 3, strcat(tostring(Labels[LabelCount - 3]), \".\", Cand2), \"\")\n    | project-away Labels, LabelCount\n);\nlet Candidates = union\n    (DnsByName | where isnotempty(Cand2) | distinct Domain = Cand2),\n    (DnsByName | where isnotempty(Cand3) | distinct Domain = Cand3)\n    | distinct Domain;\nlet NCand = toscalar(Candidates | count);\nlet Listed = WhoisXMLTyposquatting_CL\n    | where TimeGenerated >= ago(feed_lookback);\nlet BrandLookalikes = union\n        (Listed | where NCand <= 900000 | where DomainName in (Candidates)),\n        (Listed | where NCand > 900000 | join kind=leftsemi hint.shufflekey=DomainName (Candidates | project DomainName = Domain) on DomainName)\n    | where DomainName !in (AlreadyAlerted)\n    // Allowlisted domains drop out through an anti-join from the small side: an in() filter fails above 1,000,000\n    // values, which an imported list can reach\n    | join kind=leftanti Allowlisted on $left.DomainName == $right.Domain\n    | summarize arg_max(FeedDate, GroupNumber, GroupSize, DomainNameUtf) by DomainName\n    | extend Keywords = BrandKeywords\n    | mv-apply Keyword = Keywords to typeof(string) on (\n        where DomainName contains Keyword or DomainNameUtf contains Keyword\n        | take 1\n    )\n    | project DomainName, MatchedKeyword = Keyword, GroupNumber, GroupSize, FeedDate;\nlet Matched = materialize(\n    BrandLookalikes\n    | join kind=inner (\n        DnsByName\n        | extend Candidate = pack_array(Cand2, Cand3)\n        | mv-expand Candidate to typeof(string)\n        | where isnotempty(Candidate)\n    ) on $left.DomainName == $right.Candidate\n);\nlet MatchedNames = Matched | distinct Fqdn;\n// Clients only for the names that matched, joined from the small side: an in() filter fails above 1,000,000\n// values, which one domain used for DNS tunnelling can reach\nlet ClientsByName = MatchedNames\n    | join kind=rightsemi DnsRows on Fqdn\n    // Windows DNS and most other sources leave SrcHostname empty; the client's IP address stands in for it\n    | extend SrcClient = coalesce(column_ifexists(\"SrcHostname\", \"\"), column_ifexists(\"SrcIpAddr\", \"\"))\n    | summarize\n        SourceIps = make_set(column_ifexists(\"SrcIpAddr\", \"\"), 20),\n        SourceHosts = make_set_if(SrcClient, isnotempty(SrcClient), 20)\n        by Fqdn;\nMatched\n| join kind=inner ClientsByName on Fqdn\n| summarize\n    StartTime = min(StartTime),\n    EndTime = max(EndTime),\n    QueryCount = sum(Queries),\n    arg_max(Queries, SourceIps, SourceHosts)\n    by DomainName, MatchedKeyword, GroupNumber, GroupSize, FeedDate\n| extend SourceIp = tostring(SourceIps[0]), SourceHost = tostring(SourceHosts[0]), WxaRule = \"R6\"\n| project-away Queries\n| extend TimeGenerated = EndTime"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Lookalike of brand {{MatchedKeyword}} resolved: {{DomainName}}","description":"{{DomainName}} belongs to a group of {{GroupSize}} similar domains that started resolving on the same day and contains your brand keyword.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1566","subTechniques":["T1566.002"]}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583","subTechniques":["T1583.001"]}]}],"entityMappings":{"dns":[{"domainNameColumn":"DomainName"}],"ips":[{"addressColumn":"SourceIp"}],"hosts":[{"nameColumn":"SourceHost"}]},"customDetails":{"MatchedKeyword":"MatchedKeyword","GroupNumber":"GroupNumber","GroupSize":"GroupSize","FeedDate":"FeedDate","QueryCount":"QueryCount","WxaRule":"WxaRule","WxaDomain":"DomainName"}}},"description":"Identifies hosts that resolved a WhoisXML API Bulk Registration Risk (typosquatting) domain that contains one of your brand keywords. Add your keywords to the WhoisXMLBrandKeywordsCustom watchlist."}
'@,
@'
{"id":"whoisxml-api-newly-registered-domain-resolved-by-internal-host","displayName":"WhoisXML API - Newly registered domain resolved by internal host","status":"enabled","queryCondition":{"queryText":"// Allowance for DNS rows that reach the workspace late; set from the live test's measurement\nlet ingestion_delay = 30m;\n// Equals queryFrequency: each run evaluates the rows ingested since the previous run\nlet rule_lookback = 1h;\n// Feed rows ingested within this period are considered; cannot exceed queryPeriod\nlet nrd_lookback = 14d;\n// A domain this rule alerted on is not alerted on again for this long\nlet dedupe_lookback = 7d;\n// Lookups from at least this many hosts are probably infrastructure: severity drops to Low\nlet estate_wide_hosts = 20;\nlet Allowlisted = union\n    (_GetWatchlist('WhoisXMLDomainAllowlist') | project Domain = tolower(tostring(SearchKey))),\n    (_GetWatchlist('WhoisXMLDomainAllowlistCustom') | project Domain = tolower(tostring(SearchKey)));\n// Domains this rule already alerted on (custom details WxaRule and WxaDomain)\nlet AlreadyAlerted = SecurityAlert\n    | where TimeGenerated >= ago(dedupe_lookback)\n    | where ProviderName == \"ASI Scheduled Alerts\"\n    | extend Details = todynamic(tostring(todynamic(ExtendedProperties)[\"Custom Details\"]))\n    | where tostring(Details.WxaRule[0]) == \"R1\"\n    | project Domain = tostring(Details.WxaDomain[0]);\n// The hour's lookups, read twice: once for every queried name, then again for the clients of the names that matched\nlet DnsRows = _Im_Dns(starttime=ago(ingestion_delay + rule_lookback))\n    | where isnotempty(DnsQuery)\n    | where coalesce(ingestion_time(), TimeGenerated) > ago(rule_lookback)\n    | extend Fqdn = tolower(trim_end(@\"\\.\", DnsQuery));\n// One row per queried name with only its time span and count, summarised before materialize: per-client detail\n// for every name would exhaust the query's memory in estates that query millions of names an hour\nlet DnsByName = materialize(\n    DnsRows\n    | summarize\n        StartTime = min(TimeGenerated),\n        EndTime = max(TimeGenerated),\n        Queries = count()\n        by Fqdn\n    | extend Labels = split(Fqdn, \".\")\n    | extend LabelCount = array_length(Labels)\n    | extend Cand2 = iff(LabelCount >= 2, strcat(tostring(Labels[LabelCount - 2]), \".\", tostring(Labels[LabelCount - 1])), \"\")\n    | extend Cand3 = iff(LabelCount >= 3, strcat(tostring(Labels[LabelCount - 3]), \".\", Cand2), \"\")\n    | project-away Labels, LabelCount\n);\nlet Candidates = union\n    (DnsByName | where isnotempty(Cand2) | distinct Domain = Cand2),\n    (DnsByName | where isnotempty(Cand3) | distinct Domain = Cand3)\n    | distinct Domain;\n// `in` considers at most 1,000,000 distinct values; above 900,000 candidates use a shuffle join instead\nlet NCand = toscalar(Candidates | count);\nlet Listed = WhoisXMLNRD_CL\n    | where TimeGenerated >= ago(nrd_lookback)\n    | where Reason == \"added\";\nlet NewDomains = union\n        (Listed | where NCand <= 900000 | where DomainName in (Candidates)),\n        (Listed | where NCand > 900000 | join kind=leftsemi hint.shufflekey=DomainName (Candidates | project DomainName = Domain) on DomainName)\n    | where DomainName !in (AlreadyAlerted)\n    // Allowlisted domains drop out through an anti-join from the small side: an in() filter fails above 1,000,000\n    // values, which an imported list can reach\n    | join kind=leftanti Allowlisted on $left.DomainName == $right.Domain\n    // TimeGenerated is when the row reached this workspace; FeedDate is the data day of the WXA file\n    | summarize ListedInWorkspace = min(TimeGenerated), FeedDate = max(FeedDate) by DomainName;\nlet Matched = materialize(\n    NewDomains\n    | join kind=inner (\n        DnsByName\n        | extend Candidate = pack_array(Cand2, Cand3)\n        | mv-expand Candidate to typeof(string)\n        | where isnotempty(Candidate)\n    ) on $left.DomainName == $right.Candidate\n);\nlet MatchedNames = Matched | distinct Fqdn;\n// Clients only for the names that matched, joined from the small side: an in() filter fails above 1,000,000\n// values, which one domain used for DNS tunnelling can reach\nlet ClientsByName = MatchedNames\n    | join kind=rightsemi DnsRows on Fqdn\n    // Windows DNS and most other sources leave SrcHostname empty; the client's IP address stands in for it\n    | extend SrcClient = coalesce(column_ifexists(\"SrcHostname\", \"\"), column_ifexists(\"SrcIpAddr\", \"\"))\n    | summarize\n        HostHll = hll_if(SrcClient, isnotempty(SrcClient)),\n        SourceIps = make_set(column_ifexists(\"SrcIpAddr\", \"\"), 20),\n        SourceHosts = make_set_if(SrcClient, isnotempty(SrcClient), 20),\n        ReportedBy = make_set(column_ifexists(\"EventProduct\", \"\"), 5)\n        by Fqdn;\nMatched\n| join kind=inner ClientsByName on Fqdn\n| summarize\n    StartTime = min(StartTime),\n    EndTime = max(EndTime),\n    QueryCount = sum(Queries),\n    HostHll = hll_merge(HostHll),\n    SampleFqdns = make_set(Fqdn, 10),\n    arg_max(Queries, SourceIps, SourceHosts, ReportedBy)\n    by DomainName, FeedDate, ListedInWorkspace\n| extend HostCount = dcount_hll(HostHll)\n| extend\n    SourceIp = tostring(SourceIps[0]),\n    SourceHost = tostring(SourceHosts[0]),\n    AlertSeverity = iff(HostCount >= estate_wide_hosts, \"Low\", \"Medium\"),\n    WxaRule = \"R1\"\n| project-away HostHll, Queries\n| extend TimeGenerated = EndTime"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Newly registered domain {{DomainName}} resolved by {{SourceHost}}","description":"{{DomainName}} appeared in the WhoisXML API newly registered domains feed and was resolved {{QueryCount}} times in the last hour.","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071","subTechniques":["T1071.004"]}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1566","subTechniques":["T1566.002"]}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583","subTechniques":["T1583.001"]}]}],"entityMappings":{"dns":[{"domainNameColumn":"DomainName"}],"ips":[{"addressColumn":"SourceIp"}],"hosts":[{"nameColumn":"SourceHost"}]},"customDetails":{"NrdFeedDate":"FeedDate","ListedInWorkspace":"ListedInWorkspace","QueryCount":"QueryCount","HostCount":"HostCount","SampleFqdns":"SampleFqdns","ReportedBy":"ReportedBy","WxaRule":"WxaRule","WxaDomain":"DomainName"}}},"description":"Identifies hosts that resolved a domain WhoisXML API lists as newly registered in the last 14 days. New domains are common in phishing, malware delivery and command and control."}
'@,
@'
{"id":"whoisxml-api-threat-intelligence-domain-resolved-by-internal-hos","displayName":"WhoisXML API - Threat intelligence domain resolved by internal host","status":"enabled","queryCondition":{"queryText":"let ingestion_delay = 30m;\nlet rule_lookback = 1h;\n// Every active indicator is re-sent at least every 10 days, so 14 days holds the full active set\nlet ti_lookback = 14d;\nlet high_types = dynamic([\"c2\", \"malware\", \"phishing\", \"botnet\"]);\n// Severity by recency; LastSeen in the table can trail the real last observation by up to 10 days\nlet recent = 14d;\nlet aging = 30d;\n// Listings under a registered domain ranked in the top 100,000 are informational only, unless it is a hosting platform\nlet popular_rank = 100000;\nlet Allowlisted = union\n    (_GetWatchlist('WhoisXMLDomainAllowlist') | project Domain = tolower(tostring(SearchKey))),\n    (_GetWatchlist('WhoisXMLDomainAllowlistCustom') | project Domain = tolower(tostring(SearchKey)))\n    | where isnotempty(Domain);\n// Hosting platforms (free website hosts, site builders, dynamic DNS), where each subdomain is a different party's site\nlet HostingPlatformList = union\n    (_GetWatchlist('WhoisXMLHostingPlatforms') | project Domain = trim_end(@\"\\.\", trim(@\"\\s+\", tolower(tostring(SearchKey))))),\n    (_GetWatchlist('WhoisXMLHostingPlatformsCustom') | project Domain = trim_end(@\"\\.\", trim(@\"\\s+\", tolower(tostring(SearchKey)))))\n    | where isnotempty(Domain);\n// At most 100,000 platforms, well inside the 1,000,000 values an in() filter allows\nlet HostingPlatforms = toscalar(HostingPlatformList | summarize make_set(Domain, 100000));\n// The hour's lookups, read twice: once for every queried name, then again for the clients of the names that matched\nlet DnsRows = _Im_Dns(starttime=ago(ingestion_delay + rule_lookback))\n    | where isnotempty(DnsQuery)\n    | where coalesce(ingestion_time(), TimeGenerated) > ago(rule_lookback)\n    | extend Fqdn = tolower(trim_end(@\"\\.\", DnsQuery));\n// One row per queried name with only its time span and count, summarised before materialize: per-client detail\n// for every name would exhaust the query's memory in estates that query millions of names an hour\nlet DnsByName = materialize(\n    DnsRows\n    | summarize\n        StartTime = min(TimeGenerated),\n        EndTime = max(TimeGenerated),\n        Queries = count()\n        by Fqdn\n    | extend Labels = split(Fqdn, \".\")\n    | extend LabelCount = array_length(Labels)\n    | extend Cand2 = iff(LabelCount >= 2, strcat(tostring(Labels[LabelCount - 2]), \".\", tostring(Labels[LabelCount - 1])), \"\")\n    | extend Cand3 = iff(LabelCount >= 3, strcat(tostring(Labels[LabelCount - 3]), \".\", Cand2), \"\")\n    | project-away Labels, LabelCount\n);\n// Registered-domain candidates only (last two and three labels), which bounds the list\nlet Candidates = union\n    (DnsByName | where isnotempty(Cand2) | distinct Domain = Cand2),\n    (DnsByName | where isnotempty(Cand3) | distinct Domain = Cand3)\n    | distinct Domain;\nlet NCand = toscalar(Candidates | count);\n// A listed host with three or more labels is reached through its last three labels\nlet Feed = WhoisXMLThreatDomains_CL\n    | where TimeGenerated >= ago(ti_lookback)\n    | extend FLabels = split(DomainName, \".\")\n    | extend FCount = array_length(FLabels)\n    | extend F2 = iff(FCount >= 2, strcat(tostring(FLabels[FCount - 2]), \".\", tostring(FLabels[FCount - 1])), \"\")\n    | extend F3 = iff(FCount >= 3, strcat(tostring(FLabels[FCount - 3]), \".\", tostring(FLabels[FCount - 2]), \".\", tostring(FLabels[FCount - 1])), \"\")\n    | project-away FLabels, FCount;\nlet ActiveThreats = materialize(\n    union\n        (Feed | where NCand <= 900000 | where DomainName in (Candidates) or F3 in (Candidates)),\n        (Feed | where NCand > 900000\n            | extend Key = pack_array(DomainName, F3)\n            | mv-expand Key to typeof(string)\n            | join kind=inner hint.shufflekey=Key (Candidates | project Key = Domain) on Key\n            | project-away Key, Key1)\n    // An allowlisted registered domain also covers every host listed under it. One anti-join from the small side per\n    // name (the listing, its last two labels, its last three): an in() filter fails above 1,000,000 values\n    | join kind=leftanti Allowlisted on $left.DomainName == $right.Domain\n    | join kind=leftanti Allowlisted on $left.F2 == $right.Domain\n    | join kind=leftanti Allowlisted on $left.F3 == $right.Domain\n    // A listing under a hosting platform (its last two to four labels, the most specific entry first) is a different\n    // party's site and keeps its severity; the platform itself and its own www host (www.weebly.com) do not\n    | extend Labels = split(DomainName, \".\")\n    | extend F4 = iff(array_length(Labels) >= 4, strcat(tostring(Labels[array_length(Labels) - 4]), \".\", F3), \"\")\n    | extend Platform = iff(F4 in (HostingPlatforms), F4, iff(F3 in (HostingPlatforms), F3, iff(F2 in (HostingPlatforms), F2, \"\")))\n    | extend OwnHost = array_length(Labels) == array_length(split(Platform, \".\")) + 1 and tostring(Labels[0]) == \"www\"\n    | extend Hosted = isnotempty(Platform) and DomainName != Platform and not(OwnHost)\n    | project-away Labels, F4\n    // Latest state per indicator: newest file date, then newest version of that file\n    | extend StateKey = FeedDate + FeedVersion * 1s\n    | summarize arg_max(StateKey, ChangeType, FirstSeen, LastSeen, ParentRank, IsPublicSuffix, Hosted) by DomainName, ThreatType\n    | where ChangeType != \"removed\"\n    | summarize\n        ThreatTypes = make_set(ThreatType, 10),\n        FeedFirstSeen = min(FirstSeen),\n        FeedLastSeen = max(LastSeen),\n        ParentRank = max(ParentRank),\n        SuffixListing = max(toint(IsPublicSuffix)),\n        HostedListing = max(toint(Hosted))\n        by DomainName\n    | extend IsHighType = array_length(set_intersect(ThreatTypes, high_types)) > 0\n    | extend LastSeenAge = now() - FeedLastSeen\n    | extend AlertSeverity = case(\n        ParentRank between (1 .. popular_rank) and HostedListing == 0, \"Informational\",\n        IsHighType and LastSeenAge <= recent, \"High\",\n        LastSeenAge <= aging, \"Medium\",\n        \"Low\")\n    | extend ThreatTypeList = strcat_array(ThreatTypes, \", \")\n);\nlet MatchKeys = ActiveThreats | project DomainName;\n// A listing that is itself a public suffix (mysynology.net, s3.amazonaws.com) matches only its own name: the hosts under it belong to unrelated parties\nlet SuffixKeys = ActiveThreats | where SuffixListing == 1 | project DomainName;\nlet Resolved = DnsByName\n    | where Fqdn in (MatchKeys) or Cand2 in (MatchKeys) or Cand3 in (MatchKeys)\n    | extend Candidate = set_union(pack_array(Fqdn), pack_array(Cand2, Cand3))\n    | mv-expand Candidate to typeof(string)\n    | where Candidate in (MatchKeys)\n    | where Candidate == Fqdn or Candidate !in (SuffixKeys);\nlet MatchedNames = Resolved | distinct Fqdn;\n// Clients only for the names that matched, joined from the small side: an in() filter fails above 1,000,000\n// values, which one domain used for DNS tunnelling can reach\nlet ClientsByName = MatchedNames\n    | join kind=rightsemi DnsRows on Fqdn\n    // Windows DNS and most other sources leave SrcHostname empty; the client's IP address stands in for it\n    | extend SrcClient = coalesce(column_ifexists(\"SrcHostname\", \"\"), column_ifexists(\"SrcIpAddr\", \"\"))\n    | summarize\n        HostHll = hll_if(SrcClient, isnotempty(SrcClient)),\n        SourceIps = make_set(column_ifexists(\"SrcIpAddr\", \"\"), 20),\n        SourceHosts = make_set_if(SrcClient, isnotempty(SrcClient), 20),\n        ReportedBy = make_set(column_ifexists(\"EventProduct\", \"\"), 5)\n        by Fqdn;\nActiveThreats\n| join kind=inner Resolved on $left.DomainName == $right.Candidate\n| join kind=inner ClientsByName on Fqdn\n| summarize\n    StartTime = min(StartTime),\n    EndTime = max(EndTime),\n    QueryCount = sum(Queries),\n    HostHll = hll_merge(HostHll),\n    SampleFqdns = make_set(Fqdn, 10),\n    arg_max(Queries, SourceIps, SourceHosts, ReportedBy)\n    by DomainName, ThreatTypeList, AlertSeverity, FeedFirstSeen, FeedLastSeen, ParentRank\n| extend HostCount = dcount_hll(HostHll)\n| extend SourceIp = tostring(SourceIps[0]), SourceHost = tostring(SourceHosts[0])\n| project-away HostHll, Queries\n| extend TimeGenerated = EndTime"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Threat intelligence domain {{DomainName}} resolved by {{SourceHost}}","description":"{{DomainName}} is listed in the WhoisXML API Threat Intelligence feed as {{ThreatTypeList}} and was resolved inside the estate.","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071","subTechniques":["T1071.004"]},{"technique":"T1568"}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1566"}]}],"entityMappings":{"dns":[{"domainNameColumn":"DomainName"}],"ips":[{"addressColumn":"SourceIp"}],"hosts":[{"nameColumn":"SourceHost"}]},"customDetails":{"ThreatTypes":"ThreatTypeList","FeedFirstSeen":"FeedFirstSeen","FeedLastSeen":"FeedLastSeen","ParentRank":"ParentRank","QueryCount":"QueryCount","HostCount":"HostCount","SampleFqdns":"SampleFqdns"}}},"description":"Identifies hosts that resolved a domain listed in the WhoisXML API Threat Intelligence feed. Severity depends on the threat type, how recently WhoisXML API observed the domain, and whether it sits under a widely used domain other than a hosting platform."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'SecurityAlert' = @(2, 'sentinel'); 'WhoisXMLNRD_CL' = @(1, 'sentinel'); 'WhoisXMLThreatDomains_CL' = @(1, 'sentinel'); 'WhoisXMLTyposquatting_CL' = @(1, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"whoisxml-api-lookalike-of-your-brand-resolved-by-internal-host","guid":"","id":"","on":true},{"ruleId":"whoisxml-api-newly-registered-domain-resolved-by-internal-host","guid":"","id":"","on":true},{"ruleId":"whoisxml-api-threat-intelligence-domain-resolved-by-internal-hos","guid":"","id":"","on":true}]
'@ | ConvertFrom-Json
foreach ($o in $src) { $origin[$o.ruleId] = $o }

try {
foreach ($json in $rules) {
  $r0 = $json | ConvertFrom-Json; $o = $origin[$r0.id]
  $report[$r0.id] = [pscustomobject][ordered]@{ Rule = $r0.displayName; Test = 'Not run'; Rows = ''; Problem = ''; Defender = 'Not created'
    'Created as' = $(if ($r0.status -eq 'disabled') { 'Switched off' } else { 'Switched on' }); Sentinel = $(if ($o -and -not $o.on) { 'Was already off' } else { 'Left on' }); 'Defender rule ID' = $r0.id }
}

# 0. Setup check: the Graph module, and whether Advanced Hunting has data in the tables the rules read
if (-not $AppId -and -not (Get-Command Connect-MgGraph -ErrorAction SilentlyContinue)) {
  Write-Host 'This needs the Microsoft Graph module once. Run this, then paste the script again:' -ForegroundColor Yellow
  Write-Host '  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
  return
}
Connect-Cd @('ThreatHunting.Read.All')
Write-Host 'Checking your setup...'
$names = @($cdTables.Keys)
$seen = @()
if ($names.Count) {
  # one query for all of them: union isfuzzy skips the tables that don't exist
  $q = 'union isfuzzy=true ' + (($names | ForEach-Object { "($_ | take 1 | project CdTable = '$_')" }) -join ', ')
  try {
    $t = Invoke-CdHunt $q
    $seen = @($t.results | ForEach-Object { $_.CdTable })
  } catch { $seen = $null }   # couldn't tell: each rule's own test below still shows it
}
if ($null -ne $seen) {
  $gone = @($names | Where-Object { $seen -notcontains $_ })
  $sent = @($names | Where-Object { $cdTables[$_][1] -eq 'sentinel' })
  if ($sent.Count -ge 3 -and -not @($sent | Where-Object { $seen -contains $_ }).Count) {
    Write-Host '  None of the Sentinel tables these rules read has data in Advanced Hunting. Usually that means no Sentinel' -ForegroundColor Yellow
    Write-Host '  workspace is connected to the Defender portal, or it isn''t the primary one. Fix that first: the rules that' -ForegroundColor Yellow
    Write-Host '  read them will fail the test. (Defender portal > System > Settings > Microsoft Sentinel > Workspaces)' -ForegroundColor Yellow
    $gone = @($gone | Where-Object { $cdTables[$_][1] -ne 'sentinel' })
  }
  foreach ($g in $gone) {
    $n = $cdTables[$g][0]; $w = if ($n -eq 1) { '1 rule reads it' } else { "$n rules read it" }
    if ($cdTables[$g][1] -eq 'defender') { Write-Host "  No data in $g in the last 30 days ($w). The Defender product that fills it may not be set up or licensed here." -ForegroundColor Yellow }
    else { Write-Host "  No data in $g in the last 30 days ($w). Check its data connector, or the table may be on the Basic or Auxiliary tier, which custom detections can't read." -ForegroundColor Yellow }
  }
  if (-not $gone.Count -and $names.Count) { Write-Host "  All $($names.Count) tables the rules read have data." -ForegroundColor Green }
}
Write-Host ''

# 1. Test: run each query in Advanced Hunting and check it returns every column the rule uses
$ok = @()
foreach ($json in $rules) {
  $rule = $json | ConvertFrom-Json
  $name = $rule.displayName; $row = $report[$rule.id]
  try {
    $t = Invoke-CdHunt $rule.queryCondition.queryText
  } catch {
    $why = Get-CdError $_
    Write-Host "FAIL  $name" -ForegroundColor Red
    Write-Host "      The query doesn't run in Advanced Hunting: $why"
    $row.Test = 'FAIL'; $row.Problem = "The query doesn't run in Advanced Hunting: $why"
    continue
  }
  $cols = @($t.schema | ForEach-Object { $_.name })
  $rows = @($t.results).Count
  $row.Rows = $rows
  # every column the alert maps (users, devices, IPs...), shows as a custom detail or acts on must be in the results
  $da = $rule.detectionAction; $at = $da.alertTemplate; $need = @()
  foreach ($set in @($at.entityMappings, $da.automatedActions)) {
    if ($set) { foreach ($k in $set.PSObject.Properties) { foreach ($m in @($k.Value)) { $need += @($m.PSObject.Properties | Where-Object { $_.Name -like '*Column' } | ForEach-Object { $_.Value }) } } }
  }
  if ($at.customDetails) { $need += @($at.customDetails.PSObject.Properties | ForEach-Object { $_.Value }) }
  $missing = @($need | Sort-Object -Unique | Where-Object { $cols -notcontains $_ })
  $dyn = @([regex]::Matches(($at.title + ' ' + $at.description), '\{\{\s*(\w+)\s*\}\}') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique | Where-Object { $cols -notcontains $_ })
  if ($missing.Count -or $dyn.Count) {
    Write-Host "FAIL  $name" -ForegroundColor Red
    $why = @()
    if ($missing.Count) { $why += "The rule uses $($missing -join ', '), but the results have no column with that name, so Defender would reject it. Keep it in the last project or summarize." }
    if ($dyn.Count) { $why += "The alert text uses {{$($dyn -join '}}, {{')}}, which the results don't have." }
    $why | ForEach-Object { Write-Host "      $_" }
    $row.Test = 'FAIL'; $row.Problem = $why -join ' '
    continue
  }
  $note = if ($cols -notcontains 'TimeGenerated' -and $cols -notcontains 'Timestamp') { ' (no TimeGenerated or Timestamp column, so alerts get the lookback window as their time)' } else { '' }
  Write-Host "PASS  $name  [$rows rows]$note" -ForegroundColor Green
  $row.Test = 'PASS'; $row.Problem = $note.Trim(' ()')
  if ($rows -gt 150) { Write-Host "      Heads up: a run raises at most 150 alerts, and the first run looks back 30 days, so it may fire a lot straight away." -ForegroundColor Yellow }
  $ok += ,@($json, $rule)
}
Write-Host ""
Write-Host "Tested $($rules.Count): $($ok.Count) passed, $($rules.Count - $ok.Count) failed." -ForegroundColor Cyan
if (-not $ok.Count) { return }
if ($Mode -eq 'TestOnly') { Write-Host 'Nothing was created. Set $Mode = ''Ask'' at the top to create the ones that pass.'; return }

# 2. Create the rules that passed, or update them if a rule with the same ID is already there
Connect-Cd @('ThreatHunting.Read.All', 'CustomDetection.ReadWrite.All')
try { $existing = @(Get-CdRules) } catch {
  $why = Get-CdError $_
  if ($why -match '403|Forbidden|Authorization|permission') {
    Write-Host "Your account can't manage custom detections, so nothing was created." -ForegroundColor Red
    Write-Host 'It needs the Security Administrator role, or a Defender XDR (unified RBAC) role with Security settings > Detection tuning (manage).'
  } else { Write-Host "Couldn't read the custom detections in Defender, so nothing was created: $why" -ForegroundColor Red }
  return
}
$upd = @($ok | Where-Object { $id = $_[1].id; @($existing | Where-Object { $_.id -eq $id }).Count }).Count
if ($Mode -eq 'Ask') {
  $what = "create $($ok.Count - $upd) new rule(s)" + $(if ($upd) { " and update $upd that already exist" } else { '' })
  if ($TurnOffInSentinel) { $what += ', then turn off the Sentinel rule each switched-on one came from' }
  $a = Read-Host "Go ahead and $what in Defender? Type y for yes"
  if ($a -notmatch '^\s*y(es)?\s*$') { Write-Host 'Nothing was created.'; return }
}
$az = $false
if ($TurnOffInSentinel) { $az = Connect-CdAzure }
$done = 0
foreach ($pair in $ok) {
  $json = $pair[0]; $rule = $pair[1]; $name = $rule.displayName; $row = $report[$rule.id]
  $same = @($existing | Where-Object { $_.id -eq $rule.id })
  $made = $false
  try {
    if ($same.Count) {
      $patch = $json | ConvertFrom-Json; $patch.PSObject.Properties.Remove('id')
      Invoke-MgGraphRequest -Method PATCH -Uri "$uri/$($rule.id)" -Body ($patch | ConvertTo-Json -Depth 20) -ContentType 'application/json' | Out-Null
      Write-Host "Updated  $name" -ForegroundColor Green
      $row.Defender = 'Updated'
      [void]$undo.Add([ordered]@{ kind = 'updated'; id = $rule.id; name = $name; before = $same[0] })
    } else {
      Invoke-MgGraphRequest -Method POST -Uri $uri -Body $json -ContentType 'application/json' | Out-Null
      Write-Host "Created  $name  (ID $($rule.id))" -ForegroundColor Green
      $row.Defender = 'Created'
      [void]$undo.Add([ordered]@{ kind = 'created'; id = $rule.id; name = $name })
    }
    $done++; $made = $true
  } catch {
    $why = Get-CdError $_
    Write-Host "Defender said no to $name`: $why" -ForegroundColor Red
    $row.Defender = 'Failed'; $row.Problem = "Defender said no: $why"
    # The API sometimes creates the rule even when it returns an error, so look before you retry.
    if (-not $same.Count) {
      Start-Sleep -Seconds 5
      if (@(Get-CdRules | Where-Object { $_.id -eq $rule.id }).Count) { Write-Host "      ...but it was created anyway. Check it in the portal." -ForegroundColor Yellow; $row.Defender = 'Created (after an error, check it)'; $done++; [void]$undo.Add([ordered]@{ kind = 'created'; id = $rule.id; name = $name }) }
    }
  }
  # Only once the Defender rule is in place and switched on, so the detection is never off in both places
  $o = $origin[$rule.id]
  if ($made -and $TurnOffInSentinel -and $o -and $o.on) {
    if ($rule.status -eq 'disabled') { $row.Sentinel = 'Left on (the Defender rule is switched off)' }
    elseif (-not $az) { $row.Sentinel = 'Left on (no Azure sign-in)' }
    else {
      $row.Sentinel = try { Disable-CdSentinelRule $o } catch { "Couldn't turn it off: $(Get-CdError $_)" }
      if ($row.Sentinel -eq 'Turned off') { [void]$undo.Add([ordered]@{ kind = 'sentinel'; id = $script:cdLastOff; name = $name }) }
      $c = if ($row.Sentinel -eq 'Turned off') { 'Green' } else { 'Yellow' }
      Write-Host "         Sentinel: $($row.Sentinel)" -ForegroundColor $c
    }
  }
}
Write-Host ""
Write-Host "Done: $done of $($ok.Count) created or updated." -ForegroundColor Cyan
Write-Host "To group related alerts into incidents, open each rule in the portal: Edit > Incident settings. Graph has no setting for it yet."
} finally { Save-CdReport }
}
