# IT Professor rule converter: 8 custom detection rules for Microsoft Defender XDR.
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
{"id":"malanta-defender-for-endpoint-connection-with-malanta-infrastruc","displayName":"Malanta - Defender for Endpoint connection with Malanta infrastructure","status":"enabled","queryCondition":{"queryText":"let telemetryWindow = 1h;\n// Events are matched by when they reached the workspace (ingestion_time()), so one logged late is still matched, once;\n// TimeGenerated only bounds the scan to events up to <ingestionDelay> late.\nlet ingestionDelay = 1h;\nlet excludeStale = false;\n// Subqueries used more than once are computed once (materialize).\n// Indicator values are normalized like MalantaIndicators: lowercase, no trailing dot, IPv4-mapped IPv6 (how Defender\n// for Endpoint logs IPv4 on dual-stack sockets) as IPv4, other IPv6 expanded.\nlet normalize = (v:string) {\n    let s = replace_regex(tolower(trim_end(@\"\\.\", trim(@\"\\s\", v))), @\"^::ffff:(\\d+\\.\\d+\\.\\d+\\.\\d+)$\", @\"\\1\");\n    iff(s contains \":\", tostring(parse_ipv6(s)), s)\n};\nlet allow = _GetWatchlist('MalantaAllowlist')\n    | where isempty(tostring(column_ifexists('ExpiresOn', ''))) or todatetime(tostring(column_ifexists('ExpiresOn', ''))) > now()\n    | project Allowed = normalize(tostring(column_ifexists('Indicator', '')));\nlet indicators = materialize(MalantaIndicators(14d)\n    | where Active and ObservableType in (\"domain\", \"ipv4\", \"ipv6\")\n    | where not(excludeStale and Freshness == \"stale\")\n    | where NormalizedObservable !in (allow)\n    | project Indicator = NormalizedObservable, ObservableType, StixId, Classification, MaliciousScore, Freshness, LastObserved, ActorLabels, TLP);\nlet clusters = MalantaClusterMembership(14d)\n    | where MembershipActive\n    | summarize ClusterIds = make_set(ClusterId, 20), ClusterNames = make_set(ClusterName, 20) by StixId = IndicatorStixId;\nlet events = materialize(DeviceNetworkEvents\n    | where TimeGenerated > ago(telemetryWindow + ingestionDelay)\n    | where ingestion_time() > ago(telemetryWindow)\n    | extend DstName = trim_end(@\"\\.\", tolower(iff(RemoteUrl contains \"://\", tostring(parse_url(RemoteUrl).Host), tostring(split(RemoteUrl, \"/\")[0]))))\n    | extend Direction = iff(ActionType == \"InboundConnectionAccepted\", \"Inbound\", \"Outbound\")\n    | project TimeGenerated, DeviceName, ActionType, Direction, RemoteUrl, RemoteIP, DstName, InitiatingProcessFileName, InitiatingProcessAccountUpn, InitiatingProcessAccountName, DeviceId, ReportId);\nlet byDomain = events\n    | where Direction == \"Outbound\" and isnotempty(DstName)\n    // Match the name and each parent (a.b.example.com -> b.example.com -> example.com); a bare TLD is skipped.\n    | extend NameLabels = split(DstName, \".\")\n    | mv-expand with_itemindex = LabelIndex NameLabel = NameLabels to typeof(string)\n    | where LabelIndex < array_length(NameLabels) - 1\n    | extend Candidate = strcat_array(array_slice(NameLabels, LabelIndex, -1), \".\")\n    | join kind=inner (indicators | where ObservableType == \"domain\") on $left.Candidate == $right.Indicator;\nlet byIp = events\n    | where isnotempty(RemoteIP)\n    | extend Candidate = normalize(RemoteIP)\n    | join kind=inner (indicators | where ObservableType in (\"ipv4\", \"ipv6\")) on $left.Candidate == $right.Indicator;\nunion byDomain, byIp\n| join kind=leftouter clusters on StixId\n| extend ClusterKey = iff(array_length(ClusterIds) > 0, tostring(array_sort_asc(ClusterIds)[0]), strcat(\"indicator:\", Indicator))\n| summarize DeviceId = take_any(DeviceId), ReportId = take_any(ReportId), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), EventCount = count(), Actions = make_set(ActionType, 5),\n    RemoteUrls = make_set_if(RemoteUrl, isnotempty(RemoteUrl), 10), RemoteIPs = make_set(RemoteIP, 10), Processes = make_set(InitiatingProcessFileName, 10)\n    by DeviceName, Direction, AccountUpn = InitiatingProcessAccountUpn, Indicator, ObservableType, StixId, Classification, MaliciousScore, Freshness, LastObserved,\n       Actors = tostring(ActorLabels), Clusters = tostring(ClusterNames), ClusterIds = tostring(ClusterIds), ClusterKey, TLP\n| extend RemoteUrl = tostring(RemoteUrls[0]), RemoteIP = tostring(RemoteIPs[0])\n| extend AlertContext = iff(Direction == \"Inbound\", strcat(\"inbound connection accepted by \", DeviceName), strcat(\"contacted by \", DeviceName))\n| extend AlertSeverity = case(Freshness == \"stale\", \"Low\",\n                              Direction == \"Inbound\", iff(Freshness == \"fresh\", \"High\", \"Medium\"),\n                              Freshness == \"fresh\" and Classification has \"IOPA\", \"High\", \"Medium\")\n| extend AlertTactics = case(Direction == \"Inbound\", \"Reconnaissance,ResourceDevelopment\",\n                             Classification has \"IOC\", \"ResourceDevelopment,CommandAndControl\", \"ResourceDevelopment\"),\n         AlertTechniques = case(Direction == \"Inbound\", '[\"T1595\",\"T1583\",\"T1584\"]',\n                                Classification has \"IOC\", '[\"T1583\",\"T1584\",\"T1608\",\"T1071\"]', '[\"T1583\",\"T1584\"]')\n// Alert start = the first matching event (without TimeGenerated, Sentinel uses the start of the query period).\n| extend TimeGenerated = FirstSeen"},"schedule":{"frequency":"P1D","lookback":"P30D"},"detectionAction":{"alertTemplate":{"title":"Malanta {{Classification}} infrastructure {{Indicator}} - {{AlertContext}}","description":"{{AlertContext}}: {{Indicator}}, a Malanta {{Classification}} indicator. Direction, freshness, processes, clusters and actor labels are in the custom details.","severity":"medium","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583"},{"technique":"T1584"},{"technique":"T1608"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"hosts":[{"nameColumn":"DeviceName","deviceIdColumn":"DeviceId"}],"accounts":[{"upnColumn":"AccountUpn"}],"ips":[{"addressColumn":"RemoteIP"}],"urls":[{"addressColumn":"RemoteUrl"}]},"customDetails":{"Direction":"Direction","Indicator":"Indicator","Classification":"Classification","MaliciousScore":"MaliciousScore","Freshness":"Freshness","LastObserved":"LastObserved","ActorLabels":"Actors","Clusters":"Clusters","ClusterKey":"ClusterKey","TLP":"TLP","Processes":"Processes","IndicatorId":"StixId"}}},"description":"Detects Microsoft Defender for Endpoint network events (DeviceNetworkEvents) with Malanta infrastructure: outbound connections to a domain, a parent domain, or an IP address that is an active Malanta indicator, and inbound connections a device accepted from such an IP address (InboundConnectionAccepted). Requires the Microsoft Defender XDR connector with device events streamed to the workspace. Severity follows freshness: High for an outbound connection to an IOPA indicator Malanta observed in the last 30 days and for an accepted inbound connection from a fresh indicator, Low for indicators not observed for more than 180 days, Medium otherwise. MITRE ATT&CK: outbound alerts carry the pre-attack origin, Acquire or Compromise Infrastructure (T1583/T1584), plus Stage Capabilities (T1608) and Application Layer Protocol (T1071, Command and Control) for IOC indicators; inbound alerts carry Active Scanning (T1595, Reconnaissance) and T1583/T1584. IP matches (inbound, and outbound to an IP address) need Malanta's IP indicator feed, planned as a separate TAXII collection. Incidents: alerts for indicators of the same Malanta cluster are grouped into one incident (custom detail ClusterKey; an indicator without a cluster groups by itself). Investigation: review the initiating process and account in the custom details and the device timeline in Microsoft Defender XDR. Contact is not by itself proof of command and control."}
'@,
@'
{"id":"malanta-dns-query-for-an-active-malanta-domain","displayName":"Malanta - DNS query for an active Malanta domain","status":"enabled","queryCondition":{"queryText":"let telemetryWindow = 1h;\n// Events are matched by when they reached the workspace (ingestion_time()), so one logged late is still matched, once;\n// TimeGenerated only bounds the scan to events up to <ingestionDelay> late.\nlet ingestionDelay = 1h;\nlet excludeStale = false;\n// Indicator values are normalized like MalantaIndicators: lowercase, no trailing dot, IPv4-mapped IPv6 (how Defender\n// for Endpoint logs IPv4 on dual-stack sockets) as IPv4, other IPv6 expanded.\nlet normalize = (v:string) {\n    let s = replace_regex(tolower(trim_end(@\"\\.\", trim(@\"\\s\", v))), @\"^::ffff:(\\d+\\.\\d+\\.\\d+\\.\\d+)$\", @\"\\1\");\n    iff(s contains \":\", tostring(parse_ipv6(s)), s)\n};\nlet allow = _GetWatchlist('MalantaAllowlist')\n    | where isempty(tostring(column_ifexists('ExpiresOn', ''))) or todatetime(tostring(column_ifexists('ExpiresOn', ''))) > now()\n    | project Allowed = normalize(tostring(column_ifexists('Indicator', '')));\nlet indicators = MalantaIndicators(14d)\n    | where Active and ObservableType == \"domain\"\n    | where not(excludeStale and Freshness == \"stale\")\n    | where NormalizedObservable !in (allow)\n    | project Indicator = NormalizedObservable, StixId, Classification, MaliciousScore, Freshness, LastObserved, ActorLabels, TLP;\nlet clusters = MalantaClusterMembership(14d)\n    | where MembershipActive\n    | summarize ClusterIds = make_set(ClusterId, 20), ClusterNames = make_set(ClusterName, 20) by StixId = IndicatorStixId;\n_Im_Dns(starttime = ago(telemetryWindow + ingestionDelay), endtime = now())\n| where ingestion_time() > ago(telemetryWindow)\n| where isnotempty(DnsQuery)\n| extend QueryName = trim_end(@\"\\.\", tolower(DnsQuery))\n// Match the name and each parent (a.b.example.com -> b.example.com -> example.com); a bare TLD is skipped.\n| extend NameLabels = split(QueryName, \".\")\n| mv-expand with_itemindex = LabelIndex NameLabel = NameLabels to typeof(string)\n| where LabelIndex < array_length(NameLabels) - 1\n| extend Candidate = strcat_array(array_slice(NameLabels, LabelIndex, -1), \".\")\n| join kind=inner indicators on $left.Candidate == $right.Indicator\n| join kind=leftouter clusters on StixId\n| extend ClusterKey = iff(array_length(ClusterIds) > 0, tostring(array_sort_asc(ClusterIds)[0]), strcat(\"indicator:\", Indicator)),\n         // answers other than sinkholes (0.0.0.0, 127.0.0.1 would link unrelated incidents through one IP entity)\n         ResolvedIps = set_difference(extract_all(@\"((?:\\d{1,3}\\.){3}\\d{1,3})\", tostring(column_ifexists(\"DnsResponseName\", \"\"))),\n                                      dynamic([\"0.0.0.0\", \"127.0.0.1\"]))\n| summarize TimeGenerated = max(TimeGenerated), FirstQueried = min(TimeGenerated), LastQueried = max(TimeGenerated), QueryCount = count(), Queries = make_set(DnsQuery, 10),\n    ResolvedIpSet = make_set(ResolvedIps, 10)\n    by SrcIpAddr, SrcHostname, Indicator, StixId, Classification, MaliciousScore, Freshness, LastObserved,\n       Actors = tostring(ActorLabels), Clusters = tostring(ClusterNames), ClusterIds = tostring(ClusterIds), ClusterKey, TLP\n| extend ResolvedIp1 = tostring(ResolvedIpSet[0]), ResolvedIp2 = tostring(ResolvedIpSet[1]), ResolvedIps = tostring(ResolvedIpSet)\n| extend AlertSeverity = case(Freshness == \"fresh\" and Classification has \"IOPA\", \"High\", Freshness == \"stale\", \"Low\", \"Medium\")\n| extend AlertTactics = iff(Classification has \"IOC\", \"ResourceDevelopment,CommandAndControl\", \"ResourceDevelopment\"),\n         AlertTechniques = iff(Classification has \"IOC\", '[\"T1583\",\"T1584\",\"T1608\",\"T1071\"]', '[\"T1583\",\"T1584\"]')\n// Alert start = the first matching event (without TimeGenerated, Sentinel uses the start of the query period).\n| extend TimeGenerated = FirstQueried"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Malanta {{Classification}} domain {{Indicator}} queried from {{SrcIpAddr}}","description":"{{SrcIpAddr}} queried {{Indicator}}, a Malanta {{Classification}} domain. Freshness, score, clusters and actor labels are in the custom details.","severity":"medium","tactics":[{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583","subTechniques":["T1583.001"]},{"technique":"T1584","subTechniques":["T1584.001"]},{"technique":"T1608"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"hosts":[{"nameColumn":"SrcHostname"}],"ips":[{"addressColumn":"SrcIpAddr"},{"addressColumn":"ResolvedIp1"},{"addressColumn":"ResolvedIp2"}],"dns":[{"domainNameColumn":"Indicator"}]},"customDetails":{"Classification":"Classification","MaliciousScore":"MaliciousScore","Freshness":"Freshness","LastObserved":"LastObserved","ActorLabels":"Actors","Clusters":"Clusters","ClusterIds":"ClusterIds","ClusterKey":"ClusterKey","ResolvedIps":"ResolvedIps","TLP":"TLP","IndicatorId":"StixId"}}},"description":"Detects DNS queries (ASIM DNS) for a domain, or a subdomain of a domain, that Malanta flags as attack infrastructure. IoPA (Indicator of Pre-Attack, label IOPA) domains are infrastructure Malanta observed while an adversary was preparing it, before any attack is known; IOC domains are known malicious infrastructure. Severity follows freshness: High for an IOPA domain Malanta observed in the last 30 days, Low for indicators not observed for more than 180 days, Medium otherwise. MITRE ATT&CK: every alert carries the pre-attack origin, Acquire or Compromise Infrastructure (T1583/T1584). For an IOC domain (known malicious), the alert also carries Stage Capabilities (T1608) and Application Layer Protocol (T1071, Command and Control). Incidents: alerts for domains of the same Malanta cluster are grouped into one incident (custom detail ClusterKey; an indicator without a cluster groups by itself), so the incident shows every host and domain involved. The addresses the domain resolved to in your DNS logs are attached as IP entities. Investigation: check which process or user on the host made the query, whether the host connected to the resolved address, and the indicator's clusters and source-provided actor labels in the custom details. Actor labels are Malanta source labels, not an attribution of this event. Contact with the domain is not by itself proof of command and control."}
'@,
@'
{"id":"malanta-email-containing-a-malanta-domain-or-url","displayName":"Malanta - Email containing a Malanta domain or URL","status":"enabled","queryCondition":{"queryText":"let telemetryWindow = 1h;\n// Events are matched by when they reached the workspace (ingestion_time()), so one logged late is still matched, once;\n// TimeGenerated only bounds the scan to events up to <ingestionDelay> late.\nlet ingestionDelay = 1h;\nlet excludeStale = false;\n// Subqueries used more than once are computed once (materialize).\n// Indicator values are normalized like MalantaIndicators: lowercase, no trailing dot, IPv4-mapped IPv6 (how Defender\n// for Endpoint logs IPv4 on dual-stack sockets) as IPv4, other IPv6 expanded.\nlet normalize = (v:string) {\n    let s = replace_regex(tolower(trim_end(@\"\\.\", trim(@\"\\s\", v))), @\"^::ffff:(\\d+\\.\\d+\\.\\d+\\.\\d+)$\", @\"\\1\");\n    iff(s contains \":\", tostring(parse_ipv6(s)), s)\n};\nlet allow = _GetWatchlist('MalantaAllowlist')\n    | where isempty(tostring(column_ifexists('ExpiresOn', ''))) or todatetime(tostring(column_ifexists('ExpiresOn', ''))) > now()\n    | project Allowed = normalize(tostring(column_ifexists('Indicator', '')));\nlet indicators = MalantaIndicators(14d)\n    | where Active and ObservableType == \"domain\"\n    | where not(excludeStale and Freshness == \"stale\")\n    | where NormalizedObservable !in (allow)\n    | project Indicator = NormalizedObservable, StixId, Classification, MaliciousScore, Freshness, LastObserved, ActorLabels, TLP;\nlet clusters = MalantaClusterMembership(14d)\n    | where MembershipActive\n    | summarize ClusterIds = make_set(ClusterId, 20), ClusterNames = make_set(ClusterName, 20) by StixId = IndicatorStixId;\n// Messages that arrived in the window, plus older ones for the link lookup (a URL row can arrive after its message's row).\nlet mailLookup = materialize(EmailEvents\n    | where TimeGenerated > ago(telemetryWindow + ingestionDelay + 1h)\n    | project MailTime = TimeGenerated, MailIngested = ingestion_time(), NetworkMessageId, Direction = tostring(column_ifexists(\"EmailDirection\", \"\")), RecipientEmailAddress,\n              SenderFromAddress, SenderFromDomain = tolower(tostring(column_ifexists(\"SenderFromDomain\", \"\"))),\n              SenderMailFromDomain = tolower(tostring(column_ifexists(\"SenderMailFromDomain\", \"\"))), Subject, DeliveryAction, ReportId);\nlet mail = mailLookup | where MailIngested > ago(telemetryWindow) | project-away MailIngested;\nlet byLink = EmailUrlInfo\n    | where TimeGenerated > ago(telemetryWindow + ingestionDelay)\n    | where ingestion_time() > ago(telemetryWindow)\n    | extend MatchedName = trim_end(@\"\\.\", tolower(coalesce(UrlDomain, tostring(parse_url(Url).Host))))\n    | where isnotempty(MatchedName)\n    | project TimeGenerated, NetworkMessageId, Url, MatchedName, MatchType = \"Link\", ReportId\n    | join kind=leftouter (mailLookup | project-away MailIngested) on NetworkMessageId\n    | project-away NetworkMessageId1, MailTime;\nlet bySender = mail\n    | where Direction == \"Inbound\"\n    // the From and MailFrom domains, once when they are the same\n    | mv-expand MatchedName = set_union(pack_array(SenderFromDomain), pack_array(SenderMailFromDomain)) to typeof(string)\n    | where isnotempty(MatchedName)\n    | extend TimeGenerated = MailTime, Url = \"\", MatchType = \"Sender\"\n    | project-away MailTime;\nlet byRecipient = mail\n    | where Direction == \"Outbound\"\n    | extend MatchedName = tolower(tostring(split(RecipientEmailAddress, \"@\")[1]))\n    | where isnotempty(MatchedName)\n    | extend TimeGenerated = MailTime, Url = \"\", MatchType = \"Recipient\"\n    | project-away MailTime;\nunion byLink, bySender, byRecipient\n// Match the name and each parent (a.b.example.com -> b.example.com -> example.com); a bare TLD is skipped.\n| extend NameLabels = split(trim_end(@\"\\.\", MatchedName), \".\")\n| mv-expand with_itemindex = LabelIndex NameLabel = NameLabels to typeof(string)\n| where LabelIndex < array_length(NameLabels) - 1\n| extend Candidate = strcat_array(array_slice(NameLabels, LabelIndex, -1), \".\")\n| join kind=inner indicators on $left.Candidate == $right.Indicator\n| join kind=leftouter clusters on StixId\n| extend ClusterKey = iff(array_length(ClusterIds) > 0, tostring(array_sort_asc(ClusterIds)[0]), strcat(\"indicator:\", Indicator))\n| extend Direction = iff(isempty(Direction), \"Unknown\", Direction)\n| extend InternalUser = iff(Direction == \"Outbound\", SenderFromAddress, RecipientEmailAddress)\n| summarize ReportId = take_any(ReportId), FirstSeen = min(TimeGenerated), Urls = make_set_if(Url, isnotempty(Url), 10), Messages = dcount(NetworkMessageId),\n    Delivered = dcountif(NetworkMessageId, DeliveryAction == \"Delivered\"), Senders = make_set(SenderFromAddress, 5), Recipients = make_set(RecipientEmailAddress, 5),\n    Subjects = make_set(Subject, 5)\n    by InternalUser, Direction, MatchType, Indicator, StixId, Classification, MaliciousScore, Freshness, LastObserved,\n       Actors = tostring(ActorLabels), Clusters = tostring(ClusterNames), ClusterKey, TLP\n| extend Url = tostring(Urls[0])\n| extend EmailContext = case(MatchType == \"Sender\", \"inbound email sent from this domain\",\n                             MatchType == \"Recipient\", \"outbound email sent to this domain\",\n                             Direction == \"Intra-org\", \"link in an internal email\",\n                             Direction == \"Outbound\", \"link in an outbound email\",\n                             Direction == \"Inbound\", \"link in an inbound email\", \"link in an email\")\n| extend AlertSeverity = case(Freshness == \"stale\", \"Low\",\n                              MatchType == \"Recipient\", \"High\",\n                              MatchType == \"Link\" and Direction == \"Outbound\", \"Low\",\n                              Freshness == \"fresh\" and Classification has \"IOPA\" and (Delivered > 0 or Direction == \"Intra-org\"), \"High\",\n                              \"Medium\")\n| extend AlertTactics = case(MatchType == \"Link\" and Direction == \"Intra-org\", \"ResourceDevelopment,LateralMovement\",\n                             MatchType == \"Link\" and Direction == \"Outbound\", \"ResourceDevelopment\",\n                             \"Reconnaissance,ResourceDevelopment,InitialAccess\"),\n         AlertTechniques = case(MatchType == \"Link\" and Direction == \"Intra-org\", '[\"T1608\",\"T1534\"]',\n                                MatchType == \"Link\" and Direction == \"Outbound\", '[\"T1586\"]',\n                                MatchType == \"Link\", '[\"T1598\",\"T1583\",\"T1584\",\"T1608\",\"T1566\"]',\n                                '[\"T1598\",\"T1583\",\"T1584\",\"T1566\"]')\n// Alert start = the first matching event (without TimeGenerated, Sentinel uses the start of the query period).\n| extend TimeGenerated = FirstSeen"},"schedule":{"frequency":"P1D","lookback":"P30D"},"detectionAction":{"alertTemplate":{"title":"Malanta {{Classification}} domain {{Indicator}} - {{EmailContext}}","description":"InternalUser: {{EmailContext}} ({{Indicator}}). Direction, match type, freshness, delivery counts and clusters are in the custom details.","severity":"medium","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1598"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583","subTechniques":["T1583.001"]},{"technique":"T1584","subTechniques":["T1584.001"]},{"technique":"T1608","subTechniques":["T1608.005"]},{"technique":"T1586","subTechniques":["T1586.002"]}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1566"}]},{"tactic":"LateralMovement","techniques":[{"technique":"T1534"}]}],"entityMappings":{"mailboxes":[{"primaryAddressColumn":"InternalUser"}],"urls":[{"addressColumn":"Url"}],"dns":[{"domainNameColumn":"Indicator"}]},"customDetails":{"Direction":"Direction","MatchType":"MatchType","Classification":"Classification","MaliciousScore":"MaliciousScore","Freshness":"Freshness","LastObserved":"LastObserved","ActorLabels":"Actors","Clusters":"Clusters","ClusterKey":"ClusterKey","DeliveredMessages":"Delivered","TLP":"TLP","IndicatorId":"StixId"}}},"description":"Detects email (Microsoft Defender for Office 365, EmailEvents and EmailUrlInfo) that involves an active Malanta domain, or a parent of it, in one of three ways: a URL in the message (any direction), the sender domain of an inbound message, or the recipient domain of an outbound message. Requires the Microsoft Defender XDR connector with email events streamed to the workspace. MITRE ATT&CK follows direction and match: inbound mail maps to the pre-attack origin (Phishing for Information T1598, Acquire or Compromise Infrastructure T1583/T1584, Stage Capabilities T1608 for links) plus Initial Access (Phishing T1566); a link in internal mail to T1608 and Internal Spearphishing T1534; a link in outbound mail to Compromise Accounts T1586 (check the sending account); mail sent to a Malanta domain to T1598, T1583/T1584 and T1566. Severity: High for mail sent to a Malanta domain and for a delivered or internal message with an IOPA domain Malanta observed in the last 30 days; Low for a link in outbound mail (often a user forwarding a report) and for stale indicators; Medium otherwise. Incidents: alerts for domains of the same Malanta cluster are grouped into one incident (custom detail ClusterKey; a domain without a cluster groups by itself). Investigation: check whether the URL was clicked (UrlClickEvents), the recipients and the sender; for outbound mail, whether the sending account is compromised or the user is corresponding with a lookalike domain."}
'@,
@'
{"id":"malanta-iopa-contact-not-blocked-within-24-hours","displayName":"Malanta - IoPA contact not blocked within 24 hours","status":"enabled","queryCondition":{"queryText":"let target = 24h;\nlet lookback = 14d;\n// alerts in incidents an analyst closed as false or benign positive\nlet dismissed = SecurityIncident\n    | where TimeGenerated > ago(lookback)\n    | summarize arg_max(LastModifiedTime, Status, Classification, AlertIds) by IncidentNumber\n    | where Status == \"Closed\" and Classification in (\"FalsePositive\", \"BenignPositive\")\n    | mv-expand AlertId = AlertIds to typeof(string)\n    | distinct AlertId;\n// indicators blocked by the response playbook: its latest live action is a Defender for Endpoint indicator with action\n// Block that hasn't expired (Audit and Warn don't stop the connection; Defender indicators can outlive the 14-day alert\n// window, so the audit is read further back)\nlet blocked = union isfuzzy=true\n    (MalantaPlaybookAudit_CL | where TimeGenerated > ago(400d)\n        | where DryRun == false and ((Action == \"mde-create\" and Result == \"created\") or Action == \"mde-delete\")\n        | summarize arg_max(TimeGenerated, Action, ExpiresOn, Detail) by Indicator = tolower(Entity)\n        | where Action == \"mde-create\" and tostring(Detail.mdeAction) == \"Block\" and (isnull(ExpiresOn) or ExpiresOn > now())\n        | project Indicator),\n    (datatable(Indicator:string)[]);\n// indicators this rule already reported, so a later run doesn't report them again\nlet reported = SecurityAlert\n    | where TimeGenerated > ago(lookback)\n    | where AlertName startswith \"Malanta\" and AlertName has \"not blocked within\"\n    | extend Details = todynamic(tostring(todynamic(ExtendedProperties)[\"Custom Details\"]))\n    | distinct StixId = tostring(Details.IndicatorId[0]);\nSecurityAlert\n| where TimeGenerated > ago(lookback)\n| where AlertName startswith \"Malanta\" and AlertName !has \"not blocked within\"\n| where SystemAlertId !in (dismissed)\n| extend Details = todynamic(tostring(todynamic(ExtendedProperties)[\"Custom Details\"]))\n| extend StixId = tostring(Details.IndicatorId[0]), Classification = tostring(Details.Classification[0])\n| where Classification == \"IOPA\" and isnotempty(StixId)\n// SecurityAlert has a row per alert status change, so alerts are counted by id\n| summarize TimeGenerated = max(TimeGenerated), FirstContactAlert = min(TimeGenerated), Alerts = dcount(SystemAlertId), AlertNames = make_set(AlertName, 5) by StixId\n// checked once the first alert is 24 hours old; the 6-hour margin covers a delayed or skipped run, and \"reported\"\n// keeps each indicator to one alert\n| where FirstContactAlert between (ago(target + 6h) .. ago(target))\n| where StixId !in (reported)\n| join kind=inner (MalantaIndicators() | project StixId, Indicator = NormalizedObservable, ObservableType, Freshness, FirstObserved) on StixId\n| join kind=leftanti blocked on Indicator\n| extend HoursWithoutBlock = round(datetime_diff('minute', now(), FirstContactAlert) / 60.0, 1),\n    DaysSinceObserved = datetime_diff('day', now(), FirstObserved),\n    Domain = iff(ObservableType == \"domain\", Indicator, \"\"),\n    IpAddress = iff(ObservableType in (\"ipv4\", \"ipv6\"), Indicator, \"\")\n| project TimeGenerated, FirstContactAlert, Indicator, ObservableType, Freshness, FirstObserved, DaysSinceObserved, HoursWithoutBlock, Alerts, AlertNames,\n    StixId, Domain, IpAddress\n// Alert start = the first matching event (without TimeGenerated, Sentinel uses the start of the query period).\n| extend TimeGenerated = FirstContactAlert"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Malanta IoPA {{Indicator}} not blocked within 24 hours of first contact","description":"Malanta first matched {{Indicator}} in your logs {{HoursWithoutBlock}} hours ago and no Defender for Endpoint indicator was created for it. Malanta first observed it {{DaysSinceObserved}} days ago.","severity":"medium","entityMappings":{"dns":[{"domainNameColumn":"Domain"}],"ips":[{"addressColumn":"IpAddress"}]},"customDetails":{"Indicator":"Indicator","FirstContactAlert":"FirstContactAlert","HoursWithoutBlock":"HoursWithoutBlock","DaysSinceObserved":"DaysSinceObserved","Freshness":"Freshness","IndicatorId":"StixId"}}},"description":"Preemption check for Mean Time to Preempt (MTTP). Raises an alert when a Malanta analytics rule first matched an IoPA (Indicator of Pre-Attack, label IOPA) in your logs 24 hours ago and the Malanta-PreventiveResponse-MDE playbook has not blocked it since: no live Microsoft Defender for Endpoint indicator with action Block (dry runs, and Audit or Warn indicators, don't count). Indicators whose alerts are in incidents closed as false or benign positive are left out. The alerts of one day are grouped into one incident. The workbook's Outcomes tab reports MTTP: the time from Malanta's first observation of an indicator to its Defender block. Investigation: review the open Malanta incidents for the listed indicators, then approve the block (tag Malanta-ApproveBlock) or close them with a classification. While the response playbook is in Recommend mode or dry run, or its MdeAction isn't Block, it never blocks, so every IoPA contact appears here."}
'@,
@'
{"id":"malanta-network-or-web-session-with-malanta-infrastructure","displayName":"Malanta - Network or web session with Malanta infrastructure","status":"enabled","queryCondition":{"queryText":"let telemetryWindow = 1h;\n// Events are matched by when they reached the workspace (ingestion_time()), so one logged late is still matched, once;\n// TimeGenerated only bounds the scan to events up to <ingestionDelay> late.\nlet ingestionDelay = 1h;\nlet excludeStale = false;\n// Subqueries used more than once are computed once (materialize).\n// Indicator values are normalized like MalantaIndicators: lowercase, no trailing dot, IPv4-mapped IPv6 (how Defender\n// for Endpoint logs IPv4 on dual-stack sockets) as IPv4, other IPv6 expanded.\nlet normalize = (v:string) {\n    let s = replace_regex(tolower(trim_end(@\"\\.\", trim(@\"\\s\", v))), @\"^::ffff:(\\d+\\.\\d+\\.\\d+\\.\\d+)$\", @\"\\1\");\n    iff(s contains \":\", tostring(parse_ipv6(s)), s)\n};\nlet allow = _GetWatchlist('MalantaAllowlist')\n    | where isempty(tostring(column_ifexists('ExpiresOn', ''))) or todatetime(tostring(column_ifexists('ExpiresOn', ''))) > now()\n    | project Allowed = normalize(tostring(column_ifexists('Indicator', '')));\nlet indicators = materialize(MalantaIndicators(14d)\n    | where Active and ObservableType in (\"domain\", \"ipv4\", \"ipv6\")\n    | where not(excludeStale and Freshness == \"stale\")\n    | where NormalizedObservable !in (allow)\n    | project Indicator = NormalizedObservable, ObservableType, StixId, Classification, MaliciousScore, Freshness, LastObserved, ActorLabels, TLP);\nlet clusters = MalantaClusterMembership(14d)\n    | where MembershipActive\n    | summarize ClusterIds = make_set(ClusterId, 20), ClusterNames = make_set(ClusterName, 20) by StixId = IndicatorStixId;\nlet sessions = materialize(union isfuzzy=true\n    (_Im_WebSession(starttime = ago(telemetryWindow + ingestionDelay), endtime = now()) | where ingestion_time() > ago(telemetryWindow)\n        | extend DstName = coalesce(tostring(column_ifexists(\"HttpHost\", \"\")), tostring(parse_url(Url).Host), DstDomain), Telemetry = \"WebSession\", SessionUrl = tostring(Url)),\n    (_Im_NetworkSession(starttime = ago(telemetryWindow + ingestionDelay), endtime = now()) | where ingestion_time() > ago(telemetryWindow)\n        | extend DstName = coalesce(DstFQDN, DstDomain, DstHostname), Telemetry = \"NetworkSession\", SessionUrl = \"\")\n    | extend DstName = trim_end(@\"\\.\", tolower(tostring(DstName))), DstIp = tostring(DstIpAddr), SrcIp = tostring(SrcIpAddr),\n             DstHost = tostring(column_ifexists(\"DstHostname\", \"\"))\n    | project TimeGenerated, Telemetry, SrcIp, SrcHostname, SrcUsername, DstIp, DstHost, DstName, SessionUrl, DstPortNumber, EventResult);\nlet outbound = sessions\n    | extend Direction = \"Outbound\", InternalIp = SrcIp, InternalHost = tostring(SrcHostname), RemoteIp = DstIp;\nlet byDomain = outbound\n    | where isnotempty(DstName)\n    // Match the name and each parent (a.b.example.com -> b.example.com -> example.com); a bare TLD is skipped.\n    | extend NameLabels = split(DstName, \".\")\n    | mv-expand with_itemindex = LabelIndex NameLabel = NameLabels to typeof(string)\n    | where LabelIndex < array_length(NameLabels) - 1\n    | extend Candidate = strcat_array(array_slice(NameLabels, LabelIndex, -1), \".\")\n    | join kind=inner (indicators | where ObservableType == \"domain\") on $left.Candidate == $right.Indicator;\nlet byIp = outbound\n    | where isnotempty(DstIp)\n    | extend Candidate = normalize(DstIp)\n    | join kind=inner (indicators | where ObservableType in (\"ipv4\", \"ipv6\")) on $left.Candidate == $right.Indicator;\nlet byInboundIp = sessions\n    | where isnotempty(SrcIp)\n    | extend Direction = \"Inbound\", InternalIp = DstIp, InternalHost = DstHost, RemoteIp = SrcIp\n    | extend Candidate = normalize(SrcIp)\n    | join kind=inner (indicators | where ObservableType in (\"ipv4\", \"ipv6\")) on $left.Candidate == $right.Indicator;\nunion byDomain, byIp, byInboundIp\n| join kind=leftouter clusters on StixId\n| extend ClusterKey = iff(array_length(ClusterIds) > 0, tostring(array_sort_asc(ClusterIds)[0]), strcat(\"indicator:\", Indicator))\n| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), SessionCount = count(), AcceptedSessions = countif(EventResult == \"Success\"),\n    Urls = make_set_if(SessionUrl, isnotempty(SessionUrl), 10), RemoteIps = make_set(RemoteIp, 10), Results = make_set(EventResult, 5)\n    by Direction, InternalIp, InternalHost, SrcUsername, Telemetry, Indicator, ObservableType, StixId, Classification, MaliciousScore, Freshness, LastObserved,\n       Actors = tostring(ActorLabels), Clusters = tostring(ClusterNames), ClusterIds = tostring(ClusterIds), ClusterKey, TLP\n| extend FirstUrl = tostring(Urls[0]), RemoteIp = tostring(RemoteIps[0])\n| extend AlertContext = iff(Direction == \"Inbound\", strcat(\"inbound connection to \", coalesce(InternalHost, InternalIp)),\n                            strcat(\"contacted from \", coalesce(InternalHost, InternalIp)))\n| extend AlertSeverity = case(Freshness == \"stale\", \"Low\",\n                              Direction == \"Inbound\" and AcceptedSessions > 0 and Freshness == \"fresh\", \"High\",\n                              Direction == \"Inbound\", \"Medium\",\n                              Freshness == \"fresh\" and Classification has \"IOPA\", \"High\", \"Medium\")\n| extend AlertTactics = case(Direction == \"Inbound\", \"Reconnaissance,ResourceDevelopment\",\n                             Classification has \"IOC\", \"ResourceDevelopment,CommandAndControl\", \"ResourceDevelopment\"),\n         AlertTechniques = case(Direction == \"Inbound\", '[\"T1595\",\"T1583\",\"T1584\"]',\n                                Classification has \"IOC\", '[\"T1583\",\"T1584\",\"T1608\",\"T1071\"]', '[\"T1583\",\"T1584\"]')\n// Alert start = the first matching event (without TimeGenerated, Sentinel uses the start of the query period).\n| extend TimeGenerated = FirstSeen"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Malanta {{Classification}} infrastructure {{Indicator}} - {{AlertContext}}","description":"{{AlertContext}}: {{Indicator}}, a Malanta {{Classification}} indicator. Direction, accepted sessions, freshness, telemetry source, clusters and actor labels are in the custom details.","severity":"medium","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583"},{"technique":"T1584"},{"technique":"T1608"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"hosts":[{"nameColumn":"InternalHost"}],"ips":[{"addressColumn":"InternalIp"},{"addressColumn":"RemoteIp"}],"urls":[{"addressColumn":"FirstUrl"}]},"customDetails":{"Direction":"Direction","AcceptedSessions":"AcceptedSessions","Indicator":"Indicator","Classification":"Classification","MaliciousScore":"MaliciousScore","Freshness":"Freshness","LastObserved":"LastObserved","ActorLabels":"Actors","Clusters":"Clusters","ClusterKey":"ClusterKey","TLP":"TLP","Telemetry":"Telemetry","IndicatorId":"StixId"}}},"description":"Detects network sessions and web sessions (ASIM) with Malanta infrastructure in either direction: outbound, when the destination domain (or a parent of it) or destination IP address is an active Malanta indicator; inbound, when the source IP address is one. IOPA (indicator of pre-attack) infrastructure was observed by Malanta while an adversary was preparing it; IOC infrastructure is known malicious. Severity follows freshness: High for an outbound session to an IOPA indicator Malanta observed in the last 30 days, and for an accepted inbound session from a fresh indicator; Low for indicators not observed for more than 180 days; Medium otherwise. MITRE ATT&CK: outbound alerts carry the pre-attack origin, Acquire or Compromise Infrastructure (T1583/T1584), plus Stage Capabilities (T1608) and Application Layer Protocol (T1071, Command and Control) for IOC indicators; inbound alerts carry Active Scanning (T1595, Reconnaissance) and T1583/T1584. IP matches (inbound, and outbound to an IP address) need Malanta's IP indicator feed, planned as a separate TAXII collection. Incidents: alerts for indicators of the same Malanta cluster are grouped into one incident (custom detail ClusterKey; an indicator without a cluster groups by itself). Investigation: check whether the session succeeded, which process or user started it, and the indicator's clusters and source-provided actor labels in the custom details. Contact is not by itself proof of command and control."}
'@,
@'
{"id":"malanta-several-domains-of-one-malanta-cluster-contacted","displayName":"Malanta - Several domains of one Malanta cluster contacted","status":"enabled","queryCondition":{"queryText":"let telemetryWindow = 1d;\nlet recentWindow = 1d;\n// Events are matched by when they reached the workspace (ingestion_time()), so one logged late is still matched, once;\n// TimeGenerated only bounds the scan to events up to <ingestionDelay> late.\nlet ingestionDelay = 1h;\nlet excludeStale = false;\n// Indicator values are normalized like MalantaIndicators: lowercase, no trailing dot, IPv4-mapped IPv6 (how Defender\n// for Endpoint logs IPv4 on dual-stack sockets) as IPv4, other IPv6 expanded.\nlet normalize = (v:string) {\n    let s = replace_regex(tolower(trim_end(@\"\\.\", trim(@\"\\s\", v))), @\"^::ffff:(\\d+\\.\\d+\\.\\d+\\.\\d+)$\", @\"\\1\");\n    iff(s contains \":\", tostring(parse_ipv6(s)), s)\n};\nlet allow = _GetWatchlist('MalantaAllowlist')\n    | where isempty(tostring(column_ifexists('ExpiresOn', ''))) or todatetime(tostring(column_ifexists('ExpiresOn', ''))) > now()\n    | project Allowed = normalize(tostring(column_ifexists('Indicator', '')));\nlet members = MalantaClusterMembership(14d)\n    | where MembershipActive\n    | join kind=inner (MalantaIndicators(14d)\n        | where Active and ObservableType == \"domain\"\n        | where not(excludeStale and Freshness == \"stale\")\n        | where NormalizedObservable !in (allow)\n        | project IndicatorStixId = StixId, Domain = NormalizedObservable, Classification, Freshness, ActorLabels) on IndicatorStixId\n    | project Domain, Classification, Freshness, ActorLabels, ClusterId, ClusterName;\nlet contacts = union isfuzzy=true\n    (_Im_Dns(starttime = ago(telemetryWindow + ingestionDelay), endtime = now())\n        | where isnotempty(DnsQuery)\n        | project TimeGenerated, Ingested = ingestion_time(), Name = DnsQuery, Host = tostring(coalesce(SrcHostname, SrcIpAddr)), Source = \"DNS\"),\n    (DeviceNetworkEvents\n        | where TimeGenerated > ago(telemetryWindow + ingestionDelay)\n        | where isnotempty(RemoteUrl)\n        | project TimeGenerated, Ingested = ingestion_time(), Name = iff(RemoteUrl contains \"://\", tostring(parse_url(RemoteUrl).Host), tostring(split(RemoteUrl, \"/\")[0])),\n                  Host = tostring(DeviceName), Source = \"Defender\", DeviceId, ReportId)\n    | extend Name = trim_end(@\"\\.\", tolower(Name))\n    // One row per name, host and source before expanding, so the expansion runs on distinct names, not on every event.\n    | summarize DeviceId = take_any(DeviceId), ReportId = take_any(ReportId), FirstTime = min(TimeGenerated), LastTime = max(TimeGenerated), LastIngested = max(Ingested) by Name, Host, Source\n    // Match the name and each parent (a.b.example.com -> b.example.com -> example.com); a bare TLD is skipped.\n    | extend NameLabels = split(Name, \".\")\n    | mv-expand with_itemindex = LabelIndex NameLabel = NameLabels to typeof(string)\n    | where LabelIndex < array_length(NameLabels) - 1\n    | extend Candidate = strcat_array(array_slice(NameLabels, LabelIndex, -1), \".\");\ncontacts\n| join kind=inner members on $left.Candidate == $right.Domain\n// One contact counts once per cluster: its most specific matching member (x.a.example.com matches a.example.com, not\n// also example.com), so a single query can't make \"several domains\".\n| summarize arg_min(LabelIndex, Domain, Classification, Freshness, ActorLabels, FirstTime, LastTime, LastIngested, DeviceId, ReportId) by Name, Host, Source, ClusterId, ClusterName\n| summarize DeviceId = take_any(DeviceId), ReportId = take_any(ReportId), FirstSeen = min(FirstTime), LastSeen = max(LastTime), LastArrived = max(LastIngested), DomainCount = dcount(Domain), HostCount = dcount(Host),\n    DomainSet = make_set(Domain, 20), HostSet = make_set(Host, 20), Sources = make_set(Source, 5), Classes = make_set(Classification, 5),\n    ActorSet = make_set(ActorLabels, 10), FreshIopa = countif(Freshness == \"fresh\" and Classification has \"IOPA\"),\n    NotStale = countif(Freshness != \"stale\"), AnyIoc = countif(Classification has \"IOC\") > 0\n    by ClusterId, ClusterName\n// alert when a contact that completes the set reached the workspace since the last run\n| where DomainCount >= 2 and LastArrived > ago(recentWindow)\n| project-away LastArrived\n| extend Domain1 = tostring(DomainSet[0]), Domain2 = tostring(DomainSet[1]), Domain3 = tostring(DomainSet[2]), Domain4 = tostring(DomainSet[3]),\n         Host1 = tostring(HostSet[0]), Host2 = tostring(HostSet[1]), Host3 = tostring(HostSet[2]),\n         Domains = tostring(DomainSet), Hosts = tostring(HostSet), Classifications = strcat_array(Classes, \",\"), Actors = tostring(ActorSet),\n         ClusterKey = ClusterId\n// High when a contacted domain is itself a fresh IOPA; Low when every contacted domain is stale.\n| extend AlertSeverity = case(FreshIopa > 0, \"High\", NotStale == 0, \"Low\", \"Medium\")\n| extend AlertTactics = iff(AnyIoc, \"ResourceDevelopment,CommandAndControl\", \"ResourceDevelopment\"),\n         AlertTechniques = iff(AnyIoc, '[\"T1583\",\"T1584\",\"T1608\",\"T1071\"]', '[\"T1583\",\"T1584\"]')\n| project-away AnyIoc, FreshIopa, NotStale\n// Alert start = the first matching event (without TimeGenerated, Sentinel uses the start of the query period).\n| extend TimeGenerated = FirstSeen"},"schedule":{"frequency":"P1D","lookback":"P30D"},"detectionAction":{"alertTemplate":{"title":"Malanta cluster {{ClusterName}} - {{DomainCount}} of its domains contacted","description":"{{HostCount}} hosts contacted {{DomainCount}} domains of one Malanta infrastructure cluster (ClusterId) in the last day. Domains, hosts, classes and actor labels are in the custom details; a cluster is an infrastructure grouping, not an actor.","severity":"medium","tactics":[{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583","subTechniques":["T1583.001"]},{"technique":"T1584","subTechniques":["T1584.001"]},{"technique":"T1608"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"dns":[{"domainNameColumn":"Domain1"},{"domainNameColumn":"Domain2"},{"domainNameColumn":"Domain3"},{"domainNameColumn":"Domain4"}],"hosts":[{"nameColumn":"Host1"},{"nameColumn":"Host2"},{"nameColumn":"Host3"}]},"customDetails":{"ClusterId":"ClusterId","ClusterName":"ClusterName","ClusterKey":"ClusterKey","DomainCount":"DomainCount","Domains":"Domains","HostCount":"HostCount","Hosts":"Hosts","Classifications":"Classifications","ActorLabels":"Actors","TelemetrySources":"Sources"}}},"description":"Detects contact, in the last day, with two or more domains of the same Malanta infrastructure cluster, by any hosts in the organization (ASIM DNS and Microsoft Defender for Endpoint network events). One alert per cluster lists the domains and hosts involved as entities, so the incident graph shows them together; the cluster id and name are in the alert name and custom details. A cluster is an infrastructure grouping, not a threat actor. An alert is raised only when at least one contact happened in the last hour, and alerts for the same cluster are grouped into one incident (custom detail ClusterKey), so a continuing campaign extends one incident. Severity: High when a contacted domain is an IOPA indicator Malanta observed in the last 30 days, Low when all are stale, Medium otherwise. MITRE ATT&CK: the pre-attack origin, Acquire or Compromise Infrastructure (T1583/T1584); when a contacted domain is IOC (known malicious), also Stage Capabilities (T1608) and Application Layer Protocol (T1071, Command and Control). Requirement: Malanta's indicators and their cluster relationships in the workspace within the last 14 days. The threat intelligence database re-copies them every 7 to 10 days, so active clusters stay visible to this rule."}
'@,
@'
{"id":"malanta-sign-in-from-a-malanta-flagged-ip-address","displayName":"Malanta - Sign-in from a Malanta-flagged IP address","status":"enabled","queryCondition":{"queryText":"let telemetryWindow = 1h;\n// Events are matched by when they reached the workspace (ingestion_time()), so one logged late is still matched, once;\n// TimeGenerated only bounds the scan to events up to <ingestionDelay> late.\nlet ingestionDelay = 1h;\nlet excludeStale = false;\n// Indicator values are normalized like MalantaIndicators: lowercase, no trailing dot, IPv4-mapped IPv6 (how Defender\n// for Endpoint logs IPv4 on dual-stack sockets) as IPv4, other IPv6 expanded.\nlet normalize = (v:string) {\n    let s = replace_regex(tolower(trim_end(@\"\\.\", trim(@\"\\s\", v))), @\"^::ffff:(\\d+\\.\\d+\\.\\d+\\.\\d+)$\", @\"\\1\");\n    iff(s contains \":\", tostring(parse_ipv6(s)), s)\n};\nlet allow = _GetWatchlist('MalantaAllowlist')\n    | where isempty(tostring(column_ifexists('ExpiresOn', ''))) or todatetime(tostring(column_ifexists('ExpiresOn', ''))) > now()\n    | project Allowed = normalize(tostring(column_ifexists('Indicator', '')));\nlet indicators = MalantaIndicators(14d)\n    | where Active and ObservableType in (\"ipv4\", \"ipv6\")\n    | where not(excludeStale and Freshness == \"stale\")\n    | where NormalizedObservable !in (allow)\n    | project Indicator = NormalizedObservable, StixId, Classification, MaliciousScore, Freshness, LastObserved, ActorLabels, TLP;\nunion isfuzzy=true\n    (SigninLogs | where TimeGenerated > ago(telemetryWindow + ingestionDelay) | where ingestion_time() > ago(telemetryWindow) | extend SignInType = \"Interactive\"),\n    (AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(telemetryWindow + ingestionDelay) | where ingestion_time() > ago(telemetryWindow) | extend SignInType = \"NonInteractive\")\n| where isnotempty(IPAddress)\n| extend Candidate = normalize(IPAddress)\n| join kind=inner indicators on $left.Candidate == $right.Indicator\n| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), SignInCount = count(),\n    Successful = countif(tostring(ResultType) == \"0\"), Apps = make_set(AppDisplayName, 10), SignInTypes = make_set(SignInType)\n    by UserPrincipalName, IPAddress, Indicator, StixId, Classification, MaliciousScore, Freshness, LastObserved, Actors = tostring(ActorLabels), TLP\n| extend AlertSeverity = case(Successful > 0 and Freshness == \"fresh\" and Classification has \"IOPA\", \"High\", Freshness == \"stale\", \"Low\", \"Medium\")\n// Alert start = the first matching event (without TimeGenerated, Sentinel uses the start of the query period).\n| extend TimeGenerated = FirstSeen"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Malanta {{Classification}} IP {{IPAddress}} - sign-in by {{UserPrincipalName}}","description":"{{UserPrincipalName}} signed in from {{IPAddress}}, a Malanta {{Classification}} indicator. Freshness and successful sign-ins are in the custom details.","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583"},{"technique":"T1584"}]}],"entityMappings":{"accounts":[{"upnColumn":"UserPrincipalName"}],"ips":[{"addressColumn":"IPAddress"}]},"customDetails":{"Classification":"Classification","MaliciousScore":"MaliciousScore","Freshness":"Freshness","LastObserved":"LastObserved","ActorLabels":"Actors","SuccessfulSignIns":"Successful","TLP":"TLP","IndicatorId":"StixId"}}},"description":"Detects Microsoft Entra ID sign-ins (interactive and non-interactive) from an IP address that is an active Malanta indicator. It needs Malanta's IP indicator feed, planned as a separate TAXII collection; with the domain feed alone it doesn't fire. Severity follows freshness and the sign-in result: High for a successful sign-in from an IOPA address Malanta observed in the last 30 days, Low for stale indicators, Medium otherwise. MITRE ATT&CK: Valid Accounts (T1078, Initial Access) for the sign-in, and Acquire or Compromise Infrastructure (T1583/T1584) as the pre-attack origin of the source address. Investigation: check the account's recent sign-ins, MFA details and the application, and whether the session was used afterwards."}
'@,
@'
{"id":"malanta-taxii-connector-stopped-receiving-malanta-data","displayName":"Malanta - TAXII connector stopped receiving Malanta data","status":"enabled","queryCondition":{"queryText":"let pollGap = 24h;\nlet indicatorGap = 72h;\nlet MalantaIdentity = \"identity--8c3c7b63-3f48-4a4a-8f11-2f3f7de9b0a1\";\nlet lastPage = toscalar(ThreatIntelObjects | where TimeGenerated > ago(14d)\n    | where tostring(Data.type) == \"identity\" and tostring(Data.id) == MalantaIdentity and LastUpdateMethod == \"TAXIIConnector\"\n    | summarize max(TimeGenerated));\nlet lastIndicator = toscalar(ThreatIntelIndicators | where TimeGenerated > ago(14d)\n    | where tostring(Data.created_by_ref) == MalantaIdentity and LastUpdateMethod == \"TAXIIConnector\"\n    | summarize max(TimeGenerated));\nprint LastPageRead = lastPage, LastIndicatorDelivered = lastIndicator\n| extend Problem = case(\n    isnull(LastPageRead) or LastPageRead < ago(pollGap), \"No Malanta page read: the TAXII connector is not polling or cannot reach the feed\",\n    isnull(LastIndicatorDelivered) or LastIndicatorDelivered < ago(indicatorGap), \"The TAXII connector reads the feed, but no new Malanta indicators arrive\",\n    \"\")\n| where isnotempty(Problem)\n// -1: no row at all in the last 14 days\n| extend HoursSinceLastObject = iff(isnull(LastPageRead), -1, datetime_diff('hour', now(), LastPageRead)),\n         HoursSinceLastIndicator = iff(isnull(LastIndicatorDelivered), -1, datetime_diff('hour', now(), LastIndicatorDelivered))"},"schedule":{"frequency":"PT6H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Malanta feed: {{Problem}}","description":"Operational rule. Microsoft Sentinel's TAXII connector stores Malanta's identity object from every page it reads, so each poll of the Malanta collection leaves a row in ThreatIntelObjects, and Malanta publishes new indicator versions every day. This rule raises an incident when no Malanta page has been read for 24 hours (the connector is not polling or cannot reach the feed) or no new Malanta indicator version has been delivered for 72 hours (the feed or the connector is not delivering indicators). The threat intelligence database's periodic re-copies don't count as deliveries. Investigation: open Threat Intelligence - TAXII in Data connectors, check the Malanta connector's status, API root, collection and API key, and check the workspace daily cap.","severity":"medium","eventGroupingKind":"singleAlert","customDetails":{"Problem":"Problem","HoursNoData":"HoursSinceLastObject","HoursNoIndicators":"HoursSinceLastIndicator"}}},"description":"Operational rule. Microsoft Sentinel's TAXII connector stores Malanta's identity object from every page it reads, so each poll of the Malanta collection leaves a row in ThreatIntelObjects, and Malanta publishes new indicator versions every day. This rule raises an incident when no Malanta page has been read for 24 hours (the connector is not polling or cannot reach the feed) or no new Malanta indicator version has been delivered for 72 hours (the feed or the connector is not delivering indicators). The threat intelligence database's periodic re-copies don't count as deliveries. Investigation: open Threat Intelligence - TAXII in Data connectors, check the Malanta connector's status, API root, collection and API key, and check the workspace daily cap."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'AADNonInteractiveUserSignInLogs' = @(1, 'sentinel'); 'DeviceNetworkEvents' = @(2, 'defender'); 'EmailEvents' = @(1, 'defender'); 'EmailUrlInfo' = @(1, 'defender'); 'MalantaPlaybookAudit_CL' = @(1, 'sentinel'); 'SecurityAlert' = @(1, 'sentinel'); 'SecurityIncident' = @(1, 'sentinel'); 'SigninLogs' = @(1, 'sentinel'); 'ThreatIntelIndicators' = @(1, 'sentinel'); 'ThreatIntelObjects' = @(1, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"malanta-defender-for-endpoint-connection-with-malanta-infrastruc","guid":"","id":"","on":true},{"ruleId":"malanta-dns-query-for-an-active-malanta-domain","guid":"","id":"","on":true},{"ruleId":"malanta-email-containing-a-malanta-domain-or-url","guid":"","id":"","on":true},{"ruleId":"malanta-iopa-contact-not-blocked-within-24-hours","guid":"","id":"","on":true},{"ruleId":"malanta-network-or-web-session-with-malanta-infrastructure","guid":"","id":"","on":true},{"ruleId":"malanta-several-domains-of-one-malanta-cluster-contacted","guid":"","id":"","on":true},{"ruleId":"malanta-sign-in-from-a-malanta-flagged-ip-address","guid":"","id":"","on":true},{"ruleId":"malanta-taxii-connector-stopped-receiving-malanta-data","guid":"","id":"","on":true}]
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
