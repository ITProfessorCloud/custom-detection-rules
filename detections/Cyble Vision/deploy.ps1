# IT Professor rule converter: 49 custom detection rules for Microsoft Defender XDR.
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
{"id":"cyble-advisory-alerts-advisory","displayName":"Cyble Advisory Alerts Advisory","status":"enabled","queryCondition":{"queryText":"Alerts_advisory\n| where Service == \"advisory\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Advisory Alerts Advisory","description":"Generates Microsoft Sentinel incidents from Cyble Advisory service alerts. Advisory alerts provide intelligence and context related to monitored keywords.Severity is normalized using MappedSeverity for downstream automation.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"},{"technique":"T1596"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1587"}]}],"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Keyword":"KeywordName","BucketName":"BucketName","AdvisoryId":"ADV_Value"}}},"description":"Generates Microsoft Sentinel incidents from Cyble Advisory service alerts. Advisory alerts provide intelligence and context related to monitored keywords.Severity is normalized using MappedSeverity for downstream automation."}
'@,
@'
{"id":"cyble-ioc-domain","displayName":"Cyble IOC - Domain","status":"enabled","queryCondition":{"queryText":"let lookback = 1h;\nlet iocFilter = dynamic([\"domain-name:value\"]);\nlet known = ThreatIntelIndicators\n    | where TimeGenerated between (ago(14d) .. ago(lookback))\n    | where SourceSystem == \"CybleVisionIOC\"\n    | distinct Id;\nThreatIntelIndicators\n| where TimeGenerated > ago(lookback)\n| where SourceSystem == \"CybleVisionIOC\"\n| where ObservableKey in (iocFilter)\n| summarize arg_max(TimeGenerated, *) by Id\n| where IsActive == true and ValidUntil > now()\n| join kind=leftanti known on Id\n| extend ConfidenceRating = tostring(AdditionalFields.confidenceRating)\n| extend AlertSeverity = case(ConfidenceRating =~ \"high\", \"High\", ConfidenceRating =~ \"medium\", \"Medium\", ConfidenceRating =~ \"low\", \"Low\", \"Informational\")\n| extend IndicatorId      = Id,\n         IocType          = tostring(AdditionalFields.iocType),\n         RiskScore        = Confidence,\n         Sources          = strcat_array(AdditionalFields.sources, \", \"),\n         BehaviourTags    = strcat_array(AdditionalFields.behaviourTags, \", \"),\n         RelatedMalware   = strcat_array(AdditionalFields.relatedMalware, \", \"),\n         ThreatActors     = strcat_array(AdditionalFields.relatedThreatActors, \", \"),\n         TargetCountries  = strcat_array(AdditionalFields.targetCountries, \", \"),\n         TargetIndustries = strcat_array(AdditionalFields.targetIndustries, \", \"),\n         TargetRegions    = strcat_array(AdditionalFields.targetRegions, \", \"),\n         FirstSeen        = todatetime(AdditionalFields.firstSeen),\n         LastSeen         = todatetime(AdditionalFields.lastSeen),\n         MalwareName      = tostring(AdditionalFields.relatedMalware[0])\n// Optional: skip sinkholed domains (no longer attacker-controlled)\n// | where BehaviourTags !has \"sinkholed\"\n| project TimeGenerated, IndicatorId, ObservableKey, ObservableValue, IocType, RiskScore, ConfidenceRating, AlertSeverity,\n          Sources, BehaviourTags, RelatedMalware, MalwareName, ThreatActors, TargetCountries, TargetIndustries, TargetRegions,\n          FirstSeen, LastSeen, ValidUntil"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Cyble IOC - Domain: {{ObservableValue}}","description":"Risk score {{RiskScore}}, confidence {{ConfidenceRating}}, malware RelatedMalware","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"},{"technique":"T1568"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583"}]}],"entityMappings":{"dns":[{"domainNameColumn":"ObservableValue"}]},"customDetails":{"IndicatorID":"IndicatorId","IocType":"IocType","RiskScore":"RiskScore","ConfidenceRating":"ConfidenceRating","Sources":"Sources","BehaviourTags":"BehaviourTags","RelatedMalwares":"RelatedMalware","ThreatActors":"ThreatActors","TargetedCountries":"TargetCountries","TargetedIndustries":"TargetIndustries","TargetedRegions":"TargetRegions","FirstSeen":"FirstSeen","LastSeen":"LastSeen","ValidUntil":"ValidUntil"}}},"description":"Creates an incident when Cyble Vision publishes a new malicious domain indicator to the ThreatIntelIndicators table. Repeated ingestions of the same indicator within 14 days do not create new incidents."}
'@,
@'
{"id":"cyble-ioc-email","displayName":"Cyble IOC - Email","status":"enabled","queryCondition":{"queryText":"let lookback = 1h;\nlet iocFilter = dynamic([\"email-addr:value\"]);\nlet known = ThreatIntelIndicators\n    | where TimeGenerated between (ago(14d) .. ago(lookback))\n    | where SourceSystem == \"CybleVisionIOC\"\n    | distinct Id;\nThreatIntelIndicators\n| where TimeGenerated > ago(lookback)\n| where SourceSystem == \"CybleVisionIOC\"\n| where ObservableKey in (iocFilter)\n| summarize arg_max(TimeGenerated, *) by Id\n| where IsActive == true and ValidUntil > now()\n| join kind=leftanti known on Id\n| extend ConfidenceRating = tostring(AdditionalFields.confidenceRating)\n| extend AlertSeverity = case(ConfidenceRating =~ \"high\", \"High\", ConfidenceRating =~ \"medium\", \"Medium\", ConfidenceRating =~ \"low\", \"Low\", \"Informational\")\n| extend IndicatorId      = Id,\n         IocType          = tostring(AdditionalFields.iocType),\n         RiskScore        = Confidence,\n         Sources          = strcat_array(AdditionalFields.sources, \", \"),\n         BehaviourTags    = strcat_array(AdditionalFields.behaviourTags, \", \"),\n         RelatedMalware   = strcat_array(AdditionalFields.relatedMalware, \", \"),\n         ThreatActors     = strcat_array(AdditionalFields.relatedThreatActors, \", \"),\n         TargetCountries  = strcat_array(AdditionalFields.targetCountries, \", \"),\n         TargetIndustries = strcat_array(AdditionalFields.targetIndustries, \", \"),\n         TargetRegions    = strcat_array(AdditionalFields.targetRegions, \", \"),\n         FirstSeen        = todatetime(AdditionalFields.firstSeen),\n         LastSeen         = todatetime(AdditionalFields.lastSeen),\n         MalwareName      = tostring(AdditionalFields.relatedMalware[0])\n| project TimeGenerated, IndicatorId, ObservableKey, ObservableValue, IocType, RiskScore, ConfidenceRating, AlertSeverity,\n          Sources, BehaviourTags, RelatedMalware, MalwareName, ThreatActors, TargetCountries, TargetIndustries, TargetRegions,\n          FirstSeen, LastSeen, ValidUntil"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Cyble IOC - Email: {{ObservableValue}}","description":"Risk score {{RiskScore}}, confidence {{ConfidenceRating}}, malware RelatedMalware","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1566"}]}],"entityMappings":{"mailboxes":[{"primaryAddressColumn":"ObservableValue"}]},"customDetails":{"IndicatorID":"IndicatorId","IocType":"IocType","RiskScore":"RiskScore","ConfidenceRating":"ConfidenceRating","Sources":"Sources","BehaviourTags":"BehaviourTags","RelatedMalwares":"RelatedMalware","ThreatActors":"ThreatActors","TargetedCountries":"TargetCountries","TargetedIndustries":"TargetIndustries","TargetedRegions":"TargetRegions","FirstSeen":"FirstSeen","LastSeen":"LastSeen","ValidUntil":"ValidUntil"}}},"description":"Creates an incident when Cyble Vision publishes a new malicious email address indicator to the ThreatIntelIndicators table. Repeated ingestions of the same indicator within 14 days do not create new incidents."}
'@,
@'
{"id":"cyble-ioc-file-hash","displayName":"Cyble IOC - File Hash","status":"enabled","queryCondition":{"queryText":"let lookback = 1h;\nlet iocFilter = dynamic([\"file:hashes.MD5\", \"file:hashes.'SHA-1'\", \"file:hashes.'SHA-256'\"]);\nlet known = ThreatIntelIndicators\n    | where TimeGenerated between (ago(14d) .. ago(lookback))\n    | where SourceSystem == \"CybleVisionIOC\"\n    | distinct Id;\nThreatIntelIndicators\n| where TimeGenerated > ago(lookback)\n| where SourceSystem == \"CybleVisionIOC\"\n| where ObservableKey in (iocFilter)\n| summarize arg_max(TimeGenerated, *) by Id\n| where IsActive == true and ValidUntil > now()\n| join kind=leftanti known on Id\n| extend ConfidenceRating = tostring(AdditionalFields.confidenceRating)\n| extend AlertSeverity = case(ConfidenceRating =~ \"high\", \"High\", ConfidenceRating =~ \"medium\", \"Medium\", ConfidenceRating =~ \"low\", \"Low\", \"Informational\")\n| extend HashAlgorithm = case(ObservableKey has \"MD5\", \"MD5\", ObservableKey has \"SHA-1\", \"SHA1\", \"SHA256\")\n| extend IndicatorId      = Id,\n         IocType          = tostring(AdditionalFields.iocType),\n         RiskScore        = Confidence,\n         Sources          = strcat_array(AdditionalFields.sources, \", \"),\n         BehaviourTags    = strcat_array(AdditionalFields.behaviourTags, \", \"),\n         RelatedMalware   = strcat_array(AdditionalFields.relatedMalware, \", \"),\n         ThreatActors     = strcat_array(AdditionalFields.relatedThreatActors, \", \"),\n         TargetCountries  = strcat_array(AdditionalFields.targetCountries, \", \"),\n         TargetIndustries = strcat_array(AdditionalFields.targetIndustries, \", \"),\n         TargetRegions    = strcat_array(AdditionalFields.targetRegions, \", \"),\n         FirstSeen        = todatetime(AdditionalFields.firstSeen),\n         LastSeen         = todatetime(AdditionalFields.lastSeen),\n         MalwareName      = tostring(AdditionalFields.relatedMalware[0])\n| project TimeGenerated, IndicatorId, ObservableKey, ObservableValue, HashAlgorithm, IocType, RiskScore, ConfidenceRating, AlertSeverity,\n          Sources, BehaviourTags, RelatedMalware, MalwareName, ThreatActors, TargetCountries, TargetIndustries, TargetRegions,\n          FirstSeen, LastSeen, ValidUntil"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Cyble IOC - File Hash ({{HashAlgorithm}}): {{ObservableValue}}","description":"Risk score {{RiskScore}}, confidence ConfidenceRating, malware RelatedMalware","severity":"medium","tactics":[{"tactic":"Execution","techniques":[{"technique":"T1204"}]}],"customDetails":{"IndicatorID":"IndicatorId","IocType":"IocType","RiskScore":"RiskScore","ConfidenceRating":"ConfidenceRating","Sources":"Sources","BehaviourTags":"BehaviourTags","RelatedMalwares":"RelatedMalware","ThreatActors":"ThreatActors","TargetedCountries":"TargetCountries","TargetedIndustries":"TargetIndustries","TargetedRegions":"TargetRegions","FirstSeen":"FirstSeen","LastSeen":"LastSeen","ValidUntil":"ValidUntil"}}},"description":"Creates an incident when Cyble Vision publishes a new malicious file hash indicator (MD5, SHA-1 or SHA-256) to the ThreatIntelIndicators table. Repeated ingestions of the same indicator within 14 days do not create new incidents."}
'@,
@'
{"id":"cyble-ioc-ip","displayName":"Cyble IOC - IP","status":"enabled","queryCondition":{"queryText":"let lookback = 1h;\nlet iocFilter = dynamic([\"ipv4-addr:value\", \"ipv6-addr:value\"]);\nlet known = ThreatIntelIndicators\n    | where TimeGenerated between (ago(14d) .. ago(lookback))\n    | where SourceSystem == \"CybleVisionIOC\"\n    | distinct Id;\nThreatIntelIndicators\n| where TimeGenerated > ago(lookback)\n| where SourceSystem == \"CybleVisionIOC\"\n| where ObservableKey in (iocFilter)\n| summarize arg_max(TimeGenerated, *) by Id\n| where IsActive == true and ValidUntil > now()\n| join kind=leftanti known on Id\n| extend ConfidenceRating = tostring(AdditionalFields.confidenceRating)\n| extend AlertSeverity = case(ConfidenceRating =~ \"high\", \"High\", ConfidenceRating =~ \"medium\", \"Medium\", ConfidenceRating =~ \"low\", \"Low\", \"Informational\")\n| extend IndicatorId      = Id,\n         IocType          = tostring(AdditionalFields.iocType),\n         RiskScore        = Confidence,\n         Sources          = strcat_array(AdditionalFields.sources, \", \"),\n         BehaviourTags    = strcat_array(AdditionalFields.behaviourTags, \", \"),\n         RelatedMalware   = strcat_array(AdditionalFields.relatedMalware, \", \"),\n         ThreatActors     = strcat_array(AdditionalFields.relatedThreatActors, \", \"),\n         TargetCountries  = strcat_array(AdditionalFields.targetCountries, \", \"),\n         TargetIndustries = strcat_array(AdditionalFields.targetIndustries, \", \"),\n         TargetRegions    = strcat_array(AdditionalFields.targetRegions, \", \"),\n         FirstSeen        = todatetime(AdditionalFields.firstSeen),\n         LastSeen         = todatetime(AdditionalFields.lastSeen),\n         MalwareName      = tostring(AdditionalFields.relatedMalware[0])\n| project TimeGenerated, IndicatorId, ObservableKey, ObservableValue, IocType, RiskScore, ConfidenceRating, AlertSeverity,\n          Sources, BehaviourTags, RelatedMalware, MalwareName, ThreatActors, TargetCountries, TargetIndustries, TargetRegions,\n          FirstSeen, LastSeen, ValidUntil"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Cyble IOC - IP: {{ObservableValue}}","description":"Risk score {{RiskScore}}, confidence {{ConfidenceRating}}, malware RelatedMalware","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]},{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]}],"entityMappings":{"ips":[{"addressColumn":"ObservableValue"}]},"customDetails":{"IndicatorID":"IndicatorId","IocType":"IocType","RiskScore":"RiskScore","ConfidenceRating":"ConfidenceRating","Sources":"Sources","BehaviourTags":"BehaviourTags","RelatedMalwares":"RelatedMalware","ThreatActors":"ThreatActors","TargetedCountries":"TargetCountries","TargetedIndustries":"TargetIndustries","TargetedRegions":"TargetRegions","FirstSeen":"FirstSeen","LastSeen":"LastSeen","ValidUntil":"ValidUntil"}}},"description":"Creates an incident when Cyble Vision publishes a new malicious IP indicator (IPv4 or IPv6) to the ThreatIntelIndicators table. Repeated ingestions of the same indicator within 14 days do not create new incidents."}
'@,
@'
{"id":"cyble-ioc-url","displayName":"Cyble IOC - URL","status":"enabled","queryCondition":{"queryText":"let lookback = 1h;\nlet iocFilter = dynamic([\"url:value\"]);\nlet known = ThreatIntelIndicators\n    | where TimeGenerated between (ago(14d) .. ago(lookback))\n    | where SourceSystem == \"CybleVisionIOC\"\n    | distinct Id;\nThreatIntelIndicators\n| where TimeGenerated > ago(lookback)\n| where SourceSystem == \"CybleVisionIOC\"\n| where ObservableKey in (iocFilter)\n| summarize arg_max(TimeGenerated, *) by Id\n| where IsActive == true and ValidUntil > now()\n| join kind=leftanti known on Id\n| extend ConfidenceRating = tostring(AdditionalFields.confidenceRating)\n| extend AlertSeverity = case(ConfidenceRating =~ \"high\", \"High\", ConfidenceRating =~ \"medium\", \"Medium\", ConfidenceRating =~ \"low\", \"Low\", \"Informational\")\n| extend UrlHost = tostring(parse_url(iff(ObservableValue contains \"://\", ObservableValue, strcat(\"http://\", ObservableValue))).Host)\n| extend IndicatorId      = Id,\n         IocType          = tostring(AdditionalFields.iocType),\n         RiskScore        = Confidence,\n         Sources          = strcat_array(AdditionalFields.sources, \", \"),\n         BehaviourTags    = strcat_array(AdditionalFields.behaviourTags, \", \"),\n         RelatedMalware   = strcat_array(AdditionalFields.relatedMalware, \", \"),\n         ThreatActors     = strcat_array(AdditionalFields.relatedThreatActors, \", \"),\n         TargetCountries  = strcat_array(AdditionalFields.targetCountries, \", \"),\n         TargetIndustries = strcat_array(AdditionalFields.targetIndustries, \", \"),\n         TargetRegions    = strcat_array(AdditionalFields.targetRegions, \", \"),\n         FirstSeen        = todatetime(AdditionalFields.firstSeen),\n         LastSeen         = todatetime(AdditionalFields.lastSeen),\n         MalwareName      = tostring(AdditionalFields.relatedMalware[0])\n| project TimeGenerated, IndicatorId, ObservableKey, ObservableValue, UrlHost, IocType, RiskScore, ConfidenceRating, AlertSeverity,\n          Sources, BehaviourTags, RelatedMalware, MalwareName, ThreatActors, TargetCountries, TargetIndustries, TargetRegions,\n          FirstSeen, LastSeen, ValidUntil"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Cyble IOC - URL: {{UrlHost}}","description":"Risk score {{RiskScore}}, confidence {{ConfidenceRating}}, malware RelatedMalware","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1566"},{"technique":"T1189"}]}],"entityMappings":{"urls":[{"addressColumn":"ObservableValue"}],"dns":[{"domainNameColumn":"UrlHost"}]},"customDetails":{"IndicatorID":"IndicatorId","IocType":"IocType","RiskScore":"RiskScore","ConfidenceRating":"ConfidenceRating","Sources":"Sources","BehaviourTags":"BehaviourTags","RelatedMalwares":"RelatedMalware","ThreatActors":"ThreatActors","TargetedCountries":"TargetCountries","TargetedIndustries":"TargetIndustries","TargetedRegions":"TargetRegions","FirstSeen":"FirstSeen","LastSeen":"LastSeen","ValidUntil":"ValidUntil"}}},"description":"Creates an incident when Cyble Vision publishes a new malicious URL indicator to the ThreatIntelIndicators table. Repeated ingestions of the same indicator within 14 days do not create new incidents."}
'@,
@'
{"id":"cyble-vision-alerts-assets","displayName":"Cyble Vision Alerts Assets","status":"enabled","queryCondition":{"queryText":"Alerts_assets\n| where Service == \"assets\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Assets","description":"Scheduled rule that creates incidents for asset alerts using saved parser Alerts_assets. Mandatory custom details: MappedSeverity, Status, AlertID, Service.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1592"}]}],"entityMappings":{"hosts":[{"nameColumn":"AA_Value"}],"urls":[{"addressColumn":"AA_Value"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","AA_KeywordID":"AA_KeywordID","AA_LastDetected":"AA_LastDetected","AA_Value":"AA_Value"}}},"description":"Scheduled rule that creates incidents for asset alerts using saved parser Alerts_assets. Mandatory custom details: MappedSeverity, Status, AlertID, Service."}
'@,
@'
{"id":"cyble-vision-alerts-bitbucket","displayName":"Cyble Vision Alerts Bitbucket","status":"enabled","queryCondition":{"queryText":"Alerts_bit_bucket \n| where Service == \"bit_bucket\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Secret Exposure in Bitbucket {{BB_File}} ({{BB_DetectorName}})","description":"A sensitive secret was detected in Bitbucket repository {{BB_Repository}}. File {{BB_File}}:BB_Line. Investigator should verify exposure, rotate credentials and remediate impacted systems.","severity":"low","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1552"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1537"}]},{"tactic":"Discovery","techniques":[{"technique":"T1083"}]}],"entityMappings":{"urls":[{"addressColumn":"BB_Repository"},{"addressColumn":"BB_Link"}],"files":[{"nameColumn":"BB_File"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","BB_DetectorName":"BB_DetectorName","BB_Raw":"BB_Raw","BB_File":"BB_File","BB_Line":"BB_Line","BB_Commit":"BB_Commit","BB_Email":"BB_Email","BB_Repository":"BB_Repository","BB_Link":"BB_Link","BB_Verified":"BB_Verified","BB_RotationGuide":"BB_RotationGuide"}}},"description":"Detects exposed secrets in Bitbucket repositories using the Alerts_bit_bucket parser. Creates one incident per matched secret. Includes decoder, detector, commit, file, and repository context for SOC triage."}
'@,
@'
{"id":"cyble-vision-alerts-cloud-storage","displayName":"Cyble Vision Alerts Cloud Storage","status":"enabled","queryCondition":{"queryText":"Alerts_cloud_storage  \n| where Service == \"cloud_storage\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Exposed cloud object {{CS_Filename}} in {{CS_Bucket}}.","description":"A cloud storage object was discovered by ingestion. (ID {{CS_BucketId}}). Object CS_FullPath (ID CS_ObjectId). Review and remediate access if required.","severity":"low","tactics":[{"tactic":"Exfiltration","techniques":[{"technique":"T1537"}]},{"tactic":"Discovery","techniques":[{"technique":"T1083"}]}],"entityMappings":{"urls":[{"addressColumn":"CS_Url"}],"hosts":[{"nameColumn":"CS_Bucket"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","CS_Bucket":"CS_Bucket","CS_BucketId":"CS_BucketId","CS_Filename":"CS_Filename","CS_FullPath":"CS_FullPath","CS_ObjectId":"CS_ObjectId","CS_Size":"CS_Size","CS_Url":"CS_Url","ProcessedByAgenticAI":"CS_ProcessedByAgenticAI","CS_AgenticAIStatus":"CS_AgenticAIStatus","CS_WorkflowID":"CS_WorkflowID"}}},"description":"Detects cloud storage objects/paths discovered in ingestion (uses Alerts_cloud_storage parser). Creates incidents for discovered S3/GCS/Azure blob objects, includes bucket/object/url, size and workflow metadata. Mandatory custom details: MappedSeverity, Status, AlertID, Service."}
'@,
@'
{"id":"cyble-vision-alerts-compromised-endpoint-cookies","displayName":"Cyble Vision Alerts Compromised Endpoint Cookies","status":"enabled","queryCondition":{"queryText":"Alerts_compromised_endpoints_cookies\n| where Service == \"compromised_endpoints_cookies\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Compromised Session Cookie {{CEC_Email}} {{CEC_URL}}","description":"A compromised browser session cookie associated with {{CEC_EmailDomain}} was detected for service {{CEC_URL}}. The cookie has not expired and may allow session hijacking. Session ID CEC_SessionID.","severity":"low","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1539"}]},{"tactic":"DefenseEvasion"},{"tactic":"LateralMovement","techniques":[{"technique":"T1550"}]}],"entityMappings":{"urls":[{"addressColumn":"CEC_URL"}],"accounts":[{"upnColumn":"CEC_Email"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","CookieEmail":"CEC_Email","CookieDomain":"CEC_EmailDomain","CookieSessionID":"CEC_SessionID","CookieExpiry":"CEC_Expiry","CookieURL":"CEC_URL"}}},"description":"Detects compromised browser cookies associated with monitored entities. Identifies exposed authentication cookies with future expiry, enabling potential session hijacking or persistent unauthorized access."}
'@,
@'
{"id":"cyble-vision-alerts-compromised-files","displayName":"Cyble Vision Alerts Compromised Files","status":"enabled","queryCondition":{"queryText":"Alerts_compromised_files  \n| where Service == \"compromised_files\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Compromised Credentials File {{CF_Filename}}","description":"A compromised file containing potential credential or logon data was discovered. Relative path {{CF_RelativePath}}. Log object path {{CF_LogObjPath}}. Primary email (if found) CF_PrimaryEmail.","severity":"low","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1552"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]}],"entityMappings":{"accounts":[{"upnColumn":"CF_PrimaryEmail"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","CF_Filename":"CF_Filename","CF_FileObjPath":"CF_FileObjPath","CF_LogObjPath":"CF_LogObjPath","CF_PrimaryEmail":"CF_PrimaryEmail"}}},"description":"Detects compromised files containing credential or logon data (stealer logs) related to monitored entities. Uses Alerts_compromised_files parser to expose file paths, log objects, and extracted email identifiers."}
'@,
@'
{"id":"cyble-vision-alerts-cyble-web-applications","displayName":"Cyble Vision Alerts Cyble Web Applications","status":"enabled","queryCondition":{"queryText":"Alerts_web_applications\n| where Service == \"web_applications\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Cyble Web Application Found {{WA_Title_Nested}}","description":"A web application was detected by Cyble Intelligence. Host {{WA_Host_Nested}} Port {{WA_Port_Nested}} URL WA_URL","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"},{"technique":"T1592"}]}],"entityMappings":{"urls":[{"addressColumn":"WA_URL"}],"ips":[{"addressColumn":"IP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Host":"WA_Host_Nested","DetectedURL":"WA_URL","Title":"WA_Title_Nested"}}},"description":"Creates an incident for each discovered or exposed web application detected by Cyble Intelligence. Useful for SOC teams to investigate externally facing login portals, misconfigurations, and exposed infrastructure."}
'@,
@'
{"id":"cyble-vision-alerts-darkweb-data-breaches","displayName":"Cyble Vision Alerts Darkweb Data Breaches","status":"enabled","queryCondition":{"queryText":"Alerts_darkweb_data_breaches \n| where Service == \"darkweb_data_breaches\" \n| extend  MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Darkweb Breach for {{DB_Email}}","description":"Username {{DB_Username}} Registration date {{DB_RegistrationDate}} Breach source Breach_Source","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1589"}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1048"}]},{"tactic":"Collection","techniques":[{"technique":"T1530"}]}],"entityMappings":{"accounts":[{"nameColumn":"DB_Username"}],"dns":[{"domainNameColumn":"Domain"}],"ips":[{"addressColumn":"IP"}],"mailboxes":[{"primaryAddressColumn":"DB_Email"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","LeakedEmail":"DB_Email","UserName":"DB_Username","PasswordHash":"DB_PasswordHash","DisplayName":"DB_DisplayName","RegistrationDate":"DB_RegistrationDate","BreachDate":"DB_Date","BreachSource":"Breach_Source","S3Key":"DB_S3Key","Structured":"DB_Structured","Tags":"DB_Tags"}}},"description":"Detects darkweb credential leakage and data breach records from CybleVision. Extracts leaked username, email, password hashes, registration dates, and metadata using the Alerts_DarkwebDataBreaches parser. Incidents grouped per service."}
'@,
@'
{"id":"cyble-vision-alerts-darkweb-ransomware-leak","displayName":"Cyble Vision Alerts Darkweb Ransomware Leak","status":"enabled","queryCondition":{"queryText":"Alerts_darkweb_ransomware\n| where Service == \"darkweb_ransomware\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Darkweb Ransomware Leak {{Victim}} by {{ThreatActor}}","description":"A ransomware group has posted data belonging on the dark web. A document leak has been detected, including text extracted from the file. **Victim:** {{Victim}} **Threat Actor:** {{ThreatActor}} **Leaked File:** {{FileName}}","severity":"low","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1486"},{"technique":"T1657"}]},{"tactic":"Exfiltration"},{"tactic":"Reconnaissance"}],"entityMappings":{"accounts":[{"nameColumn":"DW_Victim_Nested"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Victim":"DW_Victim_Nested","ThreatActor":"DW_ThreatActor_Nested","CompanyLeak":"DW_CompanyLeak","DocumentYear":"DW_DocumentYear","FileName":"DW_FileName","OriginalFileName":"DW_OriginalFileName","ContentText":"DW_Text","UpdatedDate":"DW_UpdatedDate_Nested"}}},"description":"A ransomware threat actor has posted victim data on the dark web. This alert includes leaked documents, threat actor name, victim organization, timestamps, and extracted text content for SOC triage."}
'@,
@'
{"id":"cyble-vision-alerts-discord-keyword","displayName":"Cyble Vision Alerts Discord Keyword","status":"enabled","queryCondition":{"queryText":"Alerts_discord  \n| where Service == \"discord\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Discord Keyword","description":"Triggers when monitored keywords or risky content appear in Discord channels. Useful for detecting data leakage, impersonation, abuse or reputational threats originating from social platforms.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1598"},{"technique":"T1664"}]},{"tactic":"InitialAccess"}],"entityMappings":{"accounts":[{"aadUserIdColumn":"DC_AuthorID","nameColumn":"DC_AuthorUsername"}],"cloudApplications":[{"nameColumn":"DC_ServerName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","DC_MessageID":"DC_MessageID","DC_Content":"DC_Content","DC_ChannelName":"DC_ChannelName","DC_ServerName":"DC_ServerName","DC_AuthorUsername":"DC_AuthorUsername"}}},"description":"Triggers when monitored keywords or risky content appear in Discord channels. Useful for detecting data leakage, impersonation, abuse or reputational threats originating from social platforms."}
'@,
@'
{"id":"cyble-vision-alerts-discovered-subdomain","displayName":"Cyble Vision Alerts Discovered Subdomain","status":"enabled","queryCondition":{"queryText":"Alerts_subdomains  \n| where Service == \"subdomains\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Discovered Subdomain","description":"Triggers when a new subdomain is detected for a monitored keyword/domain.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]}],"entityMappings":{"dns":[{"domainNameColumn":"SD_Subdomain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","SD_Subdomain":"SD_Subdomain","SD_KeywordName":"KeywordName","SD_EntityID":"EntityID","SD_BucketName":"BucketName"}}},"description":"Triggers when a new subdomain is detected for a monitored keyword/domain."}
'@,
@'
{"id":"cyble-vision-alerts-docker","displayName":"Cyble Vision Alerts Docker","status":"enabled","queryCondition":{"queryText":"Alerts_docker  \n| where Service == \"docker\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Docker","description":"Detects Docker Hub container entries related to monitored keywords. Uses Alerts_docker parser. Includes metadata such as developer, stars, downloads, and image URL. Raises one incident per alert.","severity":"low","tactics":[{"tactic":"Exfiltration","techniques":[{"technique":"T1537"}]},{"tactic":"Execution","techniques":[{"technique":"T1610"}]},{"tactic":"Discovery","techniques":[{"technique":"T1083"}]}],"entityMappings":{"urls":[{"addressColumn":"DK_Url"}],"hosts":[{"nameColumn":"KeywordName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","DK_Title":"DK_Title","DK_description":"DK_Description","DK_Developer":"DK_Developer","DK_DeveloperUrl":"DK_DeveloperUrl","DK_Downloads":"DK_Downloads","DK_Stars":"DK_Stars","DK_Url":"DK_Url"}}},"description":"Detects Docker Hub container entries related to monitored keywords. Uses Alerts_docker parser. Includes metadata such as developer, stars, downloads, and image URL. Raises one incident per alert."}
'@,
@'
{"id":"cyble-vision-alerts-domain-expiry-alert","displayName":"Cyble Vision Alerts Domain Expiry Alert","status":"enabled","queryCondition":{"queryText":"Alerts_domain_expiry  \n| where Service == \"domain_expiry\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Domain Expiry Alert","description":"Triggers when a monitored domain is about to expire. Expired domains risk service disruption, takeover, or misuse by adversaries.","severity":"low","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1499"}]}],"entityMappings":{"dns":[{"domainNameColumn":"DE_Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","DE_Domain":"DE_Domain","DE_DueDays":"DE_DueDays","DE_ExpiryDate":"DE_ExpiryDate","DE_TypeText":"DE_TypeText"}}},"description":"Triggers when a monitored domain is about to expire. Expired domains risk service disruption, takeover, or misuse by adversaries."}
'@,
@'
{"id":"cyble-vision-alerts-domain-watchlist","displayName":"Cyble Vision Alerts Domain Watchlist","status":"enabled","queryCondition":{"queryText":"Alerts_domain_watchlist  \n| where Service == \"domain_watchlist\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Domain Watchlist","description":"Triggers when monitored domain DNS records change (A, NS, MX, TXT, SOA). DNS record changes may indicate misconfiguration, domain takeover attempts, or infrastructure shifts requiring review.","severity":"low","tactics":[{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1584"}]}],"entityMappings":{"dns":[{"domainNameColumn":"DW_New_Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","DW_UpdatedFields":"DW_UpdatedFields","DW_Old_Domain":"DW_Old_Domain","DW_New_Domain":"DW_New_Domain"}}},"description":"Triggers when monitored domain DNS records change (A, NS, MX, TXT, SOA). DNS record changes may indicate misconfiguration, domain takeover attempts, or infrastructure shifts requiring review."}
'@,
@'
{"id":"cyble-vision-alerts-flash-report","displayName":"Cyble Vision Alerts Flash Report","status":"enabled","queryCondition":{"queryText":"Alerts_flash_report \n| where Service == \"flash_report\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Flash Report {{KeywordName}}","description":"A flash threat report has been published. Report ID {{FR_ReportID}} For Company {{FR_ForCompany}} Description Description","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1598"},{"technique":"T1589"}]}],"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","FlashReportID":"FR_ReportID","ForCompany":"FR_ForCompany","Tags":"FR_Tags"}}},"description":"Detects new threat intelligence flash reports from CybleVision. Extracts company-level context and report identifiers for triage."}
'@,
@'
{"id":"cyble-vision-alerts-github","displayName":"Cyble Vision Alerts Github","status":"enabled","queryCondition":{"queryText":"Alerts_github\n| where Service contains \"github\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alert for Github","description":"This Rule generate incidents for Serviec Github","severity":"low","tactics":[{"tactic":"Collection","techniques":[{"technique":"T1213"},{"technique":"T1530"}]},{"tactic":"CredentialAccess","techniques":[{"technique":"T1552"}]}],"entityMappings":{"accounts":[{"nameColumn":"owner_login"}],"urls":[{"addressColumn":"html_url"}],"files":[{"nameColumn":"file_name"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","GitURl":"git_url","URL":"html_url","Repository":"repo_full_name","FileName":"file_name","Owner":"owner_login","SHA":"sha","Score":"score","OriginalSeverity":"Severity"}}},"description":"This alert generates incidents for Github"}
'@,
@'
{"id":"cyble-vision-alerts-hacktivism","displayName":"Cyble Vision Alerts Hacktivism","status":"enabled","queryCondition":{"queryText":"Alerts_hacktivism \n| where Service contains \"hacktivism\" \n| extend Mappedseverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Hacktivism {{HK_ChannelName}} / {{HK_AttackerTeam}}","description":"Hacktivism activity detected. Attacker/Team {{HK_AttackerTeam}} Post excerpt {{HK_PostData}} Domains/Links HK_All_Domains","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"Impact","techniques":[{"technique":"T1491"},{"technique":"T1498"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1585"}]}],"entityMappings":{"accounts":[{"nameColumn":"HK_AttackerTeam"}],"urls":[{"addressColumn":"HK_All_URLs"}],"dns":[{"domainNameColumn":"HK_All_Domains"}],"ips":[{"addressColumn":"HK_IP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","ChannelName":"HK_ChannelName","ChannelLink":"HK_ChannelLink","Source":"HK_SourceWebsite","PostID":"HK_PostID","PostText":"HK_PostData","PostedAt":"HK_PostedAt","Phones":"HK_Phones","Emails":"HK_Emails","Attacker":"HK_Attacker","TargetDomain":"HK_Domain","Server":"HK_Server","SourceWebsite":"HK_SourceWebsite","WebsiteURL":"HK_WebsiteURL","Tags":"HK_Tags"}}},"description":"Detects hacktivist activity (Telegram posts, defacements, site takedowns, etc.) using the Alerts_Hacktivism parser. Extracts post content, attacker/team,domains, links, IPs, media and metadata for triage."}
'@,
@'
{"id":"cyble-vision-alerts-i2p-monitoring","displayName":"Cyble Vision Alerts I2P Monitoring","status":"enabled","queryCondition":{"queryText":"Alerts_i2p  \n| where Service == \"i2p\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts I2P Monitoring","description":"Triggers when I2P content is detected related to monitored keywords. Useful for identifying extremist narratives, radicalization indicators, or harmful ideological campaigns spreading through I2P hidden services.","severity":"low","tactics":[{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1585"}]}],"entityMappings":{"urls":[{"addressColumn":"I2P_URL"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","I2P_URL":"I2P_URL","I2P_SearchKeyword":"I2P_SearchKeyword","I2P_UpdatedOn":"I2P_UpdatedOn"}}},"description":"Triggers when I2P content is detected related to monitored keywords. Useful for identifying extremist narratives, radicalization indicators, or harmful ideological campaigns spreading through I2P hidden services."}
'@,
@'
{"id":"cyble-vision-alerts-ioc-s","displayName":"Cyble Vision Alerts IOC'S","status":"enabled","queryCondition":{"queryText":"Alerts_iocs \n| where Service == \"iocs\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision IOC Detected {{IOC_Value}}","description":"Type {{IOC_Type}} Behaviour {{IOC_BehaviourTags}} Risk Rating IOC_RiskRating'","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1133"}]},{"tactic":"Discovery","techniques":[{"technique":"T1046"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]},{"tactic":"Impact","techniques":[{"technique":"T1486"}]}],"entityMappings":{"ips":[{"addressColumn":"IOC_Value"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","IOC":"IOC_Value","IOCType":"IOC_Type","IOCBehaviour":"IOC_BehaviourTags","IOCRiskRating":"IOC_RiskRating","IOCConfidentRating":"IOC_ConfidentRating","IOCAttackName":"IOC_AttackName","FirstSeen":"IOC_FirstSeen","LastSeen":"IOC_LastSeen","Reference":"IOC_ReferenceLink","UUID":"IOC_UUID","Tags":"IOC_Tags"}}},"description":"Detects malicious Indicators of Compromise such as IPs, domains, URLs, and hashes. Extracts IOC type, behaviour tags, risk rating, and timestamps using Alerts_IOCs parser. Triggers an incident with mapped entities, severity, and details."}
'@,
@'
{"id":"cyble-vision-alerts-ip-risk-score","displayName":"Cyble Vision Alerts IP Risk Score","status":"enabled","queryCondition":{"queryText":"Alerts_ip_risk_score  \n| where Service == \"ip_risk_score\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts IP Risk Score","description":"Triggers when the risk score for a monitored IP increases significantly. This may indicate new malicious behavior or updated threat intelligence classification.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]}],"entityMappings":{"ips":[{"addressColumn":"IPRS_IP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","IPRS_IP":"IPRS_IP","IPRS_OldScore":"IPRS_OldScore","IPRS_NewScore":"IPRS_NewScore"}}},"description":"Triggers when the risk score for a monitored IP increases significantly. This may indicate new malicious behavior or updated threat intelligence classification."}
'@,
@'
{"id":"cyble-vision-alerts-leaked-credentials","displayName":"Cyble Vision Alerts Leaked Credentials","status":"enabled","queryCondition":{"queryText":"Alerts_leaked_credentials\n| where Service == \"leaked_credentials\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Leaked Credentials Detected {{LC_Username}}","description":"A leaked set of credentials associated with {{LC_Username}} was detected. Domain {{LC_Domain}} Source URL {{LC_URL}}","severity":"low","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1552"}]},{"tactic":"Discovery","techniques":[{"technique":"T1082"}]},{"tactic":"Reconnaissance"}],"entityMappings":{"accounts":[{"nameColumn":"LC_Username"}],"urls":[{"addressColumn":"LC_URL"}],"dns":[{"domainNameColumn":"LC_Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","MappedSeveritry":"MappedSeverity","Leak_Username":"LC_Username","Leak_Url":"LC_URL","Leak_Date":"LC_Date","Leak_Tags":"LC_Tags","Leak_Data":"LC_Data"}}},"description":"Detects leaked credentials identified by CybleVision ingestion and triggers an incident with mapped entities, severity, and details."}
'@,
@'
{"id":"cyble-vision-alerts-malicious-ads-detected","displayName":"Cyble Vision Alerts Malicious Ads Detected","status":"enabled","queryCondition":{"queryText":"Alerts_malicious_ads\n| where Service == \"malicious_ads\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Malicious Ads Detected","description":"Generates an incident when Cyble Intelligence detects a malicious advertisement, malvertising activity, or redirect attempting to impersonate a legitimate brand.","severity":"low","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1189"},{"technique":"T1566"}]},{"tactic":"Execution","techniques":[{"technique":"T1059"}]}],"entityMappings":{"urls":[{"addressColumn":"MA_Domain_URL"}],"dns":[{"domainNameColumn":"MA_DomainName_Nested"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Domain":"MA_Domain_URL","Keyword":"MA_Keyword_Nested","IsLive":"MA_IsLive"}}},"description":"Generates an incident when Cyble Intelligence detects a malicious advertisement, malvertising activity, or redirect attempting to impersonate a legitimate brand."}
'@,
@'
{"id":"cyble-vision-alerts-new-vulnerability-detected","displayName":"Cyble Vision Alerts New Vulnerability Detected","status":"enabled","queryCondition":{"queryText":"Alerts_new_vulnerability  \n| where Service == \"new_vulnerability\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts New Vulnerability Detected","description":"A newly detected CVE has been associated with a monitored keyword or asset. This may indicate exposure to newly published or exploited vulnerabilities.","severity":"low","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]}],"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","NV_CVE":"NV_CVE"}}},"description":"A newly detected CVE has been associated with a monitored keyword or asset. This may indicate exposure to newly published or exploited vulnerabilities."}
'@,
@'
{"id":"cyble-vision-alerts-news-feed-alert","displayName":"Cyble Vision Alerts News Feed Alert","status":"enabled","queryCondition":{"queryText":"Alerts_news_feed  \n| where Service == \"news_feed\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts News Feed Alert","description":"Triggers when monitored keywords are found in external news feeds. Helps analysts track relevant cybersecurity news, advisories, or threat intelligence updates tied to monitored entities.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1598"}]}],"entityMappings":{"urls":[{"addressColumn":"NF_PostURL"}],"hosts":[{"nameColumn":"KeywordName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","NF_PostTitle":"NF_PostTitle","NF_PostSource":"NF_PostSourceName","NF_PostURL":"NF_PostURL","NF_AI_Summary":"NF_AI_Summary"}}},"description":"Triggers when monitored keywords are found in external news feeds. Helps analysts track relevant cybersecurity news, advisories, or threat intelligence updates tied to monitored entities."}
'@,
@'
{"id":"cyble-vision-alerts-osint-mention-detected","displayName":"Cyble Vision Alerts OSINT Mention Detected","status":"enabled","queryCondition":{"queryText":"Alerts_osint  \n| where Service == \"osint\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts OSINT Mention Detected","description":"Triggers when Cyble detects an OSINT mention related to monitored keywords, entities, or brand identifiers. OSINT findings may indicate data leaks, expose content, targeting activity, impersonation, or discussions that may require investigation.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1592"},{"technique":"T1589"}]},{"tactic":"ResourceDevelopment"}],"entityMappings":{"dns":[{"domainNameColumn":"MA_Domain"}],"urls":[{"addressColumn":"MA_DomainURL"}],"accounts":[{"nameColumn":"KeywordName"}],"hosts":[{"nameColumn":"Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","AuthorName":"OS_AuthorName","AuthorUsername":"OS_AuthorUsername","Source":"OS_Source","MentionDate":"OS_MentionDate","MentionURL":"OS_MentionURL","PostSnippet":"OS_PostSnippet"}}},"description":"Triggers when Cyble detects an OSINT mention related to monitored keywords, entities, or brand identifiers. OSINT findings may indicate data leaks, expose content, targeting activity, impersonation, or discussions that may require investigation."}
'@,
@'
{"id":"cyble-vision-alerts-ot-ics-threat-activity-detected","displayName":"Cyble Vision Alerts OT/ICS Threat Activity Detected","status":"enabled","queryCondition":{"queryText":"Alerts_ot_ics  \n| where Service == \"ot_ics\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts OT/ICS Threat Activity Detected","description":"This alert indicates detection of OT/ICS-related network activity involving industrial control protocols (e.g., IEC104). May indicate probing, reconnaissance, or attempted access against critical infrastructure assets.","severity":"low","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T0842"},{"technique":"T0830"}]},{"tactic":"Collection"}],"entityMappings":{"ips":[{"addressColumn":"OT_SourceIP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","OT_ASN":"OT_ASN","OT_Country":"OT_Country","OT_SourceIP":"OT_SourceIP","OT_DataType":"OT_DataType","OT_DestPort":"OT_DestPort","OT_IP_Reputation":"OT_IP_Reputation"}}},"description":"This alert indicates detection of OT/ICS-related network activity involving industrial control protocols (e.g., IEC104). May indicate probing, reconnaissance, or attempted access against critical infrastructure assets."}
'@,
@'
{"id":"cyble-vision-alerts-pastebin","displayName":"Cyble Vision Alerts Pastebin","status":"enabled","queryCondition":{"queryText":"Alerts_pastebin  \n| where Service == \"pastebin\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Pastebin","description":"Cyble detected a paste containing references to monitored keywords or domains. Pastebin/Gist exposure may indicate data leakage or threat actor activity referencing the organization.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1591"}]}],"entityMappings":{"dns":[{"domainNameColumn":"MA_Domain"}],"urls":[{"addressColumn":"MA_DomainURL"}],"accounts":[{"nameColumn":"KeywordName"}],"hosts":[{"nameColumn":"Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","PasteAuthor":"PB_Author","PasteUpdatedOn":"PB_ContentUpdatedOn","PasteURL":"PB_Data_URL","PasteID":"PB_Data_PasteID"}}},"description":"Cyble detected a paste containing references to monitored keywords or domains. Pastebin/Gist exposure may indicate data leakage or threat actor activity referencing the organization."}
'@,
@'
{"id":"cyble-vision-alerts-phishing-domain-detected","displayName":"Cyble Vision Alerts Phishing Domain Detected","status":"enabled","queryCondition":{"queryText":"Alerts_phishing \n| where Service == \"phishing\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Phishing Domain Detected","description":"Cyble detected a phishing website impersonating a monitored brand. This alert provides landing page, host, screenshot, status and configured keyword for SOC triage.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1598","subTechniques":["T1598.003"]}]}],"entityMappings":{"urls":[{"addressColumn":"PH_DomainName"}],"hosts":[{"nameColumn":"PH_HostName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","PH_DomainName":"PH_DomainName","PH_Top_Domain":"PH_Top_Domain","PH_PhishingKeyword":"PH_PhishingKeyword","PH_PhishingStatus":"PH_PhishingStatus","PH_HostName":"PH_HostName","PH_Title":"PH_Title","PH_ScreenshotURL":"PH_ScreenshotURL","PH_IsLive":"PH_IsLive","PH_DetectedAt":"PH_DetectedAt","PH_LastLiveOn":"PH_LastLiveOn","PH_AWSObjectName":"PH_AWSObjectName","PH_Score":"PH_Score"}}},"description":"Cyble detected a phishing website impersonating a monitored brand. This alert provides landing page, host, screenshot, status and configured keyword for SOC triage."}
'@,
@'
{"id":"cyble-vision-alerts-physical-threat-alert","displayName":"Cyble Vision Alerts Physical Threat Alert","status":"enabled","queryCondition":{"queryText":"Alerts_physical_threats\n| where Service == \"physical_threats\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Physical Threat Detected {{PT_Title_Nested}}","description":"A physical threat incident was identified by Cyble Intelligence. Title {{PT_Title_Nested}} Threat Type {{PT_ThreatType}} Published At {{PT_PublishedAt}}","severity":"low","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1486"}]}],"entityMappings":{"urls":[{"addressColumn":"PT_BaseSourceURL"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","ThreatTitle":"PT_Title_Nested","ThreatType":"PT_ThreatType","Location":"PT_LocationName","LocationType":"PT_LocationType","Latitude":"PT_Latitude","Longitude":"PT_Longitude"}}},"description":"Creates an incident for physical threats identified by Cyble Intelligence such as explosions, safety incidents, riots, or violence. Each alert generates a single incident for SOC evaluation."}
'@,
@'
{"id":"cyble-vision-alerts-postman-api-exposure-detection","displayName":"Cyble Vision Alerts Postman API Exposure Detection","status":"enabled","queryCondition":{"queryText":"Alerts_postman  \n| where Service == \"postman\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Postman API Exposure Detection","description":"Detects exposed Postman requests, collections or endpoints referencing monitored entities. Alerts analysts to possible API enumeration, leaked endpoints, or unintended exposure.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"CredentialAccess","techniques":[{"technique":"T1552"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]}],"entityMappings":{"urls":[{"addressColumn":"PM_Url"}],"hosts":[{"nameColumn":"KeywordName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","PM_Title":"PM_Title","PM_DevelopedBy":"PM_DevelopedBy","PM_DevelopedByUrl":"PM_DevelopedByUrl","PM_Category":"PM_Category","PM_PostmanKey":"PM_PostmanKey","PM_Url":"PM_Url"}}},"description":"Detects exposed Postman requests, collections or endpoints referencing monitored entities. Alerts analysts to possible API enumeration, leaked endpoints, or unintended exposure."}
'@,
@'
{"id":"cyble-vision-alerts-product-vulnerability-detected","displayName":"Cyble Vision Alerts Product Vulnerability Detected","status":"enabled","queryCondition":{"queryText":"Alerts_product_vulnerability  \n| where Service == \"product_vulnerability\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Product Vulnerability Detected","description":"Detects product vulnerability updates (CVE) for monitored products. Triggers SOC triage when a product vulnerability is reported or updated for a monitored product/version.","severity":"low","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1588"}]}],"entityMappings":{"dns":[{"domainNameColumn":"SD_Subdomain"}],"accounts":[{"nameColumn":"KeywordName"}],"hosts":[{"nameColumn":"SD_Subdomain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","PV_CVE_ID":"PV_CVE_ID","PV_Product":"PV_Product","PV_Version":"PV_Version","PV_Title":"PV_Title","New_Exploitability":"PV_New_Exploitability","PV_New_EPS_Score":"PV_New_EPS_Score","New_EPS_Percentile":"PV_New_EPS_Percentile","PV_New_Price_0day":"PV_New_Price_0day","PV_New_Price_Today":"PV_New_Price_Today","PV_Old_EPS_Score":"PV_Old_EPS_Score","PV_SW_Company":"PV_SW_Company","PV_SW_Software":"PV_SW_Software"}}},"description":"Detects product vulnerability updates (CVE) for monitored products. Triggers SOC triage when a product vulnerability is reported or updated for a monitored product/version."}
'@,
@'
{"id":"cyble-vision-alerts-social-media-monitoring","displayName":"Cyble Vision Alerts Social Media Monitoring","status":"enabled","queryCondition":{"queryText":"Alerts_social_media_monitoring \n| where Service == \"social_media_monitoring\"\n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Social Media Monitoring ({{SM_CreatorName}})","description":"Social media monitoring alert detected. Category {{SM_Category}}. Source {{SM_SourceData}}. Creator {{SM_CreatorName}}.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"},{"technique":"T1589"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1585"}]}],"entityMappings":{"accounts":[{"nameColumn":"SM_CreatorName"}],"urls":[{"addressColumn":"SM_Urls"}],"dns":[{"domainNameColumn":"Domain"}],"ips":[{"addressColumn":"IP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","CreatorName":"SM_CreatorName","Category":"SM_Category","Source":"SM_SourceData","Sentiment":"SM_SentimentData","ContentHash":"SM_ContentHash","Domains":"SM_Domains","Subdomains":"SM_Subdomains","URLS":"SM_Urls"}}},"description":"Detects and CybleVision 'social_media_monitoring' alerts into a single incident."}
'@,
@'
{"id":"cyble-vision-alerts-ssl-certificate-expiry","displayName":"Cyble Vision Alerts SSL Certificate Expiry","status":"enabled","queryCondition":{"queryText":"Alerts_ssl_expiry\n| where Service == \"ssl_expiry\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts SSL Certificate Expiry","description":"Generates Microsoft Sentinel incidents for SSL certificates nearing expiry as detected by Cyble. These alerts help identify certificate hygiene risks that may lead to service disruption or security issues. Severity is normalized using MappedSeverity for downstream automation.","severity":"low","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]},{"tactic":"Impact","techniques":[{"technique":"T1499"}]}],"entityMappings":{"dns":[{"domainNameColumn":"SS_Asset"}],"hosts":[{"nameColumn":"SS_Asset"},{"nameColumn":"SS_Port"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Asset":"SS_Asset","ExpiryDate":"SS_Expiry","DaysToExpiry":"SS_DaysUntilExpiry","CertificateTitle":"SS_Title","Port":"SS_Port"}}},"description":"Generates Microsoft Sentinel incidents for SSL certificates nearing expiry as detected by Cyble. These alerts help identify certificate hygiene risks that may lead to service disruption or security issues. Severity is normalized using MappedSeverity for downstream automation."}
'@,
@'
{"id":"cyble-vision-alerts-suspicious-domain","displayName":"Cyble Vision Alerts Suspicious Domain","status":"enabled","queryCondition":{"queryText":"Alerts_suspicious_domains \n| where Service == \"suspicious_domain\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Suspicious Domain Detected {{Domain}} {{Status}}","description":"Suspicious Domain detected for {{Domain}} with {{Status}}","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]}],"entityMappings":{"dns":[{"domainNameColumn":"Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Domain":"Domain","Keyword":"KeywordName","Score":"SD_Score","LiveStatus":"SD_IsLive","RegistrationDate":"SD_RegistrationDate","LastLiveCheck":"SD_LastLiveCheck","Screenshot":"SD_ScreenshotURL","A_Records":"A_Records","NS_Records":"NS_Records","MX_Records":"MX_Records"}}},"description":"This Rule generates Cyble Vision Alerts for Service - Suspicious Domain severity LOW"}
'@,
@'
{"id":"cyble-vision-alerts-tor-links","displayName":"Cyble Vision Alerts TOR Links","status":"enabled","queryCondition":{"queryText":"Alerts_tor_links \n| where Service == \"tor_links\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Tor Link Alert ({{KeywordName}})","description":"Source {{TL_SearchEngine}}. Tor URL {{TL_TorUrl}}. Description Description\"","severity":"low","tactics":[{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1583"}]},{"tactic":"Reconnaissance","techniques":[{"technique":"T1590"},{"technique":"T1595"}]}],"entityMappings":{"urls":[{"addressColumn":"TL_TorUrl"}],"dns":[{"domainNameColumn":"Domain"}],"ips":[{"addressColumn":"IP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","SearchEngine":"Search_Engine","SearchKeyword":"TL_SearchKeyword","TOR_Doc":"TL_Doc_Data","DocId":"TL_Doc_Id","UpdatedOn":"TL_UpdatedOn","Tags":"Tags"}}},"description":"Detects Tor marketplace, darkweb link, and onion domain alerts from CybleVision. Uses the Alerts_TorLinks parser to extract onion URLs, search engines, search keywords, content, and identifiers. Incidents are grouped by service."}
'@,
@'
{"id":"cyble-vision-alerts-vulnerability","displayName":"Cyble Vision Alerts Vulnerability","status":"enabled","queryCondition":{"queryText":"Alerts_vulnerability \n| where Service == \"vulnerability\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Vulnerability {{V_Title}}","description":"A vulnerability was detected for host {{V_Host}} (IP {{V_IP}}, Port V_Port).","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"Execution","techniques":[{"technique":"T1203"}]},{"tactic":"Discovery","techniques":[{"technique":"T1046"}]}],"entityMappings":{"hosts":[{"nameColumn":"V_Host"}],"ips":[{"addressColumn":"V_IP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Title":"V_Title","V_Port":"V_Port","V_VulnID":"V_VulnID","V_Type":"V_Type","V_Confidence":"V_Confidence","V_FirstSeen":"V_FirstSeen","V_LastSeen":"V_LastSeen"}}},"description":"Detects SSL/TLS and application vulnerabilities from CybleVision. Extracts host, IP, port, severity, vulnerability ID and first-seen metadata using the Alerts_Vulnerability parser. Incidents grouped per service."}
'@,
@'
{"id":"cyble-vision-alerts-website-defacement-content","displayName":"Cyble Vision Alerts Website Defacement Content","status":"enabled","queryCondition":{"queryText":"Alerts_defacement_content  \n| where Service == \"defacement_content\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Website Defacement Content","description":"Triggers when monitored websites show new or suspicious content referencing known defacement patterns. Supports investigation into potential web compromise incidents.","severity":"low","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1491"}]}],"entityMappings":{"urls":[{"addressColumn":"DC_URL"}],"hosts":[{"nameColumn":"DC_DomainName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","DC_URL":"DC_URL","DC_DomainName":"DC_DomainName","DC_Keywords":"DC_Keywords","DC_RecordID":"DC_RecordID"}}},"description":"Triggers when monitored websites show new or suspicious content referencing known defacement patterns. Supports investigation into potential web compromise incidents."}
'@,
@'
{"id":"cyble-vision-alerts-website-defacement-keyword","displayName":"Cyble Vision Alerts Website Defacement Keyword","status":"enabled","queryCondition":{"queryText":"Alerts_defacement_keyword  \n| where Service == \"defacement_keyword\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Website Defacement Keyword","description":"Triggers when monitored defacement keywords appear on a website, indicating potential early signs of website compromise or defacement-related activity.","severity":"low","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1491"}]},{"tactic":"Reconnaissance","techniques":[{"technique":"T1598"}]}],"entityMappings":{"urls":[{"addressColumn":"DK_URL"}],"hosts":[{"nameColumn":"DK_DomainName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","DK_URL":"DK_URL","DK_DomainName":"DK_DomainName","DK_Keyword":"DK_Keyword","DK_Frequency":"DK_Frequency","DK_RecordID":"DK_RecordID"}}},"description":"Triggers when monitored defacement keywords appear on a website, indicating potential early signs of website compromise or defacement-related activity."}
'@,
@'
{"id":"cyble-vision-alerts-website-defacement-url","displayName":"Cyble Vision Alerts Website Defacement URL","status":"enabled","queryCondition":{"queryText":"Alerts_defacement_url  \n| where Service == \"defacement_url\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Cyble Vision Alerts Website Defacement URL","description":"Detects suspicious or unexpected changes to monitored URLs which may indicate website tampering or defacement.","severity":"low","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1491"}]}],"entityMappings":{"urls":[{"addressColumn":"DU_Description"}],"hosts":[{"nameColumn":"DU_DomainName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","DU_description":"DU_Description","DU_DomainName":"DU_DomainName","DU_Keywords":"DU_Keywords","DU_Type":"DU_Type","DU_RecordID":"DU_RecordID"}}},"description":"Detects suspicious or unexpected changes to monitored URLs which may indicate website tampering or defacement."}
'@,
@'
{"id":"cyblevision-alerts-cyber-crime-forum-alerts","displayName":"CybleVision Alerts Cyber Crime Forum Alerts","status":"enabled","queryCondition":{"queryText":"Alerts_cyber_crime_forums \n| where Service == \"cyber_crime_forums\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Forum Mention {{CF_TopicName}}","description":"A mention was detected on a cybercrime forum. Source {{CF_SourceName}} By {{CF_DiscussionBy}} Content CF_Content","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1598"},{"technique":"T1589"},{"technique":"T1646"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1585"}]},{"tactic":"Exfiltration"}],"entityMappings":{"accounts":[{"nameColumn":"CF_Emails"}],"urls":[{"addressColumn":"CF_Urls"}],"dns":[{"domainNameColumn":"CF_SourceName"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","TopicName":"CF_TopicName","DiscussionBy":"CF_DiscussionBy","DiscussionDate":"CF_DiscussionDate","Content":"CF_Content","Phones":"CF_Phones","TopicURL":"CF_TopicURL","TopicID":"CF_TopicID","TopicCreatedBy":"CF_TopicCreatedBy","Reputation":"CF_Reputation","Likes":"CF_Likes","Tags":"CF_Tags"}}},"description":"Detects discussions, marketplace posts, threat actor activity, and intelligence mentions from cybercrime forums. Extracts discussion metadata, topic details, URLs, emails, phone numbers, and content using Alerts_CyberCrimeForums parser."}
'@,
@'
{"id":"cyblevision-alerts-darkweb-marketplace-alerts","displayName":"CybleVision Alerts Darkweb Marketplace Alerts","status":"enabled","queryCondition":{"queryText":"Alerts_darkweb_marketplaces \n| where Service == \"darkweb_marketplaces\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Darkweb Listing Found ({{DW_Marketplace}})","description":"A darkweb marketplace listing referencing your monitored assets was discovered. Vendor {{DW_Vendor}} Region {{DW_Region}} Links DW_Links\\n","severity":"low","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1555"},{"technique":"T1646"}]},{"tactic":"Collection","techniques":[{"technique":"T1005"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]},{"tactic":"Reconnaissance","techniques":[{"technique":"T1589"}]}],"entityMappings":{"dns":[{"domainNameColumn":"DW_Links"}],"files":[{"nameColumn":"DW_Bank_BIN"}],"ips":[{"addressColumn":"DW_IP"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","Marketplace":"DW_Marketplace","Vendor":"DW_Vendor","Price":"DW_Price","Country":"DW_Country","Region":"DW_Region","Stealer":"DW_StealerName","Date":"DW_Date","UpdatedDate":"DW_UpdatedDate","Links":"DW_Links","BankCard":"DW_Bank_CardNo","BankBrand":"DW_Bank_Brand","BankExpiry":"DW_Bank_Expiry","RealName":"DW_Bank_RealName","RawData":"DW_RawData","Info":"DW_Info","Tags":"DW_Tags"}}},"description":"Detects stolen credentials, financial information, stealer logs, and related payloads listed on Darkweb marketplaces such as RussianMarket. Extracts card data, victim info, metadata, and marketplace context via Alerts_DarkwebMarketplaces."}
'@,
@'
{"id":"cyblevision-alerts-mobile-apps","displayName":"CybleVision Alerts Mobile Apps","status":"enabled","queryCondition":{"queryText":"Alerts_mobile_apps \n| where Service == \"mobile_apps\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Suspicious Mobile App {{MA_Title}}","description":"A potentially suspicious mobile application was detected. Developer {{MA_Developer}} Market {{MA_MarketSource}} Deep Link MA_DeepLink\\n","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1608"}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1195"}]}],"entityMappings":{"urls":[{"addressColumn":"MA_DeepLink"}],"dns":[{"domainNameColumn":"Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","AppName":"AppName","Developer":"MA_Developer","MarketSource":"MA_MarketSource","MarketURL":"MA_MarketURL","PackageName":"MA_PackageName","Description":"MA_Description","Downloads":"MA_Downloads","MarketStatus":"MA_MarketStatus","MarketUpdated":"MA_MarketUpdated","CreatedOn":"MA_Created","AppEmail":"MA_Email","IconURL":"MA_MarketURL","Website":"MA_Website","Version":"MA_Version","Screenshots":"MA_Screenshots","Tags":"MA_Tags"}}},"description":"Detects suspicious, unauthorized or impersonating mobile applications from 3rd-party marketplaces using CybleVision data. Extracts metadata, screenshots, developer, package name, and detailed app attributes."}
'@,
@'
{"id":"cyblevision-alerts-stealer-logs","displayName":"CybleVision Alerts Stealer Logs","status":"enabled","queryCondition":{"queryText":"Alerts_stealer_logs \n| where Service == \"stealer_logs\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Stealer Log Credential Exposure {{SL_MainUsername}}","description":"Stolen credentials detected in stealer logs. Malware Family {{SL_MalwareFamily}} URL {{SL_MainURL}} IP SL_IP","severity":"low","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1555"}]},{"tactic":"Collection","techniques":[{"technique":"T1005"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]},{"tactic":"Reconnaissance","techniques":[{"technique":"T1589"}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1189"}]}],"entityMappings":{"accounts":[{"nameColumn":"SL_MainUsername"}],"urls":[{"addressColumn":"SL_MainURL"}],"ips":[{"addressColumn":"SL_IP"}],"dns":[{"domainNameColumn":"SL_Domain"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","MalwareFamily":"SL_MalwareFamily","CompromisedDate":"SL_CompromiseDate","App":"SL_App","ContentURL":"SL_URL_Content","ContentUsername":"SL_Username_Content","Password":"SL_Password","HWID":"SL_HWID","IP":"SL_IP","Domain":"SL_Domain","Country":"SL_Country","FileName":"SL_FileName","FileSize":"SL_FileSize","FileCreated":"SL_FileCreated","FileModified":"SL_FileModified","Tags":"SL_Tags"}}},"description":"Detects credential theft and information-stealer malware logs. Extracts stolen credentials, URLs, device info, IPs, domains, and metadata using the Alerts_StealerLogs parser."}
'@,
@'
{"id":"cyblevision-alerts-telegram-mentions","displayName":"CybleVision Alerts Telegram Mentions","status":"enabled","queryCondition":{"queryText":"Alerts_telegram_mentions \n| where Service == \"telegram_mentions\" \n| extend MappedSeverity = Severity"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"CybleVision Telegram Mention in {{TG_ChatTitle}}","description":"A Telegram post mentioning monitored keywords was detected. User {{TG_Username2}}. Message {{TG_Message}} URL TG_Urls\\n","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1598"}]},{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1585"}]},{"tactic":"InitialAccess"},{"tactic":"CommandAndControl","techniques":[{"technique":"T1102"}]}],"entityMappings":{"accounts":[{"nameColumn":"TG_Username2"}],"urls":[{"addressColumn":"TG_Urls"}]},"customDetails":{"MappedSeverity":"Severity","Status":"Status","AlertID":"AlertID","Service":"Service","ChatID":"TG_ChatID","ChatTitle":"TG_ChatTitle","Message":"TG_Message","User":"TG_Username2","CreatedDate":"TG_CreatedDate","UpdatedDate":"TG_UpdatedDate","URLs":"TG_Urls","Tags":"TG_Tags"}}},"description":"Detects mentions of monitored keywords across Telegram channels and groups. Extracts message content, URLs, chat metadata, user identity, and timestamps."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'ThreatIntelIndicators' = @(5, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"cyble-advisory-alerts-advisory","guid":"","id":"","on":true},{"ruleId":"cyble-ioc-domain","guid":"","id":"","on":true},{"ruleId":"cyble-ioc-email","guid":"","id":"","on":true},{"ruleId":"cyble-ioc-file-hash","guid":"","id":"","on":true},{"ruleId":"cyble-ioc-ip","guid":"","id":"","on":true},{"ruleId":"cyble-ioc-url","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-assets","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-bitbucket","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-cloud-storage","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-compromised-endpoint-cookies","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-compromised-files","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-cyble-web-applications","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-darkweb-data-breaches","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-darkweb-ransomware-leak","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-discord-keyword","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-discovered-subdomain","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-docker","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-domain-expiry-alert","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-domain-watchlist","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-flash-report","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-github","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-hacktivism","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-i2p-monitoring","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-ioc-s","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-ip-risk-score","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-leaked-credentials","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-malicious-ads-detected","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-new-vulnerability-detected","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-news-feed-alert","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-osint-mention-detected","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-ot-ics-threat-activity-detected","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-pastebin","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-phishing-domain-detected","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-physical-threat-alert","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-postman-api-exposure-detection","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-product-vulnerability-detected","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-social-media-monitoring","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-ssl-certificate-expiry","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-suspicious-domain","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-tor-links","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-vulnerability","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-website-defacement-content","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-website-defacement-keyword","guid":"","id":"","on":true},{"ruleId":"cyble-vision-alerts-website-defacement-url","guid":"","id":"","on":true},{"ruleId":"cyblevision-alerts-cyber-crime-forum-alerts","guid":"","id":"","on":true},{"ruleId":"cyblevision-alerts-darkweb-marketplace-alerts","guid":"","id":"","on":true},{"ruleId":"cyblevision-alerts-mobile-apps","guid":"","id":"","on":true},{"ruleId":"cyblevision-alerts-stealer-logs","guid":"","id":"","on":true},{"ruleId":"cyblevision-alerts-telegram-mentions","guid":"","id":"","on":true}]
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
