# IT Professor rule converter: 7 custom detection rules for Microsoft Defender XDR.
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
{"id":"sonicwall-cse-device-trust-level-dropped-to-alwaysdeny","displayName":"SonicWall CSE - Device trust level dropped to AlwaysDeny","status":"enabled","queryCondition":{"queryText":"let RunWindow = 1h;\nCSEEvents\n| where EventType == \"TrustScoring\" and isnotempty(DeviceSerialNumber)\n| order by DeviceSerialNumber asc, EventTime asc\n| extend PreviousLevel = iff(prev(DeviceSerialNumber) == DeviceSerialNumber, prev(TrustLevel), \"\")\n| where TrustLevel == \"AlwaysDeny\" and PreviousLevel != \"AlwaysDeny\"\n| where IngestedAt > ago(RunWindow)\n| project TimeGenerated, EventTime, Action, DeviceSerialNumber, DeviceName, DevicePlatform, UserEmail,\n    PreviousLevel, TrustLevel, TrustScore, TrustProfileName, FailedFactors, EventId\n| extend\n    AccountName = tostring(split(UserEmail, \"@\")[0]),\n    UPNSuffix = tostring(split(UserEmail, \"@\")[1]),\n    HostName = coalesce(DeviceName, DeviceSerialNumber),\n    FailedFactorList = strcat_array(FailedFactors, \", \")"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"SonicWall CSE: device {{HostName}} trust level AlwaysDeny","description":"Trust level changed from {{PreviousLevel}} to AlwaysDeny. Failed factors: {{FailedFactorList}}.","severity":"medium","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"}]}],"entityMappings":{"hosts":[{"nameColumn":"HostName"}],"accounts":[{"upnSuffixColumn":"UPNSuffix","upnColumn":"UserEmail","nameColumn":"AccountName"}]},"customDetails":{"PreviousLevel":"PreviousLevel","TrustProfile":"TrustProfileName","FailedFactors":"FailedFactorList"}}},"description":"A device's SonicWall Cloud Secure Edge (CSE) trust level changed to AlwaysDeny, so the device is denied access to protected resources. Causes include failed trust factors (for example disk encryption or firewall turned off), no trust profile matching the device (\"Default\"), or an administrator ban. Alerts once per change: the trust state repeats on every Service Tunnel event, so only TrustScoring events are evaluated, and an evaluation that stays at AlwaysDeny does not alert again. Evaluates events by when they reached Sentinel, so events that arrive late (connector delay or a backfill) are evaluated once, when they arrive. The query period is 2 days to include backfilled events, which keep their own time for up to 48 hours."}
'@,
@'
{"id":"sonicwall-cse-event-connector-failing-to-fetch-data","displayName":"SonicWall CSE - Event connector failing to fetch data","status":"enabled","queryCondition":{"queryText":"// Only records ingested since the previous run, so each record alerts once although the\n// query period overlaps runs to allow for health ingestion delay.\nSentinelHealth\n| where ingestion_time() > ago(15m)\n| where SentinelResourceType == \"Data connector\" and SentinelResourceKind == \"ApiPolling\"\n| where SentinelResourceName endswith \"CSEEventsPoller\"\n| where Status == \"Failure\" or OperationName == \"Data fetch failure summary\"\n| extend Failures = ExtendedProperties.FailureSummary\n| mv-expand Failure = iff(array_length(Failures) > 0, Failures, dynamic([{}]))\n| extend\n    StatusCode = coalesce(tostring(Failure.StatusCode), Reason),\n    FailureType = tostring(Failure.HealthResultType),\n    StatusMessage = coalesce(tostring(Failure.StatusMessage), Description),\n    FailureStart = todatetime(ExtendedProperties.StartTime),\n    FailureEnd = todatetime(ExtendedProperties.EndTime)\n| project TimeGenerated, SentinelResourceName, OperationName, Status, StatusCode, FailureType,\n    StatusMessage, FailureStart, FailureEnd, SentinelResourceId"},"schedule":{"frequency":"PT15M","lookback":"PT1H"},"detectionAction":{"alertTemplate":{"title":"SonicWall CSE connector fetch failure: {{StatusCode}}","description":"{{StatusMessage}}","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"}]}],"entityMappings":{"azureResources":[{"resourceIdColumn":"SentinelResourceId"}]},"customDetails":{"StatusCode":"StatusCode","FailureType":"FailureType"}}},"description":"The SonicWall Cloud Secure Edge (CSE) event connector reported a failed data fetch, for example HTTP 401 after the API key was deleted or expired. While it fails, no CSE events are ingested, and events from the failure period are not fetched later: after fixing the cause, disconnect and connect the connector, then backfill the gap. The rule matches both health records the poller writes: a \"Data fetch status change\" with Status Failure (written once, when the status changes) and the hourly \"Data fetch failure summary\" (written while failures continue). A poller that stops polling without failing writes neither; the rule \"SonicWall CSE - No events ingested\" covers that case."}
'@,
@'
{"id":"sonicwall-cse-failed-command-center-admin-login","displayName":"SonicWall CSE - Failed Command Center admin login","status":"enabled","queryCondition":{"queryText":"CSEEvents\n| where IngestedAt > ago(1h)\n| where EventType == \"AdminLogin\" and Action == \"Deny\"\n| summarize\n    TimeGenerated = max(TimeGenerated), FailedLogins = count(),\n    FirstFailure = min(EventTime),\n    LastFailure = max(EventTime),\n    SubTypes = make_set(EventSubType),\n    ClientIps = make_set_if(ClientIp, isnotempty(ClientIp), 10),\n    ClientIp = take_anyif(ClientIp, isnotempty(ClientIp)),\n    UserAgent = take_any(ClientUserAgent)\n    by UserEmail, UserName\n| extend\n    AccountName = tostring(split(UserEmail, \"@\")[0]),\n    UPNSuffix = tostring(split(UserEmail, \"@\")[1])"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"SonicWall CSE: {{FailedLogins}} failed admin login(s) for {{UserEmail}}","description":"Failed Command Center sign-in for {{UserEmail}} between {{FirstFailure}} and LastFailure.","severity":"medium","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1110"}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","upnColumn":"UserEmail","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ClientIp"}]},"customDetails":{"FailedLogins":"FailedLogins","SubTypes":"SubTypes","ClientIps":"ClientIps"}}},"description":"A sign-in to the SonicWall Cloud Secure Edge (CSE) Command Center failed (AdminLogin Deny). CSE logs failed admin logins at INFO severity, so alerting on severity misses them. Admin sign-in normally goes through MySonicWall single sign-on; a failed sign-in with a local account, such as the built-in provisioning account, deserves review. Evaluates events by when they reached Sentinel, so events that arrive late (connector delay or a backfill) are evaluated once, when they arrive. The query period is 2 days to include backfilled events, which keep their own time for up to 48 hours."}
'@,
@'
{"id":"sonicwall-cse-malware-download-blocked","displayName":"SonicWall CSE - Malware download blocked","status":"enabled","queryCondition":{"queryText":"CSEEvents\n| where EventType == \"Malware\" and Action == \"Denied\"\n| where IngestedAt > ago(1h)\n| project TimeGenerated, EventTime, UserEmail, DeviceSerialNumber, DeviceName, ClientIp, UrlDomain, UrlPath,\n    BlockReason, FileHash, ItpPolicyName, Message, EventId\n| extend\n    AccountName = tostring(split(UserEmail, \"@\")[0]),\n    UPNSuffix = tostring(split(UserEmail, \"@\")[1]),\n    HostName = coalesce(DeviceName, DeviceSerialNumber),\n    Url = strcat(\"https://\", UrlDomain, UrlPath)"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"SonicWall CSE: malware download blocked from {{UrlDomain}}","description":"{{UserEmail}} was blocked from downloading {{Url}} (BlockReason).","severity":"high","tactics":[{"tactic":"Execution","techniques":[{"technique":"T1204"}]},{"tactic":"InitialAccess","techniques":[{"technique":"T1189"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","upnColumn":"UserEmail","nameColumn":"AccountName"}],"hosts":[{"nameColumn":"HostName"}],"ips":[{"addressColumn":"ClientIp"}],"urls":[{"addressColumn":"Url"}]},"customDetails":{"BlockReason":"BlockReason","FileHash":"FileHash","Domain":"UrlDomain"}}},"description":"SonicWall Cloud Secure Edge (CSE) Malware Download Protection blocked a file download as malicious (Malware Denied). The user's device attempted to download a malicious file; check how the user reached the source and whether other copies were obtained another way. Logged at INFO severity. Malware events can reach the API up to about 10 minutes after they occur. Evaluates events by when they reached Sentinel, so events that arrive late (connector delay or a backfill) are evaluated once, when they arrive. The query period is 2 days to include backfilled events, which keep their own time for up to 48 hours."}
'@,
@'
{"id":"sonicwall-cse-no-events-ingested","displayName":"SonicWall CSE - No events ingested","status":"enabled","queryCondition":{"queryText":"let QuietThreshold = 2h;\n// One row is always returned; LastIngested is null when nothing arrived within the query period.\nCSEEvents_CL\n| summarize TimeGenerated = max(TimeGenerated), LastIngested = max(ingestion_time()), LastEventTime = max(TimeGenerated)\n| where isnull(LastIngested) or LastIngested < ago(QuietThreshold)\n| extend HoursSinceLastIngestion = iff(isnull(LastIngested), real(null), round((now() - LastIngested) / 1h, 1))"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"SonicWall CSE: no events ingested since {{LastIngested}}","description":"No CSE events ingested for more than the threshold. Last ingestion: {{LastIngested}}.","severity":"medium","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"}]}],"customDetails":{"LastIngested":"LastIngested","HoursSinceLast":"HoursSinceLastIngestion"}}},"description":"No SonicWall Cloud Secure Edge (CSE) events have been ingested for longer than the threshold. It complements the health rule: it does not depend on health monitoring being enabled, and it also fires when the connector is disconnected or ingestion stops for a reason the connector does not report (for example the workspace daily cap). Possible causes: the connector stopped polling or was disconnected, the API key is invalid, the workspace daily cap was reached, or CSE produced no events. Check the connector, then compare with the CSE events API before assuming data was lost. Set QuietThreshold to the longest normal quiet period for the organization; a short threshold also fires during quiet periods, such as nights or weekends with no CSE activity. Outages shorter than the threshold are reported by the connector health rule."}
'@,
@'
{"id":"sonicwall-cse-repeated-access-denials-for-one-user","displayName":"SonicWall CSE - Repeated access denials for one user","status":"enabled","queryCondition":{"queryText":"let DenialThreshold = 5;\nCSEEvents\n| where IngestedAt > ago(1h)\n| where (EventType == \"Access\" and Action == \"Unauthorized\")\n    or (EventType == \"Identity\" and Action == \"Deny\")\n| where isnotempty(UserEmail)\n| summarize\n    TimeGenerated = max(TimeGenerated), Denials = count(),\n    FirstDenial = min(EventTime),\n    LastDenial = max(EventTime),\n    Reasons = make_set(Message, 10),\n    Services = make_set_if(ServiceName, isnotempty(ServiceName), 10),\n    Devices = make_set_if(DeviceName, isnotempty(DeviceName), 5),\n    DeviceSerialNumber = take_anyif(DeviceSerialNumber, isnotempty(DeviceSerialNumber)),\n    ClientIp = take_anyif(ClientIp, isnotempty(ClientIp))\n    by UserEmail, Hour = bin(EventTime, 1h)\n| where Denials >= DenialThreshold\n| extend\n    AccountName = tostring(split(UserEmail, \"@\")[0]),\n    UPNSuffix = tostring(split(UserEmail, \"@\")[1]),\n    HostName = coalesce(tostring(Devices[0]), DeviceSerialNumber)"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"SonicWall CSE: {{Denials}} access denials for {{UserEmail}}","description":"{{UserEmail}} was denied {{Denials}} times, starting at {{FirstDenial}}.","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]},{"tactic":"Discovery","techniques":[{"technique":"T1046"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","upnColumn":"UserEmail","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ClientIp"}],"hosts":[{"nameColumn":"HostName"}]},"customDetails":{"Denials":"Denials","Reasons":"Reasons","Services":"Services"}}},"description":"One user was denied by SonicWall Cloud Secure Edge (CSE) repeatedly within an hour: blocked connections or requests (Access Unauthorized) and refused sign-ins (Identity Deny), for example a revoked certificate, a trust score that is too low, or roles with no access to the service. Repeated denials can indicate a compromised or non-compliant device, an account trying resources it is not entitled to, or a misconfigured policy. Matches on type and action, not severity. Each event counts once. Denials are counted per hour of event time. Evaluates events by when they reached Sentinel, so events that arrive late (connector delay or a backfill) are evaluated once, when they arrive. The query period is 2 days to include backfilled events, which keep their own time for up to 48 hours."}
'@,
@'
{"id":"sonicwall-cse-sign-in-from-a-new-country-for-a-user","displayName":"SonicWall CSE - Sign-in from a new country for a user","status":"enabled","queryCondition":{"queryText":"let RunWindow = 1h;\nlet SignIns = CSEEvents\n    | where EventType == \"Identity\" and Action in (\"Grant\", \"Deny\")\n    | where isnotempty(UserEmail) and isnotempty(ClientCountry);\nlet Known = SignIns\n    | where IngestedAt <= ago(RunWindow)\n    | summarize KnownCountries = make_set(ClientCountry, 50) by UserEmail;\nSignIns\n| where IngestedAt > ago(RunWindow)\n| join kind=inner Known on UserEmail\n| where not(set_has_element(KnownCountries, ClientCountry))\n| summarize\n    TimeGenerated = max(TimeGenerated), SignIns = count(),\n    Granted = countif(Action == \"Grant\"),\n    FirstSeen = min(EventTime),\n    LastSeen = max(EventTime),\n    Cities = make_set_if(ClientCity, isnotempty(ClientCity), 5),\n    ClientIp = take_anyif(ClientIp, isnotempty(ClientIp)),\n    Devices = make_set_if(DeviceName, isnotempty(DeviceName), 5),\n    KnownCountries = take_any(KnownCountries)\n    by UserEmail, ClientCountry\n| extend\n    AccountName = tostring(split(UserEmail, \"@\")[0]),\n    UPNSuffix = tostring(split(UserEmail, \"@\")[1])"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"SonicWall CSE: {{UserEmail}} signed in from a new country, {{ClientCountry}}","description":"First sign-in from {{ClientCountry}} for {{UserEmail}} in 14 days, at {{FirstSeen}}.","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","upnColumn":"UserEmail","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ClientIp"}]},"customDetails":{"Country":"ClientCountry","KnownCountries":"KnownCountries","Granted":"Granted"}}},"description":"A user signed in to, or was refused by, SonicWall Cloud Secure Edge (CSE) from a country not seen for that user in the previous 14 days. This can indicate stolen credentials or a stolen device, and also normal travel. Users with no earlier sign-ins in the period are skipped, so new users do not alert; the \"New users\" hunting query lists them. Evaluates events by when they reached Sentinel, so events that arrive late (connector delay or a backfill) are evaluated once, when they arrive. Country is from the CSE sign-in event (Identity events); the query period of 14 days is the history compared against."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'CSEEvents_CL' = @(1, 'sentinel'); 'SentinelHealth' = @(1, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"sonicwall-cse-device-trust-level-dropped-to-alwaysdeny","guid":"","id":"","on":true},{"ruleId":"sonicwall-cse-event-connector-failing-to-fetch-data","guid":"","id":"","on":true},{"ruleId":"sonicwall-cse-failed-command-center-admin-login","guid":"","id":"","on":true},{"ruleId":"sonicwall-cse-malware-download-blocked","guid":"","id":"","on":true},{"ruleId":"sonicwall-cse-no-events-ingested","guid":"","id":"","on":true},{"ruleId":"sonicwall-cse-repeated-access-denials-for-one-user","guid":"","id":"","on":true},{"ruleId":"sonicwall-cse-sign-in-from-a-new-country-for-a-user","guid":"","id":"","on":true}]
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
