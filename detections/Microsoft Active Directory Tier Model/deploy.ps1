# IT Professor rule converter: 19 custom detection rules for Microsoft Defender XDR.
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
{"id":"prod-tm001-1-group-added-to-group-outside-the-object-tier-level","displayName":"PROD (TM001.1) - GROUP - Added to Group Outside the Object Tier Level","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136\n    and Activity has \"modified\"\n    and (EventData matches regex @\"(?i)OU=Tier 0 Accounts\" \n         or EventData matches regex @\"(?i)OU=Tier 1 Accounts\" \n         or EventData matches regex @\"(?i)OU=Tier 2 Accounts\"\n         or EventData matches regex @\"(?i)OU=Tier 0 Service Accounts\" \n         or EventData matches regex @\"(?i)OU=Tier 1 Service Accounts\" \n         or EventData matches regex @\"(?i)OU=Tier 2 Service Accounts\"\n         or EventData matches regex @\"(?i)OU=Tier 0 Groups\"\n         or EventData matches regex @\"(?i)OU=Tier 1 Groups\"\n         or EventData matches regex @\"(?i)OU=Tier 2 Groups\"\n         or EventData matches regex @\"(?i)OU=Tier 0 PAW\"\n         or EventData matches regex @\"(?i)OU=Tier 1 PAW\"\n         or EventData matches regex @\"(?i)OU=Tier 2 PAW\")\n    and EventData has '\"AttributeLDAPDisplayName\">member'\n    and EventData has 'OperationType\">%%14674'\n| extend GroupName_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend GroupName = extract(\"(?i)CN=([^,]+)\", 1, GroupName_e)\n| where GroupName != \"Protected Users\"\n| where GroupName != \"Allowed RODC Password Replication Group\"\n| extend GroupTier_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend GroupTier = extract(\"(?i)OU=(Tier [^ ]+)\", 1, GroupTier_e)\n| extend GroupTier = iff(isempty(GroupTier), \"Outside Tier Model\", GroupTier)\n| extend ObjectName_e = extract(\"<Data Name=\\\"AttributeValue\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectName = extract(\"(?i)CN=([^,]+)\", 1, ObjectName_e)\n| extend ObjectTier_e = extract(\"<Data Name=\\\"AttributeValue\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectTier = extract(\"(?i)OU=(Tier [^ ]+)\", 1, ObjectTier_e)\n| extend ObjectTier = iff(isempty(ObjectTier), \"Outside Tier Model\", ObjectTier)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend OperationType = iff(EventData has 'OperationType\">%%14674', \"Added\", tostring(OperationType))\n| where GroupTier != ObjectTier\n| project TimeGenerated \n        , ObjectName\n        , ObjectTier\n        , ObjectType = AccountType\n        , GroupName\n        , GroupTier\n        , ActivityType\n        , OperationType\n        , Account\n        , Domain\n        , Computer\n        , Channel\n        , EventID\n        , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM001.1) A {{ObjectTier}} object was added to non-{{ObjectTier}} group {{GroupName}}","description":"Tier Model Alert TM001 - A {{ObjectTier}} object was added to non-{{ObjectTier}} group {{GroupName}}. Resolution - Remove the object from the group","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1078","subTechniques":["T1078.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"securityGroups":[{"distinguishedNameColumn":"GroupName"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectType":"ObjectType","GroupName":"GroupName","GroupTier":"GroupTier","ActivityType":"ActivityType","OperationType":"OperationType","Account":"Account","Domain":"Domain","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Added an object to a member of a Tier Model group that is outside of the same Tier. Example a Tier 0 user added to a Tier 1 group."}
'@,
@'
{"id":"prod-tm002-1-object-created-or-deleted-a-tier-level-object","displayName":"PROD (TM002.1) - OBJECT - Created or Deleted a Tier Level Object","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where (EventID == 5137\n    or EventID == 5141)\n    and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 1 Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 2 Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Service Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 1 Service Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 2 Service Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Groups\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Groups\"\n        or EventData matches regex @\"(?i)OU=Tier 2 Groups\"\n        or EventData matches regex @\"(?i)OU=Tier 0 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 1 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 2 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\"\n        or EventData matches regex @\"(?i)CN=Builtin\"\n        or EventData matches regex @\"(?i)CN=Computers\"\n        or EventData matches regex @\"(?i)CN=Users\")\n| extend ObjectName_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectName = extract(\"(?i)CN=([^,]+)\", 1, ObjectName_e)\n| extend ObjectTier_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectTier = extract(\"(?i)OU=(Tier [^ ,]+)\", 1, ObjectTier_e)\n| extend ObjectTier = iff(ObjectTier == \"\", \"Outside Tier Model\", ObjectTier)\n| extend ObjectTier = iff(ObjectTier_e has \"OU=Domain Controllers\", \"Tier 0\", ObjectTier)\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| where ObjectClass !has \"organizationalUnit\" and ObjectClass !has \"msFVE-RecoveryInformation\"\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend SubjectUserName = extract(\"<Data Name=\\\"SubjectUserName\\\">([^<]+)</Data>\", 1, EventData)\n| extend SubjectDomainName = extract(\"<Data Name=\\\"SubjectDomainName\\\">([^<]+)</Data>\", 1, EventData)\n| extend Account = strcat(SubjectDomainName, \"\\\\\", SubjectUserName)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n        , ObjectName\n        , ObjectTier\n        , ObjectClass\n        , ActivityType\n        , Account\n        , Domain\n        , Computer\n        , Channel\n        , EventID\n        , EventData"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"(TM002.1) A {{ObjectTier}} {{ObjectClass}} was {{ActivityType}}","description":"Tier Model TM002 - A Tier Model object was created or deleted.","severity":"low","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078","subTechniques":["T1078.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"A Tier Model object was created or deleted"}
'@,
@'
{"id":"prod-tm003-1-object-moved-or-recovered-a-tier-level-account","displayName":"PROD (TM003.1) - OBJECT - Moved or Recovered a Tier Level Account","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where (EventID == 5138\n    or EventID == 5139)\n    and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 1 Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 2 Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Service Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 1 Service Accounts\" \n        or EventData matches regex @\"(?i)OU=Tier 2 Service Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Groups\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Groups\"\n        or EventData matches regex @\"(?i)OU=Tier 2 Groups\"\n        or EventData matches regex @\"(?i)OU=Tier 0 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 1 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 2 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\")\n| extend OldObject_e = extract(\"<Data Name=\\\"OldObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend OldObject = extract(\"(?i)CN=([^,]+)\", 1, OldObject_e)\n| extend OldObjectTier = extract(\"(?i)OU=(Tier [^ ]+)\", 1, OldObject_e)\n| extend OldObjectTier = iff(isempty(OldObjectTier), \"Outside Tier Model\", OldObjectTier)\n| extend NewObject_e = extract(\"<Data Name=\\\"NewObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend NewObject = extract(\"(?i)CN=([^,]+)\", 1, NewObject_e)\n| extend NewObjectTier = extract(\"(?i)OU=(Tier [^ ]+)\", 1, NewObject_e)\n| extend SubjectUserName = extract(\"<Data Name=\\\"SubjectUserName\\\">([^<]+)</Data>\", 1, EventData)\n| extend SubjectDomainName = extract(\"<Data Name=\\\"SubjectDomainName\\\">([^<]+)</Data>\", 1, EventData)\n| extend Account = strcat(SubjectDomainName, \"\\\\\", SubjectUserName)\n| extend NewObjectTier = iff(isempty(NewObjectTier), \n    iff(NewObject_e matches regex @\"(?i)OU=Domain Controllers\", \"Tier 0\", \"Outside Tier Model\"), \n    NewObjectTier)\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| where OldObject != NewObjectTier\n| project TimeGenerated\n    , ObjectName = OldObject\n    , NewObjectTier\n    , NewObjectOU = NewObject_e\n    , ObjectClass\n    , PreviousTier = OldObjectTier\n    , PreviousOU = OldObject_e\n    , ActivityType\n    , Account\n    , Domain\n    , Computer\n    , Channel\n    , EventID\n    , EventData"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"(TM003.1) A {{NewObjectTier}} {{ObjectClass}} was {{ActivityType}}","description":"ObjectName was moved from PreviousOU to the following OU NewObjectOU.","severity":"medium","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1078","subTechniques":["T1078.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","NewObjectTier":"NewObjectTier","NewObjectOU":"NewObjectOU","ObjectClass":"ObjectClass","PreviousTier":"PreviousTier","PreviousOU":"PreviousOU","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Moving or Recovering of a Tier Model object."}
'@,
@'
{"id":"prod-tm004-1-object-enabled-disabled-unlocked-or-password-reset","displayName":"PROD (TM004.1) - OBJECT - Enabled, Disabled, Unlocked, or Password Reset of a Tier Level Object","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n   and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n      or EventData matches regex @\"(?i)OU=Tier 0 Accounts\" \n      or EventData matches regex @\"(?i)OU=Tier 1 Accounts\" \n      or EventData matches regex @\"(?i)OU=Tier 2 Accounts\"\n      or EventData matches regex @\"(?i)OU=Tier 0 Service Accounts\" \n      or EventData matches regex @\"(?i)OU=Tier 1 Service Accounts\" \n      or EventData matches regex @\"(?i)OU=Tier 2 Service Accounts\"\n      or EventData matches regex @\"(?i)OU=Tier 0 PAW\"\n      or EventData matches regex @\"(?i)OU=Tier 1 PAW\"\n      or EventData matches regex @\"(?i)OU=Tier 2 PAW\"\n      or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n      or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\")\n   and (EventData has 'AttributeValue\">512'\n      or EventData has 'AttributeLDAPDisplayName\">userAccountControl'\n      or EventData has 'AttributeLDAPDisplayName\">lockoutTime'\n      or EventData has 'AttributeLDAPDisplayName\">pwdLastSet')\n   and (EventData has 'AttributeValue\">512'\n      or EventData has 'AttributeValue\">514'\n      or EventData has 'AttributeValue\">0'\n      or EventData has 'AttributeValue\">4130'\n      or EventData has 'AttributeValue\">4128')\n   and EventData has 'OperationType\">%%14674'\n| extend ObjectName_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectName = extract(\"(?i)CN=([^,]+)\", 1, ObjectName_e)\n| extend ObjectTier_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectTier = extract(\"(?i)OU=(Tier [^ ]+)\", 1, ObjectTier_e)\n| extend ObjectTier = iff(isempty(ObjectTier), \n                    iff(EventData matches regex @\"(?i)OU=Domain Controllers\", \"Tier 0\", \"Outside Tier Model\"), \n                    ObjectTier)\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"<Data Name=\\\"AttributeValue\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = iff(EventData has 'AttributeValue\">512' or EventData has 'AttributeValue\">4128', \"Enabled\", tostring(AttributeValue))\n| extend AttributeValue = iff(EventData has 'AttributeValue\">514' or EventData has 'AttributeValue\">4130', \"Disabled\", tostring(AttributeValue))\n| extend AttributeValue = iff(EventData has 'AttributeValue\">0' and AttributeLDAP == \"pwdLastSet\", \"Password Reset\", tostring(AttributeValue))\n| extend AttributeValue = iff(EventData has 'AttributeValue\">0' and AttributeLDAP == \"lockoutTime\", \"Account Unlocked\", tostring(AttributeValue))\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , AttributeValue    \n   , ActivityType\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM004.1) A {{ObjectTier}} {{ObjectClass}} was {{AttributeValue}}","description":"{{ObjectTier}} ObjectName was {{AttributeValue}}.","severity":"high","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1078","subTechniques":["T1078.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","AttributeValue":"AttributeValue","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"A Tier Model object has been modified to Enable, Disable, or Unlock of a Tier Level Object."}
'@,
@'
{"id":"prod-tm005-1-gpo-linked-unlinked-or-enforced-at-tier-level-ou","displayName":"PROD (TM005.1) - GPO - Linked, Unlinked, or Enforced at Tier Level OU","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n    and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Devices\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Groups\"\n        or EventData matches regex @\"(?i)OU=Tier Model Administration\"\n        or EventData matches regex @\"(?i)OU=Tier Model Computer Quarantine\")\n    and Activity has \"modified\" \n    and EventData has '\"ObjectClass\">organizationalUnit'\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">gPLink</Data>' \n    and (EventData has ';0]' \n        or EventData has ';1]' \n        or EventData has ';2]')\n    and EventData has '\"OperationType\">%%14674'\n| extend ObjectName = extract(\"<Data Name=\\\"ObjectDN\\\">(((?i)OU=[^,]+,?)+),(?i)DC=\", 1, EventData)\n| extend ObjectTier = case(\n    ObjectName has \"Tier 0\", \"Tier 0\",\n    ObjectName has \"Tier 1\", \"Tier 1\",\n    ObjectName has \"Tier 2\", \"Tier 2\",\n    ObjectName has \"Tier Model Administration\", \"Tier 0\",\n    ObjectName has \"Tier Model Computer Quarantine\", \"Tier 0\",\n    ObjectName has \"Domain Controllers\", \"Tier 0\",\n    \"Unknown\")\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"\\\\[([^\\\\]]+)\\\\]\", 1, EventData)\n| extend LastThreeChars = substring(AttributeValue, strlen(AttributeValue) - 2, 3)\n| extend AttributeValueDescription = case(\n    LastThreeChars == \";0\", \"Linked\",\n    LastThreeChars == \";1\", \"Unlinked\",\n    LastThreeChars == \";2\", \"Enforced\",\n    \"Unknown\")\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , ActivityType = AttributeValueDescription\n   , AttributeLDAP\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM005.1) A GPO was {{ActivityType}} at the following {{ObjectTier}} {{ObjectName}} OU","description":"This will alert when a GPO is linked, unlinked, or enforced at any of the Tier Model OUs.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1484","subTechniques":["T1484.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Linking, Unlinking, or Enforcing of a GPO within the Tier Level OU structure"}
'@,
@'
{"id":"prod-tm006-1-acl-modified-at-tier-level-ou","displayName":"PROD (TM006.1) - ACL - Modified at Tier Level OU","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n    and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Devices\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Groups\"\n        or EventData matches regex @\"(?i)OU=Tier Model Administration\"\n        or EventData matches regex @\"(?i)OU=Tier Model Computer Quarantine\")\n    and Activity has \"modified\" \n    and EventData has '\"ObjectClass\">organizationalUnit'\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">nTSecurityDescriptor</Data>'\n    and EventData has '\"OperationType\">%%14674'\n| extend ObjectName = extract(\"(?i)<Data Name=\\\"ObjectDN\\\">(((?i)OU=[^,]+,?)+),[dD][cC]=\", 1, EventData)\n| extend ObjectTier = case(\n    ObjectName has \"Tier 0\", \"Tier 0\",\n    ObjectName has \"Tier 1\", \"Tier 1\",\n    ObjectName has \"Tier 2\", \"Tier 2\",\n    ObjectName has \"Tier Model Administration\", \"Tier 0\",\n    ObjectName has \"Tier Model Computer Quarantine\", \"Tier 0\",\n    ObjectName has \"Domain Controllers\", \"Tier 0\",\n    \"Unknown\")\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"\\\\[([^\\\\]]+)\\\\]\", 1, EventData)\n| extend OperationType = iff(EventData has 'nTSecurityDescriptor', \"ACL Modified\", tostring(OperationType))\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , OperationType\n   , ActivityType\n   , AttributeLDAP\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM006.1) A {{ObjectTier}} OU ACL was modified at the following {{ObjectName}} OU","description":"Modification to any Tier Model OU ACL.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1222","subTechniques":["T1222.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","OperationType":"OperationType","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"ACL modification of any Tier Model OU."}
'@,
@'
{"id":"prod-tm007-1-ou-created-or-deleted-at-tier-level","displayName":"PROD (TM007.1) - OU - Created or Deleted at Tier Level","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where (EventID == 5137\n    or EventID == 5141)\n    and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Devices\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Groups\"\n        or EventData matches regex @\"(?i)OU=Tier Model Administration\"\n        or EventData matches regex @\"(?i)OU=Tier Model Computer Quarantine\")\n    and EventData has '\"ObjectClass\">organizationalUnit'\n| extend ObjectName = extract(\"(?i)<Data Name=\\\"ObjectDN\\\">(((?i)OU=[^,]+,?)+),(?i)DC=\", 1, EventData)\n| extend ObjectTier = case(\n    ObjectName has \"Tier 0\", \"Tier 0\",\n    ObjectName has \"Tier 1\", \"Tier 1\",\n    ObjectName has \"Tier 2\", \"Tier 2\",\n    ObjectName has \"Tier Model Administration\", \"Tier 0\",\n    ObjectName has \"Tier Model Computer Quarantine\", \"Tier 0\",\n    ObjectName has \"Domain Controllers\", \"Tier 0\",\n    \"Unknown\")\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| extend SubjectUserName = extract(\"<Data Name=\\\"SubjectUserName\\\">([^<]+)</Data>\", 1, EventData)\n| extend SubjectDomainName = extract(\"<Data Name=\\\"SubjectDomainName\\\">([^<]+)</Data>\", 1, EventData)\n| extend Account = strcat(SubjectDomainName, \"\\\\\", SubjectUserName)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , ActivityType\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM007.1) A {{ObjectTier}} OU was {{ActivityType}}","description":"A OU was deleted or created within the Tier Model.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1222","subTechniques":["T1222.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Creation or Deletion of an OU within the Tier Model"}
'@,
@'
{"id":"prod-tm008-1-gpo-linked-unlinked-or-enforced-at-root-of-domain","displayName":"PROD (TM008.1) - GPO - Linked, Unlinked, or Enforced at Root of Domain","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n    and EventData matches regex @\"(?i)DC=\"\n    and Activity has \"modified\" \n    and EventData has '\"ObjectClass\">domainDNS'\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">gPLink</Data>' \n    and (EventData has ';0]' \n        or EventData has ';1]' \n        or EventData has ';2]')\n    and EventData has '\"OperationType\">%%14674'\n| extend ObjectName = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| where ObjectName startswith \"DC=\" or ObjectName startswith \"dc=\"\n| extend ObjectTier = \"Tier 0\"\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"\\\\[([^\\\\]]+)\\\\]\", 1, EventData)\n| extend LastThreeChars = substring(AttributeValue, strlen(AttributeValue) - 2, 3)\n| extend AttributeValueDescription = case(\n    LastThreeChars == \";0\", \"Linked\",\n    LastThreeChars == \";1\", \"Unlinked\",\n    LastThreeChars == \";2\", \"Enforced\",\n    \"Unknown\")\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , ActivityType = AttributeValueDescription\n   , AttributeLDAP\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM008.1) A Tier 0 GPO was {{ActivityType}} at the Root of the Domain","description":"Changes to the Root of the Domain GPO could impact the Tier Model GPOs and other security controls.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1484","subTechniques":["T1484.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Linked, Unlinked, or Enforced GPOs at the Root of the Domain which could overwrite Tier Model GPOs."}
'@,
@'
{"id":"prod-tm009-1-acl-modified-at-root-of-the-domain","displayName":"PROD (TM009.1) - ACL - Modified at Root of the Domain","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n    and EventData matches regex @\"(?i)DC=\"\n    and Activity has \"modified\" \n    and EventData has '\"ObjectClass\">domainDNS'\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">nTSecurityDescriptor</Data>'\n    and EventData has '\"OperationType\">%%14674'\n| extend ObjectName = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| where ObjectName startswith \"DC=\" or ObjectName startswith \"dc=\"\n| extend ObjectTier = \"Tier 0\"\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"\\\\[([^\\\\]]+)\\\\]\", 1, EventData)\n| extend OperationType = iff(EventData has 'nTSecurityDescriptor', \"ACL Modified\", tostring(OperationType))\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , OperationType\n   , ActivityType\n   , AttributeLDAP\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM009.1) A Tier 0 ACL was modified at the Root of the Domain","description":"Any ACL changes at the root of the domain could impact or bypass the Tier Model security controls.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1222","subTechniques":["T1222.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","OperationType":"OperationType","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"ACL Modification at the Root of the Domain."}
'@,
@'
{"id":"prod-tm010-1-bitlocker-stored-bitlocker-recovery-key-to-tier-lev","displayName":"PROD (TM010.1) - BITLOCKER - Stored Bitlocker Recovery Key to Tier Level Computer Object","status":"enabled","queryCondition":{"queryText":"SecurityEvent | where TimeGenerated > ago(5h)\n| where EventID == 5137\n    and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 1 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 2 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\")\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| where ObjectClass has \"msFVE-RecoveryInformation\"\n| extend ObjectBitName_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectFullName = extract(\"(?i)(CN=[^,]+,(?i)OU=[^,]+)\", 1, ObjectBitName_e)\n| extend ObjectName = extract(\"(?i)CN=([^,]+)\", 1, ObjectFullName)\n| extend ObjectTier = case(\n    ObjectFullName has \"Tier 0\", \"Tier 0\",\n    ObjectFullName has \"Tier 1\", \"Tier 1\",\n    ObjectFullName has \"Tier Model Administration\", \"Tier 0\",\n    ObjectFullName has \"Tier Model Computer Quarantine\", \"Tier 0\",\n    ObjectFullName has \"Domain Controllers\", \"Tier 0\",\n    \"Unknown\")\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , ActivityType\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT3H","lookback":"PT12H"},"detectionAction":{"alertTemplate":{"title":"(TM010.1) A {{ObjectTier}} Bitlocker Recovery Key was stored in AD","description":"A Tier Model object Bitlocker Key was stored in AD. This Informational alert is generated as part of reporting.","severity":"informational","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1552","subTechniques":["T1552.004"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"A Bitlocker recovery key was stored within a Tier Model computer object."}
'@,
@'
{"id":"prod-tm011-1-laps-tier-level-computer-object-laps-password-expir","displayName":"PROD (TM011.1) - LAPS - Tier Level Computer Object LAPS Password Expiration Time Set Manually","status":"enabled","queryCondition":{"queryText":"SecurityEvent | where TimeGenerated > ago(5h)\n| where EventID == 5136\n    and (EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 1 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 2 PAW\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\")\n    and AccountType == \"User\"\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| where AttributeLDAP has \"msLAPS-PasswordExpirationTime\"\n| extend ObjectName_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectName = extract(\"(?i)CN=([^,]+)\", 1, ObjectName_e)\n| extend ObjectTier = case(\n    ObjectName_e has \"Tier 0\", \"Tier 0\",\n    ObjectName_e has \"Tier 1\", \"Tier 1\",\n    ObjectName_e has \"Tier Model Administration\", \"Tier 0\",\n    ObjectName_e has \"Tier Model Computer Quarantine\", \"Tier 0\",\n    ObjectName_e has \"Domain Controllers\", \"Tier 0\",\n    \"Unknown\")\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| extend OperationType = iff(EventData has 'OperationType\">%%14674', \"Added\", tostring(OperationType))\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , AttributeLDAP\n   , ActivityType\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT3H","lookback":"PT12H"},"detectionAction":{"alertTemplate":{"title":"(TM011.1) A {{ObjectTier}} LAPS password was expired by {{Account}} manually.","description":"The LAPS password for {{ObjectName}} was expired manually.","severity":"low","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T1087","subTechniques":["T1087.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","AttributeLDAP":"AttributeLDAP","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Alert if a Tier Model computer object LAPS password was manually expired."}
'@,
@'
{"id":"prod-tm012-1-gpo-enforced-outside-of-tier-model","displayName":"PROD (TM012.1) - GPO - Enforced Outside of Tier Model","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n    and not(EventData matches regex @\"(?i)OU=Domain Controllers\"\n        or EventData matches regex @\"(?i)OU=Tier 0 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 1 Member Servers\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Accounts\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Devices\"\n        or EventData matches regex @\"(?i)OU=Tier 2 End-User Groups\"\n        or EventData matches regex @\"(?i)OU=Tier Model Administration\"\n        or EventData matches regex @\"(?i)OU=Tier Model Computer Quarantine\")\n    and Activity has \"modified\" \n    and EventData has '\"ObjectClass\">organizationalUnit'\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">gPLink</Data>' \n    and (EventData has ';0]' \n        or EventData has ';1]' \n        or EventData has ';2]')\n    and EventData has '\"OperationType\">%%14674'\n| extend ObjectName = extract(\"<Data Name=\\\"ObjectDN\\\">((?i)OU=[^,]+(,OU=[^,]+)*),(?i)DC=\", 1, EventData)\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"\\\\[([^\\\\]]+)\\\\]\", 1, EventData)\n| extend LastThreeChars = substring(AttributeValue, strlen(AttributeValue) - 2, 3)\n| extend AttributeValueDescription = case(\n    LastThreeChars == \";0\", \"Linked\",\n    LastThreeChars == \";1\", \"Unlinked\",\n    LastThreeChars == \";2\", \"Enforced\",\n    \"Unknown\")\n| where AttributeValueDescription == \"Enforced\"\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectTier = \"Outside Tier Model\"\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , ActivityType = AttributeValueDescription\n   , AttributeLDAP\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM012.1) A GPO was enforced and is overwriting the Tier Model GPOs","description":"Enforcing a GPO outside the Tier Model can overwrite and bypass Tier Model GPO with security controls.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1484","subTechniques":["T1484.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Enforcing of a GPO could bypass or override Tier Model GPOs."}
'@,
@'
{"id":"prod-tm013-1-ou-block-inheritance-was-enabled-on-an-ou","displayName":"PROD (TM013.1) - OU - Block Inheritance was Enabled on an OU","status":"enabled","queryCondition":{"queryText":"SecurityEvent\n| where EventID == 5136\n    and Activity has \"modified\"\n    and EventData has '\"ObjectClass\">organizationalUnit'\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">gPOptions</Data>'\n| extend ObjectName = extract(\"<Data Name=\\\"ObjectDN\\\">((?i)OU=[^,]+(,(?i)OU=[^,]+)*),(?i)DC=\", 1, EventData)\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"<Data Name=\\\"AttributeValue\\\">([0-9]+)</Data>\", 1, EventData)\n| extend ActivityType = case(\n    AttributeValue == \"1\", \"Block Inheritance Enabled\",\n    AttributeValue == \"0\", \"Block Inheritance Disabled\",\n    \"Block Inheritance Modified\")\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n    , ObjectName\n    , ObjectClass\n    , ActivityType\n    , AttributeLDAP\n    , Account\n    , Domain\n    , Computer\n    , Channel\n    , EventID\n    , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM013.1) An OU was configured for Block Inheritance and is overwriting Tier Model GPOs","description":"Block Inheritance was configured by {{Account}}","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1484","subTechniques":["T1484.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectClass":"ObjectClass","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Blocking Inheritance on an OU will deny Tier Model GPOs from applying."}
'@,
@'
{"id":"prod-tm014-1-gpo-linked-unlinked-or-enforced-at-the-ad-site-leve","displayName":"PROD (TM014.1) - GPO - Linked, Unlinked, or Enforced at the AD Site Level","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n    and EventData matches regex @\"(?i)CN=Sites\"\n    and Activity has \"modified\" \n    and EventData has '\"ObjectClass\">site'\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">gPLink</Data>' \n    and (EventData has ';0]' \n        or EventData has ';1]' \n        or EventData has ';2]')\n    and EventData has '\"OperationType\">%%14674'\n| extend ObjectName = extract(\"<Data Name=\\\"ObjectDN\\\">((?i)CN=[^,]+(?:,(?i)CN=[^,]+)*),DC=\", 1, EventData)\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend AttributeValue = extract(\"\\\\[([^\\\\]]+)\\\\]\", 1, EventData)\n| extend LastThreeChars = substring(AttributeValue, strlen(AttributeValue) - 2, 3)\n| extend AttributeValueDescription = case(\n    LastThreeChars == \";0\", \"Linked\",\n    LastThreeChars == \";1\", \"Unlinked\",\n    LastThreeChars == \";2\", \"Enforced\",\n    \"Unknown\")\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectClass\n   , ActivityType = AttributeValueDescription\n   , AttributeLDAP\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM014.1) A GPO was {{ActivityType}} at the Active Directory Site Level","description":"Site Level GPOs can overwrite Tier Model GPOs.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1484","subTechniques":["T1484.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectClass":"ObjectClass","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Monitoring AD Site GPOs being Linked, Unlinked, or Enforced."}
'@,
@'
{"id":"prod-tm015-1-acl-modified-at-krbtgt-or-adminsdholder-object-leve","displayName":"PROD (TM015.1) - ACL - Modified at KRBTGT or AdminSDHolder Object Level","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136 \n    and (EventData matches regex @\"(?i)CN=AdminSDHolder\" or EventData matches regex @\"(?i)CN=krbtgt\")\n    and Activity has \"modified\"\n    and (EventData has '\"ObjectClass\">container' or EventData matches regex @\"(?i)user\")\n    and EventData has '<Data Name=\"AttributeLDAPDisplayName\">nTSecurityDescriptor</Data>' \n    and EventData has '\"OperationType\">%%14674'\n| extend ObjectName = extract(\"<Data Name=\\\"ObjectDN\\\">(((?i)CN=[^,]+,?)+),[dD][cC]=\", 1, EventData)\n| extend ObjectTier = \"Tier 0\"\n| extend AttributeLDAP = extract(\"<Data Name=\\\"AttributeLDAPDisplayName\\\">([^<]+)</Data>\", 1, EventData)\n| extend OperationType = iff(EventData has 'nTSecurityDescriptor', \"ACL Modified\", tostring(OperationType))\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend ObjectClass = extract(\"<Data Name=\\\"ObjectClass\\\">([^<]+)</Data>\", 1, EventData)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n   , ObjectName\n   , ObjectTier\n   , ObjectClass\n   , OperationType\n   , ActivityType\n   , AttributeLDAP\n   , Account\n   , Domain\n   , Computer\n   , Channel\n   , EventID\n   , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM015.1) The {{ObjectTier}} {{ObjectName}} ACL was modified","description":"The following user {{Account}} modified the {{ObjectName}} ACLs.","severity":"high","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1078","subTechniques":["T1078.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectClass":"ObjectClass","OperationType":"OperationType","ActivityType":"ActivityType","AttributeLDAP":"AttributeLDAP","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"ACL changes to the KRBTGT or AdminSDHolder special objects."}
'@,
@'
{"id":"prod-tm016-1-group-added-to-well-known-or-tier-model-group","displayName":"PROD (TM016.1) - GROUP - Added to Well-Known or Tier Model Group","status":"enabled","queryCondition":{"queryText":"let adminGroups = dynamic([\n    \"CN=Domain Admins,CN=Users\",\n    \"CN=Enterprise Admins,CN=Users\",\n    \"CN=Administrators,CN=Builtin\",\n    \"CN=Cert Publishers,CN=Users\",\n    \"CN=Cloneable Domain Controllers,CN=Users\",\n    \"CN=Denied RODC Password Replication Group,CN=Users\",\n    \"CN=DnsAdmins,CN=Users\",\n    \"CN=DnsUpdateProxy,CN=Users\",\n    \"CN=Domain Controllers,CN=Users\",\n    \"CN=Domain Guests,CN=Users\",\n    \"CN=Enterprise Key Admins,CN=Users\",\n    \"CN=Enterprise Read-only Domain Controllers,CN=Users\",\n    \"CN=External Trust Accounts,CN=Users\",\n    \"CN=Forest Trust Accounts,CN=Users\",\n    \"CN=Group Policy Creator Owners,CN=Users\",\n    \"CN=Key Admins,CN=Users\",\n    \"CN=RAS and IAS Servers,CN=Users\",\n    \"CN=Read-only Domain Controllers,CN=Users\",\n    \"CN=Schema Admins,CN=Users\",\n    \"CN=Access Control Assistance Operators,CN=Builtin\",\n    \"CN=Account Operators,CN=Builtin\",\n    \"CN=Backup Operators,CN=Builtin\",\n    \"CN=Certificate Service DCOM Access,CN=Builtin\",\n    \"CN=Cryptographic Operators,CN=Builtin\",\n    \"CN=Distributed COM Users,CN=Builtin\",\n    \"CN=Event Log Readers,CN=Builtin\",\n    \"CN=Guests,CN=Builtin\",\n    \"CN=Hyper-V Administrators,CN=Builtin\",\n    \"CN=IIS_IUSRS,CN=Builtin\",\n    \"CN=Incoming Forest Trust Builders,CN=Builtin\",\n    \"CN=Network Configuration Operators,CN=Builtin\",\n    \"CN=OpenSSH Users,CN=Builtin\",\n    \"CN=Performance Log Users,CN=Builtin\",\n    \"CN=Performance Monitor Users,CN=Builtin\",\n    \"CN=Pre-Windows 2000 Compatible Access,CN=Builtin\",\n    \"CN=Print Operators,CN=Builtin\",\n    \"CN=RDS Endpoint Servers,CN=Builtin\",\n    \"CN=RDS Management Servers,CN=Builtin\",\n    \"CN=RDS Remote Access Servers,CN=Builtin\",\n    \"CN=Remote Desktop Users,CN=Builtin\",\n    \"CN=Remote Management Users,CN=Builtin\",\n    \"CN=Replicator,CN=Builtin\",\n    \"CN=Server Operators,CN=Builtin\",\n    \"CN=Storage Replica Administrators,CN=Builtin\",\n    \"CN=Terminal Server License Servers,CN=Builtin\",\n    \"CN=Users,CN=Builtin\",\n    \"CN=Windows Authorization Access Group,CN=Builtin\",\n    \"CN=Tier 0 Admins,OU=Tier 0 Groups,OU=Tier 0,OU=Tier Model Administration\",\n    \"CN=Tier 0 Server Operators,OU=Tier 0 Groups,OU=Tier 0,OU=Tier Model Administration\",\n    \"CN=Tier 1 Admins,OU=Tier 1 Groups,OU=Tier 1,OU=Tier Model Administration\",\n    \"CN=Tier 1 Server Operators,OU=Tier 1 Groups,OU=Tier 1,OU=Tier Model Administration\",\n    \"CN=Tier 2 Admins,OU=Tier 2 Groups,OU=Tier 2,OU=Tier Model Administration\"\n]);\nSecurityEvent\n| where EventID == 5136\n| extend EventData = tostring(EventData)\n| where EventData has_any(adminGroups)\n    and EventData has '\"AttributeLDAPDisplayName\">member'\n    and EventData has 'OperationType\">%%14674'\n| extend GroupName_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend GroupName = extract(\"(?i)CN=([^,]+)\", 1, GroupName_e)\n| extend GroupTier = case(\n    GroupName has \"Tier 0\", \"Tier 0\",\n    GroupName has \"Tier 1\", \"Tier 1\",\n    GroupName has \"Tier 2\", \"Tier 2\",\n    \"Tier 0\")\n| extend ObjectName_e = extract(\"<Data Name=\\\"AttributeValue\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectName = extract(\"(?i)CN=([^,]+)\", 1, ObjectName_e)\n| extend ObjectTier = case(\n    ObjectName_e has \"Tier 0\", \"Tier 0\",\n    ObjectName_e has \"Tier 1\", \"Tier 1\",\n    ObjectName_e has \"Tier 2\", \"Tier 2\",\n    \"Outside Tier Model\")\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend SubjectUserName = extract(\"<Data Name=\\\"SubjectUserName\\\">([^<]+)</Data>\", 1, EventData)\n| extend SubjectDomainName = extract(\"<Data Name=\\\"SubjectDomainName\\\">([^<]+)</Data>\", 1, EventData)\n| extend Account = strcat(SubjectDomainName, \"\\\\\", SubjectUserName)\n| extend OperationType = iff(EventData has 'OperationType\">%%14674', \"Added\", tostring(OperationType))\n| project TimeGenerated \n        , ObjectName\n        , ObjectTier\n        , ObjectType = AccountType\n        , GroupName\n        , GroupTier\n        , ActivityType\n        , OperationType\n        , Account\n        , Domain\n        , Computer\n        , Channel\n        , EventID\n        , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM016.1) A member was added to {{GroupName}} which is a Well-Known or Tier Model Group","description":"The following object {{ObjectName}} was added to a {{ObjectTier}} Well-Known or Tier Model high privilege group.","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1078","subTechniques":["T1078.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectType":"ObjectType","GroupName":"GroupName","GroupTier":"GroupTier","ActivityType":"ActivityType","OperationType":"OperationType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Well-Known Groups are classified as Tier 0, and Tier Model groups that provide permission over Tier Model objects."}
'@,
@'
{"id":"prod-tm017-1-group-tier-0-added-to-allow-rodc-password-replicati","displayName":"PROD (TM017.1) - GROUP - Tier 0 Added to Allow RODC Password Replication Group","status":"enabled","queryCondition":{"queryText":"SecurityEvent \n| where EventID == 5136\n    and Activity has \"modified\"\n    and EventData matches regex \"(?i)CN=Allowed RODC Password Replication Group,CN=Users\"\n    and EventData has '\"AttributeLDAPDisplayName\">member'\n    and EventData has 'OperationType\">%%14674'\n| extend GroupName_e = extract(\"<Data Name=\\\"ObjectDN\\\">([^<]+)</Data>\", 1, EventData)\n| extend GroupName = extract(\"(?i)CN=([^,]+)\", 1, GroupName_e)\n| extend ObjectName_e = extract(\"<Data Name=\\\"AttributeValue\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectName = extract(\"(?i)CN=([^,]+)\", 1, ObjectName_e)\n| extend ObjectTier_e = extract(\"<Data Name=\\\"AttributeValue\\\">([^<]+)</Data>\", 1, EventData)\n| extend ObjectTier = case(\n    ObjectName_e has \"Tier 0\", \"Tier 0\",\n    ObjectName_e has \"Tier 1\", \"Tier 1\",\n    ObjectName_e has \"Tier 2\", \"Tier 2\",\n    \"Outside Tier Model\")\n| where ObjectTier == \"Tier 0\"\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend SubjectUserName = extract(\"<Data Name=\\\"SubjectUserName\\\">([^<]+)</Data>\", 1, EventData)\n| extend SubjectDomainName = extract(\"<Data Name=\\\"SubjectDomainName\\\">([^<]+)</Data>\", 1, EventData)\n| extend Account = strcat(SubjectDomainName, \"\\\\\", SubjectUserName)\n| extend OperationType = iff(EventData has 'OperationType\">%%14674', \"Added\", tostring(OperationType))\n| project TimeGenerated \n        , ObjectName\n        , ObjectTier\n        , ObjectType = AccountType\n        , GroupName\n        , ActivityType\n        , OperationType\n        , Account\n        , Domain\n        , Computer\n        , Channel\n        , EventID\n        , EventData"},"schedule":{"frequency":"PT5M","lookback":"PT5M"},"detectionAction":{"alertTemplate":{"title":"(TM017.1) A Tier 0 member was added to the Allow RODC Password Replication Group","description":"The following Tier 0 {{ObjectName}} object was added to the Allow RODC Password Replication Group.","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1078","subTechniques":["T1078.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"upnColumn":"GroupName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ObjectTier":"ObjectTier","ObjectType":"ObjectType","GroupName":"GroupName","ActivityType":"ActivityType","OperationType":"OperationType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"Adding a Tier 0 object to the Allow RODC Password Replication Group."}
'@,
@'
{"id":"prod-tm018-1-domain-child-domain-promoted-within-the-forest","displayName":"PROD (TM018.1) - DOMAIN - Child Domain promoted within the Forest","status":"enabled","queryCondition":{"queryText":"SecurityEvent | where TimeGenerated > ago(1h) \n| where EventID == 5137 and EventData has '\"ObjectClass\">crossRef' and EventData has 'CN=Partitions,CN=Configuration'\n| extend ObjectName = extract(\"(?i)CN=([^,]+),(?i)CN=Partitions,(?i)CN=Configuration\", 1, EventData)\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n        , ObjectName\n        , ActivityType\n        , Account\n        , Domain\n        , Computer\n        , Channel\n        , EventID\n        , EventData"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"(TM018.1) A new Child Domain has been promoted and requires the Tier Model to be deployed","description":"New child domains do not have a Tier Model by default. Deploy and configure the Tier Model within the new child domain.","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1484","subTechniques":["T1484.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"New child domain has been promoted within the Forest and should have the Tier Model deployed."}
'@,
@'
{"id":"prod-tm019-1-trust-a-new-ad-trust-has-been-established","displayName":"PROD (TM019.1) - TRUST - A new AD Trust has been established","status":"enabled","queryCondition":{"queryText":"SecurityEvent | where TimeGenerated > ago(1h) \n| where EventID == 5137 and EventData has '\"ObjectClass\">trustedDomain' and EventData has 'CN=System'\n| extend ObjectName = extract(\"(?i)CN=([^,]+),(?i)CN=System\", 1, EventData)\n| extend ActivityType = extract(\"([a-zA-Z]+)\\\\.$\", 1, Activity)\n| extend Domain = extract(\"([^.]+\\\\.[^.]+)$\", 1, Computer)\n| project TimeGenerated\n        , ObjectName\n        , ActivityType\n        , Account\n        , Domain\n        , Computer\n        , Channel\n        , EventID\n        , EventData"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"(TM019.1) A new Trust has been established, ensure the other Forest and Domains have the Tier Model deployed","description":"Ensure the Tier Model has been deployed in the other Forest and Domain. Ensure Trust has been configured and secured properly.","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1484","subTechniques":["T1484.002"]}]}],"entityMappings":{"accounts":[{"nameColumn":"ObjectName"},{"nameColumn":"Account"}],"hosts":[{"nameColumn":"Computer"}]},"customDetails":{"ObjectName":"ObjectName","ActivityType":"ActivityType","Account":"Account","Domain":"Domain","Computer":"Computer","Channel":"Channel","EventID":"EventID","EventData":"EventData"}}},"description":"A new Trust has been established with the Forest or Domains. The other forest should have a Tier Model deployed."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'SecurityEvent' = @(19, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"prod-tm001-1-group-added-to-group-outside-the-object-tier-level","guid":"","id":"","on":true},{"ruleId":"prod-tm002-1-object-created-or-deleted-a-tier-level-object","guid":"","id":"","on":true},{"ruleId":"prod-tm003-1-object-moved-or-recovered-a-tier-level-account","guid":"","id":"","on":true},{"ruleId":"prod-tm004-1-object-enabled-disabled-unlocked-or-password-reset","guid":"","id":"","on":true},{"ruleId":"prod-tm005-1-gpo-linked-unlinked-or-enforced-at-tier-level-ou","guid":"","id":"","on":true},{"ruleId":"prod-tm006-1-acl-modified-at-tier-level-ou","guid":"","id":"","on":true},{"ruleId":"prod-tm007-1-ou-created-or-deleted-at-tier-level","guid":"","id":"","on":true},{"ruleId":"prod-tm008-1-gpo-linked-unlinked-or-enforced-at-root-of-domain","guid":"","id":"","on":true},{"ruleId":"prod-tm009-1-acl-modified-at-root-of-the-domain","guid":"","id":"","on":true},{"ruleId":"prod-tm010-1-bitlocker-stored-bitlocker-recovery-key-to-tier-lev","guid":"","id":"","on":true},{"ruleId":"prod-tm011-1-laps-tier-level-computer-object-laps-password-expir","guid":"","id":"","on":true},{"ruleId":"prod-tm012-1-gpo-enforced-outside-of-tier-model","guid":"","id":"","on":true},{"ruleId":"prod-tm013-1-ou-block-inheritance-was-enabled-on-an-ou","guid":"","id":"","on":true},{"ruleId":"prod-tm014-1-gpo-linked-unlinked-or-enforced-at-the-ad-site-leve","guid":"","id":"","on":true},{"ruleId":"prod-tm015-1-acl-modified-at-krbtgt-or-adminsdholder-object-leve","guid":"","id":"","on":true},{"ruleId":"prod-tm016-1-group-added-to-well-known-or-tier-model-group","guid":"","id":"","on":true},{"ruleId":"prod-tm017-1-group-tier-0-added-to-allow-rodc-password-replicati","guid":"","id":"","on":true},{"ruleId":"prod-tm018-1-domain-child-domain-promoted-within-the-forest","guid":"","id":"","on":true},{"ruleId":"prod-tm019-1-trust-a-new-ad-trust-has-been-established","guid":"","id":"","on":true}]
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
