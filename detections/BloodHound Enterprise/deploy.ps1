# IT Professor rule converter: 102 custom detection rules for Microsoft Defender XDR.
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
{"id":"bloodhound-attack-path-finding-add-key-credential-link-privilege","displayName":"BloodHound Attack Path Finding - Add Key Credential Link Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0AddKeyCredentialLink\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Add Key Credential Link Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - Add Key Credential Link Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Add Key Credential Link Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-add-member-privileges-on-tier-zer","displayName":"BloodHound Attack Path Finding - Add Member Privileges on Tier Zero Security Groups","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0AddMember\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Add Member Privileges on Tier Zero Security Groups","description":"BloodHound Attack Path Finding - Add Member Privileges on Tier Zero Security Groups","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Add Member Privileges on Tier Zero Security Groups"}
'@,
@'
{"id":"bloodhound-attack-path-finding-add-members-to-tier-zero-group","displayName":"BloodHound Attack Path Finding - Add Members to Tier Zero Group","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h)\n| where Finding == \"AzureT0AddMembers\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Add Members to Tier Zero Group","description":"BloodHound Attack Path Finding - Add Members to Tier Zero Group","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Add Members to Tier Zero Group"}
'@,
@'
{"id":"bloodhound-attack-path-finding-add-owner-to-tier-zero-object-via","displayName":"BloodHound Attack Path Finding - Add Owner to Tier Zero Object via MS Graph App Role","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureT0MGAddOwner\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Add Owner to Tier Zero Object via MS Graph App Role","description":"BloodHound Attack Path Finding - Add Owner to Tier Zero Object via MS Graph App Role","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Add Owner to Tier Zero Object via MS Graph App Role"}
'@,
@'
{"id":"bloodhound-attack-path-finding-add-resource-based-constrained-de","displayName":"BloodHound Attack Path Finding - Add Resource-Based Constrained Delegation Privileges on Tier Zero Computers","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0AddAllowedToAct\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Add Resource-Based Constrained Delegation Privileges on Tier Zero Computers","description":"BloodHound Attack Path Finding - Add Resource-Based Constrained Delegation Privileges on Tier Zero Computers","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Add Resource-Based Constrained Delegation Privileges on Tier Zero Computers"}
'@,
@'
{"id":"bloodhound-attack-path-finding-add-secret-to-tier-zero-principal","displayName":"BloodHound Attack Path Finding - Add Secret to Tier Zero Principal","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureT0AddSecret\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Add Secret to Tier Zero Principal","description":"BloodHound Attack Path Finding - Add Secret to Tier Zero Principal","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Add Secret to Tier Zero Principal"}
'@,
@'
{"id":"bloodhound-attack-path-finding-addowner-role-on-tier-zero-resour","displayName":"BloodHound Attack Path Finding - AddOwner Role on Tier Zero Resource","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0AddOwner\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - AddOwner Role on Tier Zero Resource","description":"BloodHound Attack Path Finding - AddOwner Role on Tier Zero Resource","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - AddOwner Role on Tier Zero Resource"}
'@,
@'
{"id":"bloodhound-attack-path-finding-addself-privilege-on-tier-zero-se","displayName":"BloodHound Attack Path Finding - AddSelf Privilege on Tier Zero Security Groups","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0AddSelf\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - AddSelf Privilege on Tier Zero Security Groups","description":"BloodHound Attack Path Finding - AddSelf Privilege on Tier Zero Security Groups","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - AddSelf Privilege on Tier Zero Security Groups"}
'@,
@'
{"id":"bloodhound-attack-path-finding-admins-on-tier-zero-computers","displayName":"BloodHound Attack Path Finding - Admins on Tier Zero Computers","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0Admins\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Admins on Tier Zero Computers","description":"BloodHound Attack Path Finding - Admins on Tier Zero Computers","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Admins on Tier Zero Computers"}
'@,
@'
{"id":"bloodhound-attack-path-finding-aks-contributor-role-on-tier-zero","displayName":"BloodHound Attack Path Finding - AKS Contributor Role on Tier Zero Managed Cluster","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0AKSContributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - AKS Contributor Role on Tier Zero Managed Cluster","description":"BloodHound Attack Path Finding - AKS Contributor Role on Tier Zero Managed Cluster","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - AKS Contributor Role on Tier Zero Managed Cluster"}
'@,
@'
{"id":"bloodhound-attack-path-finding-allextended-privileges-on-tier-ze","displayName":"BloodHound Attack Path Finding - AllExtended Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0AllExtendedRights\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - AllExtended Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - AllExtended Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - AllExtended Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-app-admin-control-of-tier-zero-pr","displayName":"BloodHound Attack Path Finding - App Admin Control of Tier Zero Principal","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0AppAdmin\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - App Admin Control of Tier Zero Principal","description":"BloodHound Attack Path Finding - App Admin Control of Tier Zero Principal","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - App Admin Control of Tier Zero Principal"}
'@,
@'
{"id":"bloodhound-attack-path-finding-as-rep-roastable-user-accounts","displayName":"BloodHound Attack Path Finding - AS-REP Roastable User Accounts","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"ASREPRoasting\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - AS-REP Roastable User Accounts","description":"BloodHound Attack Path Finding - AS-REP Roastable User Accounts","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - AS-REP Roastable User Accounts"}
'@,
@'
{"id":"bloodhound-attack-path-finding-avere-contributor-role-on-tier-ze","displayName":"BloodHound Attack Path Finding - Avere Contributor Role on Tier Zero Virtual Machine","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h)\n| where Finding == \"AzureT0AvereContributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Avere Contributor Role on Tier Zero Virtual Machine","description":"BloodHound Attack Path Finding - Avere Contributor Role on Tier Zero Virtual Machine","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Avere Contributor Role on Tier Zero Virtual Machine"}
'@,
@'
{"id":"bloodhound-attack-path-finding-cloud-app-admin-over-tier-zero-pr","displayName":"BloodHound Attack Path Finding - Cloud App Admin Over Tier Zero Principal","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0CloudAppAdmin\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Cloud App Admin Over Tier Zero Principal","description":"BloodHound Attack Path Finding - Cloud App Admin Over Tier Zero Principal","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Cloud App Admin Over Tier Zero Principal"}
'@,
@'
{"id":"bloodhound-attack-path-finding-command-execution-on-tier-zero-vi","displayName":"BloodHound Attack Path Finding - Command Execution on Tier Zero Virtual Machine","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0ExecuteCommand\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Command Execution on Tier Zero Virtual Machine","description":"BloodHound Attack Path Finding - Command Execution on Tier Zero Virtual Machine","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Command Execution on Tier Zero Virtual Machine"}
'@,
@'
{"id":"bloodhound-attack-path-finding-computers-vulnerable-to-coercion","displayName":"BloodHound Attack Path Finding - Computers Vulnerable to Coercion-Based NTLM Relay to SMB Attack","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"LargeDefaultGroupsCoerceAndRelayNTLMToSMB\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Computers Vulnerable to Coercion-Based NTLM Relay to SMB Attack","description":"BloodHound Attack Path Finding - Computers Vulnerable to Coercion-Based NTLM Relay to SMB Attack","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Computers Vulnerable to Coercion-Based NTLM Relay to SMB Attack"}
'@,
@'
{"id":"bloodhound-attack-path-finding-constrained-delegation-on-tier-ze","displayName":"BloodHound Attack Path Finding - Constrained Delegation on Tier Zero Computers","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0AllowedToDelegate\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Constrained Delegation on Tier Zero Computers","description":"BloodHound Attack Path Finding - Constrained Delegation on Tier Zero Computers","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Constrained Delegation on Tier Zero Computers"}
'@,
@'
{"id":"bloodhound-attack-path-finding-contributor-role-on-tier-zero-aut","displayName":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Automation Account","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0AutomationContributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Automation Account","description":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Automation Account","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Automation Account"}
'@,
@'
{"id":"bloodhound-attack-path-finding-contributor-role-on-tier-zero-res","displayName":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Resource","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0Contributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Resource","description":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Resource","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Contributor Role on Tier Zero Resource"}
'@,
@'
{"id":"bloodhound-attack-path-finding-dcom-users-on-tier-zero-computers","displayName":"BloodHound Attack Path Finding - DCOM Users on Tier Zero Computers","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0DCOM\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - DCOM Users on Tier Zero Computers","description":"BloodHound Attack Path Finding - DCOM Users on Tier Zero Computers","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - DCOM Users on Tier Zero Computers"}
'@,
@'
{"id":"bloodhound-attack-path-finding-forcechangepassword-privileges-on","displayName":"BloodHound Attack Path Finding - ForceChangePassword Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0ForceChangePassword\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - ForceChangePassword Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - ForceChangePassword Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - ForceChangePassword Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-genericall-privileges-on-tier-zer","displayName":"BloodHound Attack Path Finding - GenericAll Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0GenericAll\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - GenericAll Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - GenericAll Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - GenericAll Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-genericwrite-privileges-on-tier-z","displayName":"BloodHound Attack Path Finding - GenericWrite Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0GenericWrite\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - GenericWrite Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - GenericWrite Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - GenericWrite Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-get-certifcates-on-tier-zero-key","displayName":"BloodHound Attack Path Finding - Get Certifcates on Tier Zero Key Vault","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0GetCerts\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Get Certifcates on Tier Zero Key Vault","description":"BloodHound Attack Path Finding - Get Certifcates on Tier Zero Key Vault","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Get Certifcates on Tier Zero Key Vault"}
'@,
@'
{"id":"bloodhound-attack-path-finding-get-keys-on-tier-zero-key-vault","displayName":"BloodHound Attack Path Finding - Get Keys on Tier Zero Key Vault","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0GetKeys\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Get Keys on Tier Zero Key Vault","description":"BloodHound Attack Path Finding - Get Keys on Tier Zero Key Vault","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Get Keys on Tier Zero Key Vault"}
'@,
@'
{"id":"bloodhound-attack-path-finding-get-secrets-on-tier-zero-key-vaul","displayName":"BloodHound Attack Path Finding - Get Secrets on Tier Zero Key Vault","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0GetSecrets\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Get Secrets on Tier Zero Key Vault","description":"BloodHound Attack Path Finding - Get Secrets on Tier Zero Key Vault","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Get Secrets on Tier Zero Key Vault"}
'@,
@'
{"id":"bloodhound-attack-path-finding-kerberoastable-user-accounts","displayName":"BloodHound Attack Path Finding - Kerberoastable User Accounts","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"Kerberoasting\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Kerberoastable User Accounts","description":"BloodHound Attack Path Finding - Kerberoastable User Accounts","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Kerberoastable User Accounts"}
'@,
@'
{"id":"bloodhound-attack-path-finding-kerberos-delegation-on-tier-zero","displayName":"BloodHound Attack Path Finding - Kerberos Delegation on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0MarkSensitive\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Kerberos Delegation on Tier Zero Objects","description":"BloodHound Attack Path Finding - Kerberos Delegation on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Kerberos Delegation on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-key-vault-contributor-role-on-tie","displayName":"BloodHound Attack Path Finding - Key Vault Contributor Role on Tier Zero Resource","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0KeyVaultContributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Key Vault Contributor Role on Tier Zero Resource","description":"BloodHound Attack Path Finding - Key Vault Contributor Role on Tier Zero Resource","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Key Vault Contributor Role on Tier Zero Resource"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-group-with-synclaps","displayName":"BloodHound Attack Path Finding - Large Default Group With SyncLapsPassword Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsSyncLAPSPassword\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Group With SyncLapsPassword Privileges","description":"BloodHound Attack Path Finding - Large Default Group With SyncLapsPassword Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Group With SyncLapsPassword Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-in-dcom-user","displayName":"BloodHound Attack Path Finding - Large Default Groups in DCOM Users Groups","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsDCOM\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups in DCOM Users Groups","description":"BloodHound Attack Path Finding - Large Default Groups in DCOM Users Groups","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups in DCOM Users Groups"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-in-local-adm","displayName":"BloodHound Attack Path Finding - Large Default Groups in Local Administrator Groups","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsAdmins\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups in Local Administrator Groups","description":"BloodHound Attack Path Finding - Large Default Groups in Local Administrator Groups","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups in Local Administrator Groups"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-in-ps-remote","displayName":"BloodHound Attack Path Finding - Large Default Groups in PS Remote Users Groups","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsPSRemote\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups in PS Remote Users Groups","description":"BloodHound Attack Path Finding - Large Default Groups in PS Remote Users Groups","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups in PS Remote Users Groups"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-in-sql-admin","displayName":"BloodHound Attack Path Finding - Large Default Groups in SQL Admins Groups","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsSQLAdmin\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups in SQL Admins Groups","description":"BloodHound Attack Path Finding - Large Default Groups in SQL Admins Groups","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups in SQL Admins Groups"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-add-key","displayName":"BloodHound Attack Path Finding - Large Default Groups With Add Key Credential Link Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsAddKeyCredentialLink\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Add Key Credential Link Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Add Key Credential Link Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Add Key Credential Link Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-add-mem","displayName":"BloodHound Attack Path Finding - Large Default Groups With Add Member Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsAddMember\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Add Member Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Add Member Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Add Member Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-add-sel","displayName":"BloodHound Attack Path Finding - Large Default Groups With Add Self Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsAddSelf\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Add Self Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Add Self Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Add Self Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-all-ext","displayName":"BloodHound Attack Path Finding - Large Default Groups With All Extended Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsAllExtendedRights\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With All Extended Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With All Extended Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With All Extended Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-forcech","displayName":"BloodHound Attack Path Finding - Large Default Groups With ForceChangePassword Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsForceChangePassword\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With ForceChangePassword Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With ForceChangePassword Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With ForceChangePassword Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-generic","displayName":"BloodHound Attack Path Finding - Large Default Groups With GenericAll Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsPSRemote\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With GenericAll Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With GenericAll Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With GenericAll Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-generic-2","displayName":"BloodHound Attack Path Finding - Large Default Groups With GenericWrite Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsGenericWrite\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With GenericWrite Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With GenericWrite Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With GenericWrite Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-limited","displayName":"BloodHound Attack Path Finding - Large Default Groups With Limited Ownership Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsOwnsLimitedRights\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Limited Ownership Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Limited Ownership Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Limited Ownership Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-ownersh","displayName":"BloodHound Attack Path Finding - Large Default Groups With Ownership Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsOwns\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Ownership Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Ownership Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Ownership Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-rdp-acc","displayName":"BloodHound Attack Path Finding - Large Default Groups With RDP Access","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsRDP\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With RDP Access","description":"BloodHound Attack Path Finding - Large Default Groups With RDP Access","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With RDP Access"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-read-gm","displayName":"BloodHound Attack Path Finding - Large Default Groups With Read GMSA Password Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsReadGMSA\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Read GMSA Password Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Read GMSA Password Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Read GMSA Password Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-read-la","displayName":"BloodHound Attack Path Finding - Large Default Groups With Read LAPS Password Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsReadLAPS\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Read LAPS Password Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Read LAPS Password Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Read LAPS Password Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-resourc","displayName":"BloodHound Attack Path Finding - Large Default Groups With Resource-Based Constrained Delegation Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsAddAllowedToAct\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With Resource-Based Constrained Delegation Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With Resource-Based Constrained Delegation Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With Resource-Based Constrained Delegation Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-writeac","displayName":"BloodHound Attack Path Finding - Large Default Groups With WriteAccountRestrictions Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsWriteAccountRestrictions\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With WriteAccountRestrictions Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With WriteAccountRestrictions Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With WriteAccountRestrictions Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-writeda","displayName":"BloodHound Attack Path Finding - Large Default Groups With WriteDacl Privilege","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsWriteDacl\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With WriteDacl Privilege","description":"BloodHound Attack Path Finding - Large Default Groups With WriteDacl Privilege","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With WriteDacl Privilege"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-writegp","displayName":"BloodHound Attack Path Finding - Large Default Groups With WriteGpLink Privilege","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsWriteGPLink\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With WriteGpLink Privilege","description":"BloodHound Attack Path Finding - Large Default Groups With WriteGpLink Privilege","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With WriteGpLink Privilege"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-writeow","displayName":"BloodHound Attack Path Finding - Large Default Groups With WriteOwner Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsWriteOwner\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With WriteOwner Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With WriteOwner Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With WriteOwner Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-writeow-2","displayName":"BloodHound Attack Path Finding - Large Default Groups With WriteOwnerLimitedRights Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsWriteOwnerLimitedRights\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With WriteOwnerLimitedRights Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With WriteOwnerLimitedRights Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With WriteOwnerLimitedRights Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-large-default-groups-with-writese","displayName":"BloodHound Attack Path Finding - Large Default Groups With WriteServicePrincipalName Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"LargeDefaultGroupsWriteSPN\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Large Default Groups With WriteServicePrincipalName Privileges","description":"BloodHound Attack Path Finding - Large Default Groups With WriteServicePrincipalName Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Large Default Groups With WriteServicePrincipalName Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-legacy-sid-history-on-tier-zero-o","displayName":"BloodHound Attack Path Finding - Legacy SID History on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0HasSIDHistory\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Legacy SID History on Tier Zero Objects","description":"BloodHound Attack Path Finding - Legacy SID History on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Legacy SID History on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-limited-ownership-privileges-on-t","displayName":"BloodHound Attack Path Finding - Limited Ownership Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0OwnsLimitedRights\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Limited Ownership Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - Limited Ownership Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Limited Ownership Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-logic-app-contributor-role-on-tie","displayName":"BloodHound Attack Path Finding - Logic App Contributor Role on Tier Zero Logic App","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0LogicAppContributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Logic App Contributor Role on Tier Zero Logic App","description":"BloodHound Attack Path Finding - Logic App Contributor Role on Tier Zero Logic App","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Logic App Contributor Role on Tier Zero Logic App"}
'@,
@'
{"id":"bloodhound-attack-path-finding-logons-from-tier-zero-users","displayName":"BloodHound Attack Path Finding - Logons From Tier Zero Users","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0Logins\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Logons From Tier Zero Users","description":"BloodHound Attack Path Finding - Logons From Tier Zero Users","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Logons From Tier Zero Users"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc","displayName":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC1 Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0ADCSESC1\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC1 Privileges","description":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC1 Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC1 Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-2","displayName":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC10 Scenario A Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC10a\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC10 Scenario A Privileges","description":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC10 Scenario A Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC10 Scenario A Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-3","displayName":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC13 Privileges Against Tier Zero Group","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC13\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC13 Privileges Against Tier Zero Group","description":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC13 Privileges Against Tier Zero Group","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non Tier Zero Principals With ADCS ESC13 Privileges Against Tier Zero Group"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-resource-assigned-t","displayName":"BloodHound Attack Path Finding - Non Tier Zero Resource Assigned to Tier Zero Service Principal","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureNonT0ManagedIdentityAssignment\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non Tier Zero Resource Assigned to Tier Zero Service Principal","description":"BloodHound Attack Path Finding - Non Tier Zero Resource Assigned to Tier Zero Service Principal","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non Tier Zero Resource Assigned to Tier Zero Service Principal"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-ad-user-synced-to-t","displayName":"BloodHound Attack Path Finding - Non-Tier Zero AD User Synced to Tier Zero Entra User","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureT0SyncedToEntraUser\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero AD User Synced to Tier Zero Entra User","description":"BloodHound Attack Path Finding - Non-Tier Zero AD User Synced to Tier Zero Entra User","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero AD User Synced to Tier Zero Entra User"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-computer-hosting-en","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Computer Hosting EnterpriseCA Trusted for NT Authentication","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0GoldenCert\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Computer Hosting EnterpriseCA Trusted for NT Authentication","description":"BloodHound Attack Path Finding - Non-Tier Zero Computer Hosting EnterpriseCA Trusted for NT Authentication","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Computer Hosting EnterpriseCA Trusted for NT Authentication"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-entra-user-synced-t","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Entra User Synced to Tier Zero AD User","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h)\n| where Finding == \"T0SyncedToADUser\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Entra User Synced to Tier Zero AD User","description":"BloodHound Attack Path Finding - Non-Tier Zero Entra User Synced to Tier Zero AD User","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Entra User Synced to Tier Zero AD User"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principal-can-grant","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero App Roles","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureT0MGGrantAppRoles\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero App Roles","description":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero App Roles","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero App Roles"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principal-can-grant-2","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero Entra ID Role","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureT0MGGrantRole\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero Entra ID Role","description":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero Entra ID Role","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principal Can Grant Tier Zero Entra ID Role"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principal-trusted-f","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principal Trusted for Unconstrained Delegation","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0CoerceToTGT\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principal Trusted for Unconstrained Delegation","description":"BloodHound Attack Path Finding - Non-Tier Zero Principal Trusted for Unconstrained Delegation","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principal Trusted for Unconstrained Delegation"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-4","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC10 Scenario B Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC10b\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC10 Scenario B Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC10 Scenario B Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC10 Scenario B Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-5","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC3 Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC3\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC3 Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC3 Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC3 Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-6","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC4 Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC4\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC4 Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC4 Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC4 Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-7","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario A Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC6a\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario A Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario A Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario A Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-8","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario B Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC6b\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario B Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario B Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC6 Scenario B Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-9","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario A Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC9a\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario A Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario A Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario A Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-10","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario B Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ADCSESC9b\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario B Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario B Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With ADCS ESC9 Scenario B Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-non-tier-zero-principals-with-dcs","displayName":"BloodHound Attack Path Finding - Non-Tier Zero Principals With DCSync Privileges","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"NonT0DCSyncers\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Non-Tier Zero Principals With DCSync Privileges","description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With DCSync Privileges","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Non-Tier Zero Principals With DCSync Privileges"}
'@,
@'
{"id":"bloodhound-attack-path-finding-owner-role-on-tier-zero-resource","displayName":"BloodHound Attack Path Finding - Owner Role on Tier Zero Resource","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0Owner\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Owner Role on Tier Zero Resource","description":"BloodHound Attack Path Finding - Owner Role on Tier Zero Resource","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Owner Role on Tier Zero Resource"}
'@,
@'
{"id":"bloodhound-attack-path-finding-ownership-of-tier-zero-principal","displayName":"BloodHound Attack Path Finding - Ownership of Tier Zero Principal","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0Owns\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Ownership of Tier Zero Principal","description":"BloodHound Attack Path Finding - Ownership of Tier Zero Principal","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Ownership of Tier Zero Principal"}
'@,
@'
{"id":"bloodhound-attack-path-finding-ownership-privileges-on-tier-zero","displayName":"BloodHound Attack Path Finding - Ownership Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0Owns\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Ownership Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - Ownership Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Ownership Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-ps-remote-users-on-tier-zero-comp","displayName":"BloodHound Attack Path Finding - PS Remote Users on Tier Zero Computers","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0PSRemote\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - PS Remote Users on Tier Zero Computers","description":"BloodHound Attack Path Finding - PS Remote Users on Tier Zero Computers","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - PS Remote Users on Tier Zero Computers"}
'@,
@'
{"id":"bloodhound-attack-path-finding-rdp-users-on-tier-zero-computers","displayName":"BloodHound Attack Path Finding - RDP Users on Tier Zero Computers","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0RDP\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - RDP Users on Tier Zero Computers","description":"BloodHound Attack Path Finding - RDP Users on Tier Zero Computers","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - RDP Users on Tier Zero Computers"}
'@,
@'
{"id":"bloodhound-attack-path-finding-read-gmsa-password-privileges-on","displayName":"BloodHound Attack Path Finding - Read GMSA Password Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"T0ReadGMSA\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Read GMSA Password Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - Read GMSA Password Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Read GMSA Password Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-readlapspassword-privileges-on-ti","displayName":"BloodHound Attack Path Finding - ReadLapsPassword Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0ReadLAPS\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - ReadLapsPassword Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - ReadLapsPassword Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - ReadLapsPassword Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-reset-a-tier-zero-user-s-password","displayName":"BloodHound Attack Path Finding - Reset a Tier Zero User's Password","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0ResetPassword\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Reset a Tier Zero User's Password","description":"BloodHound Attack Path Finding - Reset a Tier Zero User's Password","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Reset a Tier Zero User's Password"}
'@,
@'
{"id":"bloodhound-attack-path-finding-sql-admin-users-on-tier-zero-comp","displayName":"BloodHound Attack Path Finding - SQL Admin Users on Tier Zero Computers","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0SQLAdmin\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - SQL Admin Users on Tier Zero Computers","description":"BloodHound Attack Path Finding - SQL Admin Users on Tier Zero Computers","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - SQL Admin Users on Tier Zero Computers"}
'@,
@'
{"id":"bloodhound-attack-path-finding-synclapspassword-privileges-on-ti","displayName":"BloodHound Attack Path Finding - SyncLapsPassword Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0SyncLAPSPassword\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - SyncLapsPassword Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - SyncLapsPassword Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - SyncLapsPassword Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-tier-zero-computer-vulnerable-to","displayName":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to ADCS (ESC8) Attack","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0CoerceAndRelayNTLMToADCS\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to ADCS (ESC8) Attack","description":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to ADCS (ESC8) Attack","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to ADCS (ESC8) Attack"}
'@,
@'
{"id":"bloodhound-attack-path-finding-tier-zero-computer-vulnerable-to-2","displayName":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAP Attack","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0CoerceAndRelayNTLMToLDAP\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAP Attack","description":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAP Attack","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAP Attack"}
'@,
@'
{"id":"bloodhound-attack-path-finding-tier-zero-computer-vulnerable-to-3","displayName":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAPS Attack","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0CoerceAndRelayNTLMToLDAPS\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAPS Attack","description":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAPS Attack","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Tier Zero Computer Vulnerable to Coercion-Based NTLM Relay to LDAPS Attack"}
'@,
@'
{"id":"bloodhound-attack-path-finding-tier-zero-group-control-via-ms-gr","displayName":"BloodHound Attack Path Finding - Tier Zero Group Control via MS Graph App Role","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureT0MGAddMember\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Tier Zero Group Control via MS Graph App Role","description":"BloodHound Attack Path Finding - Tier Zero Group Control via MS Graph App Role","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Tier Zero Group Control via MS Graph App Role"}
'@,
@'
{"id":"bloodhound-attack-path-finding-tier-zero-service-principal-contr","displayName":"BloodHound Attack Path Finding - Tier Zero Service Principal Control via MS Graph App Role","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) \n| where Finding == \"AzureT0MGAddSecret\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Tier Zero Service Principal Control via MS Graph App Role","description":"BloodHound Attack Path Finding - Tier Zero Service Principal Control via MS Graph App Role","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Tier Zero Service Principal Control via MS Graph App Role"}
'@,
@'
{"id":"bloodhound-attack-path-finding-tier-zero-smsa-installed-on-non-t","displayName":"BloodHound Attack Path Finding - Tier Zero SMSA Installed on Non-Tier Zero Computer","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0DumpSMSA\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Tier Zero SMSA Installed on Non-Tier Zero Computer","description":"BloodHound Attack Path Finding - Tier Zero SMSA Installed on Non-Tier Zero Computer","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Tier Zero SMSA Installed on Non-Tier Zero Computer"}
'@,
@'
{"id":"bloodhound-attack-path-finding-user-access-admin-role-on-tier-ze","displayName":"BloodHound Attack Path Finding - User Access Admin Role on Tier Zero Resource","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0UserAccessAdministrator\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - User Access Admin Role on Tier Zero Resource","description":"BloodHound Attack Path Finding - User Access Admin Role on Tier Zero Resource","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - User Access Admin Role on Tier Zero Resource"}
'@,
@'
{"id":"bloodhound-attack-path-finding-vm-admin-login-role-on-tier-zero","displayName":"BloodHound Attack Path Finding - VM Admin Login Role on Tier Zero System","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0VMAdminLogin\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - VM Admin Login Role on Tier Zero System","description":"BloodHound Attack Path Finding - VM Admin Login Role on Tier Zero System","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - VM Admin Login Role on Tier Zero System"}
'@,
@'
{"id":"bloodhound-attack-path-finding-vm-contributor-role-on-tier-zero","displayName":"BloodHound Attack Path Finding - VM Contributor Role on Tier Zero System","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0VMContributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - VM Contributor Role on Tier Zero System","description":"BloodHound Attack Path Finding - VM Contributor Role on Tier Zero System","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - VM Contributor Role on Tier Zero System"}
'@,
@'
{"id":"bloodhound-attack-path-finding-website-contributor-role-on-tier","displayName":"BloodHound Attack Path Finding - Website Contributor Role on Tier Zero Resource","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"AzureT0WebsiteContributor\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Website Contributor Role on Tier Zero Resource","description":"BloodHound Attack Path Finding - Website Contributor Role on Tier Zero Resource","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Website Contributor Role on Tier Zero Resource"}
'@,
@'
{"id":"bloodhound-attack-path-finding-write-account-restrictions-privil","displayName":"BloodHound Attack Path Finding - Write Account Restrictions Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0WriteAccountRestrictions\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - Write Account Restrictions Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - Write Account Restrictions Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - Write Account Restrictions Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-writedacl-privileges-on-tier-zero","displayName":"BloodHound Attack Path Finding - WriteDacl Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0WriteDACL\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - WriteDacl Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - WriteDacl Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - WriteDacl Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-writegplink-privileges-on-tier-ze","displayName":"BloodHound Attack Path Finding - WriteGpLink Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0WriteGPLink\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - WriteGpLink Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - WriteGpLink Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - WriteGpLink Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-writeowner-privileges-on-tier-zer","displayName":"BloodHound Attack Path Finding - WriteOwner Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0WriteOwner\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - WriteOwner Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - WriteOwner Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - WriteOwner Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-writeownerlimitedrights-privilege","displayName":"BloodHound Attack Path Finding - WriteOwnerLimitedRights Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0WriteOwnerLimitedRights\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - WriteOwnerLimitedRights Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - WriteOwnerLimitedRights Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - WriteOwnerLimitedRights Privileges on Tier Zero Objects"}
'@,
@'
{"id":"bloodhound-attack-path-finding-writeserviceprincipalname-privile","displayName":"BloodHound Attack Path Finding - WriteServicePrincipalName Privileges on Tier Zero Objects","status":"enabled","queryCondition":{"queryText":"BHEAttackPathsData_CL | where TimeGenerated > ago(1h) | where Finding == \"T0WriteSPN\""},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"BloodHound Attack Path Finding - WriteServicePrincipalName Privileges on Tier Zero Objects","description":"BloodHound Attack Path Finding - WriteServicePrincipalName Privileges on Tier Zero Objects","severity":"medium","entityMappings":{"urls":[{"addressColumn":"domain_name"}]},"customDetails":{"Description":"ShortDescription","Remediation":"ShortRemediation"}}},"description":"BloodHound Attack Path Finding - WriteServicePrincipalName Privileges on Tier Zero Objects"}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'BHEAttackPathsData_CL' = @(102, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"bloodhound-attack-path-finding-add-key-credential-link-privilege","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-add-member-privileges-on-tier-zer","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-add-members-to-tier-zero-group","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-add-owner-to-tier-zero-object-via","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-add-resource-based-constrained-de","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-add-secret-to-tier-zero-principal","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-addowner-role-on-tier-zero-resour","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-addself-privilege-on-tier-zero-se","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-admins-on-tier-zero-computers","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-aks-contributor-role-on-tier-zero","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-allextended-privileges-on-tier-ze","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-app-admin-control-of-tier-zero-pr","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-as-rep-roastable-user-accounts","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-avere-contributor-role-on-tier-ze","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-cloud-app-admin-over-tier-zero-pr","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-command-execution-on-tier-zero-vi","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-computers-vulnerable-to-coercion","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-constrained-delegation-on-tier-ze","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-contributor-role-on-tier-zero-aut","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-contributor-role-on-tier-zero-res","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-dcom-users-on-tier-zero-computers","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-forcechangepassword-privileges-on","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-genericall-privileges-on-tier-zer","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-genericwrite-privileges-on-tier-z","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-get-certifcates-on-tier-zero-key","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-get-keys-on-tier-zero-key-vault","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-get-secrets-on-tier-zero-key-vaul","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-kerberoastable-user-accounts","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-kerberos-delegation-on-tier-zero","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-key-vault-contributor-role-on-tie","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-group-with-synclaps","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-in-dcom-user","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-in-local-adm","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-in-ps-remote","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-in-sql-admin","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-add-key","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-add-mem","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-add-sel","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-all-ext","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-forcech","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-generic","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-generic-2","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-limited","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-ownersh","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-rdp-acc","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-read-gm","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-read-la","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-resourc","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-writeac","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-writeda","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-writegp","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-writeow","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-writeow-2","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-large-default-groups-with-writese","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-legacy-sid-history-on-tier-zero-o","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-limited-ownership-privileges-on-t","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-logic-app-contributor-role-on-tie","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-logons-from-tier-zero-users","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-2","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-3","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-resource-assigned-t","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-ad-user-synced-to-t","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-computer-hosting-en","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-entra-user-synced-t","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principal-can-grant","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principal-can-grant-2","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principal-trusted-f","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-4","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-5","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-6","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-7","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-8","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-9","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-adc-10","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-non-tier-zero-principals-with-dcs","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-owner-role-on-tier-zero-resource","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-ownership-of-tier-zero-principal","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-ownership-privileges-on-tier-zero","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-ps-remote-users-on-tier-zero-comp","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-rdp-users-on-tier-zero-computers","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-read-gmsa-password-privileges-on","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-readlapspassword-privileges-on-ti","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-reset-a-tier-zero-user-s-password","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-sql-admin-users-on-tier-zero-comp","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-synclapspassword-privileges-on-ti","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-tier-zero-computer-vulnerable-to","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-tier-zero-computer-vulnerable-to-2","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-tier-zero-computer-vulnerable-to-3","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-tier-zero-group-control-via-ms-gr","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-tier-zero-service-principal-contr","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-tier-zero-smsa-installed-on-non-t","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-user-access-admin-role-on-tier-ze","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-vm-admin-login-role-on-tier-zero","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-vm-contributor-role-on-tier-zero","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-website-contributor-role-on-tier","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-write-account-restrictions-privil","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-writedacl-privileges-on-tier-zero","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-writegplink-privileges-on-tier-ze","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-writeowner-privileges-on-tier-zer","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-writeownerlimitedrights-privilege","guid":"","id":"","on":true},{"ruleId":"bloodhound-attack-path-finding-writeserviceprincipalname-privile","guid":"","id":"","on":true}]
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
