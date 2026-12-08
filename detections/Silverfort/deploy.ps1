# IT Professor rule converter: 20 custom detection rules for Microsoft Defender XDR.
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
{"id":"silverfort-as-rep-roasting","displayName":"Silverfort - AS-REP roasting","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"AsRepRoasting\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - AS-REP roasting","description":"Identifies Silverfort incidents involving AS-REQ messages accepted by a domain controller without pre-authentication. This behavior may indicate collection of AS-REP responses for offline password cracking.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1558","subTechniques":["T1558.004"]}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving AS-REQ messages accepted by a domain controller without pre-authentication. This behavior may indicate collection of AS-REP responses for offline password cracking."}
'@,
@'
{"id":"silverfort-authentication-input-injection","displayName":"Silverfort - Authentication input injection","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"PayloadInjection\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Authentication input injection","description":"Identifies Silverfort incidents involving anomalous username inputs, such as unusually long values or special-character patterns. These inputs may indicate an attempt to inject a malicious payload during authentication.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving anomalous username inputs, such as unusually long values or special-character patterns. These inputs may indicate an attempt to inject a malicious payload during authentication."}
'@,
@'
{"id":"silverfort-certifried-incident","displayName":"Silverfort - Certifried Incident","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog \n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"Certifried\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Certifried Incident","description":"Identifies Silverfort incidents involving abuse of Active Directory Certificate Services associated with Certifried. This behavior may allow an attacker to escalate privileges and impersonate an account in the domain.","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1068"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}]}}},"description":"Identifies Silverfort incidents involving abuse of Active Directory Certificate Services associated with Certifried. This behavior may allow an attacker to escalate privileges and impersonate an account in the domain."}
'@,
@'
{"id":"silverfort-credential-scanning","displayName":"Silverfort - Credential scanning","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"CredentialScanning\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Credential scanning","description":"Identifies Silverfort incidents involving multiple failed logon attempts to the same server from different accounts within a short period. This behavior may indicate credential scanning or brute-force activity.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1110"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving multiple failed logon attempts to the same server from different accounts within a short period. This behavior may indicate credential scanning or brute-force activity."}
'@,
@'
{"id":"silverfort-denied-mfa-with-risk-indicators","displayName":"Silverfort - Denied MFA with risk indicators","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"SuspiciousDeniedMfa\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Denied MFA with risk indicators","description":"Identifies Silverfort incidents involving denied MFA requests accompanied by additional risk indicators, such as a new host or impossible travel. This behavior may indicate a user rejecting an unauthorized authentication attempt.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1621"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving denied MFA requests accompanied by additional risk indicators, such as a new host or impossible travel. This behavior may indicate a user rejecting an unauthorized authentication attempt."}
'@,
@'
{"id":"silverfort-domain-controller-log-cleared","displayName":"Silverfort - Domain controller log cleared","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"SecurityLogCleared\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Domain controller log cleared","description":"Identifies Silverfort incidents involving a security log being cleared on a domain controller. Clearing this log may remove evidence of account activity and indicate an attempt to evade investigation.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1070","subTechniques":["T1070.001"]}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving a security log being cleared on a domain controller. Clearing this log may remove evidence of account activity and indicate an attempt to evade investigation."}
'@,
@'
{"id":"silverfort-impossible-travel","displayName":"Silverfort - Impossible travel","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"ImpossibleTravel\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Impossible travel","description":"Identifies Silverfort incidents involving logons from distant locations within a short period. This behavior may indicate use of compromised credentials.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving logons from distant locations within a short period. This behavior may indicate use of compromised credentials."}
'@,
@'
{"id":"silverfort-kerberoasting","displayName":"Silverfort - Kerberoasting","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"Kerberoasting\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Kerberoasting","description":"Identifies Silverfort incidents involving requests for weakly encrypted service tickets. This behavior may indicate service principal name ticket harvesting for offline password cracking.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1558","subTechniques":["T1558.003"]}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving requests for weakly encrypted service tickets. This behavior may indicate service principal name ticket harvesting for offline password cracking."}
'@,
@'
{"id":"silverfort-kerberos-checksum-mismatch","displayName":"Silverfort - Kerberos checksum mismatch","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"BadChecksum\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Kerberos checksum mismatch","description":"Identifies Silverfort incidents involving Kerberos authentication failures caused by checksum mismatches. This behavior may indicate tampering or forged authentication packets.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1558"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving Kerberos authentication failures caused by checksum mismatches. This behavior may indicate tampering or forged authentication packets."}
'@,
@'
{"id":"silverfort-lateral-movement","displayName":"Silverfort - Lateral movement","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"LateralMovement\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Lateral movement","description":"Identifies Silverfort incidents involving sequential authentications between different systems. This behavior may indicate an attacker progressing through the network after compromising an account.","severity":"high","tactics":[{"tactic":"LateralMovement","techniques":[{"technique":"T1021"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving sequential authentications between different systems. This behavior may indicate an attacker progressing through the network after compromising an account."}
'@,
@'
{"id":"silverfort-lateral-movement-target-discovery","displayName":"Silverfort - Lateral movement target discovery","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"WhiteCane\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Lateral movement target discovery","description":"Identifies Silverfort incidents involving bursts of authentications from one host to many other hosts. This behavior may indicate reconnaissance to identify targets for lateral movement.","severity":"high","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T1018"},{"technique":"T1046"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving bursts of authentications from one host to many other hosts. This behavior may indicate reconnaissance to identify targets for lateral movement."}
'@,
@'
{"id":"silverfort-log4shell-incident","displayName":"Silverfort - Log4Shell Incident","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog \n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"Log4Shell\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Log4Shell Incident","description":"Identifies Silverfort incidents associated with exploitation of the Log4Shell vulnerability in Log4j. Specially crafted log messages may allow an attacker to run arbitrary code on an affected system.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}]}}},"description":"Identifies Silverfort incidents associated with exploitation of the Log4Shell vulnerability in Log4j. Specially crafted log messages may allow an attacker to run arbitrary code on an affected system."}
'@,
@'
{"id":"silverfort-malicious-ipaddress-authentication","displayName":"Silverfort - Malicious IPAddress authentication","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"MaliciousIp\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Malicious IPAddress authentication","description":"Identifies Silverfort incidents involving authentications from IP addresses flagged as malicious. This behavior may indicate access from attacker-controlled infrastructure.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving authentications from IP addresses flagged as malicious. This behavior may indicate access from attacker-controlled infrastructure."}
'@,
@'
{"id":"silverfort-nopacbreach-incident","displayName":"Silverfort - NoPacBreach Incident","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog \n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"NoPacBreach\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - NoPacBreach Incident","description":"Identifies Silverfort incidents associated with exploitation of the NoPac vulnerabilities in Active Directory. This behavior may allow an attacker to escalate privileges and compromise the domain.","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1068"},{"technique":"T1548"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}]}}},"description":"Identifies Silverfort incidents associated with exploitation of the NoPac vulnerabilities in Active Directory. This behavior may allow an attacker to escalate privileges and compromise the domain."}
'@,
@'
{"id":"silverfort-ntds-dit-extraction","displayName":"Silverfort - NTDS.dit extraction","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"NtdsDitDump\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - NTDS.dit extraction","description":"Identifies Silverfort incidents involving potential extraction of the NTDS.dit Active Directory database. Access to this database may expose domain account password hashes for credential theft.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1003","subTechniques":["T1003.003"]}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving potential extraction of the NTDS.dit Active Directory database. Access to this database may expose domain account password hashes for credential theft."}
'@,
@'
{"id":"silverfort-privileged-group-membership-addition","displayName":"Silverfort - Privileged group membership addition","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"PrivilegedGroupMemberAddition\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Privileged group membership addition","description":"Identifies Silverfort incidents involving an account being added to a privileged group. An unexpected membership change may grant elevated access and indicate privilege escalation or persistence.","severity":"high","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1098","subTechniques":["T1098.007"]}]},{"tactic":"PrivilegeEscalation"}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving an account being added to a privileged group. An unexpected membership change may grant elevated access and indicate privilege escalation or persistence."}
'@,
@'
{"id":"silverfort-remote-service-installation","displayName":"Silverfort - Remote service installation","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"RemoteServiceInstallation\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Remote service installation","description":"Identifies Silverfort incidents involving creation of new system services on a host. This behavior may indicate remote code execution using tools such as PsExec or PAExec.","severity":"high","tactics":[{"tactic":"Execution","techniques":[{"technique":"T1569","subTechniques":["T1569.002"]}]},{"tactic":"Persistence","techniques":[{"technique":"T1543","subTechniques":["T1543.003"]}]},{"tactic":"PrivilegeEscalation"}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving creation of new system services on a host. This behavior may indicate remote code execution using tools such as PsExec or PAExec."}
'@,
@'
{"id":"silverfort-repeated-denied-mfa-prompts","displayName":"Silverfort - Repeated denied MFA prompts","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"MfaRequestGeneration\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - Repeated denied MFA prompts","description":"Identifies Silverfort incidents involving repeated denied MFA prompts. This behavior may indicate an attacker attempting to coerce a user into approving an authentication request.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1621"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving repeated denied MFA prompts. This behavior may indicate an attacker attempting to coerce a user into approving an authentication request."}
'@,
@'
{"id":"silverfort-smb-share-enumeration","displayName":"Silverfort - SMB share enumeration","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog\n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"SmbEnumeration\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend IncidentKind = coalesce(tostring(IncidentData.data.kind), tostring(IncidentData.kind))\n| extend IncidentId = tostring(coalesce(IncidentData.data.id, IncidentData.id))\n| extend IncidentSummary = tostring(coalesce(IncidentData.data.summary, IncidentData.summary))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)\n| extend SourceHost = coalesce(\n    tostring(IncidentData.data.sources[0].displayName),\n    tostring(IncidentData.sources[0].displayName)\n)\n| extend DestinationHost = coalesce(\n    tostring(IncidentData.data.destinations[0].displayName),\n    tostring(IncidentData.destinations[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - SMB share enumeration","description":"Identifies Silverfort incidents involving unusually frequent access to CIFS servers. This behavior may indicate reconnaissance of shared resources before lateral movement.","severity":"high","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T1135"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}],"hosts":[{"nameColumn":"SourceHost"},{"nameColumn":"DestinationHost"}]},"customDetails":{"IncidentReference":"IncidentId","IncidentKind":"IncidentKind","IncidentSummary":"IncidentSummary"}}},"description":"Identifies Silverfort incidents involving unusually frequent access to CIFS servers. This behavior may indicate reconnaissance of shared resources before lateral movement."}
'@,
@'
{"id":"silverfort-userbruteforce-incident","displayName":"Silverfort - UserBruteForce Incident","status":"enabled","queryCondition":{"queryText":"CommonSecurityLog \n| where DeviceVendor has 'Silverfort'\n| where DeviceProduct has 'Admin Console'\n| where DeviceEventClassID == \"NewIncident\"\n| where Message has \"UserBruteForce\"\n| extend IncidentData = parse_json(replace('^\"\"|\"\"$', '', Message))\n| extend UserName = coalesce(\n    tostring(IncidentData.data.users[0].samAccountName),\n    tostring(IncidentData.data.users[0].upn),\n    tostring(IncidentData.data.users[0].displayName),\n    tostring(IncidentData.users[0].displayName)\n)"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Silverfort - UserBruteForce Incident","description":"Identifies Silverfort incidents involving repeated attempts to authenticate to a user account. This behavior may indicate a brute-force attempt to gain unauthorized access.","severity":"high","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1110"}]}],"entityMappings":{"accounts":[{"nameColumn":"UserName"}]}}},"description":"Identifies Silverfort incidents involving repeated attempts to authenticate to a user account. This behavior may indicate a brute-force attempt to gain unauthorized access."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'CommonSecurityLog' = @(20, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"silverfort-as-rep-roasting","guid":"","id":"","on":true},{"ruleId":"silverfort-authentication-input-injection","guid":"","id":"","on":true},{"ruleId":"silverfort-certifried-incident","guid":"","id":"","on":true},{"ruleId":"silverfort-credential-scanning","guid":"","id":"","on":true},{"ruleId":"silverfort-denied-mfa-with-risk-indicators","guid":"","id":"","on":true},{"ruleId":"silverfort-domain-controller-log-cleared","guid":"","id":"","on":true},{"ruleId":"silverfort-impossible-travel","guid":"","id":"","on":true},{"ruleId":"silverfort-kerberoasting","guid":"","id":"","on":true},{"ruleId":"silverfort-kerberos-checksum-mismatch","guid":"","id":"","on":true},{"ruleId":"silverfort-lateral-movement","guid":"","id":"","on":true},{"ruleId":"silverfort-lateral-movement-target-discovery","guid":"","id":"","on":true},{"ruleId":"silverfort-log4shell-incident","guid":"","id":"","on":true},{"ruleId":"silverfort-malicious-ipaddress-authentication","guid":"","id":"","on":true},{"ruleId":"silverfort-nopacbreach-incident","guid":"","id":"","on":true},{"ruleId":"silverfort-ntds-dit-extraction","guid":"","id":"","on":true},{"ruleId":"silverfort-privileged-group-membership-addition","guid":"","id":"","on":true},{"ruleId":"silverfort-remote-service-installation","guid":"","id":"","on":true},{"ruleId":"silverfort-repeated-denied-mfa-prompts","guid":"","id":"","on":true},{"ruleId":"silverfort-smb-share-enumeration","guid":"","id":"","on":true},{"ruleId":"silverfort-userbruteforce-incident","guid":"","id":"","on":true}]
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
