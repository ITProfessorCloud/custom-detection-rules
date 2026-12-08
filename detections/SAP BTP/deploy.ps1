# IT Professor rule converter: 17 custom detection rules for Microsoft Defender XDR.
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
{"id":"sap-btp-audit-log-service-unavailable","displayName":"SAP BTP - Audit log service unavailable","status":"enabled","queryCondition":{"queryText":"// Configure the detection threshold (in minutes) - adjust based on your environment\nlet detection_threshold_in_minutes = 60;\n// Lookback period to identify known subaccounts\nlet lookback = 7d;\n// Get all known subaccounts and their last log time\nlet last_activity = SAPBTPAuditLog_CL\n    | where TimeGenerated > ago(lookback)\n    | summarize TimeGenerated = max(TimeGenerated), LastLogTime = max(TimeGenerated) by SubaccountName, Tenant;\n// Identify subaccounts with no recent activity exceeding the threshold\nlast_activity\n| where datetime_diff('minute', now(), LastLogTime) > detection_threshold_in_minutes\n| extend TimeSinceLastLog = datetime_diff('minute', now(), LastLogTime)\n| project \n    TimeGenerated, SubaccountName,\n    Tenant,\n    LastLogTime,\n    TimeSinceLastLog,\n    CloudApp = \"SAP BTP\""},"schedule":{"frequency":"PT1H","lookback":"P7D"},"detectionAction":{"alertTemplate":{"title":"SAP BTP: No audit logs received from {{SubaccountName}} for {{TimeSinceLastLog}} minutes","description":"The SAP BTP subaccount '{{SubaccountName}}' has not reported any audit logs since {{LastLogTime}}. Time without logs: {{TimeSinceLastLog}} minutes This could indicate: - Audit log service has been disabled (potential compromise to hide malicious activity) - Data connector authentication or connectivity issues - SAP BTP service availability problems Recommended actions: 1. Verify the audit log service status in SAP BTP cockpit 2. Check the data connector health in Microsoft Sentinel 3. Review any recent administrative changes to the subaccount 4. Investigate for potential unauthorized access or configuration changes","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562","subTechniques":["T1562.008"]}]}],"entityMappings":{"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"SubaccountName":"SubaccountName","Tenant":"Tenant","LastLogTime":"LastLogTime","TimeSinceLastLog":"TimeSinceLastLog"}}},"description":"Identifies SAP BTP subaccounts that have not reported audit logs for an unusual period. This could indicate that the audit log service has been disabled or tampered with, potentially by an attacker attempting to hide malicious activity. It may also indicate service key expiry or SAP BTP service availability problems."}
'@,
@'
{"id":"sap-btp-build-work-zone-unauthorized-access-and-role-tampering","displayName":"SAP BTP - Build Work Zone unauthorized access and role tampering","status":"enabled","queryCondition":{"queryText":"SAPBTPAuditLog_CL\n| extend LogMessage = coalesce(tostring(Message.message), tostring(Message.data), tostring(Message))\n| where LogMessage has_any (\"Unauthorized access to the oData service\", \n                            \"All roles for providerId\", \n                            \"All users for providerId\",\n                            \"were deleted successfully\",\n                            \"were removed successfully\")\n| extend EventCategory = case(\n    LogMessage contains \"Unauthorized access\", \"Unauthorized Access\",\n    LogMessage contains \"All roles\" or LogMessage contains \"All users\", \"Mass Deletion\",\n    \"Role Tampering\"\n)\n| extend MessageText = case(\n    LogMessage contains \"Unauthorized access to the oData service\", \"Unauthorized OData service access attempt\",\n    LogMessage contains \"All roles for providerId\" and LogMessage contains \"deleted\", \"Mass role deletion detected\",\n    LogMessage contains \"All users for providerId\" and LogMessage contains \"deleted\", \"Mass user deletion detected\",\n    LogMessage contains \"assignments were removed\", \"User/role assignments removed\",\n    \"Suspicious access control modification\"\n)\n| extend ProviderId = extract(@\"providerId\\s+(\\S+)\", 1, LogMessage)\n| project\n    TimeGenerated,\n    UserName,\n    MessageText,\n    EventCategory,\n    ProviderId,\n    Tenant,\n    CloudApp = \"SAP Build Work Zone Standard Edition\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP Build Work Zone: {{MessageText}}","description":"{{MessageText}} by {{UserName}} in tenant {{Tenant}}. This could indicate unauthorized access attempts or malicious removal of access controls.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]},{"tactic":"Persistence"},{"tactic":"DefenseEvasion","techniques":[{"technique":"T1070"}]},{"tactic":"Impact","techniques":[{"technique":"T1531"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"EventCategory":"EventCategory","ProviderId":"ProviderId"}}},"description":"Identifies unauthorized OData access attempts and mass role/user deletions in SAP Build Work Zone Standard Edition. These events may indicate an attacker accessing restricted resources or removing access controls to cover their tracks."}
'@,
@'
{"id":"sap-btp-cloud-identity-service-application-configuration-monitor","displayName":"SAP BTP - Cloud Identity Service application configuration monitor","status":"enabled","queryCondition":{"queryText":"SAPBTPAuditLog_CL\n| extend data_s = tostring(Message.data)\n| extend \n    action = extract(@\"action=\"\"([^\"\"]+)\"\"\", 1, data_s),\n    state = extract(@\"state=\"\"([^\"\"]+)\"\"\", 1, data_s),\n    objectType = extract(@\"objectType=\"\"([^\"\"]+)\"\"\", 1, data_s),\n    serviceProviderName = extract(@\"serviceProviderName=\"\"([^\"\"]+)\"\"\", 1, data_s),\n    ipAddress = extract(@\"ipAddress=\"\"([^\"\"]+)\"\"\", 1, data_s),\n    // Extract payload JSON for federation type\n    payloadJson = extract(@\"\\{\"\"payload\"\":\\{([^}]+)\\}\\}\", 1, data_s)\n| extend federationType = extract(@\"\"\"type\"\":\"\"([^\"\"]+)\"\"\", 1, payloadJson)\n| where objectType == \"ssoDomain\"\n| where state == \"successful\"\n| where action in (\"create\", \"update\", \"delete\")\n| extend MessageText = case(\n    action == \"create\", strcat(\"Application '\", serviceProviderName, \"' (\", federationType, \") was created\"),\n    action == \"update\", strcat(\"Application '\", serviceProviderName, \"' (\", federationType, \") was updated\"),\n    action == \"delete\", strcat(\"Application '\", serviceProviderName, \"' was deleted\"),\n    \"Unclassified operation on application\"\n)\n| project\n    TimeGenerated, UpdatedOn,\n    UserName,\n    MessageText,\n    ServiceProviderName = serviceProviderName,\n    FederationType = federationType,\n    Action = action,\n    Tenant,\n    ipAddress,\n    CloudApp = \"SAP Cloud Identity Service\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP Cloud Identity Service: {{MessageText}}","description":"{{MessageText}} by {{UserName}}. Identity provider name: {{ServiceProviderName}} This could indicate: - Legitimate administrative change to federated applications - Unauthorized application registration for persistent access - Rogue SAML/OIDC application added by attacker","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1606"},{"technique":"T1556"}]},{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1134"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ipAddress"}],"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"ServiceProviderName":"ServiceProviderName","FederationType":"FederationType","Action":"Action","SourceIP":"ipAddress"}}},"description":"Identifies CRUD operations on Application (SSO Domain/Service Provider) configurations within SAP Cloud Identity Service. This includes both SAML 2.0 and OpenID Connect applications. Unauthorized application creation could indicate an attacker establishing persistent access through a rogue federated application."}
'@,
@'
{"id":"sap-btp-cloud-integration-access-policy-tampering","displayName":"SAP BTP - Cloud Integration access policy tampering","status":"enabled","queryCondition":{"queryText":"let accessPolicyTypes = dynamic([\"Access Policy\", \"Artifact Reference\"]);\nlet monitoredActions = dynamic([\"Create\", \"Change\", \"Delete\"]);\nSAPBTPAuditLog_CL\n| where Category == \"audit.security-events\"\n| extend data_s = tostring(Message.data),\n         ipAddress = tostring(Message.ip)\n| extend parsedData = parse_json(data_s)\n| extend action = tostring(parsedData.action),\n         objectType = tostring(parsedData.objectType),\n         objectId = tostring(parsedData.objectId),\n         policyMessage = tostring(parsedData.attributes.message)\n| where objectType in (accessPolicyTypes)\n| where action in (monitoredActions)\n| extend normalizedAction = case(\n    action == \"Create\", \"created\",\n    action == \"Change\", \"modified\",\n    action == \"Delete\", \"deleted\",\n    action\n)\n| extend MessageText = case(\n    objectType == \"Access Policy\", strcat(\"Access policy '\", objectId, \"' was \", normalizedAction),\n    objectType == \"Artifact Reference\", strcat(\"Artifact reference '\", objectId, \"' was \", normalizedAction),\n    strcat(objectType, \" '\", objectId, \"' was \", normalizedAction)\n)\n| project\n    TimeGenerated, UpdatedOn,\n    UserName,\n    MessageText,\n    ObjectType = objectType,\n    ObjectId = objectId,\n    Action = action,\n    PolicyMessage = policyMessage,\n    Tenant,\n    ipAddress,\n    CloudApp = \"SAP Cloud Integration\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP Cloud Integration: {{MessageText}}","description":"{{MessageText}} by {{UserName}} from IP {{ipAddress}}. This could indicate: - Legitimate access policy administration - Unauthorized privilege escalation attempt - Attacker modifying security controls to access sensitive integrations","severity":"high","eventGroupingKind":"singleAlert","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1222"}]},{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1548"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ipAddress"}],"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"ObjectType":"ObjectType","ObjectId":"ObjectId","Action":"Action","PolicyMessage":"PolicyMessage","SourceIP":"ipAddress"}}},"description":"Identifies changes to access policies in SAP Cloud Integration. Access policies control authorization for integration artifacts, defining which users and roles can access specific integration flows and related content. Unauthorized access policy manipulation could indicate: - Attacker granting themselves access to sensitive integration artifacts - Removal of security controls to enable further malicious activity - Defense evasion by modifying artifact references to hide unauthorized access"}
'@,
@'
{"id":"sap-btp-cloud-integration-artifact-deployment","displayName":"SAP BTP - Cloud Integration artifact deployment","status":"enabled","queryCondition":{"queryText":"SAPBTPAuditLog_CL\n| where Category == \"audit.configuration\"\n| extend objectType = tostring(Message.object.type)\n| where objectType in (\"Deployment\", \"Undeployment\")\n| extend attributes = todynamic(Message.attributes)\n| mv-apply attr = attributes on (\n    summarize\n        SymbolicName = take_anyif(tostring(coalesce(attr.[\"new\"], attr.[\"old\"])), tostring(attr.name) == \"symbolicName\"),\n        ArtifactId = take_anyif(tostring(coalesce(attr.[\"new\"], attr.[\"old\"])), tostring(attr.name) == \"id\"),\n        ArtifactVersion = take_anyif(tostring(coalesce(attr.[\"new\"], attr.[\"old\"])), tostring(attr.name) == \"version\"),\n        DeployedBy = take_anyif(tostring(attr.[\"new\"]), tostring(attr.name) == \"deployedBy\"),\n        UndeployedBy = take_anyif(tostring(attr.[\"new\"]), tostring(attr.name) == \"undeployedBy\"),\n        Creator = take_anyif(tostring(coalesce(attr.[\"new\"], attr.[\"old\"])), tostring(attr.name) == \"creator\"),\n        TenantName = take_anyif(tostring(attr.[\"new\"]), tostring(attr.name) == \"tenantName\"),\n        RuntimeLocationId = take_anyif(tostring(coalesce(attr.[\"new\"], attr.[\"old\"])), tostring(attr.name) == \"runtimeLocationId\")\n)\n| extend Actor = case(\n    isnotempty(DeployedBy), DeployedBy,\n    isnotempty(UndeployedBy), UndeployedBy,\n    isnotempty(Creator), Creator,\n    \"\"\n)\n| extend ActionCategory = iff(objectType == \"Deployment\", \"Deploy\", \"Undeploy\"),\n         normalizedAction = iff(objectType == \"Deployment\", \"deployed\", \"undeployed\")\n| extend MessageText = strcat(\"Integration artifact '\", SymbolicName, \"' (version \", ArtifactVersion, \") was \", normalizedAction, \" in tenant \", TenantName)\n| extend AccountName = iff(Actor has \"@\", tostring(split(Actor, \"@\")[0]), \"\"),\n         UPNSuffix   = iff(Actor has \"@\", tostring(split(Actor, \"@\")[1]), \"\")\n| project\n    TimeGenerated, UpdatedOn,\n    Actor,\n    AccountName,\n    UPNSuffix,\n    MessageText,\n    ArtifactName = SymbolicName,\n    ArtifactId,\n    ArtifactVersion,\n    ActionCategory,\n    ObjectType = objectType,\n    TenantName,\n    RuntimeLocationId,\n    Tenant,\n    CloudApp = \"SAP Cloud Integration\""},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP Cloud Integration: {{MessageText}}","description":"{{MessageText}} by {{Actor}}. This could indicate: - Legitimate integration artifact deployment or maintenance - Unauthorized deployment of malicious integration code - Attacker undeploying security-relevant integrations","severity":"high","eventGroupingKind":"singleAlert","tactics":[{"tactic":"Execution","techniques":[{"technique":"T1059"}]},{"tactic":"Persistence","techniques":[{"technique":"T1546"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"ArtifactName":"ArtifactName","ArtifactId":"ArtifactId","ArtifactVersion":"ArtifactVersion","ActionCategory":"ActionCategory","TenantName":"TenantName","RuntimeLocationId":"RuntimeLocationId"}}},"description":"Identifies deployment and undeployment of integration artifacts in SAP Cloud Integration. Integration flows are executable code that can process, transform, and route data between systems. Unauthorized artifact deployment could indicate: - Attacker deploying malicious integration flows for data exfiltration - Deployment of rogue code for persistent access - Undeployment of critical integrations causing denial of service"}
'@,
@'
{"id":"sap-btp-cloud-integration-jdbc-data-source-changes","displayName":"SAP BTP - Cloud Integration JDBC data source changes","status":"enabled","queryCondition":{"queryText":"SAPBTPAuditLog_CL\n| where Category == \"audit.security-events\"\n| extend data_s = tostring(Message.data),\n         ipAddress = tostring(Message.ip)\n| extend parsedData = parse_json(data_s)\n| extend action = tostring(parsedData.action),\n         objectType = tostring(parsedData.objectType),\n         objectId = tostring(parsedData.objectId)\n| where objectType == \"Data Source\"\n| where action in (\"PasswordStore\", \"PasswordDelete\")\n| extend normalizedAction = case(\n    action == \"PasswordStore\", \"deployed\",\n    action == \"PasswordDelete\", \"undeployed\",\n    action\n)\n| extend MessageText = strcat(\"JDBC data source '\", objectId, \"' was \", normalizedAction)\n| project\n    TimeGenerated, UpdatedOn,\n    UserName,\n    MessageText,\n    DataSourceName = objectId,\n    Action = action,\n    Tenant,\n    ipAddress,\n    CloudApp = \"SAP Cloud Integration\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP Cloud Integration: {{MessageText}}","description":"{{MessageText}} by {{UserName}} from IP {{ipAddress}}. JDBC data sources contain database connection credentials. Changes to these configurations should be carefully reviewed. This could indicate: - Legitimate database configuration management - Unauthorized database connection configuration - Attacker establishing lateral movement paths to backend systems","severity":"high","eventGroupingKind":"singleAlert","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1552"}]},{"tactic":"LateralMovement","techniques":[{"technique":"T1021"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ipAddress"}],"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"DataSourceName":"DataSourceName","Action":"Action","SourceIP":"ipAddress"}}},"description":"Identifies deployment and undeployment of JDBC data source configurations in SAP Cloud Integration. JDBC data sources contain database connection credentials and configuration that enable integration flows to access backend databases. Unauthorized JDBC data source manipulation could indicate: - Attacker adding rogue database connections for data exfiltration - Credential theft by accessing stored database passwords - Modification of connection strings to redirect traffic to attacker-controlled systems"}
'@,
@'
{"id":"sap-btp-cloud-integration-package-import-or-transport","displayName":"SAP BTP - Cloud Integration package import or transport","status":"enabled","queryCondition":{"queryText":"let packageActions = dynamic([\"Package_Import_Started\", \"Package_Import_Completed\", \"Package_Transport_Started\", \"Package_Transport_Completed\", \"Artifact_Transport_Started\", \"Artifact_Transport_Completed\"]);\nSAPBTPAuditLog_CL\n| where Category == \"audit.security-events\"\n| extend data_s = tostring(Message.data),\n         ipAddress = tostring(Message.ip)\n| extend parsedData = parse_json(data_s)\n| extend action = tostring(parsedData.action),\n         objectType = tostring(parsedData.objectType),\n         objectId = tostring(parsedData.objectId)\n| where action in (packageActions)\n| extend operationType = case(\n    action contains \"Import\", \"Import\",\n    action contains \"Transport\", \"Transport\",\n    \"Unknown\"\n),\noperationStatus = case(\n    action endswith \"Started\", \"Started\",\n    action endswith \"Completed\", \"Completed\",\n    \"Unknown\"\n)\n| extend MessageText = strcat(objectType, \" '\", objectId, \"' \", tolower(operationType), \" \", tolower(operationStatus))\n| project\n    TimeGenerated, UpdatedOn,\n    UserName,\n    MessageText,\n    ObjectType = objectType,\n    ObjectId = objectId,\n    Action = action,\n    OperationType = operationType,\n    OperationStatus = operationStatus,\n    Tenant,\n    ipAddress,\n    CloudApp = \"SAP Cloud Integration\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP Cloud Integration: {{MessageText}}","description":"{{MessageText}} by {{UserName}} from IP {{ipAddress}}. This could indicate: - Legitimate package management and deployment - Import of malicious integration content from untrusted sources - Unauthorized transport of artifacts between environments","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1195"}]},{"tactic":"Persistence","techniques":[{"technique":"T1546"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ipAddress"}],"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"ObjectType":"ObjectType","ObjectId":"ObjectId","Action":"Action","OperationType":"OperationType","OperationStatus":"OperationStatus","SourceIP":"ipAddress"}}},"description":"Identifies import and transport operations for integration packages and artifacts in SAP Cloud Integration. Packages contain integration flows, mappings, scripts, and other artifacts that can be imported from external sources or transported between tenants. Unauthorized package operations could indicate: - Supply chain attack through malicious package import - Lateral movement between environments via artifact transport - Introduction of backdoors or rogue integration logic"}
'@,
@'
{"id":"sap-btp-cloud-integration-tampering-with-security-material","displayName":"SAP BTP - Cloud Integration tampering with security material","status":"enabled","queryCondition":{"queryText":"let securityMaterialTypes = dynamic([\"Credential\", \"X.509 Certificate\", \"X.509 Key-Pair\", \"PGP Public Keys\", \"PGP Secret Keys\"]);\nlet keystoreActions = dynamic([\"Create\", \"Update\", \"Change\", \"Delete\"]);\nSAPBTPAuditLog_CL\n| where Category == \"audit.security-events\"\n| extend data_s = tostring(Message.data),\n         ipAddress = tostring(Message.ip)\n| extend parsedData = parse_json(data_s)\n| extend action = tostring(parsedData.action),\n         objectType = tostring(parsedData.objectType),\n         objectId = tostring(parsedData.objectId),\n         keystoreName = tostring(parsedData.attributes[\"Keystore Name\"])\n| where objectType in (securityMaterialTypes)\n| where \n    (objectType == \"Credential\" and action in (\"PasswordStore\", \"PasswordUpdate\", \"PasswordDelete\"))\n    or \n    (objectType != \"Credential\" and action in (keystoreActions))\n| extend normalizedAction = case(\n    action == \"PasswordStore\", \"created\",\n    action == \"PasswordUpdate\", \"updated\",\n    action == \"PasswordDelete\", \"deleted\",\n    action == \"Create\", \"created\",\n    action == \"Update\", \"updated\",\n    action == \"Change\", \"changed\",\n    action == \"Delete\", \"deleted\",\n    action\n)\n| extend MessageText = case(\n    objectType == \"Credential\", strcat(\"Security credential '\", objectId, \"' was \", normalizedAction),\n    isnotempty(keystoreName), strcat(objectType, \" '\", objectId, \"' was \", normalizedAction, \" in keystore '\", keystoreName, \"'\"),\n    strcat(objectType, \" '\", objectId, \"' was \", normalizedAction)\n)\n| project\n    TimeGenerated, UpdatedOn,\n    UserName,\n    MessageText,\n    ObjectType = objectType,\n    ObjectId = objectId,\n    Action = action,\n    NormalizedAction = normalizedAction,\n    KeystoreName = keystoreName,\n    Tenant,\n    ipAddress,\n    CloudApp = \"SAP Cloud Integration\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP Cloud Integration: {{MessageText}}","description":"{{MessageText}} by {{UserName}} from IP {{ipAddress}}. This could indicate: - Legitimate security material management - Unauthorized credential or certificate manipulation - Attacker tampering with security artifacts to gain access or cover tracks","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1552"}]},{"tactic":"DefenseEvasion","techniques":[{"technique":"T1070"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"ips":[{"addressColumn":"ipAddress"}],"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"ObjectType":"ObjectType","ObjectId":"ObjectId","Action":"Action","KeystoreName":"KeystoreName","SourceIP":"ipAddress"}}},"description":"Identifies operations on security material (credentials, certificates, and keys) within SAP Cloud Integration. This includes credentials (passwords/secrets), X.509 certificates and key pairs, and PGP keys. Unauthorized manipulation of security material could indicate an attacker attempting to: - Gain access to external systems using stored credentials - Intercept or tamper with encrypted communications - Establish persistence through certificate manipulation - Cover tracks by deleting security artifacts"}
'@,
@'
{"id":"sap-btp-failed-access-attempts-across-multiple-bas-subaccounts","displayName":"SAP BTP - Failed access attempts across multiple BAS subaccounts","status":"enabled","queryCondition":{"queryText":"let subaccount_detection_threshold = 3;\nSAPBTPAuditLog_CL | where TimeGenerated > ago(1h)\n| where Category == \"audit.security-events\" and Message has \"Unauthorized access attempt\"\n| summarize TimeGenerated = max(TimeGenerated), Start=min(UpdatedOn), End=max(UpdatedOn), Tenants = make_set(Tenant, 100) by UserName\n| where array_length(Tenants) > subaccount_detection_threshold\n| project TimeGenerated, Start, End, UserName, Tenants, CloudApp = \"SAP BTP\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"SAP BTP - Unauthorized access attempt to multiple tenants","description":"{{UserName}} attempted, and failed, to log into multiple Business Application Studio dev spaces. Tenants accessed: {{Tenants}}","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]},{"tactic":"Discovery","techniques":[{"technique":"T1526"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}]}}},"description":"Identifies failed Business Application Studio access attempts over a predefined number of subaccounts."}
'@,
@'
{"id":"sap-btp-malware-detected-in-bas-dev-space","displayName":"SAP BTP - Malware detected in BAS dev space","status":"enabled","queryCondition":{"queryText":"SAPBTPAuditLog_CL\n| where Message has \"malware\"\n| extend MessageData = parse_json(tostring(Message.data))\n| extend MalwareData = parse_json(tostring(MessageData.message))\n| extend\n    ClusterID = tostring(MessageData.clusterID),\n    WorkspaceID = tostring(MessageData.wsID),\n    DevSpaceId = tostring(MalwareData.dev_space_id),\n    User = tostring(MalwareData.user),\n    Malware = strcat_array(MalwareData.findings, \", \"),\n    MessageText = tostring(MalwareData.message)\n| extend\n    AccountName = tostring(split(User, '@')[0]),\n    UPNSuffix = tostring(split(User, '@')[1])\n| where isnotempty(User) and isnotempty(Malware)\n| project\n    TimeGenerated, UpdatedOn,\n    ClusterID,\n    WorkspaceID,\n    DevSpaceId,\n    MessageText,\n    User,\n    Malware,\n    Tenant,\n    SpaceId,\n    Category,\n    CloudApp = \"SAP BTP\",\n    AccountName,\n    UPNSuffix"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP BTP - Malware detected in Business Apps Studio dev space","description":"Malware was found in the following subaccount: {{Tenant}}","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"ResourceDevelopment","techniques":[{"technique":"T1584"},{"technique":"T0873"}]},{"tactic":"Execution","techniques":[{"technique":"T1072"}]},{"tactic":"Persistence"}],"entityMappings":{"cloudApplications":[{"nameColumn":"CloudApp"}],"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}]}}},"description":"Identifies instances of malware detected using SAP internal malware agent within Business Application Studio dev spaces."}
'@,
@'
{"id":"sap-btp-mass-user-deletion-in-a-sub-account","displayName":"SAP BTP - Mass user deletion in a sub account","status":"enabled","queryCondition":{"queryText":"let bulk_delete_threshold = 10;\nSAPBTPAuditLog_CL | where TimeGenerated > ago(1h)\n| where isnotnull(Message.object)\n| where Message.object has \"scim user\" and Message.object has \"DELETE\"\n| mv-expand Attributes = Message.attributes\n| where isnotempty(Attributes.old)\n| extend DeletedUserName = tostring(parse_json(tostring(Attributes.old)).userName)\n| where isnotempty(DeletedUserName)\n| summarize\n    TimeGenerated = max(TimeGenerated), Start = min(UpdatedOn),\n    End = max(UpdatedOn),\n    DeletedUsers = make_set(DeletedUserName, 100)\n    by UserName, Tenant, SpaceId\n| where array_length(DeletedUsers) > bulk_delete_threshold\n| project TimeGenerated, Start, End, UserName, DeletedUsers, Tenant, SpaceId, CloudApp = \"SAP BTP\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"SAP BTP - Mass user deletion in a sub account","description":"Identifies user account deletion activity where the amount of deleted users exceeds a predefined threshold.","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1531"},{"technique":"T1485"},{"technique":"T1489"},{"technique":"T0813"},{"technique":"T0826"},{"technique":"T0827"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}]}}},"description":"Identifies user account deletion activity where the amount of deleted users exceeds a predefined threshold."}
'@,
@'
{"id":"sap-btp-mass-user-deletion-in-cloud-identity-service","displayName":"SAP BTP - Mass user deletion in Cloud Identity Service","status":"enabled","queryCondition":{"queryText":"let bulk_delete_threshold = 10;\nSAPBTPAuditLog_CL | where TimeGenerated > ago(1h)\n| extend data_s = tostring(Message.data)\n| extend action = extract(@\"action=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         objectType = extract(@\"objectType=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         impactedUser = extract(@\"serviceProviderName=\"\"([^\"\"]+)\"\"\", 1, data_s)\n| where action == \"delete\"\n| where objectType == \"authorization\"\n| where isnotempty(impactedUser)\n| summarize\n    TimeGenerated = max(TimeGenerated), Start = min(UpdatedOn),\n    End = max(UpdatedOn),\n    DeleteCount = count(),\n    DeletedUsers = make_set(impactedUser, 100)\n    by UserName, Tenant, SpaceId\n| where array_length(DeletedUsers) > bulk_delete_threshold\n| project TimeGenerated, Start, End, UserName, DeletedUsers, DeleteCount, Tenant, SpaceId, CloudApp = \"SAP BTP\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"SAP BTP - Mass user deletion in Cloud Identity Service","description":"Identifies mass user deletion activity in SAP Cloud Identity Service where the amount of deleted users exceeds a predefined threshold.","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1531"},{"technique":"T1485"},{"technique":"T1489"},{"technique":"T0813"},{"technique":"T0826"},{"technique":"T0827"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}]}}},"description":"Identifies mass user deletion activity in SAP Cloud Identity Service where the amount of deleted users exceeds a predefined threshold."}
'@,
@'
{"id":"sap-btp-trust-and-authorization-identity-provider-monitor","displayName":"SAP BTP - Trust and authorization Identity Provider monitor","status":"enabled","queryCondition":{"queryText":"SAPBTPAuditLog_CL\n| where isnotnull(Message.object)\n| extend Object = Message.object, Attributes = Message.attributes\n| where Object.type == \"IdentityProvider\"\n| extend CrudType = tostring(parse_json(tostring(Object.id)).crudType)\n| mv-expand Attributes\n| extend MessageText = case(\n                           CrudType == \"CREATE\",\n                           \"An identity provider was created\",\n                           CrudType == \"UPDATE\",\n                           \"An identity provider was updated\",\n                           CrudType == \"DELETE\",\n                           \"An identity provider was deleted\",\n                           \"Unclassified CRUD operation encountered\"\n                       )\n| extend NewAttributes = parse_json(replace_regex(tostring(Attributes.new), \"\\\\r\", \"\"))\n| extend OldAttributes = parse_json(replace_regex(tostring(Attributes.old), \"\\\\r\", \"\"))\n| extend IdentityProviderName = case(\n                                    CrudType == \"CREATE\" or CrudType == \"UPDATE\",\n                                    NewAttributes.name,\n                                    CrudType == \"DELETE\",\n                                    OldAttributes.name,\n                                    \"Unknown\"\n                                )\n| project\n    TimeGenerated, UpdatedOn,\n    UserName,\n    MessageText,\n    IdentityProviderName,\n    Tenant,\n    SpaceId,\n    CloudApp = \"SAP BTP\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP BTP: {{MessageText}}","description":"{{MessageText}} by {{UserName}}. Identity provider name: {{IdentityProviderName}}","severity":"medium","eventGroupingKind":"singleAlert","tactics":[{"tactic":"CredentialAccess","techniques":[{"technique":"T1606"},{"technique":"T1556"}]},{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1134"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}]}}},"description":"Identifies CRUD operations on Identity Provider settings within a sub account."}
'@,
@'
{"id":"sap-btp-unaudited-custom-app-with-login-only-activity","displayName":"SAP BTP - Unaudited custom app with login-only activity","status":"enabled","queryCondition":{"queryText":"// Lookback period for audit events - a longer window avoids false positives for\n// properly instrumented apps where users logged in but haven't performed actions yet\nlet audit_lookback = ago(7d);\n// Known BTP platform service patterns (excluded from detection)\nlet platform_service_patterns = dynamic([\n    \"app-studio\", \"auditlog\", \"cis-local\", \"service-manager\",\n    \"destination-xsappname\", \"connectivity-proxy\", \"feature-flags\"\n]);\n// Step 1: From XSUAA TokenIssuedEvent, identify custom apps with interactive user logins\n// XSUAA is a shared subaccount service - the client_id in each token identifies the actual app\nlet app_logins = SAPBTPAuditLog_CL\n    // Scope logins to the current 1h run cycle (matches queryFrequency)\n    | where TimeGenerated > ago(1h)\n    | where Category == \"audit.security-events\"\n    | extend data_s = tostring(Message.data)\n    | where data_s has \"TokenIssuedEvent\"\n    | extend ParsedData = parse_json(data_s)\n    // origin field = client_id of the app the token was issued for\n    | extend ClientId = tostring(ParsedData.origin)\n    | where ClientId startswith \"sb-\"\n    // Parse nested event message for human user and grant type\n    | extend EventMessage = tostring(ParsedData.message)\n    | extend GrantType = extract(@'\"grant_type\"\\s*:\\s*\"([^\"]+)\"', 1, EventMessage)\n    // Only interactive browser-based logins (not service-to-service tokens)\n    | where GrantType == \"authorization_code\"\n    // Derive app identifiers: sb-<XsAppName>!t<number>\n    | extend XsAppName = extract(@\"^sb-(.+?)!\\w+$\", 1, ClientId)\n    | where isnotempty(XsAppName)\n    // Exclude known platform services\n    | where not(XsAppName has_any (platform_service_patterns))\n    // Extract human-readable app name (first segment before subaccount qualifier)\n    | extend AppName = extract(@\"^([A-Za-z][A-Za-z0-9_]*)\", 1, XsAppName)\n    | extend HumanUser = extract(@'\"user_name\"\\s*:\\s*\"([^\"]+)\"', 1, EventMessage)\n    | extend IPAddress = tostring(Message.ip);\n// Step 2a: Identify apps that have business audit events where the service binding\n// identity appears in UserName (e.g. platform-generated audit events)\nlet audited_apps = SAPBTPAuditLog_CL\n    | where TimeGenerated > audit_lookback\n    | where Category !in (\"audit.security-events\")\n    | where UserName startswith \"sb-\"\n    | extend AuditedAppName = extract(@\"^sb-(.+?)!\\w+\", 1, UserName)\n    | where isnotempty(AuditedAppName)\n    | distinct AuditedAppName, Tenant;\n// Step 2b: Identify CF app instances that have an audit log service binding.\n// When a CAP/custom app binds the audit log service, BTP provisions a\n// 'customer-auditlog' service key whose XSUAA token events share the same\n// AlsServiceId (CF app GUID) as the app's own login tokens. This gives a\n// reliable per-app correlation that works even when the audit log service\n// instance is deployed in a different CF space than the app itself.\nlet audited_app_instances = SAPBTPAuditLog_CL\n    | where TimeGenerated > audit_lookback\n    | where Category == \"audit.security-events\"\n    | where UserName contains \"customer-auditlog\"\n    | where isnotempty(AlsServiceId)\n    | distinct AlsServiceId, Tenant;\n// Step 3: Find custom apps with logins but no business audit trail\napp_logins\n| join kind=leftanti (audited_apps | project XsAppName = AuditedAppName, Tenant) on XsAppName, Tenant\n| join kind=leftanti (audited_app_instances) on AlsServiceId, Tenant\n| summarize\n    TimeGenerated = max(TimeGenerated), LoginCount = count(),\n    FirstLogin = min(TimeGenerated),\n    LastLogin = max(TimeGenerated),\n    Users = make_set(HumanUser, 100),\n    IPs = make_set(IPAddress, 100),\n    AppName = take_any(AppName),\n    SubaccountName = take_any(SubaccountName),\n    OrgId = take_any(OrgId),\n    SpaceId = take_any(SpaceId)\n    by XsAppName, ClientId, Tenant\n| extend Users = set_difference(Users, dynamic([\"\"]))\n| project\n    TimeGenerated, FirstLogin,\n    LastLogin,\n    AppName,\n    XsAppName,\n    ClientId,\n    SubaccountName,\n    Tenant,\n    OrgId,\n    SpaceId,\n    LoginCount,\n    Users,\n    IPs,\n    CloudApp = \"SAP BTP\""},"schedule":{"frequency":"PT1H","lookback":"P7D"},"detectionAction":{"alertTemplate":{"title":"SAP BTP: Unaudited custom app '{{AppName}}' - login-only activity detected","description":"The custom app '{{AppName}}' ({{XsAppName}}) in subaccount '{{SubaccountName}}' produced only XSUAA authentication events but no business audit trail within the past 7 days. This indicates the app has not implemented audit logging, creating a security blind spot where user actions within the application are invisible to Microsoft Sentinel. Recommended actions: 1. Review the application's audit log implementation 2. Add the audit log service binding in SAP BTP cockpit 3. For CAP apps, implement @AuditLog annotations on sensitive entities and services 4. Investigate user activity through alternative logs (application logs, HTTP access logs)","severity":"medium","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562","subTechniques":["T1562.008"]}]}],"entityMappings":{"cloudApplications":[{"nameColumn":"CloudApp"}]},"customDetails":{"AppName":"AppName","XsAppName":"XsAppName","ClientId":"ClientId","SubaccountName":"SubaccountName","Tenant":"Tenant","OrgId":"OrgId","SpaceId":"SpaceId","LoginCount":"LoginCount","Users":"Users","IPs":"IPs"}}},"description":"Identifies SAP BTP custom applications (CloudFoundry, SAP CAP, etc.) that only produce XSUAA authentication events (TokenIssuedEvent, ClientAuthenticationSuccess) but have not generated any business audit log activity in the past 7 days. This pattern indicates that the application has not implemented audit logging (e.g., missing @AuditLog annotations in CAP or missing audit log service bindings), creating a security blind spot where user actions within the application are invisible to monitoring. The 7-day lookback avoids false positives for properly instrumented apps whose users simply have not performed auditable actions in the current session. Attackers could exploit such unaudited applications to perform malicious operations without detection."}
'@,
@'
{"id":"sap-btp-use-of-custom-app-with-high-or-critical-vulnerability","displayName":"SAP BTP - Use of custom app with high or critical vulnerability","status":"enabled","queryCondition":{"queryText":"// Minimum CVSS score of findings to consider (7.0 = High and Critical).\nlet cvssThreshold = 7.0;\n// Must exceed the AVL scan interval (currently weekly). Reduce when SAP scans more frequently.\nlet findingLookback = 14d;\n// Findings older than the app's latest scan minus this tolerance are treated as fixed.\nlet scanTolerance = 1d;\n// Must match queryFrequency.\nlet usageWindow = 1h;\nlet findings = SAPBTPAVL_CL\n    | where TimeGenerated > ago(findingLookback)\n    | where isnotempty(AppId) and isnotempty(SubaccountId)\n    | extend LastFound = coalesce(LastFound, TimeGenerated)\n    // TimeGenerated is also lastFound in the DCR. Break equal source timestamps by arrival.\n    // Arrival order is not source revision order; missing/equal ingestion times remain ambiguous.\n    | extend FindingIngestedAt = ingestion_time()\n    | summarize arg_max(FindingIngestedAt, *) by SubaccountId, AppId, FindingId, LastFound\n    | summarize arg_max(LastFound, *) by SubaccountId, AppId, FindingId;\nlet latest_scan = findings\n    | summarize AppLatestScan = max(LastFound) by SubaccountId, AppId;\nlet vulnerable_apps = findings\n    | join kind=inner (latest_scan) on SubaccountId, AppId\n    | where LastFound >= AppLatestScan - scanTolerance\n    | where MaxCvss >= cvssThreshold\n    | summarize\n        TimeGenerated = max(TimeGenerated), arg_max(MaxCvss, FindingId, Description, Severity, CvssVector, VulnerabilityUrl, Recommendation),\n        FindingCount = dcount(FindingId),\n        FindingIds = make_set(FindingId, 50),\n        ActiveCves = make_set(ActiveCves, 100),\n        PackageNames = make_set(PackageNames, 100),\n        NetworkExploitable = max(toint(CvssVector contains \"AV:N\")),\n        NoPrivilegesRequired = max(toint(CvssVector contains \"PR:N\")),\n        LastFound = max(LastFound)\n        by SubaccountId, AppId, AppName, CfOrganizationId, SpaceId, SubaccountName, GlobalAccountId, GlobalAccountName, CfOrganizationName, SpaceName, Landscape;\n// Trigger: interactive XSUAA logins through the app's OAuth client (sb-<xsappname>!t<tenant>).\nlet login_usage = SAPBTPAuditLog_CL\n    | where TimeGenerated > ago(usageWindow)\n    | where Category == \"audit.security-events\"\n    | extend data_s = tostring(Message.data)\n    | where data_s has \"TokenIssuedEvent\" and data_s has \"authorization_code\"\n    | extend EventMessage = tostring(parse_json(data_s).message)\n    | extend GrantType = extract(@'\"grant_type\"\\s*:\\s*\"([^\"]+)\"', 1, EventMessage),\n        ClientId = extract(@'\"client_id\"\\s*:\\s*\"([^\"]+)\"', 1, EventMessage)\n    | where GrantType == \"authorization_code\"\n    | extend XsAppName = extract(@'^sb-(.+?)![tb]\\d+$', 1, ClientId)\n    | where isnotempty(XsAppName)\n    | extend SubaccountId = coalesce(\n            extract(@'\"subaccountid\"\\s*:\\s*\"([^\"]+)\"', 1, EventMessage),\n            extract(@'\"zid\"\\s*:\\s*\"([^\"]+)\"', 1, EventMessage),\n            Tenant),\n        User = extract(@'\"user_name\"\\s*:\\s*\"([^\"]+)\"', 1, EventMessage),\n        Scopes = extract(@'\"scope\"\\s*:\\s*\\[([^\\]]*)\\]', 1, EventMessage),\n        // IP of the calling app (for example the approuter), not of the end user.\n        SourceIP = tostring(Message.ip),\n        EventTime = coalesce(UpdatedOn, TimeGenerated)\n    | extend PrivilegedScope = Scopes matches regex @'(?i)\\.[a-z_]*admin'\n    | project SubaccountId, XsAppName, ClientId, User, PrivilegedScope, SourceIP, EventTime;\nlet login_matches = vulnerable_apps\n    | project TimeGenerated, SubaccountId, AppId, AppName\n    | join kind=inner (login_usage) on SubaccountId\n    | where AppName =~ XsAppName or AppName startswith strcat(XsAppName, \"-\")\n    | project TimeGenerated, SubaccountId, AppId, UsageSignal = \"XSUAA interactive login\", User, ClientId, PrivilegedScope, SourceIP, EventTime;\n// Context only: these events may belong to other apps and users in the same CF space.\nlet space_audit_context = SAPBTPAuditLog_CL\n    | where TimeGenerated > ago(usageWindow)\n    | where Category in (\"audit.data-access\", \"audit.data-modification\")\n    | where isnotempty(Tenant) and isnotempty(OrgId) and isnotempty(SpaceId)\n    | where isnotempty(UserName) and not(UserName startswith \"sb-\") and UserName !in (\"null\", \"UNKNOWN_USER\")\n    | extend EventTime = coalesce(UpdatedOn, TimeGenerated)\n    | summarize\n        SpaceAuditEventCount = count(),\n        SpaceAuditFirstSeen = min(EventTime),\n        SpaceAuditLastSeen = max(EventTime),\n        SpaceAuditUsers = make_set(UserName, 100)\n        by SubaccountId = Tenant, CfOrganizationId = OrgId, SpaceId;\nlogin_matches\n| summarize\n    TimeGenerated = max(TimeGenerated), UsageSignals = make_set(UsageSignal, 10),\n    EventCount = count(),\n    FirstUse = min(EventTime),\n    LastUse = max(EventTime),\n    Users = make_set_if(User, isnotempty(User), 100),\n    AppSourceIPs = make_set_if(SourceIP, isnotempty(SourceIP), 100),\n    ClientIds = make_set_if(ClientId, isnotempty(ClientId), 20),\n    PrivilegedScopeUsed = max(toint(PrivilegedScope))\n    by SubaccountId, AppId\n| join kind=inner (vulnerable_apps) on SubaccountId, AppId\n| join kind=leftouter (space_audit_context) on SubaccountId, CfOrganizationId, SpaceId\n| extend SpaceAuditEventCount = coalesce(SpaceAuditEventCount, tolong(0)),\n    SpaceAuditUsers = iff(isnull(SpaceAuditUsers), dynamic([]), SpaceAuditUsers)\n| extend PrimaryUser = tostring(Users[0])\n| extend AccountName = tostring(split(PrimaryUser, \"@\")[0]),\n    UPNSuffix = tostring(split(PrimaryUser, \"@\")[1])\n| project\n    TimeGenerated = LastUse,\n    AppName,\n    AppId,\n    SubaccountId,\n    SubaccountName,\n    GlobalAccountId,\n    GlobalAccountName,\n    CfOrganizationName,\n    SpaceName,\n    Landscape,\n    UsageSignals,\n    EventCount,\n    FirstUse,\n    LastUse,\n    Users,\n    SpaceAuditEventCount,\n    SpaceAuditFirstSeen,\n    SpaceAuditLastSeen,\n    SpaceAuditUsers,\n    AccountName,\n    UPNSuffix,\n    AppSourceIPs,\n    ClientIds,\n    PrivilegedScopeUsed = tobool(PrivilegedScopeUsed),\n    MaxCvss,\n    Severity,\n    FindingCount,\n    FindingIds,\n    TopFindingId = FindingId,\n    Description,\n    CvssVector,\n    NetworkExploitable = tobool(NetworkExploitable),\n    NoPrivilegesRequired = tobool(NoPrivilegesRequired),\n    ActiveCves,\n    PackageNames,\n    Recommendation,\n    VulnerabilityUrl,\n    LastFound,\n    CloudApp = \"SAP BTP\""},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"SAP BTP: Use of app '{{AppName}}' with {{FindingCount}} open vulnerability finding(s), max CVSS {{MaxCvss}}","description":"A custom app with open high or critical vulnerability findings was used in subaccount 'SubaccountName' during the past hour, based on a name-matched interactive XSUAA login. Same-space audit activity is context only and may belong to other apps. Token issuance does not prove execution, exploitation, or compromise. Review the login users, privileged scope usage, and related app activity, and prioritize remediation. Top finding: Description. Details: VulnerabilityUrl","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]}],"entityMappings":{"cloudApplications":[{"appIdColumn":"AppId","nameColumn":"AppName"}],"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"urls":[{"addressColumn":"VulnerabilityUrl"}]},"customDetails":{"AppName":"AppName","AppId":"AppId","SubaccountId":"SubaccountId","SubaccountName":"SubaccountName","UsageSignals":"UsageSignals","EventCount":"EventCount","FirstUse":"FirstUse","LastUse":"LastUse","Users":"Users","AppSourceIPs":"AppSourceIPs","ClientIds":"ClientIds","PrivilegedScopeUsed":"PrivilegedScopeUsed","MaxCvss":"MaxCvss","FindingCount":"FindingCount","ActiveCves":"ActiveCves","PackageNames":"PackageNames","NetworkExploitable":"NetworkExploitable","NoPrivilegesRequired":"NoPrivilegesRequired","LastFound":"LastFound","VulnerabilityUrl":"VulnerabilityUrl"}}},"description":"Identifies use of SAP BTP custom applications that have an open high or critical vulnerability finding (CVSS 7.0 or higher by default) from the SAP Application Vulnerability Report. Interactive XSUAA logins (authorization_code) are matched by OAuth client xsappname to the app name (for example 'sb-myapp!t123' matches 'myapp-approuter') in the same subaccount, as a name-based proxy for use rather than proof of execution or compromise. Application audit activity in the same Cloud Foundry org and space is optional context only, may originate from other apps, and cannot trigger an alert or identify the vulnerable app's users. Findings are evaluated over 14 days to tolerate weekly scans, with findings older than the app's latest observed scan minus a one-day tolerance excluded. Findings of a fully remediated app may persist until the lookback expires because empty scans are not recorded."}
'@,
@'
{"id":"sap-btp-user-added-to-cloud-identity-service-privileged-administ","displayName":"SAP BTP - User added to Cloud Identity Service privileged Administrators list","status":"enabled","queryCondition":{"queryText":"let monitored_permissions = dynamic([\"ManageIdP\", \"ManageSP\", \"ManageUsers\", \"ReadUsers\", \"ManageAccess\", \"ManageGroups\"]);\nSAPBTPAuditLog_CL\n| extend data_s = tostring(Message.data)\n| extend action = extract(@\"action=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         state = extract(@\"state=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         changedAttribute = extract(@\"changedAttribute=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         newValue = extract(@\"newValue=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         targetUser = extract(@\"userIdentifier=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         callerMail = extract(@\"callerMail=\"\"([^\"\"]+)\"\"\", 1, data_s),\n         ipAddress = extract(@\"ipAddress=\"\"([^\"\"]+)\"\"\", 1, data_s)\n| where action == \"grantPermissions\"\n| where state == \"successful\"\n| where changedAttribute == \"authorizations\"\n| where isnotempty(newValue)\n| mv-expand permission = monitored_permissions\n| where newValue contains tostring(permission)\n| summarize \n    TimeGenerated = max(TimeGenerated), GrantedPermissions = make_set(newValue, 10),\n    MatchedPermissions = make_set(tostring(permission), 10)\n    by UpdatedOn, UserName, callerMail, targetUser, Tenant, ipAddress\n| project TimeGenerated, UpdatedOn, UserName, callerMail, targetUser, GrantedPermissions, MatchedPermissions, Tenant, ipAddress, CloudApp = \"SAP Cloud Identity Service\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP BTP - User added to Cloud Identity Service privileged Administrators list","description":"Identifies when a user is granted privileged administrator permissions in SAP Cloud Identity Service. These permissions include managing Identity Providers, Service Providers, Users, Groups, and Access controls.","severity":"high","eventGroupingKind":"singleAlert","tactics":[{"tactic":"LateralMovement","techniques":[{"technique":"T0859"}]},{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1078"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}],"ips":[{"addressColumn":"ipAddress"}]}}},"description":"Identifies when a user is granted privileged administrator permissions in SAP Cloud Identity Service. These permissions include managing Identity Providers, Service Providers, Users, Groups, and Access controls."}
'@,
@'
{"id":"sap-btp-user-added-to-sensitive-privileged-role-collection","displayName":"SAP BTP - User added to sensitive privileged role collection","status":"enabled","queryCondition":{"queryText":"let monitored_rolecollections = dynamic([\"Subaccount Service Administrator\", \"Subaccount Administrator\", \"Connectivity and Destination Administrator\", \"Destination Administrator\", \"Cloud Connector Administrator\"]);\nSAPBTPAuditLog_CL\n| where Message.object has \"xs_rolecollection2user\"\n| extend ObjectId = parse_json((Message.object).id)\n| where ObjectId.crudType == \"CREATE\"\n| extend RoleCollection = ObjectId.rolecollection_name, TargetUserId = ObjectId.user_id\n| where RoleCollection in (monitored_rolecollections)\n| project TimeGenerated, UpdatedOn, UserName, RoleCollection, TargetUserId, Tenant, SpaceId, CloudApp = \"SAP BTP\"\n| extend AccountName = split(UserName, \"@\")[0], UPNSuffix = split(UserName, \"@\")[1]"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"SAP BTP - User added to sensitive privileged role collection","description":"Identifies identity management actions whereby a user is added to a set of monitored privileged role collections.","severity":"low","eventGroupingKind":"singleAlert","tactics":[{"tactic":"LateralMovement","techniques":[{"technique":"T0859"}]},{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1078"}]}],"entityMappings":{"accounts":[{"upnSuffixColumn":"UPNSuffix","nameColumn":"AccountName"}],"cloudApplications":[{"nameColumn":"CloudApp"}]}}},"description":"Identifies identity management actions whereby a user is added to a set of monitored privileged role collections."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'SAPBTPAVL_CL' = @(1, 'sentinel'); 'SAPBTPAuditLog_CL' = @(17, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"sap-btp-audit-log-service-unavailable","guid":"","id":"","on":true},{"ruleId":"sap-btp-build-work-zone-unauthorized-access-and-role-tampering","guid":"","id":"","on":true},{"ruleId":"sap-btp-cloud-identity-service-application-configuration-monitor","guid":"","id":"","on":true},{"ruleId":"sap-btp-cloud-integration-access-policy-tampering","guid":"","id":"","on":true},{"ruleId":"sap-btp-cloud-integration-artifact-deployment","guid":"","id":"","on":true},{"ruleId":"sap-btp-cloud-integration-jdbc-data-source-changes","guid":"","id":"","on":true},{"ruleId":"sap-btp-cloud-integration-package-import-or-transport","guid":"","id":"","on":true},{"ruleId":"sap-btp-cloud-integration-tampering-with-security-material","guid":"","id":"","on":true},{"ruleId":"sap-btp-failed-access-attempts-across-multiple-bas-subaccounts","guid":"","id":"","on":true},{"ruleId":"sap-btp-malware-detected-in-bas-dev-space","guid":"","id":"","on":true},{"ruleId":"sap-btp-mass-user-deletion-in-a-sub-account","guid":"","id":"","on":true},{"ruleId":"sap-btp-mass-user-deletion-in-cloud-identity-service","guid":"","id":"","on":true},{"ruleId":"sap-btp-trust-and-authorization-identity-provider-monitor","guid":"","id":"","on":true},{"ruleId":"sap-btp-unaudited-custom-app-with-login-only-activity","guid":"","id":"","on":true},{"ruleId":"sap-btp-use-of-custom-app-with-high-or-critical-vulnerability","guid":"","id":"","on":true},{"ruleId":"sap-btp-user-added-to-cloud-identity-service-privileged-administ","guid":"","id":"","on":true},{"ruleId":"sap-btp-user-added-to-sensitive-privileged-role-collection","guid":"","id":"","on":true}]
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
