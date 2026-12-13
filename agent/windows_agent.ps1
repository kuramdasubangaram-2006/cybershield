# CyberShield Windows event agent (foreground and background modes).
# Collects selected Security, System, Defender, PowerShell, Firewall, and RDP event IDs.
# It never sends usernames or complete event messages and accepts no remote commands.

[CmdletBinding()]
param(
    [ValidateSet('https://cybershield-kb.onrender.com/api/agent/events')]
    [string]$Endpoint = 'https://cybershield-kb.onrender.com/api/agent/events',
    [ValidateRange(5, 300)]
    [int]$IntervalSeconds = 15,
    [switch]$InstallBackground,
    [switch]$Background,
    [switch]$StopBackground,
    [switch]$UninstallBackground
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$AgentVersion = '1.4.0'
$TaskName = 'CyberShieldWindowsAgent'
$stateDirectory = Join-Path $env:LOCALAPPDATA 'CyberShield'
$statePath = Join-Path $stateDirectory 'windows-agent-state.json'
$categoryCachePath = Join-Path $stateDirectory 'category-domain-cache.json'
$tokenPath = Join-Path $stateDirectory 'windows-agent-token.dat'
$installedScriptPath = Join-Path $stateDirectory 'windows-agent.ps1'
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$policyBegin = '# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY'
$policyEnd = '# END CYBERSHIELD DOMAIN BLOCK POLICY'
$maxPolicyDomains = 160000
$categoryCacheTtlSeconds = 86400
$categoryCacheMaxStaleSeconds = 2592000
$categoryFeedMap = @{
    adult = 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/nsfw-onlydomains.txt'
    browser_games = 'https://raw.githubusercontent.com/dkorunic/browser-games-blocklist/main/hosts.txt'
    youtube = 'https://blocklistproject.github.io/Lists/youtube.txt'
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Remove-CyberShieldManagedDomainBlocks {
    try {
        $original = [System.IO.File]::ReadAllText($hostsPath)
        $beginCount = [regex]::Matches($original, '(?m)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        $endCount = [regex]::Matches($original, '(?m)^# END CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        if ($beginCount -ne $endCount -or $beginCount -gt 1) {
            Write-Warning 'CyberShield hosts-file markers are inconsistent; the hosts file was left unchanged.'
            return
        }
        if (-not $beginCount) { return }
        $pattern = '(?ms)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\r?\n.*?^# END CYBERSHIELD DOMAIN BLOCK POLICY\r?\n?'
        $updated = [regex]::Replace($original, $pattern, '')
        $temporaryPath = Join-Path (Split-Path -Parent $hostsPath) ('hosts.cybershield-' + [guid]::NewGuid().ToString('N') + '.tmp')
        [System.IO.File]::WriteAllText($temporaryPath, $updated, [System.Text.UTF8Encoding]::new($false))
        try { [System.IO.File]::Replace($temporaryPath, $hostsPath, $null) }
        catch { Move-Item -LiteralPath $temporaryPath -Destination $hostsPath -Force }
        finally { Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue }
        try { Clear-DnsClientCache -ErrorAction Stop } catch { }
    }
    catch { Write-Warning ('Could not remove CyberShield-managed domain entries: ' + $_.Exception.Message) }
}

if ($StopBackground -or $UninstallBackground) {
    if (-not (Test-Administrator)) { throw 'Open PowerShell using Run as administrator, then run this command again.' }
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($UninstallBackground) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
        Write-Host $(if ($UninstallBackground) { 'CyberShield background monitoring was uninstalled.' } else { 'CyberShield background monitoring was stopped.' }) -ForegroundColor Cyan
    }
    else { Write-Host 'The CyberShield background task is not installed.' -ForegroundColor Yellow }
    Remove-CyberShieldManagedDomainBlocks
    if ($UninstallBackground) {
        Remove-Item -LiteralPath $tokenPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $installedScriptPath -Force -ErrorAction SilentlyContinue
    }
    exit 0
}

Write-Host 'CyberShield Windows monitoring agent' -ForegroundColor Cyan
Write-Host 'This agent sends only selected Windows event metadata over HTTPS.'
Write-Host 'It does not send usernames, full event messages, or accept remote commands.'
if ($InstallBackground) {
    if (-not (Test-Administrator)) { throw 'Open PowerShell using Run as administrator before installing background monitoring.' }
    try {
        [void](Read-Host 'In CyberShield click Copy token, then press Enter here')
        $agentToken = ([string](Get-Clipboard -Raw)).Trim()
    }
    catch { throw 'Could not read the clipboard. Copy the device token in CyberShield and try again.' }
}
elseif ($Background) {
    if (-not (Test-Path -LiteralPath $tokenPath)) { throw 'The saved device token is missing. Reinstall background monitoring from CyberShield.' }
    try {
        $encryptedToken = (Get-Content -LiteralPath $tokenPath -Raw -ErrorAction Stop).Trim()
        $secureToken = ConvertTo-SecureString -String $encryptedToken -ErrorAction Stop
        $agentToken = [System.Net.NetworkCredential]::new('', $secureToken).Password
    }
    catch { throw "The saved device token could not be decrypted: $($_.Exception.Message)" }
}
else {
    Write-Host 'Run this window as Administrator. Press Ctrl+C to stop.'
    try {
        [void](Read-Host 'In CyberShield click Copy token, then press Enter here')
        $agentToken = ([string](Get-Clipboard -Raw)).Trim()
    }
    catch { throw 'Could not read the clipboard. Copy the device token in CyberShield and try again.' }
}
if ($agentToken -notmatch '^[A-Za-z0-9_-]{32,128}$') {
    throw 'The clipboard does not contain a valid device token. Copy it with the CyberShield Copy token button and try again.'
}

New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null
if ($InstallBackground) {
    # A previous instance may still hold an older (possibly revoked) token in memory.
    # The task uses IgnoreNew, so starting it again without stopping that instance
    # would leave the stale process running after updating the saved token.
    $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existingTask -and $existingTask.State -eq 'Running') {
        Write-Host 'Stopping the previous background agent before replacing its token...' -ForegroundColor Yellow
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        $stopDeadline = (Get-Date).AddSeconds(10)
        do {
            Start-Sleep -Milliseconds 250
            $existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        } while ($existingTask -and $existingTask.State -eq 'Running' -and (Get-Date) -lt $stopDeadline)
        if ($existingTask -and $existingTask.State -eq 'Running') {
            throw 'The previous background agent did not stop. Stop CyberShieldWindowsAgent in Task Scheduler, then install again.'
        }
    }

    $secureToken = ConvertTo-SecureString -String $agentToken -AsPlainText -Force
    $encryptedToken = ConvertFrom-SecureString -SecureString $secureToken
    Set-Content -LiteralPath $tokenPath -Value $encryptedToken -Encoding ascii -NoNewline
    Copy-Item -LiteralPath $PSCommandPath -Destination $installedScriptPath -Force
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $powershellPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $actionArguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$installedScriptPath`" -Background"
    $action = New-ScheduledTaskAction -Execute $powershellPath -Argument $actionArguments
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity
    $principal = New-ScheduledTaskPrincipal -UserId $identity -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Host 'Background monitoring is installed and started. You can close this PowerShell window.' -ForegroundColor Green
    Write-Host 'It will start again when this Windows account signs in. Use -StopBackground to stop it or -UninstallBackground to remove it.' -ForegroundColor Cyan
    exit 0
}

$state = @{ Cursors = @{}; PolicyAck = $null; PolicyLastAttemptUtc = $null }
if (Test-Path -LiteralPath $statePath) {
    try {
        $loaded = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        if ($loaded -and $loaded.Cursors) {
            foreach ($key in @('Security', 'System', 'Defender', 'WindowsPowerShell', 'PowerShellOperational', 'Firewall', 'RdpLocal', 'RdpRemote')) {
                $savedCursor = $loaded.Cursors.$key
                if ($null -ne $savedCursor) { $state.Cursors[$key] = [long]$savedCursor }
            }
        }
        if ($loaded -and $loaded.PolicyAck) { $state.PolicyAck = $loaded.PolicyAck }
        if ($loaded -and $loaded.PolicyLastAttemptUtc) { $state.PolicyLastAttemptUtc = [string]$loaded.PolicyLastAttemptUtc }
    }
    catch { Write-Warning 'Saved event cursor could not be read; it will be initialized again.' }
}

$securityEventIds = @(
    1102, 4608, 4609, 4616, 4624, 4625, 4634, 4647, 4648, 4656, 4657, 4660, 4662, 4663, 4670, 4672, 4688, 4689,
    4697, 4698, 4699, 4700, 4701, 4702, 4719,
    4720, 4722, 4723, 4724, 4725, 4726, 4727, 4728,
    4732, 4733, 4735, 4737, 4738, 4739, 4740, 4741, 4742, 4743, 4754, 4755, 4756,
    4767, 4768, 4769, 4771, 4776, 4778, 4779, 4799, 4800, 4801, 4825,
    4946, 4947, 4948, 4956, 5024, 5025, 5033, 5034,
    5152, 5153, 5154, 5155, 5156, 5157, 5158, 5159
)
$firewallEventIds = @(4946, 4947, 4948, 4956, 5024, 5025, 5033, 5034, 5152, 5153, 5154, 5155, 5156, 5157, 5158, 5159)
$channels = @(
    @{ Name = 'Security'; Key = 'Security'; Ids = $securityEventIds },
    @{ Name = 'System'; Key = 'System'; Ids = @(41, 1074, 6005, 6006, 6008, 7034, 7036, 7040, 7045) },
    @{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Key = 'Defender'; Ids = @(1116, 1117, 1118, 1119, 5001, 5004, 5007, 5010, 5012) },
    @{ Name = 'Windows PowerShell'; Key = 'WindowsPowerShell'; Ids = @(400, 403, 600, 800) },
    @{ Name = 'Microsoft-Windows-PowerShell/Operational'; Key = 'PowerShellOperational'; Ids = @(4103, 4104, 4105, 4106) },
    @{ Name = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'; Key = 'Firewall'; Ids = @(2004, 2005, 2006) },
    @{ Name = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Key = 'RdpLocal'; Ids = @(21, 22, 23, 24, 25) },
    @{ Name = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Key = 'RdpRemote'; Ids = @(1149) }
)
$channelBatchLimit = 60
$headers = @{ Authorization = "Bearer $agentToken" }

function Save-AgentState {
    $temporaryPath = "$statePath.tmp"
    $state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $temporaryPath -Encoding utf8
    Move-Item -LiteralPath $temporaryPath -Destination $statePath -Force
}

function Get-EventDataFields {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record)
    $fields = @{}
    try {
        [xml]$eventXml = $Record.ToXml()
        foreach ($field in $eventXml.Event.EventData.Data) {
            $name = $field.GetAttribute('Name')
            if ($name) { $fields[$name] = ([string]$field.InnerText).Trim() }
        }
    }
    catch { }
    return $fields
}

function Test-CyberShieldCategoryDomain {
    param([string]$Domain)
    $value = $Domain.Trim().TrimEnd('.').ToLowerInvariant()
    if ($value.Length -gt 253 -or $value -notmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') { return $false }
    if ($value -match '\.(localhost|local|invalid|test|arpa)$' -or $value -in @('cybershield-kb.onrender.com', 'onrender.com')) { return $false }
    return $true
}

function ConvertFrom-CyberShieldCategoryFeed {
    param([string]$Text)
    $domains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($rawLine in ($Text -split "`r?`n")) {
        $line = $rawLine.Trim()
        if (-not $line -or $line.StartsWith('#') -or $line.StartsWith('!') -or $line.StartsWith('[') -or $line.StartsWith('@@')) { continue }
        if ($line.StartsWith('||')) {
            $candidate = ($line.Substring(2) -split '[\^$/*]', 2)[0]
        } else {
            $parts = $line -split '\s+'
            if ($parts.Count -gt 1 -and $parts[0] -in @('0.0.0.0', '127.0.0.1', '::', '::1')) { $candidate = $parts[1] }
            elseif ($parts.Count -eq 1) { $candidate = $parts[0] }
            else { continue }
        }
        $candidate = ([string]$candidate).Trim().TrimEnd('.').ToLowerInvariant()
        if (Test-CyberShieldCategoryDomain -Domain $candidate) { [void]$domains.Add($candidate) }
        if ($domains.Count -gt $maxPolicyDomains) { throw 'Category feed exceeds the device domain limit.' }
    }
    if (-not $domains.Count) { throw 'Category feed contained no valid hostnames.' }
    return @($domains)
}

function Get-CyberShieldCategoryDomains {
    param([string[]]$Categories)
    if (-not $Categories -or $Categories.Count -eq 0) { return @{ Domains = @(); Stale = @() } }
    $cache = @{}
    if (Test-Path -LiteralPath $categoryCachePath) {
        try {
            $loadedCache = Get-Content -LiteralPath $categoryCachePath -Raw | ConvertFrom-Json
            foreach ($property in $loadedCache.PSObject.Properties) { $cache[$property.Name] = $property.Value }
        } catch { $cache = @{} }
    }
    $combined = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $stale = [System.Collections.Generic.List[string]]::new()
    $cacheChanged = $false
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    foreach ($category in $Categories) {
        if (-not $categoryFeedMap.ContainsKey($category)) { throw 'Unsupported website category in policy.' }
        $entry = if ($cache.ContainsKey($category)) { $cache[$category] } else { $null }
        $cachedDomains = if ($entry -and $entry.domains) { @($entry.domains) } else { @() }
        $age = if ($entry -and $entry.fetched_at) { [Math]::Max(0, $now - [long]$entry.fetched_at) } else { $categoryCacheMaxStaleSeconds + 1 }
        if ($age -ge $categoryCacheTtlSeconds) {
            try {
                $response = Invoke-WebRequest -Uri $categoryFeedMap[$category] -TimeoutSec 25 -UseBasicParsing -Headers @{ 'User-Agent' = 'CyberShield-WebFilter/1.0' }
                $text = [string]$response.Content
                if ($text.Length -gt 20MB) { throw 'Category feed exceeds the 20 MB download limit.' }
                $freshDomains = @(ConvertFrom-CyberShieldCategoryFeed -Text $text)
                $entry = @{ fetched_at = $now; domains = $freshDomains }
                $cache[$category] = $entry
                $cachedDomains = $freshDomains
                $cacheChanged = $true
            } catch {
                if (-not $cachedDomains.Count -or $age -gt $categoryCacheMaxStaleSeconds) { throw "Could not refresh $category category list and no usable cached copy exists." }
                $stale.Add($category)
            }
        }
        foreach ($domain in $cachedDomains) {
            if (Test-CyberShieldCategoryDomain -Domain ([string]$domain)) { [void]$combined.Add(([string]$domain).ToLowerInvariant()) }
            if ($combined.Count -gt $maxPolicyDomains) { throw 'Combined category feeds exceed the device domain limit.' }
        }
    }
    if ($cacheChanged) {
        $temporaryPath = "$categoryCachePath.tmp"
        $cache | ConvertTo-Json -Depth 6 -Compress | Set-Content -LiteralPath $temporaryPath -Encoding utf8
        Move-Item -LiteralPath $temporaryPath -Destination $categoryCachePath -Force
    }
    return @{ Domains = @($combined); Stale = @($stale.ToArray()) }
}

function Update-CyberShieldDomainPolicy {
    param($Policy)
    if (-not $Policy) { return $null }
    $revision = [string]$Policy.revision
    if ($revision -notmatch '^[0-9a-f]{24}$') { return @{ revision = $revision; status = 'error'; error = 'Invalid policy revision.' } }
    $domains = @($Policy.blocked_domains)
    $categories = @($Policy.blocked_categories)
    if ($domains.Count -gt 500) { return @{ revision = $revision; status = 'error'; error = 'Policy contains too many hostnames.' } }
    $normalizedDomains = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($value in $domains) {
        $domain = ([string]$value).Trim().TrimEnd('.').ToLowerInvariant()
        if (-not $domain -or $domain.Length -gt 253) { return @{ revision = $revision; status = 'error'; error = 'Invalid hostname in policy.' } }
        $labels = $domain.Split('.')
        if ($labels.Count -lt 2 -or $labels[-1].Length -lt 2) { return @{ revision = $revision; status = 'error'; error = 'Invalid hostname in policy.' } }
        foreach ($label in $labels) {
            if ($label.Length -gt 63 -or $label -notmatch '^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$') {
                return @{ revision = $revision; status = 'error'; error = 'Invalid hostname in policy.' }
            }
        }
        $parsedIp = $null
        if ([System.Net.IPAddress]::TryParse($domain, [ref]$parsedIp)) { return @{ revision = $revision; status = 'error'; error = 'Policy entries must be hostnames, not IP addresses.' } }
        [void]$normalizedDomains.Add($domain)
    }
    try {
        $categoryResult = Get-CyberShieldCategoryDomains -Categories $categories
        foreach ($domain in $categoryResult.Domains) {
            [void]$normalizedDomains.Add($domain)
        }
    }
    catch {
        $message = ([string]$_.Exception.Message -replace '[\x00-\x1f]+', ' ').Trim()
        if ($message.Length -gt 220) { $message = $message.Substring(0, 220) }
        return @{ revision = $revision; status = 'error'; error = $message }
    }
    if ($normalizedDomains.Count -gt $maxPolicyDomains) { return @{ revision = $revision; status = 'error'; error = 'Selected categories exceed the 160,000-domain device limit.' } }
    try {
        $original = [System.IO.File]::ReadAllText($hostsPath)
        $beginCount = [regex]::Matches($original, '(?m)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        $endCount = [regex]::Matches($original, '(?m)^# END CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        if ($beginCount -ne $endCount -or $beginCount -gt 1) { throw 'Managed hosts-file markers are inconsistent; file left unchanged.' }
        $pattern = '(?ms)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\r?\n.*?^# END CYBERSHIELD DOMAIN BLOCK POLICY\r?\n?'
        $updated = [regex]::Replace($original, $pattern, '')
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.Append($updated)
        if ($normalizedDomains.Count -gt 0) {
            if ($builder.Length -gt 0 -and -not $builder.ToString().EndsWith("`n")) { [void]$builder.Append([Environment]::NewLine) }
            [void]$builder.Append($policyBegin)
            [void]$builder.Append([Environment]::NewLine)
            foreach ($domain in ($normalizedDomains | Sort-Object)) {
                [void]$builder.Append('0.0.0.0 ')
                [void]$builder.Append($domain)
                [void]$builder.Append([Environment]::NewLine)
                [void]$builder.Append(':: ')
                [void]$builder.Append($domain)
                [void]$builder.Append([Environment]::NewLine)
            }
            [void]$builder.Append($policyEnd)
            [void]$builder.Append([Environment]::NewLine)
        }
        $updated = $builder.ToString()
        if ($updated -cne $original) {
            $temporaryPath = Join-Path (Split-Path -Parent $hostsPath) ('hosts.cybershield-' + [guid]::NewGuid().ToString('N') + '.tmp')
            [System.IO.File]::WriteAllText($temporaryPath, $updated, [System.Text.UTF8Encoding]::new($false))
            try { [System.IO.File]::Replace($temporaryPath, $hostsPath, $null) }
            catch { Move-Item -LiteralPath $temporaryPath -Destination $hostsPath -Force }
            finally { Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue }
            Clear-DnsClientCache -ErrorAction SilentlyContinue
        }
        $categoryError = if ($categoryResult.Stale.Count) { 'Category source unavailable; using cached list: ' + ($categoryResult.Stale -join ', ') } else { '' }
        $status = if ($categoryError) { 'error' } else { 'applied' }
        return @{ revision = $revision; status = $status; error = $categoryError }
    }
    catch {
        $message = ([string]$_.Exception.Message -replace '[\x00-\x1f]+', ' ').Trim()
        if ($message.Length -gt 220) { $message = $message.Substring(0, 220) }
        return @{ revision = $revision; status = 'error'; error = $message }
    }
}

function Send-AgentBatch {
    param([object[]]$Events, [string[]]$WarningChannels, $PolicyAck)
    $payload = @{ agent_version = $AgentVersion; warning_channels = @($WarningChannels); events = @($Events) }
    if ($PolicyAck) { $payload.policy_ack = $PolicyAck }
    $body = $payload | ConvertTo-Json -Depth 6 -Compress
    $response = Invoke-RestMethod -Method Post -Uri $Endpoint -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 20
    if ($response.policy) {
        $revision = [string]$response.policy.revision
        $previousAck = $script:state.PolicyAck
        $sameRevision = $previousAck -and [string]$previousAck.revision -eq $revision
        $retrySeconds = if ($sameRevision -and $previousAck.status -eq 'unsupported') { 0 } elseif ($sameRevision -and $previousAck.status -eq 'error') { 300 } else { $categoryCacheTtlSeconds }
        $lastAttempt = 0L
        if ($script:state.PolicyLastAttemptUtc) {
            try { $lastAttempt = ([DateTimeOffset]::Parse([string]$script:state.PolicyLastAttemptUtc)).ToUnixTimeSeconds() } catch { $lastAttempt = 0L }
        }
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if (-not $sameRevision -or ($now - $lastAttempt) -ge $retrySeconds) {
            $script:state.PolicyAck = Update-CyberShieldDomainPolicy -Policy $response.policy
            $script:state.PolicyLastAttemptUtc = [DateTimeOffset]::UtcNow.ToString('o')
        }
    }
}

foreach ($channel in $channels) {
    if (-not $state.Cursors.ContainsKey($channel.Key)) {
        try {
            $latest = Get-WinEvent -LogName $channel.Name -MaxEvents 1 -ErrorAction Stop
            $state.Cursors[$channel.Key] = [long]$latest.RecordId
        }
        catch {
            $state.Cursors[$channel.Key] = 0
            Write-Warning "Cannot read '$($channel.Name)'. Run PowerShell as Administrator and confirm the log exists."
        }
    }
}
Save-AgentState

while ($true) {
    $batch = [System.Collections.Generic.List[object]]::new()
    $warningChannels = [System.Collections.Generic.List[string]]::new()
    $nextCursors = @{}
    $backlogDetected = $false
    foreach ($channel in $channels) {
        $cursor = [long]$state.Cursors[$channel.Key]
        $nextCursors[$channel.Key] = $cursor
        try {
            # One simple XPath Select per ID avoids Windows' per-expression XPath
            # complexity limit. -Oldest makes capped batches advance the cursor
            # through the backlog without skipping older matching events.
            $selects = ($channel.Ids | ForEach-Object {
                '<Select Path="{0}">*[System[(EventID={1}) and (EventRecordID &gt; {2})]]</Select>' -f $channel.Name, $_, $cursor
            }) -join ''
            $filterXml = '<QueryList><Query Id="0">{0}</Query></QueryList>' -f $selects
            $records = @(Get-WinEvent -FilterXml $filterXml -MaxEvents $channelBatchLimit -Oldest -ErrorAction Stop)
            if ($records.Count -ge $channelBatchLimit) { $backlogDetected = $true }
            foreach ($record in $records) {
                $networkEvent = $record.Id -in $firewallEventIds
                # Parse fields only for records that can supply network metadata.
                # PowerShell script-block content is never read into the payload.
                $needsFields = $networkEvent -or $record.Id -in @(4624, 4625, 4768, 4769, 4771)
                $eventFields = if ($needsFields) { Get-EventDataFields -Record $record } else { @{} }
                $directionValue = if ($networkEvent) { $eventFields['Direction'] } else { $null }
                $direction = switch ($directionValue) {
                    '%%14592' { 'Inbound'; break }
                    '%%14593' { 'Outbound'; break }
                    default { $null }
                }
                $protocolValue = if ($networkEvent) { $eventFields['Protocol'] } else { $null }
                $sourcePortValue = if ($networkEvent) {
                    $eventFields['SourcePort']
                } elseif ($record.Id -in @(4624, 4625, 4768, 4769, 4771)) {
                    $eventFields['IpPort']
                } else { $null }
                $destinationPortValue = if ($networkEvent) { $eventFields['DestPort'] } else { $null }
                $sourceIpValue = if ($record.Id -in @(4624, 4625, 4768, 4769, 4771)) { $eventFields['IpAddress'] } elseif ($networkEvent) { $eventFields['SourceAddress'] } else { $null }
                if ($sourceIpValue -eq '-') { $sourceIpValue = $null }
                $destinationIpValue = if ($networkEvent) { $eventFields['DestAddress'] } else { $null }
                if ($destinationIpValue -eq '-') { $destinationIpValue = $null }
                $batch.Add(@{
                    channel = $channel.Name
                    event_id = [int]$record.Id
                    record_id = [string]$record.RecordId
                    event_time = $record.TimeCreated.ToUniversalTime().ToString('o')
                    source_ip = $sourceIpValue
                    source_port = if ($sourcePortValue -match '^[1-9]\d{0,4}$' -and [int]$sourcePortValue -le 65535) { [int]$sourcePortValue } else { $null }
                    destination_ip = $destinationIpValue
                    destination_port = if ($networkEvent -and $destinationPortValue -match '^\d{1,5}$') { [int]$destinationPortValue } else { $null }
                    network_protocol = if ($networkEvent -and $protocolValue -match '^\d{1,3}$') { $protocolValue } else { $null }
                    network_direction = $direction
                })
                $nextCursors[$channel.Key] = [long]$record.RecordId
            }
        }
        catch {
            $noMatchingEvents = $_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or
                $_.Exception.Message -match 'No events were found that match'
            if (-not $noMatchingEvents) {
                $warningChannels.Add($channel.Key)
                Write-Warning "Could not read new events from '$($channel.Name)': $($_.Exception.Message)"
            }
        }
    }

    try {
        # Empty batches are heartbeats, allowing the dashboard to show the device as online.
        Send-AgentBatch -Events $batch.ToArray() -WarningChannels $warningChannels.ToArray() -PolicyAck $state.PolicyAck
        foreach ($key in $nextCursors.Keys) { $state.Cursors[$key] = $nextCursors[$key] }
        Save-AgentState
        if ($batch.Count -gt 0) { Write-Host "Sent $($batch.Count) selected event(s) at $(Get-Date -Format 'HH:mm:ss')." -ForegroundColor Green }
        else { Write-Host "Connected; no new selected events. $(Get-Date -Format 'HH:mm:ss')" -ForegroundColor DarkGray }
    }
    catch {
        Write-Warning "CyberShield could not be reached; event cursors were not advanced: $($_.Exception.Message)"
    }
    if ($backlogDetected) {
        # Drain a full batch promptly so high-volume 5156 traffic cannot leave
        # authentication/account events waiting through repeated 15-second gaps.
        Start-Sleep -Seconds 1
    }
    else { Start-Sleep -Seconds $IntervalSeconds }
}
