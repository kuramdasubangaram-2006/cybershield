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
    [switch]$RunWebFilterServer,
    [switch]$StopBackground,
    [switch]$UninstallBackground
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$AgentVersion = '1.7.4'
$TaskName = 'CyberShieldWindowsAgent'
$stateDirectory = Join-Path $env:LOCALAPPDATA 'CyberShield'
$statePath = Join-Path $stateDirectory 'windows-agent-state.json'
$tokenPath = Join-Path $stateDirectory 'windows-agent-token.dat'
$installedScriptPath = Join-Path $stateDirectory 'windows-agent.ps1'
$webFilterConfigPath = Join-Path $stateDirectory 'web-filter.json'
$webFilterPidPath = Join-Path $stateDirectory 'web-filter-server.pid'
$webFilterReadyPath = Join-Path $stateDirectory 'web-filter-server.ready'
$webFilterLogPath = Join-Path $stateDirectory 'web-filter-server.log'
$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$policyBegin = '# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY'
$policyEnd = '# END CYBERSHIELD DOMAIN BLOCK POLICY'

$webFilterServerSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

public static class CyberShieldLocalBlockPageServer
{
    private static string configPath;
    private static readonly List<TcpListener> listeners = new List<TcpListener>();

    public static void Run(string config, string readyPath)
    {
        configPath = config;
        try
        {
            StartListener(IPAddress.Loopback, 80, false);
            StartListener(IPAddress.Loopback, 443, true);
            if (Socket.OSSupportsIPv6)
            {
                StartListener(IPAddress.IPv6Loopback, 80, false);
                StartListener(IPAddress.IPv6Loopback, 443, true);
            }
            File.WriteAllText(readyPath, System.Diagnostics.Process.GetCurrentProcess().Id.ToString());
            while (true) Thread.Sleep(1000);
        }
        catch
        {
            foreach (TcpListener listener in listeners) try { listener.Stop(); } catch { }
            throw;
        }
    }

    private static void StartListener(IPAddress address, int port, bool tls)
    {
        TcpListener listener = new TcpListener(address, port);
        listener.Start(64);
        listeners.Add(listener);
        Thread thread = new Thread(() => AcceptLoop(listener, tls));
        thread.IsBackground = true;
        thread.Start();
    }

    private static void AcceptLoop(TcpListener listener, bool tls)
    {
        while (true)
        {
            TcpClient client = null;
            try
            {
                client = listener.AcceptTcpClient();
                TcpClient accepted = client;
                ThreadPool.QueueUserWorkItem(_ => HandleClient(accepted, tls));
            }
            catch { if (client != null) client.Close(); return; }
        }
    }

    private static Dictionary<string, object> ReadConfig()
    {
        string json = File.ReadAllText(configPath);
        var config = new Dictionary<string, object>();
        Match leaf = Regex.Match(json, "\\\"leaf_thumbprint\\\"\\s*:\\s*\\\"([0-9A-Fa-f]*)\\\"");
        config["leaf_thumbprint"] = leaf.Success ? leaf.Groups[1].Value : "";
        Match domainList = Regex.Match(json, "\\\"domains\\\"\\s*:\\s*\\[([^\\]]*)\\]", RegexOptions.Singleline);
        var domains = new List<object>();
        if (domainList.Success)
            foreach (Match item in Regex.Matches(domainList.Groups[1].Value, "\\\"([A-Za-z0-9.-]+)\\\""))
                domains.Add(item.Groups[1].Value);
        config["domains"] = domains.ToArray();
        return config;
    }

    private static void HandleClient(TcpClient client, bool tls)
    {
        using (client)
        {
            client.ReceiveTimeout = 10000;
            client.SendTimeout = 10000;
            Stream stream = client.GetStream();
            SslStream secure = null;
            try
            {
                Dictionary<string, object> config = ReadConfig();
                string thumbprint = Convert.ToString(config.ContainsKey("leaf_thumbprint") ? config["leaf_thumbprint"] : "");
                if (tls)
                {
                    X509Certificate2 certificate = FindCertificate(thumbprint);
                    if (certificate == null) return;
                    secure = new SslStream(stream, false);
                    secure.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
                    stream = secure;
                }
                string request = ReadHeaders(stream);
                if (String.IsNullOrEmpty(request)) return;
                string host = ParseHost(request);
                if (!IsBlocked(config, host))
                {
                    WriteResponse(stream, 403, "CyberShield block page", "This local CyberShield listener only serves domains assigned a Block policy.");
                    return;
                }
                string safeHost = WebUtility.HtmlEncode(host);
                string title = "Website blocked by CyberShield";
                string html = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" + title + "</title>" +
                    "<style>body{margin:0;background:#081425;color:#e8f3ff;font:16px Segoe UI,Arial,sans-serif;display:grid;min-height:100vh;place-items:center}.card{max-width:650px;margin:24px;padding:36px;border:1px solid #2e607d;border-radius:18px;background:#10233b;box-shadow:0 20px 70px #0008}h1{color:#66d9ff;font-size:30px}p{line-height:1.6}.badge{color:#ffb7c4;border:1px solid #bc4a67;border-radius:99px;padding:7px 12px;display:inline-block}.host{overflow-wrap:anywhere;color:#b9d9ff}a{color:#69dfff}</style>"+
                    "<main class=\"card\"><span class=\"badge\">CYBERSHIELD WEB FILTER</span><h1>Website blocked by CyberShield</h1><p>Access to <strong class=\"host\">" + safeHost + "</strong> was blocked by a policy set for this device.</p><p>If you think this block is incorrect, contact the person who manages this CyberShield policy.</p><p><a href=\"https://cybershield-kb.onrender.com/account/edr-xdr\">Open CyberShield Web Filtering</a></p></main></html>";
                WriteResponse(stream, 403, title, html);
            }
            catch { }
            finally { if (secure != null) secure.Dispose(); }
        }
    }

    private static X509Certificate2 FindCertificate(string thumbprint)
    {
        if (String.IsNullOrWhiteSpace(thumbprint)) return null;
        using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadOnly);
            foreach (X509Certificate2 cert in store.Certificates)
                if (String.Equals(cert.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase) && cert.HasPrivateKey) return cert;
        }
        return null;
    }

    private static bool IsBlocked(Dictionary<string, object> config, string host)
    {
        if (String.IsNullOrWhiteSpace(host) || !config.ContainsKey("domains")) return false;
        var domains = config["domains"] as object[];
        if (domains == null) return false;
        foreach (object item in domains)
            if (String.Equals(Convert.ToString(item), host, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static string ReadHeaders(Stream stream)
    {
        using (var buffer = new MemoryStream())
        {
            int state = 0;
            for (int i = 0; i < 16384; i++)
            {
                int value = stream.ReadByte();
                if (value < 0) break;
                buffer.WriteByte((byte)value);
                state = state == 0 && value == 13 ? 1 : state == 1 && value == 10 ? 2 : state == 2 && value == 13 ? 3 : state == 3 && value == 10 ? 4 : 0;
                if (state == 4) break;
            }
            return Encoding.ASCII.GetString(buffer.ToArray());
        }
    }

    private static string ParseHost(string request)
    {
        Match match = Regex.Match(request, "(?im)^Host:\\s*([^\\r\\n]+)");
        if (!match.Success) return "";
        string host = match.Groups[1].Value.Trim().ToLowerInvariant();
        if (host.StartsWith("[")) { int close = host.IndexOf(']'); if (close > 0) host = host.Substring(1, close - 1); }
        else if (host.Contains(":")) host = host.Split(':')[0];
        return host.TrimEnd('.');
    }

    private static void WriteResponse(Stream stream, int status, string reason, string html)
    {
        byte[] body = Encoding.UTF8.GetBytes(html);
        string header = "HTTP/1.1 " + status + " " + reason + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n";
        byte[] head = Encoding.ASCII.GetBytes(header);
        stream.Write(head, 0, head.Length);
        stream.Write(body, 0, body.Length);
        stream.Flush();
    }
}
'@

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Initialize-CyberShieldWebFilterCertificate {
    if (-not (Test-Administrator)) { throw 'Run the CyberShield installer as Administrator to set up the local block page.' }
    New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null
    $root = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.FriendlyName -eq 'CyberShield Web Filter Root' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $root) {
        $root = New-SelfSignedCertificate -Type Custom -Subject 'CN=CyberShield Web Filter Root' -FriendlyName 'CyberShield Web Filter Root' -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 2048 -KeyUsage CertSign, CRLSign, DigitalSignature -TextExtension @('2.5.29.19={critical}{text}ca=TRUE&pathlength=0') -NotAfter (Get-Date).AddYears(5)
    }
    $trustedRoot = Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $root.Thumbprint | Select-Object -First 1
    if (-not $trustedRoot) {
        Write-Host 'CyberShield needs a local certificate so browsers can show its block page for blocked HTTPS sites.' -ForegroundColor Yellow
        Write-Host 'The certificate is used only to display a block notice for policy-blocked hostnames; the agent does not upload page content.' -ForegroundColor Yellow
        Write-Host ('Certificate thumbprint: ' + $root.Thumbprint) -ForegroundColor DarkGray
        $approval = Read-Host 'To trust this certificate for this Windows account, type TRUST'
        if ($approval -cne 'TRUST') { throw 'Certificate trust was not approved. The installer stopped without enabling branded HTTPS block pages.' }
        $cerPath = Join-Path $stateDirectory 'cybershield-web-filter-root.cer'
        Export-Certificate -Cert $root -FilePath $cerPath -Force | Out-Null
        Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
        Remove-Item -LiteralPath $cerPath -Force -ErrorAction SilentlyContinue
    }
    $root.Thumbprint
}

function Stop-CyberShieldWebFilterServer {
    if (Test-Path -LiteralPath $webFilterPidPath) {
        $savedPid = 0
        if ([int]::TryParse((Get-Content -LiteralPath $webFilterPidPath -Raw -ErrorAction SilentlyContinue), [ref]$savedPid)) {
            $process = Get-CimInstance Win32_Process -Filter "ProcessId = $savedPid" -ErrorAction SilentlyContinue
            if ($process -and $process.CommandLine -like '*-RunWebFilterServer*' -and $process.CommandLine -like '*CyberShield*') {
                Stop-Process -Id $savedPid -Force -ErrorAction SilentlyContinue
            }
        }
    }
    Remove-Item -LiteralPath $webFilterPidPath, $webFilterReadyPath -Force -ErrorAction SilentlyContinue
}

function Start-CyberShieldWebFilterServer {
    if (Test-Path -LiteralPath $webFilterReadyPath) {
        $savedPid = 0
        if ([int]::TryParse((Get-Content -LiteralPath $webFilterReadyPath -Raw -ErrorAction SilentlyContinue), [ref]$savedPid)) {
            $existingServer = Get-CimInstance Win32_Process -Filter "ProcessId = $savedPid" -ErrorAction SilentlyContinue
            if ($existingServer -and $existingServer.CommandLine -like '*-RunWebFilterServer*' -and $existingServer.CommandLine -like '*CyberShield*') { return }
        }
    }
    Stop-CyberShieldWebFilterServer
    $sslAssemblyPath = [System.Net.Security.SslStream].Assembly.Location
    Add-Type -TypeDefinition $webFilterServerSource -Language CSharp -ReferencedAssemblies $sslAssemblyPath -ErrorAction Stop
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -RunWebFilterServer' -f $installedScriptPath
    $process = Start-Process -FilePath $powershell -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput "$webFilterLogPath.out" -RedirectStandardError "$webFilterLogPath.err"
    Set-Content -LiteralPath $webFilterPidPath -Value $process.Id -Encoding ascii -NoNewline
    $deadline = (Get-Date).AddSeconds(8)
    while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $webFilterReadyPath)) {
        if ($process.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    if (-not (Test-Path -LiteralPath $webFilterReadyPath)) {
        $serverError = Get-Content -LiteralPath "$webFilterLogPath.err" -Raw -ErrorAction SilentlyContinue
        Stop-CyberShieldWebFilterServer
        if ($serverError) { throw ('Could not start the local CyberShield block page service: ' + (($serverError -replace '[\x00-\x1f]+', ' ').Trim())) }
        throw 'Could not start the local CyberShield block page service. Ports 80 or 443 may already be in use.'
    }
}

if ($RunWebFilterServer) {
    $sslAssemblyPath = [System.Net.Security.SslStream].Assembly.Location
    Add-Type -TypeDefinition $webFilterServerSource -Language CSharp -ReferencedAssemblies $sslAssemblyPath -ErrorAction Stop
    [CyberShieldLocalBlockPageServer]::Run($webFilterConfigPath, $webFilterReadyPath)
    exit 0
}

function Remove-CyberShieldManagedDomainBlocks {
    try {
        $original = [System.IO.File]::ReadAllText($hostsPath)
        $beginCount = [regex]::Matches($original, '(?m)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        $endCount = [regex]::Matches($original, '(?m)^# END CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        if ($beginCount -ne $endCount -or $beginCount -gt 1) {
            Write-Warning 'CyberShield hosts-file markers are inconsistent; the hosts file was left unchanged.'
            return $false
        }
        if (-not $beginCount) { return $true }
        $pattern = '(?ms)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\r?\n.*?^# END CYBERSHIELD DOMAIN BLOCK POLICY\r?\n?'
        $updated = [regex]::Replace($original, $pattern, '')
        $temporaryPath = Join-Path (Split-Path -Parent $hostsPath) ('hosts.cybershield-' + [guid]::NewGuid().ToString('N') + '.tmp')
        [System.IO.File]::WriteAllText($temporaryPath, $updated, [System.Text.UTF8Encoding]::new($false))
        try { [System.IO.File]::Replace($temporaryPath, $hostsPath, $null) }
        catch { Move-Item -LiteralPath $temporaryPath -Destination $hostsPath -Force }
        finally { Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue }
        try { Clear-DnsClientCache -ErrorAction Stop } catch { }
        return $true
    }
    catch { Write-Warning ('Could not remove CyberShield-managed domain entries: ' + $_.Exception.Message); return $false }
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
    $blocksRemoved = Remove-CyberShieldManagedDomainBlocks
    if (-not $blocksRemoved) { throw 'CyberShield left the local block page and certificate in place because it could not safely remove its hosts-file entries. Fix the hosts file, then retry Stop or Uninstall.' }
    Stop-CyberShieldWebFilterServer
    if ($UninstallBackground) {
        if (Test-Path -LiteralPath $webFilterConfigPath) {
            try {
                $filterConfig = Get-Content -LiteralPath $webFilterConfigPath -Raw | ConvertFrom-Json
                foreach ($thumbprint in @($filterConfig.leaf_thumbprint, $filterConfig.root_thumbprint)) {
                    if ($thumbprint) {
                        Get-ChildItem Cert:\CurrentUser\My, Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $thumbprint | Remove-Item -Force -ErrorAction SilentlyContinue
                    }
                }
            }
            catch { Write-Warning 'Could not remove all CyberShield web-filter certificates. Remove the certificate with the CyberShield Web Filter Root friendly name from Current User certificate stores.' }
        }
        Remove-Item -LiteralPath $tokenPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $installedScriptPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $webFilterConfigPath, $webFilterPidPath, $webFilterReadyPath, "$webFilterLogPath.out", "$webFilterLogPath.err" -Force -ErrorAction SilentlyContinue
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
    $rootThumbprint = Initialize-CyberShieldWebFilterCertificate
    $existingFilterConfig = @{ domains = @(); root_thumbprint = $rootThumbprint; leaf_thumbprint = '' }
    if (Test-Path -LiteralPath $webFilterConfigPath) {
        try {
            $savedFilterConfig = Get-Content -LiteralPath $webFilterConfigPath -Raw | ConvertFrom-Json
            if ($savedFilterConfig.domains) { $existingFilterConfig.domains = @($savedFilterConfig.domains) }
            if ($savedFilterConfig.leaf_thumbprint) { $existingFilterConfig.leaf_thumbprint = [string]$savedFilterConfig.leaf_thumbprint }
        }
        catch { }
    }
    $existingFilterConfig.root_thumbprint = $rootThumbprint
    [System.IO.File]::WriteAllText($webFilterConfigPath, ($existingFilterConfig | ConvertTo-Json -Depth 3), [System.Text.UTF8Encoding]::new($false))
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

$state = @{ Cursors = @{}; PolicyAck = $null }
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
$channelBatchLimit = 500
$serverBatchLimit = 2000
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

function Update-CyberShieldDomainPolicy {
    param($Policy)
    if (-not $Policy) { return $null }
    $revision = [string]$Policy.revision
    if ($revision -notmatch '^[0-9a-f]{24}$') { return @{ revision = $revision; status = 'error'; error = 'Invalid policy revision.' } }
    $domains = @($Policy.blocked_domains)
    if ($domains.Count -gt 500) { return @{ revision = $revision; status = 'error'; error = 'Policy contains too many hostnames.' } }
    $normalizedDomains = [System.Collections.Generic.List[string]]::new()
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
        if (-not $normalizedDomains.Contains($domain)) { $normalizedDomains.Add($domain) }
    }
    try {
        $filterConfig = @{ domains = @(); root_thumbprint = ''; leaf_thumbprint = '' }
        if (Test-Path -LiteralPath $webFilterConfigPath) {
            $savedConfig = Get-Content -LiteralPath $webFilterConfigPath -Raw | ConvertFrom-Json
            if ($savedConfig.domains) { $filterConfig.domains = @($savedConfig.domains) }
            if ($savedConfig.root_thumbprint) { $filterConfig.root_thumbprint = [string]$savedConfig.root_thumbprint }
            if ($savedConfig.leaf_thumbprint) { $filterConfig.leaf_thumbprint = [string]$savedConfig.leaf_thumbprint }
        }
        if ($normalizedDomains.Count -gt 0) {
            $rootCert = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $filterConfig.root_thumbprint | Select-Object -First 1
            $trustedRoot = Get-ChildItem Cert:\CurrentUser\Root | Where-Object Thumbprint -eq $filterConfig.root_thumbprint | Select-Object -First 1
            if (-not $rootCert -or -not $trustedRoot) { throw 'The CyberShield HTTPS block-page certificate is not trusted for this Windows account. Reinstall the agent and approve the certificate prompt.' }
            $oldDomainKey = (@($filterConfig.domains) | Sort-Object) -join ','
            $newDomainKey = (@($normalizedDomains.ToArray()) | Sort-Object) -join ','
            $oldLeaf = if ($filterConfig.leaf_thumbprint) { Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $filterConfig.leaf_thumbprint | Select-Object -First 1 } else { $null }
            if ($oldDomainKey -cne $newDomainKey -or -not $oldLeaf -or $oldLeaf.NotAfter -lt (Get-Date).AddDays(7)) {
                if ($filterConfig.leaf_thumbprint) {
                    Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $filterConfig.leaf_thumbprint | Remove-Item -Force -ErrorAction SilentlyContinue
                }
                $leafCert = New-SelfSignedCertificate -Type SSLServerAuthentication -Subject 'CN=CyberShield Block Page' -FriendlyName 'CyberShield Block Page' -DnsName $normalizedDomains.ToArray() -Signer $rootCert -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddMonths(6)
                $filterConfig.leaf_thumbprint = $leafCert.Thumbprint
            }
            $filterConfig.domains = @($normalizedDomains.ToArray())
            [System.IO.File]::WriteAllText($webFilterConfigPath, ($filterConfig | ConvertTo-Json -Depth 3), [System.Text.UTF8Encoding]::new($false))
            Start-CyberShieldWebFilterServer
        }
        else {
            $filterConfig.domains = @()
            [System.IO.File]::WriteAllText($webFilterConfigPath, ($filterConfig | ConvertTo-Json -Depth 3), [System.Text.UTF8Encoding]::new($false))
            Stop-CyberShieldWebFilterServer
        }
        $original = [System.IO.File]::ReadAllText($hostsPath)
        $beginCount = [regex]::Matches($original, '(?m)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        $endCount = [regex]::Matches($original, '(?m)^# END CYBERSHIELD DOMAIN BLOCK POLICY\s*$').Count
        if ($beginCount -ne $endCount -or $beginCount -gt 1) { throw 'Managed hosts-file markers are inconsistent; file left unchanged.' }
        $pattern = '(?ms)^# BEGIN CYBERSHIELD DOMAIN BLOCK POLICY\r?\n.*?^# END CYBERSHIELD DOMAIN BLOCK POLICY\r?\n?'
        $updated = [regex]::Replace($original, $pattern, '')
        if ($normalizedDomains.Count -gt 0) {
            if ($updated.Length -gt 0 -and -not $updated.EndsWith("`n")) { $updated += [Environment]::NewLine }
            $updated += $policyBegin + [Environment]::NewLine
            foreach ($domain in $normalizedDomains) {
                $updated += "127.0.0.1 $domain" + [Environment]::NewLine
                $updated += "::1 $domain" + [Environment]::NewLine
            }
            $updated += $policyEnd + [Environment]::NewLine
        }
        if ($updated -cne $original) {
            $temporaryPath = Join-Path (Split-Path -Parent $hostsPath) ('hosts.cybershield-' + [guid]::NewGuid().ToString('N') + '.tmp')
            [System.IO.File]::WriteAllText($temporaryPath, $updated, [System.Text.UTF8Encoding]::new($false))
            try { [System.IO.File]::Replace($temporaryPath, $hostsPath, $null) }
            catch { Move-Item -LiteralPath $temporaryPath -Destination $hostsPath -Force }
            finally { Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue }
            Clear-DnsClientCache -ErrorAction SilentlyContinue
        }
        return @{ revision = $revision; status = 'applied'; error = '' }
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
    $script:state.PolicyAck = Update-CyberShieldDomainPolicy -Policy $response.policy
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
        $events = $batch.ToArray()
        if ($events.Count -eq 0) {
            Send-AgentBatch -Events @() -WarningChannels $warningChannels.ToArray() -PolicyAck $state.PolicyAck
        }
        else {
            for ($offset = 0; $offset -lt $events.Count; $offset += $serverBatchLimit) {
                $lastIndex = [Math]::Min($offset + $serverBatchLimit - 1, $events.Count - 1)
                $eventChunk = @($events[$offset..$lastIndex])
                Send-AgentBatch -Events $eventChunk -WarningChannels $warningChannels.ToArray() -PolicyAck $state.PolicyAck
            }
        }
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
