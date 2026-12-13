<#
.SYNOPSIS
    Installs or updates the Message Router client for the logged-on user – no administrator rights needed.
.DESCRIPTION
    Reads install-client.json (next to this script). Without "server" there, the server is taken from DNS: an SRV
    record _mrouter._udp.<domain> or a TXT record "MESSAGEROUTER=<server>" of the computer's (or user's) DNS domain.
    (The client itself looks there again at every start, so a server that moves is found without a new install.) Then:
      1. ends a running client of this user (clean exit, forced after 15 seconds),
      2. copies MessageRouter.exe into a folder the user can write (default %LOCALAPPDATA%\Programs\MessageRouter),
      3. sets server, port, optional fingerprint, history days and allowExit for this user
         (MessageRouter.exe --configure --scope user),
      4. switches the autostart at logon on or off,
      5. starts the client.
    Can be run again at any time: it installs the version lying next to it and starts it.
    Double-click install-client.cmd, or run it from the software deployment in the user's context.
.PARAMETER Config
    Path of the JSON file (default: install-client.json next to this script).
.PARAMETER Uninstall
    End the client, remove the autostart and the program folder. The user's data (history, key) stays in
    %LOCALAPPDATA%\MessageRouter.
.EXAMPLE
    .\install-client.ps1
    .\install-client.ps1 -Config \\server\share\install-client.json
    .\install-client.ps1 -Uninstall
#>
param(
    [string]$Config = (Join-Path $PSScriptRoot 'install-client.json'),
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'

function Write-Step([string]$Text) { Write-Host "-> $Text" }

# Domains to ask for the TXT record: the computer's DNS domain and the user's, each with its parent domains
# (pc.sub.hego.intra -> sub.hego.intra, hego.intra).
function Get-DnsDomains {
    $names = @()
    try { $names += [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName } catch { }
    $names += $env:USERDNSDOMAIN
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($n in $names) {
        if (-not $n) { continue }
        $labels = $n.Trim().TrimEnd('.').ToLowerInvariant().Split('.')
        for ($i = 0; $i -le $labels.Count - 2; $i++) {
            $d = $labels[$i..($labels.Count - 1)] -join '.'
            if (-not $list.Contains($d)) { $list.Add($d) }
        }
    }
    return $list
}

# Server from DNS, nearest domain first: SRV record _mrouter._udp.<domain> (target, port), else
# TXT record "MESSAGEROUTER=messagerouter.example.local" (optionally "name:port") on the domain.
function Find-ServerInDns {
    foreach ($domain in Get-DnsDomains) {
        try {
            $srv = @(Resolve-DnsName -Name "_mrouter._udp.$domain" -Type SRV -DnsOnly -ErrorAction Stop |
                     Where-Object { $_.Type -eq 'SRV' -and $_.NameTarget -and $_.NameTarget -ne '.' } |
                     Sort-Object Priority, @{ e = { $_.Weight }; Descending = $true }, NameTarget)
            if ($srv.Count -gt 0) {
                return [pscustomobject]@{ Server = $srv[0].NameTarget.TrimEnd('.'); Port = [int]$srv[0].Port; Domain = $domain; Record = "SRV _mrouter._udp.$domain" }
            }
        } catch { }          # no SRV record
        try { $records = @(Resolve-DnsName -Name $domain -Type TXT -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'TXT' }) }
        catch { continue }   # no TXT records / domain not resolvable
        foreach ($r in $records) {
            foreach ($text in @($r.Strings)) {
                if ($text -match '^\s*MESSAGEROUTER\s*=\s*(\S+)\s*$') {
                    return [pscustomobject]@{ Server = $Matches[1]; Port = 0; Domain = $domain; Record = "TXT $domain" }
                }
            }
        }
    }
    return $null
}

function Invoke-Client([string]$Exe, [string[]]$Arguments) {
    # MessageRouter.exe is a Windows program: Start-Process -Wait waits for it and yields the exit code
    $quoted = $Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
    $p = Start-Process -FilePath $Exe -ArgumentList $quoted -Wait -PassThru -NoNewWindow
    return $p.ExitCode
}

function Stop-Client([string]$Exe) {
    $session = (Get-Process -Id $PID).SessionId
    $running = @(Get-Process MessageRouter -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session })
    if ($running.Count -eq 0) { return }
    Write-Step "Ending the running client ($($running.Count) process(es))"
    if ($Exe -and (Test-Path $Exe)) { Invoke-Client $Exe @('--exit') | Out-Null }   # clean exit (tray icon disappears)
    $left = @(Get-Process MessageRouter -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session })
    if ($left.Count -gt 0) {
        # older version without --exit, or not responding
        Write-Step 'Client did not end by itself – stopping it'
        $left | Stop-Process -Force
        $left | ForEach-Object { $_.WaitForExit(10000) | Out-Null }
    }
}

try {
    if (-not (Test-Path $Config)) { throw "Configuration not found: $Config" }
    $cfg = Get-Content $Config -Raw -Encoding UTF8 | ConvertFrom-Json
    $installDir = if ($cfg.installDir) { [Environment]::ExpandEnvironmentVariables([string]$cfg.installDir) }
                  else { Join-Path $env:LOCALAPPDATA 'Programs\MessageRouter' }
    $target = Join-Path $installDir 'MessageRouter.exe'
    $source = Join-Path $PSScriptRoot 'MessageRouter.exe'

    if ($Uninstall) {
        Stop-Client $target
        if (Test-Path $target) {
            Write-Step 'Removing the autostart'
            Invoke-Client $target @('--autostart', 'off') | Out-Null
        }
        if (Test-Path $installDir) {
            Write-Step "Removing $installDir"
            Remove-Item -Recurse -Force $installDir
        }
        Write-Host "Message Router client removed. User data kept in $env:LOCALAPPDATA\MessageRouter."
        exit 0
    }

    $server = ([string]$cfg.server).Trim()
    $found = $null
    if ($server -eq 'messagerouter.example.local') { throw "Please enter the server in $Config (""server""), or leave it empty to look it up in DNS." }
    if (-not $server) {
        # no server in the JSON: SRV record _mrouter._udp.<domain> or TXT record MESSAGEROUTER=<server>
        $found = Find-ServerInDns
        if (-not $found) {
            throw "No server in $Config and no DNS record (SRV _mrouter._udp.<domain> or TXT ""MESSAGEROUTER=<server>"") found (asked: $((Get-DnsDomains) -join ', '))."
        }
        $server = $found.Server
        Write-Step "Server from DNS ($($found.Record)): $server$(if ($found.Port) { ":$($found.Port)" })"
    }
    $port = if ($found -and $found.Port) { $found.Port } elseif ($cfg.port) { [int]$cfg.port } else { 47800 }
    if ($port -lt 1 -or $port -gt 65535) { throw "Invalid port in ${Config}: $port" }
    if (-not (Test-Path $source)) { throw "MessageRouter.exe not found next to the installer: $source" }

    # 1. end the running client – with the new EXE, which knows --exit
    Stop-Client $source

    # 2. copy (unless started from the installation folder itself)
    $same = [IO.Path]::GetFullPath($source) -ieq [IO.Path]::GetFullPath($target)
    if (-not $same) {
        Write-Step "Copying MessageRouter.exe to $installDir"
        New-Item -ItemType Directory -Force $installDir | Out-Null
        for ($i = 1; ; $i++) {
            try { Copy-Item $source $target -Force; break }
            catch [System.IO.IOException] {
                if ($i -ge 10) { throw "Cannot replace $target (still in use?): $($_.Exception.Message)" }
                Start-Sleep -Milliseconds 500
            }
        }
        Unblock-File $target -ErrorAction SilentlyContinue   # copied from a share / download: no SmartScreen mark
    }

    # 3. server settings for this user
    $fp = [string]$cfg.fingerprint
    $configure = @('--configure', '--scope', 'user', '--server', $server, '--port', "$port",
                   '--fingerprint', $(if ($fp.Trim()) { $fp.Trim() } else { 'none' }))
    if ($null -ne $cfg.historyDays) { $configure += @('--history-days', [string]$cfg.historyDays) }
    $allowExit = if ($null -eq $cfg.allowExit) { $true } else { [bool]$cfg.allowExit }
    $configure += @('--allow-exit', $(if ($allowExit) { 'yes' } else { 'no' }))
    Write-Step "Setting server $server, port $port"
    $rc = Invoke-Client $target $configure
    if ($rc -ne 0) { throw "MessageRouter.exe --configure failed (exit code $rc)" }

    # 4. autostart
    $autostart = if ($null -eq $cfg.autostart) { $true } else { [bool]$cfg.autostart }
    if (-not $allowExit) { $autostart = $true }   # a client the user may not end must also start at logon
    Write-Step "Autostart at logon: $(if ($autostart) { 'on' } else { 'off' })"
    $rc = Invoke-Client $target @('--autostart', $(if ($autostart) { 'on' } else { 'off' }))
    if ($rc -ne 0) { Write-Warning "Autostart could not be changed (exit code $rc)" }

    # 5. start
    $start = if ($null -eq $cfg.start) { $true } else { [bool]$cfg.start }
    if ($start) {
        Write-Step 'Starting the client'
        Start-Process -FilePath $target -WorkingDirectory $installDir
    }
    $version = (Get-Item $target).VersionInfo.FileVersion
    Write-Host "Message Router client $version installed for $env:USERDOMAIN\$env:USERNAME in $installDir."
    exit 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
