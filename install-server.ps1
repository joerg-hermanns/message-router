#Requires -Version 5.1
<#
.SYNOPSIS
    Installs, updates or removes the Message Router server as a Windows service.

.DESCRIPTION
    In a PowerShell as administrator, in the folder containing MessageRouterServer.exe (e.g. the unpacked dist folder):

        .\install-server.ps1                                  # port 47800, program in C:\Program Files\MessageRouter
        .\install-server.ps1 -Port 5000                       # different UDP port
        .\install-server.ps1 -VirtualAccount                  # service as "NT SERVICE\MessageRouter" instead of LocalSystem
        .\install-server.ps1 -User "HEGO\svc-msgrouter" -Credential (Get-Credential)   # own service account
        .\install-server.ps1 -SoundFile D:\alarm.wav          # also set the alarm sound for CRITICAL
        .\install-server.ps1 -NoClientUpdate                  # do not offer the MessageRouter.exe of this package to the clients
        .\install-server.ps1 -Uninstall                       # remove service + firewall rule + program folder
        .\install-server.ps1 -Uninstall -RemoveData           # also delete data (keys, history, approvals)

    Steps: copy MessageRouterServer.exe to -InstallDir (writable by administrators only), create the data folder
    (server.json, groups.json, server key, database; access for administrators and SYSTEM only),
    set up the service "MessageRouter" (automatic start, restart after a crash), firewall rule for the UDP port, start.

    Running it again = update: the service is stopped, the new EXE copied and the service started again.
    server.json, groups.json, keys, approvals and history are kept.

    Client update: MessageRouter.exe (with its signature MessageRouter.exe.sig) from the same folder is put into the update folder of the server
    (data folder\update). Clients with an older version download it and update themselves. -NoClientUpdate skips this.

    If the script is not started as administrator, it asks for elevation via UAC.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\MessageRouter",
    [string]$DataDir = "$env:ProgramData\MessageRouter",
    [int]$Port = 0,                     # 0 = keep (new install: 47800)
    [switch]$VirtualAccount,            # NT SERVICE\MessageRouter
    [string]$User = '',                 # other service account (domain\account); password via -Credential
    [pscredential]$Credential,
    [string]$SoundFile = '',
    [switch]$NoFirewall,
    [switch]$NoClientUpdate,            # do not put MessageRouter.exe of this package into the update folder
    [switch]$NoStart,
    [switch]$Uninstall,
    [switch]$RemoveData,
    [string]$Source = ''                # folder containing MessageRouterServer.exe (default: this script's folder)
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
$ServiceName = 'MessageRouter'
$ExeName = 'MessageRouterServer.exe'

# ---------------------------------------------------------------------------------------- administrator?
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($Credential) { throw 'Please start PowerShell as administrator (automatic elevation is not possible with -Credential).' }
    Write-Host 'Administrator rights required – restarting with UAC prompt …'
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"")
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Value -is [switch]) { if ($kv.Value) { $argList += "-$($kv.Key)" } }
        else { $argList += @("-$($kv.Key)", "`"$($kv.Value)`"") }
    }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    return
}

function Invoke-Server {
    # runs MessageRouterServer.exe, shows its output, stops on an error
    param([string[]]$Arguments, [switch]$AllowFail)
    $exe = Join-Path $InstallDir $ExeName
    & $exe @Arguments --data $DataDir
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) { throw "$ExeName $($Arguments -join ' ') failed (exit code $LASTEXITCODE)." }
}

function Get-Svc { Get-Service -Name $ServiceName -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------------------------------- uninstall
if ($Uninstall) {
    $exe = Join-Path $InstallDir $ExeName
    if (Test-Path -LiteralPath $exe) { Invoke-Server @('service', 'remove') -AllowFail }
    elseif (Get-Svc) { & sc.exe stop $ServiceName | Out-Null; Start-Sleep 2; & sc.exe delete $ServiceName | Out-Null }
    if (Test-Path -LiteralPath $InstallDir) {
        Start-Sleep 1
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
        Write-Host "Program folder removed: $InstallDir"
    }
    if ($RemoveData) {
        if (Test-Path -LiteralPath $DataDir) {
            Remove-Item -LiteralPath $DataDir -Recurse -Force
            Write-Host "Data folder removed: $DataDir (server key, approvals, history)"
        }
    }
    elseif (Test-Path -LiteralPath $DataDir) {
        Write-Host "Data folder kept: $DataDir  (delete with -Uninstall -RemoveData)"
    }
    Write-Host 'Message Router server removed.'
    return
}

# ---------------------------------------------------------------------------------------- checks
if (-not $Source) { $Source = $PSScriptRoot }
$srcExe = Join-Path $Source $ExeName
if (-not (Test-Path -LiteralPath $srcExe)) { throw "$ExeName not found in $Source (parameter -Source)." }
if ($InstallDir -like "$env:SystemDrive\Users\*") {
    Write-Warning ("The program folder is inside a user profile. The service starts the EXE with its own rights – " +
                   "anyone who can change it can run code as the service account. Recommended: $env:ProgramFiles\MessageRouter")
}
if ($VirtualAccount -and $User) { throw 'Do not specify -VirtualAccount and -User together.' }
if ($Credential -and -not $User) { $User = $Credential.UserName }
if ($VirtualAccount) { $User = "NT SERVICE\$ServiceName" }
if ($SoundFile -and -not (Test-Path -LiteralPath $SoundFile)) { throw "Alarm sound not found: $SoundFile" }

# ---------------------------------------------------------------------------------------- copy program
$svc = Get-Svc
$update = [bool]$svc
if ($svc -and $svc.Status -ne 'Stopped') {
    Write-Host 'Stopping service …'
    Stop-Service -Name $ServiceName -Force
    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$dstExe = Join-Path $InstallDir $ExeName
$same = (Test-Path -LiteralPath $dstExe) -and ((Resolve-Path -LiteralPath $srcExe).ProviderPath -eq (Resolve-Path -LiteralPath $dstExe).ProviderPath)
if (-not $same) {
    for ($i = 0; ; $i++) {
        try { Copy-Item -LiteralPath $srcExe -Destination $dstExe -Force; break }
        catch { if ($i -ge 10) { throw "Copying to $dstExe failed: $($_.Exception.Message)" }; Start-Sleep 1 }   # the stopped process may still hold the file
    }
    foreach ($f in 'install-server.ps1', 'README.md') {
        $p = Join-Path $Source $f
        if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination $InstallDir -Force }
    }
}
Get-ChildItem -LiteralPath $InstallDir -File | Unblock-File
Write-Host "Program: $dstExe"

# ---------------------------------------------------------------------------------------- data folder, port, service
$initArgs = @('init')
if ($Port -gt 0) { $initArgs += @('--port', "$Port") }
Invoke-Server $initArgs

$svcArgs = @('service', 'install')
if ($User) { $svcArgs += @('--user', $User) }
if ($Credential) { $svcArgs += @('--password', $Credential.GetNetworkCredential().Password) }
if ($NoFirewall) { $svcArgs += '--no-firewall' }
$svcArgs += '--no-start'
Invoke-Server $svcArgs

if ($SoundFile) { Invoke-Server @('sound', 'set', $SoundFile) }

$clientExe = Join-Path $Source 'MessageRouter.exe'
$clientUpdate = ''
if (-not $NoClientUpdate -and (Test-Path -LiteralPath $clientExe)) {
    if (Test-Path -LiteralPath "$clientExe.sig") {
        Invoke-Server @('client-update', 'set', $clientExe)
        $clientUpdate = (Get-Item -LiteralPath $clientExe).VersionInfo.ProductVersion -replace '\+.*$', ''
    } else {
        Write-Warning "MessageRouter.exe.sig is missing in $Source - the client is not offered as an update (clients only install a signed one)."
    }
}

if (-not $NoStart) {
    Start-Service -Name $ServiceName
    (Get-Svc).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    Start-Sleep 2
    if ((Get-Svc).Status -ne 'Running') { throw "The service is not running – see $DataDir\server.log and the Event Viewer." }
}

# ---------------------------------------------------------------------------------------- summary
$cfgPort = 47800
$webPort = 47843
try {
    $raw = Get-Content -LiteralPath (Join-Path $DataDir 'server.json') -Raw -Encoding UTF8
    if ($raw -match '"port"\s*:\s*(\d+)') { $cfgPort = [int]$Matches[1] }
    $webPort = 47843
    if ($raw -match '"web"\s*:\s*\{[^}]*?"port"\s*:\s*(\d+)') { $webPort = [int]$Matches[1] }
} catch { }
$fp = (& $dstExe fingerprint --data $DataDir) -join ''
Write-Host ''
Write-Host "Message Router Server $(if ($update) { 'updated' } else { 'installed' })."
Write-Host "  Service       : $ServiceName ($((Get-Svc).Status), account: $(if ($User) { $User } else { 'LocalSystem' }))"
Write-Host "  UDP port      : $cfgPort$(if ($NoFirewall) { ' (no firewall rule created)' })"
Write-Host "  Program       : $InstallDir"
Write-Host "  Data          : $DataDir"
Write-Host "  Fingerprint   : $fp"
if ($clientUpdate) { Write-Host "  Client update : version $clientUpdate (older clients update themselves)" }
$fqdn = try { [System.Net.Dns]::GetHostEntry('').HostName } catch { $env:COMPUTERNAME }
if ($webPort -gt 0) {
    Write-Host "  Web admin     : https://$($fqdn):$webPort/   (allowed computers: $DataDir\access.txt)"
} else {
    Write-Host "  Web admin     : off"
}
Write-Host ''
if (-not $update) {
    Write-Host 'Next steps:'
    Write-Host "  1. DNS: A record or CNAME 'messagerouter' (or the name from the client configuration) pointing to this server."
    Write-Host "  2. Web admin: add the IP addresses / DNS names of your admin PCs to $DataDir\access.txt"
    Write-Host "     (as delivered only this server itself may use it), then open https://$($fqdn):$webPort/"
    Write-Host "     as a member of the local Administrators group (server.json: web.admins)."
    Write-Host "  3. Maintain groups (web admin or $DataDir\groups.json), start the clients and approve them in the web admin"
    Write-Host "     or with  & '$dstExe' clients pending   /   approve <ID>"
    Write-Host "  Optional: enter the fingerprint above as ""serverFingerprint"" in MessageRouter.json / mrsend.json."
}
