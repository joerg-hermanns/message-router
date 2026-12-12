#Requires -Version 5.1
<#
.SYNOPSIS
    Installiert, aktualisiert oder entfernt den Message Router Server als Windows-Dienst.

.DESCRIPTION
    In einer PowerShell als Administrator, im Ordner mit MessageRouterServer.exe (z. B. dem entpackten dist-Ordner):

        .\install-server.ps1                                  # Port 47800, Programm in C:\Program Files\MessageRouter
        .\install-server.ps1 -Port 5000                       # anderer UDP-Port
        .\install-server.ps1 -VirtualAccount                  # Dienst unter "NT SERVICE\MessageRouter" statt LocalSystem
        .\install-server.ps1 -User "HEGO\svc-msgrouter" -Credential (Get-Credential)   # eigenes Dienstkonto
        .\install-server.ps1 -SoundFile D:\alarm.wav          # Alarmton für CRITICAL gleich mit hinterlegen
        .\install-server.ps1 -Uninstall                       # Dienst + Firewall-Regel + Programmordner entfernen
        .\install-server.ps1 -Uninstall -RemoveData           # zusätzlich Daten (Schlüssel, Historie, Freigaben) löschen

    Schritte: MessageRouterServer.exe nach -InstallDir kopieren (nur für Administratoren änderbar), Datenordner
    anlegen (server.json, groups.json, Server-Schlüssel, Datenbank; Rechte nur Administratoren und SYSTEM),
    Dienst "MessageRouter" einrichten (Autostart, Neustart nach Absturz), Firewall-Regel für den UDP-Port, starten.

    Erneut ausführen = Update: der Dienst wird angehalten, die neue EXE kopiert und wieder gestartet.
    server.json, groups.json, Schlüssel, Freigaben und Historie bleiben erhalten.

    Ist das Skript nicht als Administrator gestartet, fragt es per UAC nach erhöhten Rechten.
#>
param(
    [string]$InstallDir = "$env:ProgramFiles\MessageRouter",
    [string]$DataDir = "$env:ProgramData\MessageRouter",
    [int]$Port = 0,                     # 0 = beibehalten (neu: 47800)
    [switch]$VirtualAccount,            # NT SERVICE\MessageRouter
    [string]$User = '',                 # anderes Dienstkonto (Domäne\Konto); Kennwort per -Credential
    [pscredential]$Credential,
    [string]$SoundFile = '',
    [switch]$NoFirewall,
    [switch]$NoStart,
    [switch]$Uninstall,
    [switch]$RemoveData,
    [string]$Source = ''                # Ordner mit MessageRouterServer.exe (Standard: Ordner dieses Skripts)
)
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
$ServiceName = 'MessageRouter'
$ExeName = 'MessageRouterServer.exe'

# ---------------------------------------------------------------------------------------- administrator?
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($Credential) { throw 'Bitte die PowerShell als Administrator starten (mit -Credential ist kein automatisches Hochstufen möglich).' }
    Write-Host 'Administratorrechte nötig – starte erneut mit UAC-Abfrage …'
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
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) { throw "$ExeName $($Arguments -join ' ') ist fehlgeschlagen (Exit-Code $LASTEXITCODE)." }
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
        Write-Host "Programmordner entfernt: $InstallDir"
    }
    if ($RemoveData) {
        if (Test-Path -LiteralPath $DataDir) {
            Remove-Item -LiteralPath $DataDir -Recurse -Force
            Write-Host "Datenordner entfernt: $DataDir (Server-Schlüssel, Freigaben, Historie)"
        }
    }
    elseif (Test-Path -LiteralPath $DataDir) {
        Write-Host "Datenordner bleibt erhalten: $DataDir  (löschen mit -Uninstall -RemoveData)"
    }
    Write-Host 'Message Router Server entfernt.'
    return
}

# ---------------------------------------------------------------------------------------- checks
if (-not $Source) { $Source = $PSScriptRoot }
$srcExe = Join-Path $Source $ExeName
if (-not (Test-Path -LiteralPath $srcExe)) { throw "$ExeName nicht gefunden in $Source (Parameter -Source)." }
if ($InstallDir -like "$env:SystemDrive\Users\*") {
    Write-Warning ("Der Programmordner liegt in einem Benutzerprofil. Der Dienst startet die EXE mit seinen Rechten – " +
                   "wer sie ändern kann, kann Code als Dienstkonto ausführen. Empfohlen: $env:ProgramFiles\MessageRouter")
}
if ($VirtualAccount -and $User) { throw '-VirtualAccount und -User nicht zusammen angeben.' }
if ($Credential -and -not $User) { $User = $Credential.UserName }
if ($VirtualAccount) { $User = "NT SERVICE\$ServiceName" }
if ($SoundFile -and -not (Test-Path -LiteralPath $SoundFile)) { throw "Alarmton nicht gefunden: $SoundFile" }

# ---------------------------------------------------------------------------------------- copy program
$svc = Get-Svc
$update = [bool]$svc
if ($svc -and $svc.Status -ne 'Stopped') {
    Write-Host 'Dienst wird angehalten …'
    Stop-Service -Name $ServiceName -Force
    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$dstExe = Join-Path $InstallDir $ExeName
$same = (Test-Path -LiteralPath $dstExe) -and ((Resolve-Path -LiteralPath $srcExe).ProviderPath -eq (Resolve-Path -LiteralPath $dstExe).ProviderPath)
if (-not $same) {
    for ($i = 0; ; $i++) {
        try { Copy-Item -LiteralPath $srcExe -Destination $dstExe -Force; break }
        catch { if ($i -ge 10) { throw "Kopieren nach $dstExe fehlgeschlagen: $($_.Exception.Message)" }; Start-Sleep 1 }   # the stopped process may still hold the file
    }
    foreach ($f in 'install-server.ps1', 'README.md') {
        $p = Join-Path $Source $f
        if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination $InstallDir -Force }
    }
}
Get-ChildItem -LiteralPath $InstallDir -File | Unblock-File
Write-Host "Programm: $dstExe"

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

if (-not $NoStart) {
    Start-Service -Name $ServiceName
    (Get-Svc).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    Start-Sleep 2
    if ((Get-Svc).Status -ne 'Running') { throw "Der Dienst läuft nicht – siehe $DataDir\server.log und die Ereignisanzeige." }
}

# ---------------------------------------------------------------------------------------- summary
$cfgPort = 47800
try {
    $raw = Get-Content -LiteralPath (Join-Path $DataDir 'server.json') -Raw -Encoding UTF8
    if ($raw -match '"port"\s*:\s*(\d+)') { $cfgPort = [int]$Matches[1] }
} catch { }
$fp = (& $dstExe fingerprint --data $DataDir) -join ''
Write-Host ''
Write-Host "Message Router Server $(if ($update) { 'aktualisiert' } else { 'installiert' })."
Write-Host "  Dienst        : $ServiceName ($((Get-Svc).Status), Konto: $(if ($User) { $User } else { 'LocalSystem' }))"
Write-Host "  UDP-Port      : $cfgPort$(if ($NoFirewall) { ' (keine Firewall-Regel angelegt)' })"
Write-Host "  Programm      : $InstallDir"
Write-Host "  Daten         : $DataDir"
Write-Host "  Fingerprint   : $fp"
Write-Host ''
if (-not $update) {
    Write-Host 'Nächste Schritte:'
    Write-Host "  1. DNS: A-Record oder CNAME 'messagerouter' (bzw. der Name aus der Client-Konfiguration) auf diesen Server."
    Write-Host "  2. Gruppen in $DataDir\groups.json pflegen (wirkt sofort)."
    Write-Host "  3. Clients starten, dann freigeben:  & '$dstExe' clients pending   /   approve <ID>"
    Write-Host "  Optional: Fingerprint oben als ""serverFingerprint"" in MessageRouter.json / mrsend.json eintragen."
}
