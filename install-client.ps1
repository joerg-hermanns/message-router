<#
.SYNOPSIS
    Installs or updates the Message Router client for the logged-on user – no administrator rights needed.
.DESCRIPTION
    Reads install-client.json (next to this script), then:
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

# started by double-click (Explorer -> cmd -> PowerShell)? Then keep the window open at the end.
# Never wait in a software deployment.
function Test-DoubleClick {
    try {
        $me = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId=$($me.ParentProcessId)"
        if ($parent.Name -ieq 'explorer.exe') { return $true }
        if ($parent.Name -ine 'cmd.exe') { return $false }
        $grand = Get-CimInstance Win32_Process -Filter "ProcessId=$($parent.ParentProcessId)"
        return $grand.Name -ieq 'explorer.exe'
    } catch { return $false }
}
function Exit-Installer([int]$Code) {
    if (Test-DoubleClick) { Read-Host 'Press Enter to close' | Out-Null }
    exit $Code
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
        Exit-Installer 0
    }

    $server = [string]$cfg.server
    if (-not $server -or $server -match '^\s*$' -or $server -eq 'messagerouter.example.local') {
        throw "Please enter the server in $Config (""server"")."
    }
    $port = if ($cfg.port) { [int]$cfg.port } else { 47800 }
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
    Exit-Installer 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Exit-Installer 1
}
