<#
.SYNOPSIS
    Builds the three EXE files into .\dist (self-contained, no installed .NET needed on the target machines).
.EXAMPLE
    .\build.ps1            # tests + publish
    .\build.ps1 -NoTest
#>
param([switch]$NoTest, [string]$Out = (Join-Path $PSScriptRoot 'dist'))
$ErrorActionPreference = 'Stop'
$dotnet = (Get-Command dotnet -ErrorAction SilentlyContinue).Source
if (-not $dotnet -and (Test-Path "$env:USERPROFILE\.dotnet\dotnet.exe")) { $dotnet = "$env:USERPROFILE\.dotnet\dotnet.exe" }
if (-not $dotnet) { throw '.NET 10 SDK not found (https://dotnet.microsoft.com/download)' }
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'; $env:DOTNET_NOLOGO = '1'

if (-not $NoTest) {
    & $dotnet test (Join-Path $PSScriptRoot 'tests\MessageRouter.Tests') -c Release
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
}
# Settings edited in dist (install-client.json, MessageRouter.json, mrsend.json) survive the build. They are saved
# to a folder outside dist first, so they are not lost when the build fails half-way (and are restored at the end).
$saved = Join-Path $PSScriptRoot 'obj\dist-settings'
if (Test-Path $Out) {
    $json = @(Get-ChildItem $Out -Filter *.json)
    if ($json.Count -gt 0) {
        New-Item -ItemType Directory -Force $saved | Out-Null
        $json | Copy-Item -Destination $saved -Force
    }
    # only the contents: a window or shell that has dist open does not block the build
    Get-ChildItem $Out -Force | Remove-Item -Recurse -Force
} else {
    New-Item -ItemType Directory $Out | Out-Null
}
try {
    foreach ($p in 'MessageRouter.Server', 'MessageRouter.Client', 'MessageRouter.Send') {
        & $dotnet publish (Join-Path $PSScriptRoot "src\$p") -c Release -o (Join-Path $Out 'tmp') -p:DebugType=None
        if ($LASTEXITCODE -ne 0) { throw "publish $p failed" }
    }
    Get-ChildItem (Join-Path $Out 'tmp') -Filter *.exe | Move-Item -Destination $Out
    Remove-Item -Recurse -Force (Join-Path $Out 'tmp')
    Copy-Item (Join-Path $PSScriptRoot 'executor\send-popup.ps1') $Out
    Copy-Item (Join-Path $PSScriptRoot 'install-server.ps1') $Out
    Copy-Item (Join-Path $PSScriptRoot 'install-client.ps1') $Out
    Copy-Item (Join-Path $PSScriptRoot 'install-client.cmd') $Out
    Copy-Item (Join-Path $PSScriptRoot 'examples\install-client.json') $Out
    Copy-Item (Join-Path $PSScriptRoot 'examples\MessageRouter.json') $Out
    Copy-Item (Join-Path $PSScriptRoot 'examples\mrsend.json') $Out
}
finally {
    # also after an error – and after an earlier build that was interrupted
    if (Test-Path $saved) {
        foreach ($f in Get-ChildItem $saved -Filter *.json) {
            Copy-Item $f.FullName (Join-Path $Out $f.Name) -Force
            Write-Host "kept your $($f.Name) in $Out (the example is in .\examples)"
        }
        Remove-Item -Recurse -Force $saved
    }
}
Get-ChildItem $Out | Select-Object Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize
