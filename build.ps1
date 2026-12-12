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
# settings edited in dist (install-client.json, MessageRouter.json, mrsend.json) survive the build
$keep = @{}
if (Test-Path $Out) {
    Get-ChildItem $Out -Filter *.json | ForEach-Object { $keep[$_.Name] = [IO.File]::ReadAllBytes($_.FullName) }
    Remove-Item -Recurse -Force $Out
}
New-Item -ItemType Directory $Out | Out-Null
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
foreach ($name in $keep.Keys) {
    [IO.File]::WriteAllBytes((Join-Path $Out $name), $keep[$name])
    Write-Host "kept your $name in $Out (the example is in .\examples)"
}
Get-ChildItem $Out | Select-Object Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } | Format-Table -AutoSize
