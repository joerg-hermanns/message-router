<#
.SYNOPSIS
    Builds the three EXE files into .\dist (self-contained, no installed .NET needed on the target machines).
.EXAMPLE
    .\build.ps1            # tests + publish
    .\build.ps1 -NoTest
    .\build.ps1 -SigningKey D:\keys\release-signing-key.pem
.NOTES
    MessageRouter.exe is signed with the release signing key (MessageRouter.exe.sig); clients only install a signed
    update. Key: -SigningKey, else $env:MR_SIGNING_KEY, else %USERPROFILE%\.message-router\release-signing-key.pem.
    Without the key the build works, but the client cannot be offered as an update (tools\sign-release.cs).
#>
param([switch]$NoTest, [string]$Out = (Join-Path $PSScriptRoot 'dist'), [string]$SigningKey)
$ErrorActionPreference = 'Stop'
# the dotnet in the PATH may be a runtime without SDK
$dotnet = @((Get-Command dotnet -ErrorAction SilentlyContinue).Source, "$env:USERPROFILE\.dotnet\dotnet.exe") |
    Where-Object { $_ -and (Test-Path $_) -and (& $_ --list-sdks) } | Select-Object -First 1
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

    # release signature of the client (self update)
    if (-not $SigningKey) { $SigningKey = $env:MR_SIGNING_KEY }
    if (-not $SigningKey) { $SigningKey = Join-Path $env:USERPROFILE '.message-router\release-signing-key.pem' }
    if (Test-Path -LiteralPath $SigningKey) {
        & $dotnet run (Join-Path $PSScriptRoot 'tools\sign-release.cs') -- sign (Join-Path $Out 'MessageRouter.exe') --key $SigningKey
        if ($LASTEXITCODE -ne 0) { throw 'Signing MessageRouter.exe failed' }
    } else {
        Write-Warning "No signing key ($SigningKey): MessageRouter.exe is not signed and cannot be offered as a client update."
    }
    Copy-Item (Join-Path $PSScriptRoot 'executor\send-popup.ps1') $Out
    Copy-Item (Join-Path $PSScriptRoot 'tools\sign.ps1') $Out
    Copy-Item (Join-Path $PSScriptRoot 'tools\new-signing-certificate.ps1') $Out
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
