<#
.SYNOPSIS
    Signs the EXE files with YOUR OWN code signing certificate (Authenticode), so that you can allow them in your
    virus scanner, AppLocker or WDAC.
.EXAMPLE
    .\sign.ps1                          # the code signing certificate from the Windows certificate store
    .\sign.ps1 -Thumbprint 1A2B...      # selects one if there are several
    .\sign.ps1 -PfxFile .\my.pfx        # a PFX file (asks for the password)
    .\sign.ps1 -Path D:\pkg\mrsend.exe  # one file (or another folder)
.NOTES
    Files: MessageRouter.exe, MessageRouterServer.exe and mrsend.exe next to this script, otherwise in ..\dist.
    Smart cards and YubiKeys work as well: Windows asks for the PIN, possibly once per file.

    Client update: the signature changes MessageRouter.exe, so its release signature (MessageRouter.exe.sig) does not
    fit any more and clients would refuse the file as an update. If this script finds the release signing key and
    tools\sign-release.cs, it renews the .sig. Otherwise it leaves MessageRouter.exe alone; -IncludeClient signs it
    anyway and removes the .sig: that file cannot be offered as a client update.

    No certificate yet? Request one from your company CA (template "Code Signing") or run new-signing-certificate.ps1.
    The signature is timestamped, so it stays valid after the certificate has expired. Only a hash is sent to the
    timestamp server. Without internet access: -TimestampServer none.
#>
param(
    [string]$Path,
    [string]$Thumbprint,
    [string]$PfxFile,
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [string]$SigningKey,
    [switch]$IncludeClient
)
$ErrorActionPreference = 'Stop'
if ($TimestampServer -eq 'none') { $TimestampServer = '' }   # "powershell -File" loses an empty argument
$names = 'MessageRouterServer.exe', 'mrsend.exe', 'MessageRouter.exe'

# ---- which files
if (-not $Path) {
    $Path = $PSScriptRoot, (Join-Path $PSScriptRoot '..\dist') |
        Where-Object { $d = $_; $names | Where-Object { Test-Path -LiteralPath (Join-Path $d $_) } } | Select-Object -First 1
    if (-not $Path) { throw 'No Message Router EXE found. Run build.ps1 first or give the folder with -Path.' }
}
$Path = (Resolve-Path -LiteralPath $Path).ProviderPath
if (Test-Path -LiteralPath $Path -PathType Container) {
    $files = @($names | ForEach-Object { Join-Path $Path $_ } | Where-Object { Test-Path -LiteralPath $_ })
} else { $files = @($Path) }
if ($files.Count -eq 0) { throw "No Message Router EXE found in $Path." }

# ---- the client: can its release signature be renewed?
$renew = $false; $tool = $null; $dotnet = $null
$client = $files | Where-Object { (Get-Item -LiteralPath $_).VersionInfo.OriginalFilename -eq 'MessageRouter.dll' } | Select-Object -First 1
if ($client -and (Test-Path -LiteralPath "$client.sig")) {
    if (-not $SigningKey) { $SigningKey = $env:MR_SIGNING_KEY }
    if (-not $SigningKey) { $SigningKey = Join-Path $env:USERPROFILE '.message-router\release-signing-key.pem' }
    $tool = 'sign-release.cs', '..\tools\sign-release.cs' | ForEach-Object { Join-Path $PSScriptRoot $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    # the dotnet in the PATH may be a runtime without SDK
    $dotnet = @((Get-Command dotnet -ErrorAction SilentlyContinue).Source, "$env:USERPROFILE\.dotnet\dotnet.exe") |
        Where-Object { $_ -and (Test-Path $_) -and (& $_ --list-sdks) } | Select-Object -First 1
    $renew = [bool]($tool -and $dotnet -and (Test-Path -LiteralPath $SigningKey))
    if ($renew) {
        # the release key vouches for the client towards all computers: only renew a signature that is valid now
        $answer = "$(& $dotnet run $tool -- verify $client)"
        if ($answer -notmatch 'valid') { throw "The release signature of $client could not be checked: $answer" }
        if ($LASTEXITCODE -ne 0) { throw "$client.sig does not fit the file, so it is not renewed. Build again with build.ps1." }
    } elseif (-not $IncludeClient) {
        Write-Warning 'MessageRouter.exe is NOT signed: the release signing key is not available here, and without a new MessageRouter.exe.sig the clients would refuse the file as an update. To sign it anyway: -IncludeClient.'
        $files = @($files | Where-Object { $_ -ne $client })
        if ($files.Count -eq 0) { return }
    }
}
# before the PIN is asked for: can all files be written?
foreach ($f in $files) {
    try { [IO.File]::Open($f, 'Open', 'ReadWrite', 'None').Dispose() }
    catch { throw "$f cannot be written - is the program running, or are you missing the rights? ($($_.Exception.InnerException.Message))" }
}

# ---- certificate
if ($PfxFile) {
    $pfx = (Resolve-Path -LiteralPath $PfxFile).ProviderPath
    $x509 = 'System.Security.Cryptography.X509Certificates.X509Certificate2'
    try { $cert = New-Object $x509 $pfx }   # works if the file has no password
    catch { $cert = New-Object $x509 ($pfx, (Read-Host 'Password of the PFX file' -AsSecureString)) }
} else {
    $found = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
        Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $_.NotBefore -le (Get-Date) } |
        Sort-Object Thumbprint -Unique)
    if ($Thumbprint) {
        $wanted = $Thumbprint -replace '[^0-9A-Fa-f]', ''
        $found = @($found | Where-Object { $_.Thumbprint -eq $wanted })
    }
    if ($found.Count -eq 0) { throw 'No matching, valid code signing certificate with a private key found. Request one from your CA or run new-signing-certificate.ps1. If it is on a YubiKey or smart card: see "Signing the programs with your own certificate" in README.md.' }
    if ($found.Count -gt 1) {
        $found | Format-Table Thumbprint, Subject, Issuer, NotAfter -AutoSize | Out-String -Width 200 | Write-Host
        throw 'Several code signing certificates found. Select one with -Thumbprint.'
    }
    $cert = $found[0]
}

# With a smart card, every attempt asks for the PIN and a wrong one uses up a PIN try. Therefore never repeat automatically.
$onCard = -not $PfxFile -and [bool]((certutil.exe -user -silent -store My $cert.Thumbprint) -match 'Smart Card')
$maxTries = if ($onCard) { 1 } else { 3 }
if ($onCard) { Write-Host "The key is on a smart card or YubiKey. Windows now asks for the PIN (up to $($files.Count) times, once per file)." }

# ---- sign copies; a file is only replaced when its signature (and the .sig of the client) is complete
$work = Join-Path ([IO.Path]::GetTempPath()) ('mr-sign-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory $work)
try {
    foreach ($f in $files) {
        $tmp = Join-Path $work (Split-Path $f -Leaf)
        Copy-Item -LiteralPath $f -Destination $tmp
        $options = @{ FilePath = $tmp; Certificate = $cert; HashAlgorithm = 'SHA256' }
        if ($TimestampServer) { $options.TimestampServer = $TimestampServer }
        for ($try = 1; ; $try++) {
            $sig = Set-AuthenticodeSignature @options -ErrorAction Continue
            if ($sig -and $sig.SignerCertificate -and ($sig.TimeStamperCertificate -or -not $TimestampServer)) { break }
            if ($try -ge $maxTries) { throw "Signing $f failed: $(if ($sig) { $sig.StatusMessage }) Is the timestamp server reachable? Without internet access, use -TimestampServer none." }
            Start-Sleep -Seconds 3
        }
        $check = Get-AuthenticodeSignature -LiteralPath $tmp
        # UnknownError: the signature is intact, but this computer does not trust the CA
        if ($check.Status -notin 'Valid', 'UnknownError' -or $check.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw "Unexpected signature state of ${f}: $($check.Status) $($check.StatusMessage)" }

        if ($f -eq $client -and $renew) {
            & $dotnet run $tool -- sign $tmp --key $SigningKey | Write-Host
            if ($LASTEXITCODE -ne 0) { throw 'Renewing MessageRouter.exe.sig failed - MessageRouter.exe is unchanged.' }
        }
        Copy-Item -LiteralPath $tmp -Destination $f -Force
        if ($f -eq $client) {
            if ($renew) { Copy-Item -LiteralPath "$tmp.sig" -Destination "$f.sig" -Force }
            elseif (Test-Path -LiteralPath "$f.sig") {
                Remove-Item -LiteralPath "$f.sig"
                Write-Warning 'MessageRouter.exe.sig removed (it does not fit the signed file): this MessageRouter.exe cannot be offered as a client update.'
            }
        }
        Write-Host "Signed:     $f"
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "Publisher:  $($cert.Subject)"
Write-Host "Thumbprint: $($cert.Thumbprint)"
if ($check.Status -eq 'Valid') { Write-Host 'Windows considers the signature valid.' }
else { Write-Host 'Windows does not trust your CA on this computer yet. Import the CA certificate into "Trusted Root Certification Authorities".' }
