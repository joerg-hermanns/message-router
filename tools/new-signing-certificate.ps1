<#
  Only needed if you have no CA of your own: creates a small private CA and a code signing certificate for sign.ps1.

  - The signing certificate is stored in your personal Windows certificate store. Its key cannot be exported.
  - The CA key exists only in memory and is discarded: nobody can issue further certificates under this CA.
  - The CA is restricted to code signing, so it cannot be abused for web sites or logins.
  - The two public certificates are written to the folder "certificates" (in the source tree: next to dist, which every build empties). They are not secret.
#>
param(
    [string]$Name = 'Message Router',
    [string]$OutDir,
    [int]$Years = 10,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
if (-not $OutDir) {
    $root = Split-Path $PSScriptRoot -Parent
    if (-not (Test-Path -LiteralPath (Join-Path $root 'tools\sign-release.cs'))) { $root = $PSScriptRoot }
    $OutDir = Join-Path $root 'certificates'
}
if ($Name -notmatch '^[\w .-]+$') { throw 'Name: only letters, digits, spaces, dots, hyphens and underscores are allowed.' }
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
$caFile = Join-Path $OutDir 'CA.cer'
$signFile = Join-Path $OutDir 'Signing.cer'
if ((Test-Path $caFile) -and -not $Force) {
    throw "$caFile already exists. With -Force a NEW certificate is created; it must then be allowed again everywhere."
}

$ns = 'System.Security.Cryptography'
$sha = [System.Security.Cryptography.HashAlgorithmName]::SHA256
$pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
function New-Request([string]$Subject, $Key, [bool]$IsCa) {
    $r = New-Object "$ns.X509Certificates.CertificateRequest" ("CN=$Subject", $Key, $sha, $pad)
    $usage = if ($IsCa) { 'KeyCertSign, CrlSign' } else { 'DigitalSignature' }
    $oids = New-Object "$ns.OidCollection"
    [void]$oids.Add((New-Object "$ns.Oid" '1.3.6.1.5.5.7.3.3'))   # code signing
    $r.CertificateExtensions.Add((New-Object "$ns.X509Certificates.X509BasicConstraintsExtension" ($IsCa, $IsCa, 0, $true)))
    $r.CertificateExtensions.Add((New-Object "$ns.X509Certificates.X509KeyUsageExtension" ([System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]$usage, $true)))
    $r.CertificateExtensions.Add((New-Object "$ns.X509Certificates.X509EnhancedKeyUsageExtension" ($oids, $false)))
    $r.CertificateExtensions.Add((New-Object "$ns.X509Certificates.X509SubjectKeyIdentifierExtension" ($r.PublicKey, $false)))
    return $r
}

$from = [DateTimeOffset]::UtcNow.AddDays(-1)
$to = $from.AddYears($Years)
$caKey = New-Object "$ns.RSACng" 3072
$signKey = New-Object "$ns.RSACng" 3072
try {
    $ca = (New-Request "$Name Private CA" $caKey $true).CreateSelfSigned($from, $to)
    $serial = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($serial); $rng.Dispose()
    $serial[0] = $serial[0] -band 0x7F
    # The signing certificate must not outlive the CA.
    $cert = (New-Request "$Name Code Signing" $signKey $false).Create($ca, $from, $ca.NotAfter, $serial)
    $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($cert, $signKey)

    [void](New-Item -ItemType Directory -Force $OutDir)
    # Reload with a persistent, non-exportable key; "withKey" itself only has a key in memory.
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'UserKeySet, PersistKeySet'
    $stored = New-Object "$ns.X509Certificates.X509Certificate2" ($withKey.Export('Pfx'), '', $flags)
    $store = New-Object "$ns.X509Certificates.X509Store" ('My', 'CurrentUser')
    $store.Open('ReadWrite')
    try { $store.Add($stored) } finally { $store.Close() }
    [IO.File]::WriteAllBytes($caFile, $ca.Export('Cert'))
    [IO.File]::WriteAllBytes($signFile, $cert.Export('Cert'))
} finally {
    $caKey.Dispose(); $signKey.Dispose()
}
Write-Host "CA certificate:      $caFile"
Write-Host "Signing certificate: $signFile"
Write-Host "Thumbprint:          $($cert.Thumbprint)"
Write-Host "Valid until:         $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host 'Next step:           sign.ps1'
