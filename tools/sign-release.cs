// Release signing key of the client update (see src\MessageRouter.Shared\UpdateSignature.cs).
//
//   dotnet run tools\sign-release.cs -- keygen [--key <file>]   new key; prints the public key for UpdateSignature.cs
//   dotnet run tools\sign-release.cs -- sign <exe> [--key <file>] writes <exe>.sig
//   dotnet run tools\sign-release.cs -- verify <exe>              checks <exe>.sig against the keys built into this source
//
// Default key file: %USERPROFILE%\.message-router\release-signing-key.pem (or $env:MR_SIGNING_KEY).
// Keep it (and a backup) away from the repository and from the server: whoever has it can update all clients.
#:project ../src/MessageRouter.Shared/MessageRouter.Shared.csproj
#:property TargetFramework=net10.0-windows
#:property PublishAot=false

using System.Security.Cryptography;
using MessageRouter.Shared;

var a = args.ToList();
string keyFile = Environment.GetEnvironmentVariable("MR_SIGNING_KEY") is { Length: > 0 } e ? e
    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".message-router", "release-signing-key.pem");
int ki = a.IndexOf("--key");
if (ki >= 0 && ki + 1 < a.Count) { keyFile = a[ki + 1]; a.RemoveRange(ki, 2); }

switch (a.ElementAtOrDefault(0))
{
    case "keygen":
    {
        if (File.Exists(keyFile)) { Console.Error.WriteLine($"{keyFile} exists – not overwritten."); return 1; }
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(keyFile))!);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(keyFile, ec.ExportPkcs8PrivateKeyPem());
        var pub = Convert.ToBase64String(ec.ExportSubjectPublicKeyInfo());
        Console.WriteLine($"Private key: {keyFile}  – back it up to a safe place, never into the repository or onto the server.");
        Console.WriteLine($"Public key (ID {UpdateSignature.KeyId(pub)}) for TrustedKeys in src\\MessageRouter.Shared\\UpdateSignature.cs:");
        Console.WriteLine(pub);
        return 0;
    }
    case "sign" when a.Count >= 2:
    {
        if (!File.Exists(keyFile)) { Console.Error.WriteLine($"Signing key {keyFile} not found (keygen, --key or MR_SIGNING_KEY)."); return 1; }
        using var ec = ECDsa.Create();
        ec.ImportFromPem(File.ReadAllText(keyFile));
        var (version, original) = AppInfo.ReadExe(a[1]);
        if (!string.Equals(original, Protocol.ClientOriginalFilename, StringComparison.OrdinalIgnoreCase))
        { Console.Error.WriteLine($"{a[1]} is not the Message Router client (OriginalFilename {original ?? "?"})."); return 1; }
        var hash = UpdateSignature.Hash(File.ReadAllBytes(a[1]));
        var sig = UpdateSignature.Sign(hash, ec);
        File.WriteAllText(a[1] + UpdateSignature.Extension, sig + "\n");
        var pub = Convert.ToBase64String(ec.ExportSubjectPublicKeyInfo());
        Console.WriteLine($"Signed {Path.GetFileName(a[1])} {version} (SHA-256 {hash[..16]}…) with key {UpdateSignature.KeyId(pub)}");
        if (!UpdateSignature.Keys.Contains(pub))
        {
            Console.Error.WriteLine("WARNING: this key is not among the TrustedKeys of this source – clients built from it refuse the update.");
            return 2;
        }
        return 0;
    }
    case "verify" when a.Count >= 2:
    {
        var hash = UpdateSignature.Hash(File.ReadAllBytes(a[1]));
        var sigFile = a[1] + UpdateSignature.Extension;
        var key = File.Exists(sigFile) ? UpdateSignature.KeyFor(hash, File.ReadAllText(sigFile)) : null;
        Console.WriteLine(key is null ? $"NOT valid: {sigFile} missing or not made with a trusted key" : $"valid, key {key}");
        return key is null ? 1 : 0;
    }
    default:
        Console.Error.WriteLine("sign-release keygen | sign <exe> | verify <exe>   [--key <file>]");
        return 1;
}
