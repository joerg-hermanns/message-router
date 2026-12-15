using System.Security.Cryptography;
using System.Text;

// UpdateSignature.cs - release signatures for the client auto-update. The publisher signs with tools\sign-release.cs,
// the server only passes the .sig through (StatusMsg.UpdateSignature) and can show which key signed it, and the
// client verifies it before installing. Trust is anchored in the keys compiled into the client, not in the server.

namespace MessageRouter.Shared;

/// <summary>
/// Release signature of the client EXE (MessageRouter.exe.sig next to MessageRouter.exe). It is made at build time
/// with the release signing key, which stays with the publisher (tools\sign-release.cs) – never on the server.
/// Clients only install an update whose signature matches one of the <see cref="TrustedKeys"/> built into them,
/// so a file put into the update folder, or a server that was taken over, cannot run a program on the clients.
/// <para>Signed: ECDSA P-256 / SHA-256 over <see cref="Context"/> + the SHA-256 of the file (the hash the server
/// announces), so a client can check the signature before it downloads. The .sig file holds it in Base64.</para>
/// </summary>
public static class UpdateSignature
{
    /// <summary>File extension of the signature file, appended to the EXE name.</summary>
    public const string Extension = ".sig";
    // Domain separation: the signed bytes start with this text, so a signature made with the release key for any
    // other purpose can never be valid as an update signature (and vice versa).
    private const string Context = "MessageRouter client update v1\n";

    /// <summary>
    /// Public keys (SubjectPublicKeyInfo, Base64) of the release signing keys. More than one during a key change:
    /// add the new key, release, then sign with the new key. Own builds: put your own key here (sign-release keygen).
    /// </summary>
    internal static string[] TrustedKeys =
    [
        // ID bdbf112822d43fc4, release key since 1.3.1
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExlQqceziiuNWsMxkCSX0frzDj5czeNnE7Sz2UnNvDsdkPpKKn2pYzVpV8eVYeOadhIXF+xjkwPA9o06TrM5Ycg==",
    ];

    /// <summary>The trusted public keys (read-only view), e.g. for display in the web admin.</summary>
    public static IReadOnlyList<string> Keys => TrustedKeys;

    /// <summary>Signs the SHA-256 (hex) of a client EXE; returns the content of the .sig file.</summary>
    /// <remarks>IEEE P1363 format (fixed 64 bytes r || s) instead of DER: fixed size, simple to handle in other tools.</remarks>
    public static string Sign(string sha256Hex, ECDsa key) =>
        Convert.ToBase64String(key.SignData(Payload(sha256Hex), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    /// <summary>True when the signature (content of the .sig file) of this hash was made with a trusted key.</summary>
    public static bool Verify(string? sha256Hex, string? signature) => KeyFor(sha256Hex, signature) is not null;

    /// <summary>Short ID (SHA-256 of the public key, first 16 hex digits) of the trusted key that made the signature, or null.</summary>
    public static string? KeyFor(string? sha256Hex, string? signature)
    {
        // the hash must be a full SHA-256 in hex; anything else cannot have been signed by Sign
        if (sha256Hex is not { Length: 64 } || string.IsNullOrWhiteSpace(signature)) return null;
        byte[] sig;
        try { sig = Convert.FromBase64String(signature.Trim()); }
        catch (FormatException) { return null; }
        var payload = Payload(sha256Hex);
        foreach (var k in TrustedKeys)
        {
            try
            {
                using var ec = ECDsa.Create();
                ec.ImportSubjectPublicKeyInfo(Convert.FromBase64String(k), out _);
                if (ec.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                    return KeyId(k);
            }
            // a broken entry in TrustedKeys must not prevent checking the remaining keys
            catch (Exception ex) when (ex is CryptographicException or FormatException) { }
        }
        return null;
    }

    /// <summary>Short ID of a public key (Base64 SubjectPublicKeyInfo).</summary>
    public static string KeyId(string publicKeyBase64) =>
        Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(publicKeyBase64)))[..16].ToLowerInvariant();

    /// <summary>The SHA-256 (hex, lower case) of a file's content.</summary>
    public static string Hash(ReadOnlySpan<byte> data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    /// <summary>The signed bytes: <see cref="Context"/> followed by the lower-case hex hash, as ASCII.</summary>
    private static byte[] Payload(string sha256Hex) => Encoding.ASCII.GetBytes(Context + sha256Hex.ToLowerInvariant());
}
