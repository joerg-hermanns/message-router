using System.Security.Cryptography;
using System.Text;

namespace MessageRouter.Shared;

/// <summary>
/// A long-term ECDH P-256 key pair. Clients, senders and the server each own one.
/// The pairwise packet key of a client and the server is derived from ECDH(client, server) – see <see cref="PacketKeys"/>.
/// </summary>
public sealed class KeyPair : IDisposable
{
    public ECDiffieHellman Ecdh { get; }
    public byte[] PublicKey { get; }          // SubjectPublicKeyInfo (DER)
    public byte[] KeyId { get; }              // first 16 bytes of SHA-256(SPKI)

    private KeyPair(ECDiffieHellman ecdh)
    {
        Ecdh = ecdh;
        PublicKey = ecdh.ExportSubjectPublicKeyInfo();
        KeyId = Shared.Fingerprint.KeyIdOf(PublicKey);
    }

    public static KeyPair Create() => new(ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256));

    public static KeyPair FromPkcs8(byte[] pkcs8)
    {
        var ecdh = ECDiffieHellman.Create();
        ecdh.ImportPkcs8PrivateKey(pkcs8, out _);
        if (ecdh.KeySize != 256) throw new CryptographicException("unexpected key size");
        return new KeyPair(ecdh);
    }

    public byte[] ExportPkcs8() => Ecdh.ExportPkcs8PrivateKey();

    public string Fingerprint => Shared.Fingerprint.Of(PublicKey);
    public string ShortId => Shared.Fingerprint.ShortOf(KeyId);

    public void Dispose() => Ecdh.Dispose();

    /// <summary>Stores the private key DPAPI-protected (current user or local machine) in a file.</summary>
    public void Save(string path, DataProtectionScope scope)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var plain = ExportPkcs8();
        try
        {
            var prot = ProtectedData.Protect(plain, Entropy, scope);
            var tmp = path + ".tmp";
            File.WriteAllBytes(tmp, prot);
            File.Move(tmp, path, overwrite: true);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public static KeyPair Load(string path, DataProtectionScope scope)
    {
        var plain = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, scope);
        try { return FromPkcs8(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public static KeyPair LoadOrCreate(string path, DataProtectionScope scope, out bool created)
    {
        created = false;
        if (File.Exists(path)) return Load(path, scope);
        var kp = Create();
        kp.Save(path, scope);
        created = true;
        return kp;
    }

    private static readonly byte[] Entropy = "MessageRouter key v1"u8.ToArray();
}

public static class Fingerprint
{
    public static byte[] KeyIdOf(byte[] spki) => SHA256.HashData(spki)[..16];

    /// <summary>Full SHA-256 of the public key, grouped: "AB12 CD34 …" (64 hex digits).</summary>
    public static string Of(byte[] spki) => Group(Convert.ToHexString(SHA256.HashData(spki)));

    /// <summary>Short id shown in lists: first 8 bytes of the key id as 16 hex digits.</summary>
    public static string ShortOf(byte[] keyId) => Convert.ToHexString(keyId, 0, 8);

    public static string Normalize(string fp) =>
        new string(fp.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();

    private static string Group(string hex)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < hex.Length; i += 4)
        {
            if (i > 0) sb.Append(' ');
            sb.Append(hex, i, Math.Min(4, hex.Length - i));
        }
        return sb.ToString();
    }
}

public static class PacketKeys
{
    private static readonly byte[] Info = "MessageRouter packet key v1"u8.ToArray();

    /// <summary>
    /// AES-256-GCM key shared by one client key and the server key:
    /// HKDF-SHA256(ECDH(own, peer), salt = SHA-256(clientSpki || serverSpki)).
    /// </summary>
    public static byte[] Derive(KeyPair own, byte[] peerSpki, byte[] clientSpki, byte[] serverSpki)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(peerSpki, out _);
        if (peer.KeySize != 256) throw new CryptographicException("peer key must be P-256");
        var secret = own.Ecdh.DeriveRawSecretAgreement(peer.PublicKey);
        try
        {
            var salt = SHA256.HashData([.. clientSpki, .. serverSpki]);
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Info);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }
}
