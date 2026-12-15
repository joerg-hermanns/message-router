using System.Security.Cryptography;
using System.Text;

// Crypto.cs - key material of the transport protocol: long-term ECDH key pairs (KeyPair), their fingerprints / ids
// (Fingerprint) and the derivation of the pairwise AES-GCM packet key (PacketKeys). Used by the server, the client
// and the sender; the packet format that uses these keys is in Packet.cs.
//
// Design in short: there is no session handshake. Each side has one static P-256 key; the client learns the server
// key from HELLO (pinned by fingerprint), the server learns the client key from the first SealedWithKey packet.
// Both sides then compute the same static-static ECDH secret and derive one AES-256 key per (client key, server key)
// pair. There is no forward secrecy - a stolen private key decrypts recorded traffic of that key - which is accepted
// for short internal popup messages in exchange for a stateless, single-packet protocol over UDP.

namespace MessageRouter.Shared;

/// <summary>
/// A long-term ECDH P-256 key pair. Clients, senders and the server each own one.
/// The pairwise packet key of a client and the server is derived from ECDH(client, server) – see <see cref="PacketKeys"/>.
/// </summary>
/// <remarks>
/// The private key is stored DPAPI-protected (<see cref="Save"/>): clients and senders per user, the server per
/// machine. The public key identifies a registration on the server - a new key means a new registration that has
/// to be approved again.
/// </remarks>
public sealed class KeyPair : IDisposable
{
    /// <summary>The underlying key, used for the ECDH agreement in <see cref="PacketKeys.Derive"/>.</summary>
    public ECDiffieHellman Ecdh { get; }
    /// <summary>Public key as DER SubjectPublicKeyInfo (91 bytes for P-256) - the form sent on the wire.</summary>
    public byte[] PublicKey { get; }          // SubjectPublicKeyInfo (DER)
    /// <summary>First 16 bytes of SHA-256(SPKI): identifies the key in every Sealed packet.</summary>
    public byte[] KeyId { get; }              // first 16 bytes of SHA-256(SPKI)

    private KeyPair(ECDiffieHellman ecdh)
    {
        Ecdh = ecdh;
        PublicKey = ecdh.ExportSubjectPublicKeyInfo();
        KeyId = Shared.Fingerprint.KeyIdOf(PublicKey);
    }

    /// <summary>Generates a new random P-256 key pair.</summary>
    public static KeyPair Create() => new(ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256));

    /// <summary>Imports a private key from PKCS#8; only 256-bit (P-256) keys are accepted.</summary>
    /// <exception cref="CryptographicException">Invalid data or another key size.</exception>
    public static KeyPair FromPkcs8(byte[] pkcs8)
    {
        var ecdh = ECDiffieHellman.Create();
        ecdh.ImportPkcs8PrivateKey(pkcs8, out _);
        if (ecdh.KeySize != 256) throw new CryptographicException("unexpected key size");
        return new KeyPair(ecdh);
    }

    /// <summary>Exports the private key as unencrypted PKCS#8 - callers must wipe the returned array.</summary>
    public byte[] ExportPkcs8() => Ecdh.ExportPkcs8PrivateKey();

    /// <summary>Full fingerprint of the public key (64 hex digits, grouped) - shown to admins and pinned by clients.</summary>
    public string Fingerprint => Shared.Fingerprint.Of(PublicKey);
    /// <summary>Short id (16 hex digits) used in lists and in "MessageRouterServer approve &lt;id&gt;".</summary>
    public string ShortId => Shared.Fingerprint.ShortOf(KeyId);

    /// <summary>Releases the underlying key.</summary>
    public void Dispose() => Ecdh.Dispose();

    /// <summary>Stores the private key DPAPI-protected (current user or local machine) in a file.</summary>
    /// <remarks>
    /// Written to a temporary file and then moved over the target, so a crash never leaves a half-written key
    /// (which would force a new key and thus a new approval). The plaintext PKCS#8 bytes are wiped afterwards.
    /// </remarks>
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

    /// <summary>Loads a key stored with <see cref="Save"/>.</summary>
    /// <exception cref="CryptographicException">The file was protected for another user / machine, or is damaged.</exception>
    public static KeyPair Load(string path, DataProtectionScope scope)
    {
        var plain = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, scope);
        try { return FromPkcs8(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    /// <summary>Loads the key from <paramref name="path"/>, or creates and saves a new one if the file does not exist.</summary>
    /// <param name="created">True when a new key was generated (the program then has to register it).</param>
    public static KeyPair LoadOrCreate(string path, DataProtectionScope scope, out bool created)
    {
        created = false;
        if (File.Exists(path)) return Load(path, scope);
        var kp = Create();
        kp.Save(path, scope);
        created = true;
        return kp;
    }

    // DPAPI "optional entropy": binds the blob to this purpose, so other DPAPI blobs of the same user / machine
    // are not accepted as a key file. Not a secret (it is in the source) - the protection is DPAPI itself.
    private static readonly byte[] Entropy = "MessageRouter key v1"u8.ToArray();
}

/// <summary>Key ids and human readable fingerprints of public keys (DER SubjectPublicKeyInfo).</summary>
public static class Fingerprint
{
    /// <summary>
    /// Key id: first 16 bytes of SHA-256(SPKI). Sent in every Sealed packet so the server can find the registration;
    /// 128 bits are plenty to avoid collisions and keep the packet header short.
    /// </summary>
    public static byte[] KeyIdOf(byte[] spki) => SHA256.HashData(spki)[..16];

    /// <summary>Full SHA-256 of the public key, grouped: "AB12 CD34 …" (64 hex digits).</summary>
    public static string Of(byte[] spki) => Group(Convert.ToHexString(SHA256.HashData(spki)));

    /// <summary>Short id shown in lists: first 8 bytes of the key id as 16 hex digits.</summary>
    public static string ShortOf(byte[] keyId) => Convert.ToHexString(keyId, 0, 8);

    /// <summary>Hex digits only, upper case - so fingerprints written with spaces, colons or dashes compare equal.</summary>
    public static string Normalize(string fp) =>
        new string(fp.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();

    /// <summary>Inserts a space after every 4 hex digits for readability.</summary>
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

/// <summary>Derivation of the pairwise packet key used by <see cref="PacketCodec.Seal"/> / <see cref="PacketCodec.Open"/>.</summary>
public static class PacketKeys
{
    // HKDF "info": domain separation - a key derived for another purpose from the same ECDH secret would differ.
    // The "v1" allows a future change of the derivation without ambiguity.
    private static readonly byte[] Info = "MessageRouter packet key v1"u8.ToArray();

    /// <summary>
    /// AES-256-GCM key shared by one client key and the server key:
    /// HKDF-SHA256(ECDH(own, peer), salt = SHA-256(clientSpki || serverSpki)).
    /// </summary>
    /// <remarks>
    /// Both sides compute the same key: the client calls it with (own = client key, peer = server SPKI), the server
    /// with (own = server key, peer = client SPKI); the salt always has the client key first. Binding both public keys
    /// into the salt ties the key to exactly this pair (no key-substitution tricks with equivalent ECDH results). The
    /// same key is used for both directions; <see cref="Direction"/> in the authenticated header keeps them apart.
    /// </remarks>
    /// <param name="own">Our key pair.</param>
    /// <param name="peerSpki">The other side's public key (DER SPKI); must be P-256.</param>
    /// <param name="clientSpki">Public key of the client / sender side of the pair.</param>
    /// <param name="serverSpki">Public key of the server side of the pair.</param>
    /// <returns>32-byte AES-256 key.</returns>
    /// <exception cref="CryptographicException">The peer key is not a valid P-256 key.</exception>
    public static byte[] Derive(KeyPair own, byte[] peerSpki, byte[] clientSpki, byte[] serverSpki)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(peerSpki, out _);
        // only P-256 is accepted: a peer must not be able to pick a weaker curve
        if (peer.KeySize != 256) throw new CryptographicException("peer key must be P-256");
        // raw shared x-coordinate; it is not used as a key directly but only as HKDF input key material
        var secret = own.Ecdh.DeriveRawSecretAgreement(peer.PublicKey);
        try
        {
            var salt = SHA256.HashData([.. clientSpki, .. serverSpki]);
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Info);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }
}
