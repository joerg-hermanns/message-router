using System.Buffers.Binary;
using System.Security.Cryptography;

// Packet.cs - the binary UDP envelope around protocol messages (encode, parse, AES-GCM seal / open).
// Used by the server (RouterServer) and by ServerLink on clients and senders. Packet contents are the JSON
// messages of Protocol.cs; the keys come from Crypto.cs (PacketKeys.Derive).

namespace MessageRouter.Shared;

/// <summary>Type of a packet, byte 4 of every packet.</summary>
public enum PacketKind : byte
{
    /// <summary>plaintext: "what is your public key?"</summary>
    Hello = 1,
    /// <summary>plaintext: server public key (the client pins its fingerprint)</summary>
    HelloReply = 2,
    /// <summary>encrypted, carries the sender's public key in clear (registration of a new key)</summary>
    SealedWithKey = 3,
    /// <summary>encrypted, carries only the 16-byte key id</summary>
    Sealed = 4,
    /// <summary>plaintext from the server: "I do not know this key id" – the client registers again</summary>
    UnknownKey = 5,
}

/// <summary>
/// Byte 5 of every packet. Both sides use the same pairwise key for both directions, so the direction is part of
/// the authenticated header: a captured server packet cannot be sent back to the server as if a client had sent
/// it (and vice versa). Receivers drop packets with the wrong direction before decrypting.
/// </summary>
public enum Direction : byte { ToServer = 0, ToClient = 1 }

/// <summary>
/// Wire format (all packets start with "MRT1", kind, direction):
/// <code>
/// Hello         : MRT1 01 00 | zero padding up to 128 bytes
/// HelloReply    : MRT1 02 01 | spki
/// SealedWithKey : MRT1 03 dir | len(2, BE) | spki | nonce(12) | ciphertext | tag(16)
/// Sealed        : MRT1 04 dir | keyId(16)  | nonce(12) | ciphertext | tag(16)
/// UnknownKey    : MRT1 05 01 | keyId(16)
/// </code>
/// For the sealed kinds the header up to and including the nonce is the AES-GCM associated data, so kind,
/// direction and key cannot be changed without the tag failing (no reflection of packets to the sender).
/// <para>
/// "spki" is a DER SubjectPublicKeyInfo of a P-256 key (91 bytes), "keyId" the first 16 bytes of its SHA-256
/// (<see cref="Fingerprint.KeyIdOf"/>). The nonce is 12 random bytes per packet: AES-GCM needs a unique nonce per
/// key, and with random 96-bit nonces a collision is negligible at the packet rates of this system (no counter
/// state has to survive restarts or be shared between the processes using a key).
/// </para>
/// </summary>
public static class PacketCodec
{
    /// <summary>First 4 bytes of every packet ("Message Router, Transport v1"); anything else is ignored silently.</summary>
    public static ReadOnlySpan<byte> Magic => "MRT1"u8;
    /// <summary>AES-GCM nonce and tag sizes (standard 96-bit nonce, full 128-bit tag) and the key id length.</summary>
    public const int NonceSize = 12, TagSize = 16, KeyIdSize = 16;
    /// <summary>
    /// Upper limit for a packet, below the UDP maximum of 65507 bytes. Larger data (sound, update) is split into
    /// chunks at the protocol level, so this is only a safety net.
    /// </summary>
    public const int MaxPacketSize = 60_000;
    /// <summary>Bytes a Sealed packet adds to the message: header (magic, kind, direction, key id), nonce and tag.</summary>
    public const int SealedOverhead = 6 + KeyIdSize + NonceSize + TagSize;

    /// <summary>HELLO is padded to 128 bytes so that the (larger) answer cannot be abused for UDP amplification.</summary>
    /// <remarks>The HelloReply is 6 + 91 = 97 bytes, so a spoofed HELLO never makes the server send more than it received.</remarks>
    public const int HelloSize = 128;

    /// <summary>Builds a HELLO packet (plaintext request for the server's public key).</summary>
    public static byte[] Hello()
    {
        var p = new byte[HelloSize];
        Magic.CopyTo(p);
        p[4] = (byte)PacketKind.Hello;
        p[5] = (byte)Direction.ToServer;
        return p;
    }

    /// <summary>
    /// Server -&gt; client: the server's public key in plaintext. Not authenticated - the client trusts it only
    /// after comparing its fingerprint with the configured / pinned one (see <see cref="ServerLink.ConnectAsync"/>).
    /// </summary>
    public static byte[] HelloReply(byte[] serverSpki) =>
        [.. Magic, (byte)PacketKind.HelloReply, (byte)Direction.ToClient, .. serverSpki];

    /// <summary>
    /// Server -&gt; client: "this key id is not registered" (e.g. the registration was deleted by the admin).
    /// Plaintext and unauthenticated, so the client only reacts by registering again - nothing secret depends on it.
    /// </summary>
    public static byte[] UnknownKey(byte[] keyId) =>
        [.. Magic, (byte)PacketKind.UnknownKey, (byte)Direction.ToClient, .. keyId];

    /// <summary>Encrypts a message for a peer that already knows our key (normal case): only the 16-byte key id is sent.</summary>
    /// <param name="dir">Direction of the packet (authenticated).</param>
    /// <param name="keyId">Key id of the client / sender key the pairwise <paramref name="key"/> belongs to - in both directions the client's id, so the receiver can look up the key.</param>
    /// <param name="key">The 32-byte AES-256-GCM pairwise packet key (<see cref="PacketKeys.Derive"/>).</param>
    /// <param name="plaintext">The serialized message (<see cref="ProtoMsg.ToBytes"/>).</param>
    /// <returns>The complete packet: header, ciphertext, tag.</returns>
    public static byte[] Seal(Direction dir, byte[] keyId, byte[] key, ReadOnlySpan<byte> plaintext)
    {
        // magic(4) + kind(1) + dir(1) + keyId(16) + nonce(12)
        var header = new byte[4 + 2 + KeyIdSize + NonceSize];
        Magic.CopyTo(header);
        header[4] = (byte)PacketKind.Sealed;
        header[5] = (byte)dir;
        keyId.CopyTo(header.AsSpan(6));
        RandomNumberGenerator.Fill(header.AsSpan(6 + KeyIdSize, NonceSize));
        return Encrypt(header, key, plaintext);
    }

    /// <summary>
    /// Encrypts a message and puts the sender's full public key into the (authenticated) header. Used for
    /// registration: the server does not know the key yet, derives the pairwise key from this SPKI and its own
    /// private key, and the successful tag check proves the sender holds the matching private key.
    /// </summary>
    /// <param name="dir">Direction of the packet (authenticated).</param>
    /// <param name="spki">The client's / sender's public key (DER SubjectPublicKeyInfo).</param>
    /// <param name="key">The pairwise packet key derived from that key and the server key.</param>
    /// <param name="plaintext">The serialized message.</param>
    public static byte[] SealWithKey(Direction dir, byte[] spki, byte[] key, ReadOnlySpan<byte> plaintext)
    {
        // magic(4) + kind(1) + dir(1) + spkiLength(2, big endian) + spki + nonce(12)
        var header = new byte[4 + 2 + 2 + spki.Length + NonceSize];
        Magic.CopyTo(header);
        header[4] = (byte)PacketKind.SealedWithKey;
        header[5] = (byte)dir;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), (ushort)spki.Length);
        spki.CopyTo(header.AsSpan(8));
        RandomNumberGenerator.Fill(header.AsSpan(8 + spki.Length, NonceSize));
        return Encrypt(header, key, plaintext);
    }

    /// <summary>
    /// AES-GCM encryption of <paramref name="plaintext"/>. The nonce is the last 12 bytes of the header, and the
    /// whole header (nonce included) is the associated data. Output: header | ciphertext | tag.
    /// </summary>
    private static byte[] Encrypt(byte[] header, byte[] key, ReadOnlySpan<byte> plaintext)
    {
        var packet = new byte[header.Length + plaintext.Length + TagSize];
        header.CopyTo(packet, 0);
        var nonce = header.AsSpan(header.Length - NonceSize);
        // AesGcm is cheap to create; a new instance per packet avoids sharing one between threads.
        using var gcm = new AesGcm(key, TagSize);
        gcm.Encrypt(nonce, plaintext, packet.AsSpan(header.Length, plaintext.Length),
                    packet.AsSpan(header.Length + plaintext.Length), header);
        if (packet.Length > MaxPacketSize) throw new PacketTooLargeException();
        return packet;
    }

    /// <summary>Parses the clear part of a packet. Returns false for anything that is not a well-formed packet.</summary>
    /// <remarks>
    /// Runs on every datagram from the network before any crypto, so it only checks lengths and bounds; it never
    /// throws for malformed input. Nothing parsed here is trusted until <see cref="Open"/> succeeded (except the
    /// plaintext kinds, see <see cref="HelloReply"/> and <see cref="UnknownKey"/>).
    /// </remarks>
    /// <param name="data">Receive buffer (may be larger than the packet).</param>
    /// <param name="length">Number of valid bytes in <paramref name="data"/>.</param>
    /// <param name="packet">The parsed header; key id / public key are copies, <see cref="ParsedPacket.Raw"/> references <paramref name="data"/>.</param>
    public static bool TryParse(byte[] data, int length, out ParsedPacket packet)
    {
        packet = default;
        if (length < 6 || length > MaxPacketSize || !data.AsSpan(0, 4).SequenceEqual(Magic)) return false;
        var kind = (PacketKind)data[4];
        var dir = (Direction)data[5];
        if (dir is not (Direction.ToServer or Direction.ToClient)) return false;
        switch (kind)
        {
            case PacketKind.Hello:
                // an unpadded (short) HELLO is refused - see HelloSize (anti amplification)
                packet = new ParsedPacket(kind, dir, null, null, 0, 0, data, length);
                return length >= HelloSize;
            case PacketKind.HelloReply:
                // plausible SPKI size: at least a few bytes of DER, at most 512 (P-256 SPKI is 91 bytes)
                if (length < 30 || length > 6 + 512) return false;
                packet = new ParsedPacket(kind, dir, null, data[6..length], 0, 0, data, length);
                return true;
            case PacketKind.UnknownKey:
                if (length != 6 + KeyIdSize) return false;
                packet = new ParsedPacket(kind, dir, data[6..(6 + KeyIdSize)], null, 0, 0, data, length);
                return true;
            case PacketKind.Sealed:
            {
                int headerLen = 6 + KeyIdSize + NonceSize;
                if (length < headerLen + TagSize) return false;
                packet = new ParsedPacket(kind, dir, data[6..(6 + KeyIdSize)], null, headerLen, length, data, length);
                return true;
            }
            case PacketKind.SealedWithKey:
            {
                if (length < 8) return false;
                int spkiLen = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(6));
                // bound the attacker-controlled length before slicing; the key type itself is checked in PacketKeys.Derive
                if (spkiLen is < 26 or > 512) return false;
                int headerLen = 8 + spkiLen + NonceSize;
                if (length < headerLen + TagSize) return false;
                var spki = data[8..(8 + spkiLen)];
                // the key id is computed from the SPKI, never taken from the packet, so it always matches the key
                packet = new ParsedPacket(kind, dir, Fingerprint.KeyIdOf(spki), spki, headerLen, length, data, length);
                return true;
            }
            default:
                return false;
        }
    }

    /// <summary>Decrypts a sealed packet; null if the tag does not match (wrong key, modified packet).</summary>
    /// <param name="p">A packet from <see cref="TryParse"/> of kind Sealed or SealedWithKey.</param>
    /// <param name="key">The pairwise packet key for <see cref="ParsedPacket.KeyId"/>.</param>
    /// <returns>The plaintext (serialized <see cref="ProtoMsg"/>), or null.</returns>
    public static byte[]? Open(in ParsedPacket p, byte[] key)
    {
        if (p.Kind is not (PacketKind.Sealed or PacketKind.SealedWithKey)) return null;
        // same associated data as in Encrypt: the complete header including the nonce
        var header = p.Raw.AsSpan(0, p.HeaderLength);
        var nonce = header[^NonceSize..];
        int ctLen = p.Length - p.HeaderLength - TagSize;
        var plain = new byte[ctLen];
        try
        {
            using var gcm = new AesGcm(key, TagSize);
            gcm.Decrypt(nonce, p.Raw.AsSpan(p.HeaderLength, ctLen), p.Raw.AsSpan(p.HeaderLength + ctLen, TagSize), plain, header);
            return plain;
        }
        catch (CryptographicException) { return null; }
    }
}

/// <summary>Result of <see cref="PacketCodec.TryParse"/>: the clear header fields of a received packet.</summary>
/// <param name="Kind">Packet type.</param>
/// <param name="Direction">Direction byte (receivers drop packets not meant for them).</param>
/// <param name="KeyId">Sealed / UnknownKey: key id from the packet; SealedWithKey: computed from <paramref name="PublicKey"/>. Null otherwise.</param>
/// <param name="PublicKey">SealedWithKey and HelloReply: the SPKI carried in the packet. Null otherwise.</param>
/// <param name="HeaderLength">Sealed kinds: length of the header (= associated data, ends with the nonce). 0 otherwise.</param>
/// <param name="End">Sealed kinds: end of the packet data (equals <paramref name="Length"/>). 0 otherwise.</param>
/// <param name="Raw">The receive buffer the packet was parsed from (not copied - do not reuse it before <see cref="PacketCodec.Open"/>).</param>
/// <param name="Length">Number of valid bytes in <paramref name="Raw"/>.</param>
public readonly record struct ParsedPacket(
    PacketKind Kind, Direction Direction, byte[]? KeyId, byte[]? PublicKey,
    int HeaderLength, int End, byte[] Raw, int Length);

/// <summary>
/// Thrown by <see cref="PacketCodec.Seal"/> when the sealed message would exceed
/// <see cref="PacketCodec.MaxPacketSize"/> - usually a very long message text (non-ASCII characters take 6 bytes
/// each in the JSON envelope).
/// </summary>
public sealed class PacketTooLargeException()
    : InvalidOperationException("The message is too large for one packet - please shorten the text.");
