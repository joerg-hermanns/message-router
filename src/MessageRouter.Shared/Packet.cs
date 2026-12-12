using System.Buffers.Binary;
using System.Security.Cryptography;

namespace MessageRouter.Shared;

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
/// </summary>
public static class PacketCodec
{
    public static ReadOnlySpan<byte> Magic => "MRT1"u8;
    public const int NonceSize = 12, TagSize = 16, KeyIdSize = 16;
    public const int MaxPacketSize = 60_000;

    /// <summary>HELLO is padded to 128 bytes so that the (larger) answer cannot be abused for UDP amplification.</summary>
    public const int HelloSize = 128;

    public static byte[] Hello()
    {
        var p = new byte[HelloSize];
        Magic.CopyTo(p);
        p[4] = (byte)PacketKind.Hello;
        p[5] = (byte)Direction.ToServer;
        return p;
    }

    public static byte[] HelloReply(byte[] serverSpki) =>
        [.. Magic, (byte)PacketKind.HelloReply, (byte)Direction.ToClient, .. serverSpki];

    public static byte[] UnknownKey(byte[] keyId) =>
        [.. Magic, (byte)PacketKind.UnknownKey, (byte)Direction.ToClient, .. keyId];

    public static byte[] Seal(Direction dir, byte[] keyId, byte[] key, ReadOnlySpan<byte> plaintext)
    {
        var header = new byte[4 + 2 + KeyIdSize + NonceSize];
        Magic.CopyTo(header);
        header[4] = (byte)PacketKind.Sealed;
        header[5] = (byte)dir;
        keyId.CopyTo(header.AsSpan(6));
        RandomNumberGenerator.Fill(header.AsSpan(6 + KeyIdSize, NonceSize));
        return Encrypt(header, key, plaintext);
    }

    public static byte[] SealWithKey(Direction dir, byte[] spki, byte[] key, ReadOnlySpan<byte> plaintext)
    {
        var header = new byte[4 + 2 + 2 + spki.Length + NonceSize];
        Magic.CopyTo(header);
        header[4] = (byte)PacketKind.SealedWithKey;
        header[5] = (byte)dir;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), (ushort)spki.Length);
        spki.CopyTo(header.AsSpan(8));
        RandomNumberGenerator.Fill(header.AsSpan(8 + spki.Length, NonceSize));
        return Encrypt(header, key, plaintext);
    }

    private static byte[] Encrypt(byte[] header, byte[] key, ReadOnlySpan<byte> plaintext)
    {
        var packet = new byte[header.Length + plaintext.Length + TagSize];
        header.CopyTo(packet, 0);
        var nonce = header.AsSpan(header.Length - NonceSize);
        using var gcm = new AesGcm(key, TagSize);
        gcm.Encrypt(nonce, plaintext, packet.AsSpan(header.Length, plaintext.Length),
                    packet.AsSpan(header.Length + plaintext.Length), header);
        if (packet.Length > MaxPacketSize) throw new InvalidOperationException("packet too large");
        return packet;
    }

    /// <summary>Parses the clear part of a packet. Returns false for anything that is not a well-formed packet.</summary>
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
                packet = new ParsedPacket(kind, dir, null, null, 0, 0, data, length);
                return length >= HelloSize;
            case PacketKind.HelloReply:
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
                if (spkiLen is < 26 or > 512) return false;
                int headerLen = 8 + spkiLen + NonceSize;
                if (length < headerLen + TagSize) return false;
                var spki = data[8..(8 + spkiLen)];
                packet = new ParsedPacket(kind, dir, Fingerprint.KeyIdOf(spki), spki, headerLen, length, data, length);
                return true;
            }
            default:
                return false;
        }
    }

    /// <summary>Decrypts a sealed packet; null if the tag does not match (wrong key, modified packet).</summary>
    public static byte[]? Open(in ParsedPacket p, byte[] key)
    {
        if (p.Kind is not (PacketKind.Sealed or PacketKind.SealedWithKey)) return null;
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

public readonly record struct ParsedPacket(
    PacketKind Kind, Direction Direction, byte[]? KeyId, byte[]? PublicKey,
    int HeaderLength, int End, byte[] Raw, int Length);
