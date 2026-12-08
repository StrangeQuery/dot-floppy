using System.Buffers.Binary;

namespace Floppynet;

/// <summary>
/// One change of hands. 240 bytes:
/// prev(32) from(32) to(32) volumeHash(32) labelHash(32) time(8) nonce(8) signature(64).
///
/// prev is the hash of the previous hop, or the disk ID for the first hop.
/// The signature is by <see cref="From"/> over the first 176 bytes; the stamp is an Argon2id hash of the same 176 bytes.
/// </summary>
public sealed class Hop
{
    private readonly byte[] _bytes;
    private byte[]? _hash;

    public PublicKey From { get; }
    public PublicKey To { get; }
    /// <summary>Unix seconds, as claimed by the sender.</summary>
    public long Time { get; }
    public ulong Nonce { get; }

    public ReadOnlySpan<byte> Prev => _bytes.AsSpan(0, 32);
    public ReadOnlySpan<byte> VolumeHash => _bytes.AsSpan(96, 32);
    public ReadOnlySpan<byte> LabelHash => _bytes.AsSpan(128, 32);
    public ReadOnlySpan<byte> Signature => _bytes.AsSpan(Format.HopSignedSize, Format.SignatureSize);

    private Hop(byte[] bytes)
    {
        _bytes = bytes;
        From = new PublicKey(bytes.AsSpan(32, 32));
        To = new PublicKey(bytes.AsSpan(64, 32));
        Time = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(160, 8));
        Nonce = BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(Format.HopNonceOffset, 8));
    }

    public static Hop Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length != Format.HopSize)
            throw new FloppynetException(DiskError.Malformed, "A hop record is 240 bytes.");
        try
        {
            return new Hop(record.ToArray());
        }
        catch (FloppynetException e) when (e.Error == DiskError.BadKey)
        {
            throw new FloppynetException(DiskError.Malformed, "A hop names an invalid key.");
        }
    }

    /// <summary>Builds, stamps and signs a hop. The stamp is the slow part.</summary>
    internal static Hop Create(KeyPair from, PublicKey to, ReadOnlySpan<byte> prev,
        ReadOnlySpan<byte> volumeHash, ReadOnlySpan<byte> labelHash, DateTimeOffset now,
        StampParams stamp, CancellationToken cancellation, IProgress<long>? tries)
    {
        var bytes = new byte[Format.HopSize];
        prev.CopyTo(bytes.AsSpan(0, 32));
        from.Public.Bytes.CopyTo(bytes.AsSpan(32, 32));
        to.Bytes.CopyTo(bytes.AsSpan(64, 32));
        volumeHash.CopyTo(bytes.AsSpan(96, 32));
        labelHash.CopyTo(bytes.AsSpan(128, 32));
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(160, 8), now.ToUnixTimeSeconds());

        Stamp.Mine(bytes.AsSpan(0, Format.HopSignedSize), stamp, cancellation, tries);
        from.Sign(SignedMessage(bytes)).CopyTo(bytes, Format.HopSignedSize);
        return new Hop(bytes);
    }

    public byte[] Serialize() => (byte[])_bytes.Clone();

    /// <summary>SHA-256 of all 240 bytes. This is what the next hop's prev points at.</summary>
    public byte[] Hash() => (byte[])(_hash ??= Primitives.Sha256(_bytes)).Clone();

    internal ReadOnlySpan<byte> HashSpan => _hash ??= Primitives.Sha256(_bytes);

    public bool VerifySignature() => From.Verify(SignedMessage(_bytes), Signature);

    public bool VerifyStamp(StampParams parameters) =>
        Stamp.Check(_bytes.AsSpan(0, Format.HopSignedSize), parameters);

    public bool SameBytes(Hop other) => _bytes.AsSpan().SequenceEqual(other._bytes);

    private static byte[] SignedMessage(ReadOnlySpan<byte> record)
    {
        var tag = Format.HopTag;
        var message = new byte[tag.Length + Format.HopSignedSize];
        tag.CopyTo(message);
        record[..Format.HopSignedSize].CopyTo(message.AsSpan(tag.Length));
        return message;
    }
}
