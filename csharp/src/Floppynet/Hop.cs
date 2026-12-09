using System.Buffers.Binary;

namespace Floppynet;

/// <summary>
/// One change of hands. 176 bytes:
/// from(32) to(32) commitment(32) time(8) nonce(8) signature(64).
///
/// The commitment is a salted hash of the hop's <see cref="HopDetails"/>, which say which disk state is handed over.
/// The details travel inside the payload, so a sealed envelope shows who sent the disk to whom and nothing about it.
/// The signature is by <see cref="From"/> over the first 112 bytes; the stamp is an Argon2id hash of the same 112 bytes.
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

    /// <summary>
    /// The details this hop commits to, where they are known: always for a hop in a disk's chain, and for an envelope's
    /// hop once its payload has been opened. Null for an envelope's hop read from the outside alone.
    /// </summary>
    public HopDetails? Details { get; }

    public ReadOnlySpan<byte> Commitment => _bytes.AsSpan(Format.HopCommitmentOffset, 32);
    public ReadOnlySpan<byte> Signature => _bytes.AsSpan(Format.HopSignedSize, Format.SignatureSize);

    private Hop(byte[] bytes, HopDetails? details)
    {
        _bytes = bytes;
        Details = details;
        From = new PublicKey(bytes.AsSpan(0, 32));
        To = new PublicKey(bytes.AsSpan(32, 32));
        Time = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(Format.HopTimeOffset, 8));
        Nonce = BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(Format.HopNonceOffset, 8));
    }

    /// <summary>Reads the 176-byte hop alone, as it appears on an envelope.</summary>
    public static Hop Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length != Format.HopSize)
            throw new FloppynetException(DiskError.Malformed, "A hop record is 176 bytes.");
        try
        {
            return new Hop(record.ToArray(), null);
        }
        catch (FloppynetException e) when (e.Error == DiskError.BadKey)
        {
            throw new FloppynetException(DiskError.Malformed, "A hop names an invalid key.");
        }
    }

    /// <summary>
    /// The same hop with its details attached. Whether they match the commitment is checked by
    /// <see cref="MatchesDetails"/>, as part of verification, not here.
    /// </summary>
    public Hop WithDetails(HopDetails details)
    {
        var hop = new Hop(_bytes, details);
        hop._hash = _hash;
        return hop;
    }

    /// <summary>Builds the details, then the hop; stamps it and signs it. The stamp is the slow part.</summary>
    internal static Hop Create(KeyPair from, PublicKey to, HopDetails details, DateTimeOffset now,
        StampParams stamp, CancellationToken cancellation, IProgress<long>? tries)
    {
        var bytes = new byte[Format.HopSize];
        from.Public.Bytes.CopyTo(bytes.AsSpan(0, 32));
        to.Bytes.CopyTo(bytes.AsSpan(32, 32));
        details.CommitmentSpan.CopyTo(bytes.AsSpan(Format.HopCommitmentOffset, 32));
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(Format.HopTimeOffset, 8), now.ToUnixTimeSeconds());

        Stamp.Mine(bytes.AsSpan(0, Format.HopSignedSize), stamp, cancellation, tries);
        from.Sign(SignedMessage(bytes)).CopyTo(bytes, Format.HopSignedSize);
        return new Hop(bytes, details);
    }

    /// <summary>The 176 bytes of the hop. The details are serialized separately.</summary>
    public byte[] Serialize() => (byte[])_bytes.Clone();

    /// <summary>SHA-256 of all 176 bytes. This is what the next hop's details hold as prev.</summary>
    public byte[] Hash() => (byte[])(_hash ??= Primitives.Sha256(_bytes)).Clone();

    internal ReadOnlySpan<byte> HashSpan => _hash ??= Primitives.Sha256(_bytes);

    /// <summary>True if the hop's details are known and hash to its commitment.</summary>
    public bool MatchesDetails => Details is not null && Details.CommitmentSpan.SequenceEqual(Commitment);

    public bool VerifySignature() => From.Verify(SignedMessage(_bytes), Signature);

    public bool VerifyStamp(StampParams parameters) =>
        Stamp.Check(_bytes.AsSpan(0, Format.HopSignedSize), parameters);

    /// <summary>True if the 176 bytes of the two hops are the same. The details are covered by the commitment.</summary>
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

/// <summary>
/// What a hop hands over. 128 bytes: salt(32) prev(32) volumeHash(32) labelHash(32).
///
/// prev is the hash of the previous hop, or the disk ID for the first hop. The salt is fresh random bytes for every
/// hop, so the commitment on the outside cannot be checked against a guess at the contents.
/// </summary>
public sealed class HopDetails
{
    private readonly byte[] _bytes;
    private byte[]? _commitment;

    public ReadOnlySpan<byte> Salt => _bytes.AsSpan(0, 32);
    public ReadOnlySpan<byte> Prev => _bytes.AsSpan(32, 32);
    public ReadOnlySpan<byte> VolumeHash => _bytes.AsSpan(64, 32);
    public ReadOnlySpan<byte> LabelHash => _bytes.AsSpan(96, 32);

    private HopDetails(byte[] bytes)
    {
        _bytes = bytes;
    }

    public static HopDetails Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length != Format.HopDetailsSize)
            throw new FloppynetException(DiskError.Malformed, "A hop's details are 128 bytes.");
        return new HopDetails(record.ToArray());
    }

    /// <summary>New details with a salt from the system's secure random source.</summary>
    internal static HopDetails Create(ReadOnlySpan<byte> prev, ReadOnlySpan<byte> volumeHash, ReadOnlySpan<byte> labelHash)
    {
        var bytes = new byte[Format.HopDetailsSize];
        Primitives.RandomBytes(32).CopyTo(bytes, 0);
        prev.CopyTo(bytes.AsSpan(32, 32));
        volumeHash.CopyTo(bytes.AsSpan(64, 32));
        labelHash.CopyTo(bytes.AsSpan(96, 32));
        return new HopDetails(bytes);
    }

    public byte[] Serialize() => (byte[])_bytes.Clone();

    /// <summary>SHA-256(tag("floppynet/details/v2") || details): the value the hop carries as its commitment.</summary>
    public byte[] Commitment() => CommitmentSpan.ToArray();

    internal ReadOnlySpan<byte> CommitmentSpan => _commitment ??= Primitives.Sha256(Format.DetailsTag, _bytes);
}
