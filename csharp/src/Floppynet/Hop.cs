using System.Buffers.Binary;

namespace Floppynet;

/// <summary>
/// One change of hands: from(key) to(key) commitment(32) time(8) stamp signature. Keys, stamp and signature say their
/// own lengths, so the size of a hop follows from the suites of its keys and the kind of its stamp (193 bytes for
/// suite 1 keys and a kind 1 stamp).
///
/// The commitment is a salted hash of the hop's <see cref="HopDetails"/>, which say which disk state is handed over.
/// The details travel inside the payload, so a sealed envelope shows who sent the disk to whom and nothing about it.
/// The signature is by <see cref="From"/>, under its suite, over every byte before it; a kind 1 stamp is an Argon2id
/// hash of the same bytes.
/// </summary>
public sealed class Hop
{
    private readonly byte[] _bytes;
    private readonly int _signedLength;
    private byte[]? _hash;

    public PublicKey From { get; }
    public PublicKey To { get; }
    /// <summary>Unix seconds, as claimed by the sender.</summary>
    public long Time { get; }
    public StampValue Stamp { get; }
    /// <summary>The nonce of a kind 1 stamp.</summary>
    public ulong Nonce => Stamp.Nonce;

    /// <summary>
    /// The details this hop commits to, where they are known: always for a hop in a disk's chain, and for an envelope's
    /// hop once its payload has been opened. Null for an envelope's hop read from the outside alone.
    /// </summary>
    public HopDetails? Details { get; }

    private readonly byte[] _commitment;
    public ReadOnlySpan<byte> Commitment => _commitment;
    public ReadOnlySpan<byte> Signature => _bytes.AsSpan(_signedLength + 2);
    /// <summary>Every byte before the signature: what is signed and what is stamped.</summary>
    public ReadOnlySpan<byte> SignedBytes => _bytes.AsSpan(0, _signedLength);
    public int Length => _bytes.Length;

    private Hop(byte[] bytes, HopDetails? details)
    {
        _bytes = bytes;
        Details = details;
        var reader = new RecordReader(new MemoryStream(bytes, writable: false));
        From = reader.ReadKey("The sender's key");
        To = reader.ReadKey("The recipient's key");
        _commitment = reader.Read(32);
        Time = BinaryPrimitives.ReadInt64LittleEndian(reader.Read(8));
        Stamp = reader.ReadStamp();
        _signedLength = reader.Position;
        reader.ReadSignature(From);
        if (reader.Position != bytes.Length)
            throw new FloppynetException(DiskError.Malformed, "A hop has extra bytes after its signature.");
    }

    /// <summary>Reads one hop from a record stream, leaving the stream after it.</summary>
    internal static Hop Read(RecordReader reader)
    {
        reader.Begin();
        var from = reader.ReadKey("The sender's key");
        reader.ReadKey("The recipient's key");
        reader.Read(32 + 8);
        reader.ReadStamp();
        reader.ReadSignature(from);
        return new Hop(reader.Bytes, null);
    }

    /// <summary>Reads a hop that fills <paramref name="record"/> exactly.</summary>
    public static Hop Parse(ReadOnlySpan<byte> record)
    {
        var stream = new MemoryStream(record.ToArray(), writable: false);
        var hop = Read(new RecordReader(stream));
        if (stream.Position != stream.Length)
            throw new FloppynetException(DiskError.Malformed, "A hop has extra bytes after its signature.");
        return hop;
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
        var signed = new MemoryStream();
        signed.Write(from.Public.Encoded);
        signed.Write(to.Encoded);
        signed.Write(details.CommitmentSpan);
        Span<byte> time = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(time, now.ToUnixTimeSeconds());
        signed.Write(time);
        signed.Write(StampValue.Kind1Template(stamp));
        var bytes = signed.ToArray();

        Floppynet.Stamp.Mine(bytes, stamp, cancellation, tries);
        var signature = from.SignEncoded(SignedMessage(bytes));
        return new Hop([.. bytes, .. signature], details);
    }

    /// <summary>The bytes of the hop. The details are serialized separately.</summary>
    public byte[] Serialize() => (byte[])_bytes.Clone();

    internal void WriteTo(Stream stream) => stream.Write(_bytes);

    /// <summary>SHA-256 of the whole hop. This is what the next hop's details hold as prev.</summary>
    public byte[] Hash() => (byte[])HashSpan.ToArray();

    internal ReadOnlySpan<byte> HashSpan => _hash ??= Primitives.Sha256(_bytes);

    /// <summary>True if the hop's details are known and hash to its commitment.</summary>
    public bool MatchesDetails => Details is not null && Details.CommitmentSpan.SequenceEqual(Commitment);

    /// <summary>Throws <see cref="DiskError.Unsupported"/> if the sender's suite is one this reader does not implement.</summary>
    public bool VerifySignature() => From.Verify(SignedMessage(SignedBytes), Signature);

    /// <summary>
    /// True if the stamp is valid at the parameters it states. Throws <see cref="DiskError.Unsupported"/> for a stamp
    /// kind this reader does not implement. Whether those parameters are enough is the caller's question.
    /// </summary>
    public bool VerifyStamp()
    {
        if (!Stamp.IsSupported)
            throw new FloppynetException(DiskError.Unsupported,
                $"This disk carries a stamp of kind {Stamp.Kind}, which this version of Floppynet doesn't know. A newer version may.");
        return Floppynet.Stamp.Check(SignedBytes, Stamp.Params!);
    }

    /// <summary>True if the bytes of the two hops are the same. The details are covered by the commitment.</summary>
    public bool SameBytes(Hop other) => _bytes.AsSpan().SequenceEqual(other._bytes);

    private static byte[] SignedMessage(ReadOnlySpan<byte> signedBytes) => [.. Format.HopTag, .. signedBytes];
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

    /// <summary>SHA-256(tag("floppynet/details/v3") || details): the value the hop carries as its commitment.</summary>
    public byte[] Commitment() => CommitmentSpan.ToArray();

    internal ReadOnlySpan<byte> CommitmentSpan => _commitment ??= Primitives.Sha256(Format.DetailsTag, _bytes);
}
