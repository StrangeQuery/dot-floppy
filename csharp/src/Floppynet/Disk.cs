using System.Buffers.Binary;

namespace Floppynet;

public enum StampCheck
{
    /// <summary>Check the stamp on every hop in the chain.</summary>
    All,
    /// <summary>Check only the most recent hop: the one that was paid to reach you.</summary>
    Latest,
    /// <summary>Check no stamps. For reloading a disk you already verified when it arrived.</summary>
    None,
}

public sealed record VerifyOptions
{
    public static readonly VerifyOptions Default = new();
    /// <summary>For your own caddy: signatures and chain rules are still checked, stamps are not recomputed.</summary>
    public static readonly VerifyOptions Reload = new() { Stamps = StampCheck.None };

    /// <summary>The least an envelope's stamp must cost to be accepted. Stamps further back are checked at what they state.</summary>
    public StampParams Stamp { get; init; } = StampParams.Standard;
    /// <summary>The most a stamp may cost to check. An envelope's stamp above it is refused; one further back is not checked.</summary>
    public StampParams StampCeiling { get; init; } = StampParams.Ceiling;
    public StampCheck Stamps { get; init; } = StampCheck.All;
    /// <summary>An implementation limit, not a format limit: refuse chains longer than this.</summary>
    public int MaxHops { get; init; } = 100_000;
}

public sealed class SendOptions
{
    /// <summary>Sealed to the recipient by default. Sending open is a deliberate act.</summary>
    public bool Sealed { get; init; } = true;
    public StampParams Stamp { get; init; } = StampParams.Standard;
    public DateTimeOffset? Now { get; init; }
    public CancellationToken Cancellation { get; init; }
    /// <summary>Reports the number of stamp attempts so far.</summary>
    public IProgress<long>? StampTries { get; init; }
}

/// <summary>One line of a disk's history, for display.</summary>
/// <param name="Holder">The key that held the disk from this point.</param>
/// <param name="Since">Unix seconds: the maker's claim for the first entry, otherwise the sender's.</param>
/// <param name="ReceivedFrom">Null for the maker.</param>
/// <param name="SenderChangedContents">Whether the sender's contents differed from what they had received. Null for the maker's entry.</param>
/// <param name="SenderChangedLabel">Whether the sender's label differed from what they had received. Null where there is nothing to compare.</param>
public sealed record CustodyEntry(PublicKey Holder, long Since, PublicKey? ReceivedFrom,
    bool? SenderChangedContents, bool? SenderChangedLabel);

/// <summary>
/// A disk at rest: the genesis record, the chain of hops so far, the label and the contents.
///
/// "Having" a disk means being the key at the end of its chain. Anyone with the bytes can read them; only the holder
/// can sign the next hop.
/// </summary>
public sealed class Disk
{
    private readonly List<Hop> _chain;
    private readonly byte[] _id;

    public Genesis Genesis { get; }
    public IReadOnlyList<Hop> Chain => _chain;
    public Label Label { get; private set; }
    public Volume Volume { get; }

    public ReadOnlySpan<byte> Id => _id;
    public string IdHex => Convert.ToHexString(_id).ToLowerInvariant();
    public PublicKey Maker => Genesis.Maker;
    public PublicKey Holder => _chain.Count == 0 ? Genesis.Maker : _chain[^1].To;
    /// <summary>What the next hop's details must hold as prev: the last hop's hash, or the disk ID.</summary>
    public ReadOnlySpan<byte> Tip => _chain.Count == 0 ? _id : _chain[^1].HashSpan;

    private Disk(Genesis genesis, List<Hop> chain, Label label, Volume volume)
    {
        Genesis = genesis;
        _id = genesis.DiskId;
        _chain = chain;
        Label = label;
        Volume = volume;
    }

    // ---- making and changing --------------------------------------------------

    /// <summary>Makes a new, empty disk. Minting is free; the first cost comes at the first send.</summary>
    public static Disk Mint(KeyPair maker, ReadOnlySpan<byte> labelPixels = default, DateTimeOffset? now = null)
    {
        var genesis = Genesis.Create(maker, now ?? DateTimeOffset.UtcNow);
        var id = genesis.DiskId;
        var pixels = labelPixels.IsEmpty ? Label.BlankPixels() : labelPixels;
        var label = Label.Create(maker, id, id, pixels);
        return new Disk(genesis, new List<Hop>(), label, new Volume());
    }

    /// <summary>Replaces the label. The old one is gone; the new one is attributed to the holder.</summary>
    public void SetLabel(KeyPair holder, ReadOnlySpan<byte> pixels)
    {
        RequireHolder(holder);
        Label = Label.Create(holder, _id, Tip, pixels);
    }

    /// <summary>
    /// Signs the disk over to <paramref name="to"/> and returns the file to send. This computes the stamp, so it takes
    /// a few seconds. The disk object is unchanged: an honest client removes it from the caddy once the file is written.
    /// </summary>
    public byte[] Send(KeyPair holder, PublicKey to, SendOptions? options = null)
    {
        options ??= new SendOptions();
        RequireHolder(holder);
        var details = HopDetails.Create(Tip, Volume.Hash(), Label.HashSpan);
        var hop = Hop.Create(holder, to, details,
            options.Now ?? DateTimeOffset.UtcNow, options.Stamp, options.Cancellation, options.StampTries);
        return Envelope.Build(hop, SerializeState(details), options.Sealed);
    }

    private void RequireHolder(KeyPair key)
    {
        if (!key.Public.Equals(Holder))
            throw new FloppynetException(DiskError.NotHolder,
                "Only the current holder can do that. This disk's chain ends at a different key.");
    }

    // ---- receiving and loading --------------------------------------------------

    /// <summary>
    /// Takes delivery of a disk in transit. Checks the envelope, opens it, verifies the whole history and that the
    /// contents and label are what the sender signed, then appends the hop. The result is a disk held by <paramref name="me"/>.
    /// </summary>
    public static Disk Receive(ReadOnlySpan<byte> file, KeyPair me, VerifyOptions? options = null)
    {
        options ??= VerifyOptions.Default;
        var envelope = Envelope.Parse(file);
        var hop = envelope.Hop
            ?? throw new FloppynetException(DiskError.WrongState, "This disk is not in transit, so there is nothing to receive.");
        if (!hop.To.Equals(me.Public))
            throw new FloppynetException(DiskError.NotRecipient, "This disk is addressed to a different key.");

        // Cheapest checks first, so junk is rejected before anything is decrypted.
        CheckEnvelope(hop, options);

        var (disk, details) = envelope.OpenCarried(me, options.MaxHops);
        disk.AcceptHop(hop.WithDetails(details!), options);
        return disk;
    }

    /// <summary>
    /// Reads a disk that was sent open, without being its recipient. Returns the disk as the sender held it, and the hop
    /// with its details.
    /// </summary>
    public static (Disk Carried, Hop Hop) ReadOpenTransit(ReadOnlySpan<byte> file, VerifyOptions? options = null)
    {
        options ??= VerifyOptions.Default;
        var envelope = Envelope.Parse(file);
        var hop = envelope.Hop
            ?? throw new FloppynetException(DiskError.WrongState, "This disk is not in transit.");
        if (envelope.IsSealed)
            throw new FloppynetException(DiskError.CannotOpen, "This disk is sealed. Only its recipient can open it.");
        CheckEnvelope(hop, options);

        var (disk, details) = envelope.OpenCarried(null, options.MaxHops);
        var full = hop.WithDetails(details!);
        var check = Disk.ParseState(disk.SerializeState(), options.MaxHops);
        check.AcceptHop(full, options); // verifies everything; discard the copy so Carried stays as the sender held it
        return (disk, full);
    }

    /// <summary>The envelope's signature, then its stamp: a kind this reader knows, costing at least the minimum and no more than the ceiling, and valid.</summary>
    private static void CheckEnvelope(Hop hop, VerifyOptions options)
    {
        if (!hop.VerifySignature())
            throw new FloppynetException(DiskError.BadSignature, "The sender's signature on the envelope is not valid.");
        if (options.Stamps == StampCheck.None)
            return;
        if (!hop.Stamp.IsSupported)
            hop.VerifyStamp(); // throws Unsupported
        var stated = hop.Stamp.Params!;
        if (!stated.Meets(options.Stamp))
            throw new FloppynetException(DiskError.BadStamp, "The envelope's stamp costs less than this reader accepts.");
        if (!stated.Within(options.StampCeiling))
            throw new FloppynetException(DiskError.BadStamp, "The envelope's stamp would cost more to check than this reader allows.");
        if (!hop.VerifyStamp())
            throw new FloppynetException(DiskError.BadStamp, "The envelope is not stamped.");
    }

    private void AcceptHop(Hop hop, VerifyOptions options)
    {
        // The envelope's stamp was already checked. History stamps are checked only under StampCheck.All.
        Verify(options with { Stamps = options.Stamps == StampCheck.All ? StampCheck.All : StampCheck.None });

        if (!hop.MatchesDetails)
            throw new FloppynetException(DiskError.Tampered, "The envelope's details are not what the sender signed.");
        var details = hop.Details!;
        if (!details.Prev.SequenceEqual(Tip))
            throw new FloppynetException(DiskError.BrokenChain, "The envelope does not follow from the disk's history.");
        if (!hop.From.Equals(Holder))
            throw new FloppynetException(DiskError.BrokenChain, "The sender was not holding this disk.");
        if (!details.VolumeHash.SequenceEqual(Volume.Hash()))
            throw new FloppynetException(DiskError.Tampered, "The contents are not what the sender signed.");
        if (!details.LabelHash.SequenceEqual(Label.HashSpan))
            throw new FloppynetException(DiskError.Tampered, "The label is not what the sender signed.");
        // The incoming hop counts too, or a disk received at the ceiling would be refused the next time it is read.
        if (_chain.Count >= options.MaxHops)
            throw new FloppynetException(DiskError.Malformed, "With this hop the chain would be longer than this reader accepts.");
        _chain.Add(hop);
    }

    /// <summary>
    /// Checks everything that can be checked about a disk at rest: the genesis signature, every hop's details, link,
    /// signer and signature, stamps as asked, and that the label belongs to a holder and has not changed since they set it.
    /// The contents of a disk at rest are the holder's business and are not signed until it is sent.
    /// </summary>
    public void Verify(VerifyOptions? options = null)
    {
        options ??= VerifyOptions.Default;

        if (!Genesis.VerifySignature())
            throw new FloppynetException(DiskError.BadSignature, "The maker's signature on the disk is not valid.");

        var holder = Genesis.Maker;
        ReadOnlySpan<byte> prev = _id;
        int labelPosition = Label.SetAt.SequenceEqual(_id) ? -1 : int.MinValue;

        for (int i = 0; i < _chain.Count; i++)
        {
            var hop = _chain[i];
            if (!hop.MatchesDetails)
                throw new FloppynetException(DiskError.Tampered, $"The details of hop {i + 1} are not what its sender signed.");
            if (!hop.Details!.Prev.SequenceEqual(prev))
                throw new FloppynetException(DiskError.BrokenChain, $"Hop {i + 1} does not follow from the one before it.");
            if (!hop.From.Equals(holder))
                throw new FloppynetException(DiskError.BrokenChain, $"Hop {i + 1} is signed by a key that was not holding the disk.");
            if (!hop.VerifySignature())
                throw new FloppynetException(DiskError.BadSignature, $"The signature on hop {i + 1} is not valid.");

            bool checkStamp = (options.Stamps == StampCheck.All
                    || (options.Stamps == StampCheck.Latest && i == _chain.Count - 1))
                && (hop.Stamp.Params is null || hop.Stamp.Params.Within(options.StampCeiling));
            if (checkStamp && !hop.VerifyStamp())
                throw new FloppynetException(DiskError.BadStamp, $"Hop {i + 1} is not stamped.");

            holder = hop.To;
            prev = hop.HashSpan;
            if (labelPosition == int.MinValue && Label.SetAt.SequenceEqual(prev))
                labelPosition = i;
        }

        if (labelPosition == int.MinValue)
            throw new FloppynetException(DiskError.BadLabel, "The label was not set at any point in this disk's history.");
        if (!Label.VerifySignature(_id))
            throw new FloppynetException(DiskError.BadSignature, "The signature on the label is not valid.");
        var expectedSetter = labelPosition < 0 ? Genesis.Maker : _chain[labelPosition].To;
        if (!Label.Setter.Equals(expectedSetter))
            throw new FloppynetException(DiskError.BadLabel, "The label is signed by a key that was not holding the disk at the time.");
        for (int i = labelPosition + 1; i < _chain.Count; i++)
        {
            if (!_chain[i].Details!.LabelHash.SequenceEqual(Label.HashSpan))
                throw new FloppynetException(DiskError.BadLabel,
                    $"The label claims to be untouched since it was set, but hop {i + 1} carried a different one.");
        }
    }

    // ---- reading history --------------------------------------------------------

    /// <summary>Index into <see cref="Custody"/> of the holder who set the current label.</summary>
    public int LabelSetByCustodyIndex
    {
        get
        {
            if (Label.SetAt.SequenceEqual(_id)) return 0;
            for (int i = 0; i < _chain.Count; i++)
                if (Label.SetAt.SequenceEqual(_chain[i].HashSpan)) return i + 1;
            return -1;
        }
    }

    /// <summary>Everyone who has held the disk, oldest first. Entry 0 is the maker.</summary>
    public IReadOnlyList<CustodyEntry> Custody()
    {
        var list = new List<CustodyEntry>(_chain.Count + 1)
        {
            new(Genesis.Maker, Genesis.Time, null, null, null),
        };
        for (int i = 0; i < _chain.Count; i++)
        {
            var hop = _chain[i];
            var details = hop.Details!;
            bool changedContents = i == 0
                ? !details.VolumeHash.SequenceEqual(Volume.EmptyHash)
                : !details.VolumeHash.SequenceEqual(_chain[i - 1].Details!.VolumeHash);
            bool? changedLabel = i == 0 ? null : !details.LabelHash.SequenceEqual(_chain[i - 1].Details!.LabelHash);
            list.Add(new CustodyEntry(hop.To, hop.Time, hop.From, changedContents, changedLabel));
        }
        return list;
    }

    // ---- state serialization ------------------------------------------------------
    // genesis hopCount(u32) hops(each hop then its details(128)) [details(128) in transit] label volume.
    // Every record says its own length through its keys, signatures and stamp.

    /// <summary>
    /// The state as a file carries it. <paramref name="transitDetails"/> are the details of the envelope's hop, written
    /// after the hops for a disk in transit; null for a disk at rest.
    /// </summary>
    internal byte[] SerializeState(HopDetails? transitDetails = null)
    {
        using var buffer = new MemoryStream();
        Genesis.WriteTo(buffer);
        Span<byte> count = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(count, (uint)_chain.Count);
        buffer.Write(count);
        foreach (var hop in _chain)
        {
            hop.WriteTo(buffer);
            buffer.Write(hop.Details!.Serialize());
        }
        if (transitDetails is not null)
            buffer.Write(transitDetails.Serialize());
        Label.WriteTo(buffer);
        buffer.Write(Volume.Serialize());
        return buffer.ToArray();
    }

    /// <summary>Parses the state of a disk at rest.</summary>
    internal static Disk ParseState(byte[] state, int maxHops) => ParseState(state, maxHops, inTransit: false).Disk;

    internal static (Disk Disk, HopDetails? Details) ParseState(byte[] state, int maxHops, bool inTransit)
    {
        using var stream = new MemoryStream(state, writable: false);
        var parsed = ReadState(stream, maxHops, inTransit);
        if (stream.Position != stream.Length)
            throw new FloppynetException(DiskError.Malformed, "There is extra data after the disk's contents.");
        return parsed;
    }

    /// <summary>
    /// Reads one disk state from a stream, never reading more than this reader's ceilings allow. A state in transit
    /// has the envelope's hop's details after the hops; they are returned beside the disk.
    /// </summary>
    internal static (Disk Disk, HopDetails? Details) ReadState(Stream stream, int maxHops, bool inTransit)
    {
        var reader = new RecordReader(stream);
        var genesis = Genesis.Read(reader);

        reader.Begin();
        uint hopCount = BinaryPrimitives.ReadUInt32LittleEndian(reader.Read(4));
        if (hopCount > (uint)maxHops)
            throw new FloppynetException(DiskError.Malformed, $"The disk claims {hopCount:N0} hops, more than this reader accepts.");

        var chain = new List<Hop>((int)Math.Min(hopCount, 1024));
        long chainStart = reader.Total;
        for (uint i = 0; i < hopCount; i++)
        {
            var hop = Hop.Read(reader);
            reader.Begin();
            var details = HopDetails.Parse(reader.Read(Format.HopDetailsSize));
            chain.Add(hop.WithDetails(details));
            if (reader.Total - chainStart > Format.MaxChainBytes)
                throw new FloppynetException(DiskError.Malformed, "The disk's history is larger than this reader accepts.");
        }

        HopDetails? transitDetails = null;
        if (inTransit)
        {
            reader.Begin();
            transitDetails = HopDetails.Parse(reader.Read(Format.HopDetailsSize));
        }

        var label = Label.Read(reader);
        var volume = Volume.ReadFrom(stream);
        return (new Disk(genesis, chain, label, volume), transitDetails);
    }
}
