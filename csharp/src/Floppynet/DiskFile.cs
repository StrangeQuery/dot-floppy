using System.Buffers.Binary;
using System.IO.Compression;

namespace Floppynet;

/// <summary>
/// The outer container. Every file is:
///
///   header(16)   magic(8) version(1) flags(1) reserved(2) payloadLength(u32)
///   hop(176)     only when in transit
///   payload      payloadLength bytes, to the end of the file
///
/// The payload is the disk's state, deflated; in transit the state ends its hops with the envelope's hop's details.
/// When sealed it is that, encrypted to the hop's recipient: ephemeralKey(32) ciphertext tag(16), with the header and
/// hop as associated data.
///
/// A sealed envelope shows a carrier the sender, the recipient, the claimed time, the stamp, the commitment and its
/// size. Everything else, including the hop's details, the label and the earlier history, is inside.
/// </summary>
public sealed class Envelope
{
    private readonly byte[] _header;
    private readonly byte[] _payload;

    /// <summary>Null for a disk at rest. Read from the outside, so its <see cref="Floppynet.Hop.Details"/> are null.</summary>
    public Hop? Hop { get; }
    public bool InTransit => Hop is not null;
    public bool IsSealed { get; }
    public int PayloadLength => _payload.Length;

    private Envelope(byte[] header, Hop? hop, bool isSealed, byte[] payload)
    {
        _header = header;
        Hop = hop;
        IsSealed = isSealed;
        _payload = payload;
    }

    /// <summary>Reads the outside of any file. Needs no key and decrypts nothing.</summary>
    public static Envelope Parse(ReadOnlySpan<byte> file)
    {
        if (file.Length < Format.HeaderSize || !file[..8].SequenceEqual(Format.Magic))
            throw new FloppynetException(DiskError.Malformed, "This is not a disk file.");
        byte version = file[8];
        if (version != Format.Version)
            throw new FloppynetException(DiskError.UnsupportedVersion, $"This disk uses format version {version}; this reader knows version {Format.Version}.");
        byte flags = file[9];
        if ((flags & ~(Format.FlagInTransit | Format.FlagSealed)) != 0 || file[10] != 0 || file[11] != 0)
            throw new FloppynetException(DiskError.Malformed, "The file header has bits set that this version does not define.");
        bool inTransit = (flags & Format.FlagInTransit) != 0;
        bool isSealed = (flags & Format.FlagSealed) != 0;
        if (isSealed && !inTransit)
            throw new FloppynetException(DiskError.Malformed, "A disk can only be sealed while in transit.");

        uint payloadLength = BinaryPrimitives.ReadUInt32LittleEndian(file[12..16]);
        int bodyStart = Format.HeaderSize + (inTransit ? Format.HopSize : 0);
        if (file.Length < bodyStart)
            throw new FloppynetException(DiskError.Malformed, "The file is cut short.");
        if ((long)file.Length - bodyStart != payloadLength)
            throw new FloppynetException(DiskError.Malformed,
                file.Length - bodyStart < payloadLength ? "The file is cut short." : "The file has extra data at the end.");

        Hop? hop = inTransit ? Floppynet.Hop.Parse(file.Slice(Format.HeaderSize, Format.HopSize)) : null;
        return new Envelope(file[..Format.HeaderSize].ToArray(), hop, isSealed, file[bodyStart..].ToArray());
    }

    /// <summary>What a carrier can check without opening anything.</summary>
    public (bool SignatureValid, bool StampValid) CheckOutside(StampParams? stamp = null)
    {
        if (Hop is null)
            throw new FloppynetException(DiskError.WrongState, "This disk is not in transit.");
        return (Hop.VerifySignature(), Hop.VerifyStamp(stamp ?? StampParams.Standard));
    }

    /// <summary>
    /// Opens the payload and returns the disk as it was carried: for a disk in transit, as the sender held it, before
    /// the transit hop is added, with the details of the envelope's hop. Does not verify the history; callers do.
    /// </summary>
    internal (Disk Disk, HopDetails? Details) OpenCarried(KeyPair? key, int maxHops)
    {
        byte[] deflated;
        if (IsSealed)
        {
            if (key is null)
                throw new FloppynetException(DiskError.CannotOpen, "This disk is sealed. Only its recipient can open it.");
            deflated = Primitives.Unseal(key, AssociatedData(_header, Hop!), _payload);
        }
        else
        {
            deflated = _payload;
        }

        try
        {
            using var source = new MemoryStream(deflated, writable: false);
            using var inflater = new DeflateStream(source, CompressionMode.Decompress);
            var carried = Disk.ReadState(inflater, maxHops, InTransit);
            if (inflater.ReadByte() != -1)
                throw new FloppynetException(DiskError.Malformed, "There is extra data after the disk's contents.");
            return carried;
        }
        catch (InvalidDataException)
        {
            throw new FloppynetException(DiskError.Malformed, "The disk's data is corrupt.");
        }
    }

    /// <summary>
    /// Puts a state in a file. For a disk in transit the state has to end its hops with the hop's details, as
    /// <see cref="Disk.SerializeState(HopDetails?)"/> writes them.
    /// </summary>
    internal static byte[] Build(Hop? hop, byte[] state, bool isSealed)
    {
        if (isSealed && hop is null)
            throw new FloppynetException(DiskError.WrongState, "A disk can only be sealed while in transit.");

        byte[] deflated;
        using (var buffer = new MemoryStream())
        {
            using (var deflater = new DeflateStream(buffer, CompressionLevel.Optimal, leaveOpen: true))
                deflater.Write(state);
            deflated = buffer.ToArray();
        }

        int payloadLength = deflated.Length + (isSealed ? Primitives.SealOverhead : 0);
        var header = new byte[Format.HeaderSize];
        Format.Magic.CopyTo(header);
        header[8] = Format.Version;
        header[9] = (byte)((hop is not null ? Format.FlagInTransit : 0) | (isSealed ? Format.FlagSealed : 0));
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12), (uint)payloadLength);

        byte[] payload = isSealed ? Primitives.Seal(hop!.To, AssociatedData(header, hop), deflated) : deflated;

        var file = new byte[Format.HeaderSize + (hop is not null ? Format.HopSize : 0) + payload.Length];
        header.CopyTo(file, 0);
        int at = Format.HeaderSize;
        if (hop is not null)
        {
            hop.Serialize().CopyTo(file, at);
            at += Format.HopSize;
        }
        payload.CopyTo(file, at);
        return file;
    }

    private static byte[] AssociatedData(byte[] header, Hop hop)
    {
        var data = new byte[Format.HeaderSize + Format.HopSize];
        header.CopyTo(data, 0);
        hop.Serialize().CopyTo(data, Format.HeaderSize);
        return data;
    }
}

/// <summary>Reading and writing disks at rest: the copy in your own caddy.</summary>
public static class DiskFile
{
    public static byte[] Save(Disk disk) => Envelope.Build(null, disk.SerializeState(), isSealed: false);

    /// <summary>Loads and verifies a disk at rest.</summary>
    public static Disk Load(ReadOnlySpan<byte> file, VerifyOptions? options = null)
    {
        options ??= VerifyOptions.Default;
        var envelope = Envelope.Parse(file);
        if (envelope.InTransit)
            throw new FloppynetException(DiskError.WrongState, "This disk is in transit. Receive it first.");
        var disk = envelope.OpenCarried(null, options.MaxHops).Disk;
        disk.Verify(options);
        return disk;
    }
}

/// <summary>Evidence that one key signed a disk over twice.</summary>
/// <param name="By">The key that signed both hops.</param>
/// <param name="HopNumber">1-based position in the chain where the two histories part.</param>
public sealed record Fork(PublicKey By, int HopNumber, Hop First, Hop Second);

public static class Forks
{
    /// <summary>
    /// Compares two histories of the same disk. Returns null if one is simply an older copy of the other.
    /// Both disks should already be verified.
    /// </summary>
    public static Fork? Find(Disk a, Disk b)
    {
        if (!a.Id.SequenceEqual(b.Id))
            throw new FloppynetException(DiskError.WrongState, "Those are two different disks.");
        return Find(a.Chain, b.Chain);
    }

    public static Fork? Find(IReadOnlyList<Hop> a, IReadOnlyList<Hop> b)
    {
        int shared = Math.Min(a.Count, b.Count);
        for (int i = 0; i < shared; i++)
        {
            if (a[i].SameBytes(b[i])) continue;
            return IsForkPair(a[i], b[i]) ? new Fork(a[i].From, i + 1, a[i], b[i]) : null;
        }
        return null;
    }

    /// <summary>
    /// True if the two hops with their details, on their own, prove a double hand-off: each hop matches its details,
    /// the details have the same prev, the same key signed both, both signatures are valid, and the 176 bytes of the
    /// hops differ. No other part of either chain is needed. A hop whose details are not known proves nothing.
    /// </summary>
    public static bool IsForkPair(Hop x, Hop y) =>
        !x.SameBytes(y)
        && x.MatchesDetails
        && y.MatchesDetails
        && x.Details!.Prev.SequenceEqual(y.Details!.Prev)
        && x.From.Equals(y.From)
        && x.VerifySignature()
        && y.VerifySignature();
}
