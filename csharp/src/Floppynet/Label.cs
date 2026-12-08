namespace Floppynet;

/// <summary>
/// The outside of the floppy: one 320x320 24-bit sticker that wraps from the front, over the top edge, onto the back.
///
/// The protocol has a single label operation, "set". Scribbling on a label is, at this level, peeling it off and
/// sticking on an edited copy, so a label is always attributed whole to the key that last set it.
///
/// Record: pixels(307,200) setter(32) setAt(32) signature(64).
/// setAt is the chain tip the setter was holding the disk under: the disk ID if no hops yet, otherwise the hash of
/// the hop that delivered the disk to the setter.
/// </summary>
public sealed class Label
{
    private readonly byte[] _record;
    private byte[]? _hash;

    public PublicKey Setter { get; }
    public ReadOnlySpan<byte> Pixels => _record.AsSpan(0, Format.LabelPixelBytes);
    public ReadOnlySpan<byte> SetAt => _record.AsSpan(Format.LabelPixelBytes + 32, 32);
    private ReadOnlySpan<byte> Signature => _record.AsSpan(Format.LabelPixelBytes + 64, 64);

    private Label(byte[] record)
    {
        _record = record;
        Setter = new PublicKey(record.AsSpan(Format.LabelPixelBytes, 32));
    }

    /// <summary>A blank white label.</summary>
    public static byte[] BlankPixels()
    {
        var pixels = new byte[Format.LabelPixelBytes];
        pixels.AsSpan().Fill(0xFF);
        return pixels;
    }

    internal static Label Create(KeyPair setter, ReadOnlySpan<byte> diskId, ReadOnlySpan<byte> setAt, ReadOnlySpan<byte> pixels)
    {
        if (pixels.Length != Format.LabelPixelBytes)
            throw new FloppynetException(DiskError.BadLabel,
                $"A label is {Format.LabelWidth}x{Format.LabelHeight} pixels of 24-bit RGB ({Format.LabelPixelBytes:N0} bytes).");
        var record = new byte[Format.LabelRecordSize];
        pixels.CopyTo(record);
        setter.Public.Bytes.CopyTo(record.AsSpan(Format.LabelPixelBytes, 32));
        setAt.CopyTo(record.AsSpan(Format.LabelPixelBytes + 32, 32));
        setter.Sign(SignedMessage(diskId, setAt, pixels)).CopyTo(record, Format.LabelPixelBytes + 64);
        return new Label(record);
    }

    public static Label Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length != Format.LabelRecordSize)
            throw new FloppynetException(DiskError.Malformed, "A label record is the wrong size.");
        try
        {
            return new Label(record.ToArray());
        }
        catch (FloppynetException e) when (e.Error == DiskError.BadKey)
        {
            throw new FloppynetException(DiskError.Malformed, "The label names an invalid setter key.");
        }
    }

    public byte[] Serialize() => (byte[])_record.Clone();

    /// <summary>SHA-256 of the whole record. This is what each hop commits to.</summary>
    public byte[] Hash() => (byte[])HashSpan.ToArray();

    internal ReadOnlySpan<byte> HashSpan => _hash ??= Primitives.Sha256(_record);

    public bool VerifySignature(ReadOnlySpan<byte> diskId) =>
        Setter.Verify(SignedMessage(diskId, SetAt, Pixels), Signature);

    private static byte[] SignedMessage(ReadOnlySpan<byte> diskId, ReadOnlySpan<byte> setAt, ReadOnlySpan<byte> pixels)
    {
        var tag = Format.LabelTag;
        var message = new byte[tag.Length + 32 + 32 + 32];
        tag.CopyTo(message);
        diskId.CopyTo(message.AsSpan(tag.Length));
        setAt.CopyTo(message.AsSpan(tag.Length + 32));
        Primitives.Sha256(pixels).CopyTo(message, tag.Length + 64);
        return message;
    }
}
