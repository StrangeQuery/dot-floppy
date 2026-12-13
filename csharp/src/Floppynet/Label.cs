namespace Floppynet;

/// <summary>
/// The outside of the floppy: one 320x320 24-bit sticker that wraps from the front, over the top edge, onto the back.
///
/// The protocol has a single label operation, "set". Scribbling on a label is, at this level, peeling it off and
/// sticking on an edited copy, so a label is always attributed whole to the key that last set it.
///
/// Record: pixels(307,200) setter(key) setAt(32) signature; 307,333 bytes for a suite 1 setter.
/// setAt is the chain tip the setter was holding the disk under: the disk ID if no hops yet, otherwise the hash of
/// the hop that delivered the disk to the setter.
/// </summary>
public sealed class Label
{
    private readonly byte[] _record;
    private readonly int _setAtOffset;
    private byte[]? _hash;

    public PublicKey Setter { get; }
    public ReadOnlySpan<byte> Pixels => _record.AsSpan(0, Format.LabelPixelBytes);
    public ReadOnlySpan<byte> SetAt => _record.AsSpan(_setAtOffset, 32);
    private ReadOnlySpan<byte> Signature => _record.AsSpan(_setAtOffset + 32 + 2);

    private Label(byte[] record)
    {
        _record = record;
        var reader = new RecordReader(new MemoryStream(record, writable: false));
        reader.Read(Format.LabelPixelBytes);
        Setter = reader.ReadKey("The label's setter");
        _setAtOffset = reader.Position;
        reader.Read(32);
        reader.ReadSignature(Setter);
        if (reader.Position != record.Length)
            throw new FloppynetException(DiskError.Malformed, "The label record has extra bytes after its signature.");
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
        var signature = setter.SignEncoded(SignedMessage(diskId, setter.Public, setAt, pixels));
        return new Label([.. pixels, .. setter.Public.Encoded, .. setAt, .. signature]);
    }

    internal static Label Read(RecordReader reader)
    {
        reader.Begin();
        reader.Read(Format.LabelPixelBytes);
        var setter = reader.ReadKey("The label's setter");
        reader.Read(32);
        reader.ReadSignature(setter);
        return new Label(reader.Bytes);
    }

    /// <summary>Reads a label record that fills <paramref name="record"/> exactly.</summary>
    public static Label Parse(ReadOnlySpan<byte> record)
    {
        var stream = new MemoryStream(record.ToArray(), writable: false);
        var label = Read(new RecordReader(stream));
        if (stream.Position != stream.Length)
            throw new FloppynetException(DiskError.Malformed, "The label record has extra bytes after its signature.");
        return label;
    }

    public byte[] Serialize() => (byte[])_record.Clone();

    internal void WriteTo(Stream stream) => stream.Write(_record);

    /// <summary>SHA-256 of the whole record. This is what each hop commits to.</summary>
    public byte[] Hash() => (byte[])HashSpan.ToArray();

    internal ReadOnlySpan<byte> HashSpan => _hash ??= Primitives.Sha256(_record);

    /// <summary>Throws <see cref="DiskError.Unsupported"/> if the setter's suite is one this reader does not implement.</summary>
    public bool VerifySignature(ReadOnlySpan<byte> diskId) =>
        Setter.Verify(SignedMessage(diskId, Setter, SetAt, Pixels), Signature);

    private static byte[] SignedMessage(ReadOnlySpan<byte> diskId, PublicKey setter, ReadOnlySpan<byte> setAt, ReadOnlySpan<byte> pixels) =>
        [.. Format.LabelTag, .. diskId, .. setter.Encoded, .. setAt, .. Primitives.Sha256(pixels)];
}
