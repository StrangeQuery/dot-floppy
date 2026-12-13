using System.Buffers.Binary;

namespace Floppynet;

/// <summary>
/// Reads records field by field from a stream, keeping every byte it reads so a record can be hashed and signed as
/// it appeared. Lengths are checked against this reader's ceilings before anything is allocated for them.
/// </summary>
internal sealed class RecordReader
{
    private readonly Stream _stream;
    private MemoryStream _record = new();

    public RecordReader(Stream stream)
    {
        _stream = stream;
    }

    /// <summary>Bytes read since the record began, the last record included until the next begins.</summary>
    public long Total { get; private set; }

    /// <summary>Starts a new record: what is read from here on is what <see cref="Bytes"/> returns.</summary>
    public void Begin() => _record = new MemoryStream();

    /// <summary>The bytes of the record so far.</summary>
    public byte[] Bytes => _record.ToArray();

    public int Position => (int)_record.Length;

    public byte[] Read(int count)
    {
        var buffer = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = _stream.Read(buffer, read, count - read);
            if (n == 0)
                throw new FloppynetException(DiskError.Malformed, "The file ends before the disk does.");
            read += n;
        }
        _record.Write(buffer);
        Total += count;
        return buffer;
    }

    public byte ReadByte() => Read(1)[0];

    public ushort ReadUInt16() => BinaryPrimitives.ReadUInt16LittleEndian(Read(2));

    private byte[] ReadField(int length)
    {
        if (length > Format.MaxFieldBytes)
            throw new FloppynetException(DiskError.Malformed, $"A key, signature or stamp of {length:N0} bytes is longer than this reader accepts.");
        return Read(length);
    }

    /// <summary>suite(1) length(u16) bytes. A key of a suite this reader implements is checked here.</summary>
    public PublicKey ReadKey(string what)
    {
        byte suite = ReadByte();
        int length = ReadUInt16();
        var bytes = ReadField(length);
        try
        {
            return new PublicKey(suite, bytes);
        }
        catch (FloppynetException e) when (e.Error == DiskError.BadKey)
        {
            throw new FloppynetException(DiskError.Malformed, $"{what} is not a valid key.");
        }
    }

    /// <summary>length(u16) bytes, by <paramref name="signer"/>; for a suite this reader implements the length is checked.</summary>
    public byte[] ReadSignature(PublicKey signer)
    {
        int length = ReadUInt16();
        if (signer.IsSupported && length != signer.SignatureSize)
            throw new FloppynetException(DiskError.Malformed, "A signature is the wrong length for its key.");
        return ReadField(length);
    }

    /// <summary>kind(1) length(u16) bytes.</summary>
    public StampValue ReadStamp()
    {
        byte kind = ReadByte();
        int length = ReadUInt16();
        var bytes = ReadField(length);
        return StampValue.Parse(kind, bytes);
    }
}
