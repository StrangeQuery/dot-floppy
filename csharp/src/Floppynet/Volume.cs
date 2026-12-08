using System.Buffers.Binary;
using System.Text;

namespace Floppynet;

/// <summary>A file attached to the disk's README.</summary>
public sealed class VolumeEntry
{
    public string Name { get; }
    /// <summary>Unix seconds.</summary>
    public long Modified { get; }
    public ReadOnlyMemory<byte> Data { get; }
    internal byte[] NameBytes { get; }

    internal VolumeEntry(string name, byte[] nameBytes, long modified, byte[] data)
    {
        Name = name;
        NameBytes = nameBytes;
        Modified = modified;
        Data = data;
    }
}

/// <summary>
/// What is on the floppy: one README and the files attached to it, like an email. The README is RTF.
/// There are up to 224 attachments in one flat list; there are no folders. Someone who wants folders attaches
/// an archive.
///
/// The limit that matters is 1,474,560 bytes for the README and the attachments' data together. Names and
/// timestamps ride free, which is why the number of attachments and the length of a name are capped.
///
/// Serialized: readmeLength(u32) readme count(u16), then per attachment nameLength(u8) name mtime(i64)
/// dataLength(u32) data, attachments in ascending order of their UTF-8 name bytes. Integers are little-endian.
/// </summary>
public sealed class Volume
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly List<VolumeEntry> _entries = new();
    private byte[] _readme = Array.Empty<byte>();
    private byte[]? _hash;

    /// <summary>The README, as RTF. Empty when there is none.</summary>
    public ReadOnlyMemory<byte> Readme => _readme;
    /// <summary>The README as plain text, by the rule in the format's description.</summary>
    public string ReadmeText => Rtf.ToPlainText(_readme);
    public IReadOnlyList<VolumeEntry> Entries => _entries;
    public int Count => _entries.Count;
    /// <summary>README bytes plus attachment data.</summary>
    public int UsedBytes { get; private set; }
    public int FreeBytes => Format.ContentCapBytes - UsedBytes;
    public bool IsEmpty => _readme.Length == 0 && _entries.Count == 0;

    /// <summary>Replaces the README. The bytes must be RTF, or empty to remove it.</summary>
    public void SetReadme(ReadOnlySpan<byte> rtf)
    {
        if (rtf.Length != 0 && !rtf.StartsWith(Format.RtfSignature))
            throw new FloppynetException(DiskError.BadReadme, "A README is RTF: it starts with {\\rtf1.");
        long newUsed = (long)UsedBytes - _readme.Length + rtf.Length;
        if (newUsed > Format.ContentCapBytes)
        {
            long over = newUsed - Format.ContentCapBytes;
            throw new FloppynetException(DiskError.DiskFull,
                $"Disk full: the README is {rtf.Length:N0} bytes and there are {FreeBytes + _readme.Length:N0} free. It is {over:N0} bytes too big.");
        }
        _readme = rtf.ToArray();
        UsedBytes = (int)newUsed;
        _hash = null;
    }

    /// <summary>Replaces the README with plain text, written as RTF.</summary>
    public void SetReadmeText(string text) => SetReadme(Rtf.FromPlainText(text));

    /// <summary>Attaches a file, or replaces the attachment that already has that name.</summary>
    public void Put(string name, ReadOnlySpan<byte> data, DateTimeOffset modified)
    {
        var nameBytes = ValidateName(name);
        int index = IndexOf(nameBytes);
        int existingSize = index >= 0 ? _entries[index].Data.Length : 0;

        long newUsed = (long)UsedBytes - existingSize + data.Length;
        if (newUsed > Format.ContentCapBytes)
        {
            long over = newUsed - Format.ContentCapBytes;
            throw new FloppynetException(DiskError.DiskFull,
                $"Disk full: \"{name}\" is {data.Length:N0} bytes and there are {FreeBytes + existingSize:N0} free. It is {over:N0} bytes too big.");
        }
        if (index < 0 && _entries.Count >= Format.MaxEntries)
            throw new FloppynetException(DiskError.TooManyFiles, $"A disk holds at most {Format.MaxEntries} attachments.");

        var entry = new VolumeEntry(name, nameBytes, modified.ToUnixTimeSeconds(), data.ToArray());
        if (index >= 0)
            _entries[index] = entry;
        else
            _entries.Insert(~index, entry);
        UsedBytes = (int)newUsed;
        _hash = null;
    }

    public bool Remove(string name)
    {
        int index = IndexOf(Encoding.UTF8.GetBytes(name));
        if (index < 0) return false;
        UsedBytes -= _entries[index].Data.Length;
        _entries.RemoveAt(index);
        _hash = null;
        return true;
    }

    /// <summary>Erases the disk: the README and every attachment.</summary>
    public void Clear()
    {
        _entries.Clear();
        _readme = Array.Empty<byte>();
        UsedBytes = 0;
        _hash = null;
    }

    public VolumeEntry? Find(string name)
    {
        int index = IndexOf(Encoding.UTF8.GetBytes(name));
        return index >= 0 ? _entries[index] : null;
    }

    public byte[] Serialize()
    {
        int size = 4 + _readme.Length + 2;
        foreach (var e in _entries) size += 1 + e.NameBytes.Length + 8 + 4 + e.Data.Length;
        var buffer = new byte[size];
        var span = buffer.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(span, (uint)_readme.Length);
        _readme.CopyTo(span[4..]);
        int at = 4 + _readme.Length;
        BinaryPrimitives.WriteUInt16LittleEndian(span[at..], (ushort)_entries.Count);
        at += 2;
        foreach (var e in _entries)
        {
            span[at++] = (byte)e.NameBytes.Length;
            e.NameBytes.CopyTo(span[at..]);
            at += e.NameBytes.Length;
            BinaryPrimitives.WriteInt64LittleEndian(span[at..], e.Modified);
            at += 8;
            BinaryPrimitives.WriteUInt32LittleEndian(span[at..], (uint)e.Data.Length);
            at += 4;
            e.Data.Span.CopyTo(span[at..]);
            at += e.Data.Length;
        }
        return buffer;
    }

    /// <summary>SHA-256 of the serialized volume. This is what each hop commits to.</summary>
    public byte[] Hash() => (byte[])(_hash ??= Primitives.Sha256(Serialize())).Clone();

    /// <summary>The hash of a disk with no README and no attachments: six zero bytes.</summary>
    public static byte[] EmptyHash { get; } = Primitives.Sha256(new byte[6]);

    public static Volume Parse(ReadOnlySpan<byte> serialized)
    {
        using var stream = new MemoryStream(serialized.ToArray(), writable: false);
        var volume = ReadFrom(stream);
        if (stream.Position != stream.Length)
            throw new FloppynetException(DiskError.Malformed, "There is extra data after the last attachment.");
        return volume;
    }

    /// <summary>Reads exactly one volume from the stream, enforcing every limit as it goes.</summary>
    internal static Volume ReadFrom(Stream stream)
    {
        var volume = new Volume();
        Span<byte> small = stackalloc byte[12];

        ReadExactly(stream, small[..4]);
        uint readmeLength = BinaryPrimitives.ReadUInt32LittleEndian(small);
        if (readmeLength > Format.ContentCapBytes)
            throw new FloppynetException(DiskError.Malformed, $"The disk holds more than {Format.ContentCapBytes:N0} bytes.");
        var readme = new byte[readmeLength];
        ReadExactly(stream, readme);
        if (readme.Length != 0 && !readme.AsSpan().StartsWith(Format.RtfSignature))
            throw new FloppynetException(DiskError.Malformed, "The README is not RTF.");
        volume._readme = readme;
        long used = readmeLength;

        ReadExactly(stream, small[..2]);
        int count = BinaryPrimitives.ReadUInt16LittleEndian(small);
        if (count > Format.MaxEntries)
            throw new FloppynetException(DiskError.Malformed, $"The disk claims {count} attachments; the limit is {Format.MaxEntries}.");

        byte[]? previous = null;
        var nameBuffer = new byte[Format.MaxNameBytes];
        for (int i = 0; i < count; i++)
        {
            ReadExactly(stream, small[..1]);
            int nameLength = small[0];
            if (nameLength == 0)
                throw new FloppynetException(DiskError.Malformed, "An attachment has an empty name.");
            ReadExactly(stream, nameBuffer.AsSpan(0, nameLength));
            var nameBytes = nameBuffer.AsSpan(0, nameLength).ToArray();

            string name;
            try
            {
                name = StrictUtf8.GetString(nameBytes);
            }
            catch (ArgumentException)
            {
                throw new FloppynetException(DiskError.Malformed, "An attachment's name is not valid UTF-8.");
            }
            try
            {
                ValidateName(name);
            }
            catch (FloppynetException e)
            {
                throw new FloppynetException(DiskError.Malformed, e.Message);
            }
            if (previous is not null && previous.AsSpan().SequenceCompareTo(nameBytes) >= 0)
                throw new FloppynetException(DiskError.Malformed, "Attachments are out of order or duplicated.");
            previous = nameBytes;

            ReadExactly(stream, small[..12]);
            long modified = BinaryPrimitives.ReadInt64LittleEndian(small);
            uint length = BinaryPrimitives.ReadUInt32LittleEndian(small[8..]);
            used += length;
            if (used > Format.ContentCapBytes)
                throw new FloppynetException(DiskError.Malformed, $"The disk holds more than {Format.ContentCapBytes:N0} bytes.");

            var data = new byte[length];
            ReadExactly(stream, data);
            volume._entries.Add(new VolumeEntry(name, nameBytes, modified, data));
        }
        volume.UsedBytes = (int)used;
        return volume;
    }

    /// <summary>
    /// Name rules: valid UTF-8 of 1 to 255 bytes; no slash of either kind, because there are no folders;
    /// not "." or ".."; no control characters.
    /// </summary>
    internal static byte[] ValidateName(string name)
    {
        if (string.IsNullOrEmpty(name))
            throw new FloppynetException(DiskError.BadName, "A name cannot be empty.");

        byte[] bytes;
        try
        {
            bytes = new UTF8Encoding(false, throwOnInvalidBytes: true).GetBytes(name);
        }
        catch (ArgumentException)
        {
            throw new FloppynetException(DiskError.BadName, "The name is not valid text.");
        }
        if (bytes.Length > Format.MaxNameBytes)
            throw new FloppynetException(DiskError.BadName,
                $"\"{name}\" is {bytes.Length} bytes long; a name can be at most {Format.MaxNameBytes}.");

        foreach (char c in name)
        {
            if (c < 0x20 || c == 0x7F)
                throw new FloppynetException(DiskError.BadName, "A name cannot contain control characters.");
            if (c is '/' or '\\')
                throw new FloppynetException(DiskError.BadName, $"\"{name}\": a disk has no folders, so a name cannot contain a slash. To keep folders, attach an archive.");
        }
        if (name is "." or "..")
            throw new FloppynetException(DiskError.BadName, $"\"{name}\" is not a name a file can have.");
        return bytes;
    }

    /// <summary>Binary search by UTF-8 bytes. Returns the index, or the complement of the insertion point.</summary>
    private int IndexOf(ReadOnlySpan<byte> nameBytes)
    {
        int low = 0, high = _entries.Count - 1;
        while (low <= high)
        {
            int mid = (low + high) >>> 1;
            int order = _entries[mid].NameBytes.AsSpan().SequenceCompareTo(nameBytes);
            if (order == 0) return mid;
            if (order < 0) low = mid + 1;
            else high = mid - 1;
        }
        return ~low;
    }

    private static void ReadExactly(Stream stream, Span<byte> buffer)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = stream.Read(buffer[read..]);
            if (n == 0)
                throw new FloppynetException(DiskError.Malformed, "The file ends before the disk's contents do.");
            read += n;
        }
    }
}
