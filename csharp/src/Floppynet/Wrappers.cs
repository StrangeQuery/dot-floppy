using System.IO.Compression;
using System.Text;

namespace Floppynet;

/// <summary>
/// A disk file is binary. These two wrappers get one through channels that only carry text, or only carry
/// common file types: armored text (base64 between two marker lines), and a zip holding one disk file.
/// Neither is part of the format; both unwrap to exactly the bytes that were wrapped.
/// </summary>
public static class Wrappers
{
    public const string ArmorBegin = "-----BEGIN FLOPPY-----";
    public const string ArmorEnd = "-----END FLOPPY-----";

    /// <summary>The largest file this reader will pull out of a zip or decode from text.</summary>
    private const int MaxWrappedBytes = 64 * 1024 * 1024;

    /// <summary>The disk as text, in lines of 64 characters, for pasting into anything that carries text.</summary>
    public static string Armor(ReadOnlySpan<byte> file)
    {
        var base64 = Convert.ToBase64String(file);
        var text = new StringBuilder(base64.Length + base64.Length / 64 + 64);
        text.Append(ArmorBegin).Append('\n');
        for (int i = 0; i < base64.Length; i += 64)
            text.Append(base64, i, Math.Min(64, base64.Length - i)).Append('\n');
        text.Append(ArmorEnd).Append('\n');
        return text.ToString();
    }

    /// <summary>Finds the marker lines anywhere in the text and ignores whatever a mail client did around and between them.</summary>
    public static byte[] Unarmor(string text)
    {
        int begin = text.IndexOf(ArmorBegin, StringComparison.Ordinal);
        int end = begin < 0 ? -1 : text.IndexOf(ArmorEnd, begin, StringComparison.Ordinal);
        if (begin < 0 || end < 0)
            throw new FloppynetException(DiskError.Malformed, "That text does not contain a disk.");

        var body = new StringBuilder(end - begin);
        foreach (char c in text.AsSpan(begin + ArmorBegin.Length, end - begin - ArmorBegin.Length))
        {
            if (c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=')
                body.Append(c);
        }
        try
        {
            return Convert.FromBase64String(body.ToString());
        }
        catch (FormatException)
        {
            throw new FloppynetException(DiskError.Malformed, "The disk text is damaged.");
        }
    }

    /// <summary>Accepts a raw disk file, a zip with one disk in it, or armored text, and returns the raw disk file.</summary>
    public static byte[] Unwrap(byte[] bytes)
    {
        if (bytes.AsSpan().StartsWith(Format.Magic))
            return bytes;

        if (bytes.Length >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4B && bytes[2] == 0x03 && bytes[3] == 0x04)
            return FromZip(bytes);

        if (bytes.Length <= MaxWrappedBytes * 2)
        {
            string? text = null;
            try
            {
                text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
            }
            catch (ArgumentException)
            {
                // not text
            }
            if (text is not null && text.Contains(ArmorBegin, StringComparison.Ordinal))
                return Unarmor(text);
        }
        throw new FloppynetException(DiskError.Malformed, "This is not a disk file.");
    }

    /// <summary>What macOS adds to a zip it makes: the folder __MACOSX and "._" files holding each file's extra attributes.</summary>
    private static bool IsMacMetadata(string path) =>
        path.StartsWith("__MACOSX/", StringComparison.Ordinal) || Path.GetFileName(path).StartsWith("._", StringComparison.Ordinal);

    private static byte[] FromZip(byte[] bytes)
    {
        try
        {
            using var archive = new ZipArchive(new MemoryStream(bytes, writable: false), ZipArchiveMode.Read);
            var disks = archive.Entries
                .Where(e => e.FullName.EndsWith(Format.FileExtension, StringComparison.OrdinalIgnoreCase) && !IsMacMetadata(e.FullName))
                .ToList();
            if (disks.Count == 0)
                throw new FloppynetException(DiskError.Malformed, "That zip does not hold a disk.");
            if (disks.Count > 1)
                throw new FloppynetException(DiskError.Malformed, "That zip holds more than one disk. Unzip it and open them one at a time.");
            if (disks[0].Length > MaxWrappedBytes)
                throw new FloppynetException(DiskError.Malformed, "The file in that zip is too large to be a disk.");

            using var entry = disks[0].Open();
            using var output = new MemoryStream();
            var buffer = new byte[81920];
            int read;
            while ((read = entry.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (output.Length + read > MaxWrappedBytes)
                    throw new FloppynetException(DiskError.Malformed, "The file in that zip is too large to be a disk.");
                output.Write(buffer, 0, read);
            }
            return output.ToArray();
        }
        catch (InvalidDataException)
        {
            throw new FloppynetException(DiskError.Malformed, "That zip file is damaged.");
        }
    }
}
