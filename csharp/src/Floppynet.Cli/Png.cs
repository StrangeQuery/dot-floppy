using System.Buffers.Binary;
using System.IO.Compression;

namespace Floppynet.Cli;

/// <summary>
/// Just enough PNG to get a label in and out without an imaging dependency:
/// writes 8-bit RGB; reads 8-bit grayscale, RGB, palette, and either with alpha (flattened onto white). No interlacing.
/// </summary>
internal static class Png
{
    private static readonly byte[] Signature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    private static readonly uint[] CrcTable = BuildCrcTable();

    public static byte[] Encode(int width, int height, ReadOnlySpan<byte> rgb)
    {
        if (rgb.Length != width * height * 3)
            throw new ArgumentException("Pixel data does not match the dimensions.");

        var raw = new byte[height * (1 + width * 3)];
        for (int y = 0; y < height; y++)
            rgb.Slice(y * width * 3, width * 3).CopyTo(raw.AsSpan(y * (1 + width * 3) + 1));

        using var compressed = new MemoryStream();
        using (var z = new ZLibStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
            z.Write(raw);

        using var output = new MemoryStream();
        output.Write(Signature);
        Span<byte> header = stackalloc byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(header[4..], (uint)height);
        header[8] = 8; // bit depth
        header[9] = 2; // truecolour
        WriteChunk(output, "IHDR", header);
        WriteChunk(output, "IDAT", compressed.ToArray());
        WriteChunk(output, "IEND", ReadOnlySpan<byte>.Empty);
        return output.ToArray();
    }

    public static (int Width, int Height, byte[] Rgb) Decode(ReadOnlySpan<byte> file)
    {
        if (file.Length < 8 || !file[..8].SequenceEqual(Signature))
            throw new FormatException("That is not a PNG file.");

        int width = 0, height = 0, colourType = -1;
        byte[]? palette = null;
        using var data = new MemoryStream();
        int at = 8;
        bool ended = false;
        while (!ended)
        {
            if (at + 12 > file.Length) throw new FormatException("The PNG is cut short.");
            int length = (int)BinaryPrimitives.ReadUInt32BigEndian(file[at..]);
            if (length < 0 || at + 12 + (long)length > file.Length) throw new FormatException("The PNG is cut short.");
            var type = System.Text.Encoding.ASCII.GetString(file.Slice(at + 4, 4));
            var body = file.Slice(at + 8, length);
            switch (type)
            {
                case "IHDR":
                    if (length != 13) throw new FormatException("The PNG header is damaged.");
                    width = (int)BinaryPrimitives.ReadUInt32BigEndian(body);
                    height = (int)BinaryPrimitives.ReadUInt32BigEndian(body[4..]);
                    colourType = body[9];
                    if (width <= 0 || height <= 0 || width > 8192 || height > 8192)
                        throw new FormatException("The PNG has unusable dimensions.");
                    if (body[8] != 8)
                        throw new FormatException($"The PNG is {body[8]}-bit. Save it as 8-bit RGB.");
                    if (body[12] != 0)
                        throw new FormatException("The PNG is interlaced. Save it without interlacing.");
                    if (colourType is not (0 or 2 or 3 or 4 or 6))
                        throw new FormatException("The PNG uses an unknown colour type.");
                    break;
                case "PLTE":
                    palette = body.ToArray();
                    break;
                case "IDAT":
                    data.Write(body);
                    break;
                case "IEND":
                    ended = true;
                    break;
            }
            at += 12 + length;
        }
        if (colourType < 0) throw new FormatException("The PNG has no header.");
        if (colourType == 3 && palette is null) throw new FormatException("The PNG has no palette.");

        int channels = colourType switch { 0 => 1, 2 => 3, 3 => 1, 4 => 2, _ => 4 };
        int stride = width * channels;
        var raw = new byte[height * (stride + 1)];
        data.Position = 0;
        try
        {
            using var z = new ZLibStream(data, CompressionMode.Decompress);
            int read = 0;
            while (read < raw.Length)
            {
                int n = z.Read(raw, read, raw.Length - read);
                if (n == 0) throw new FormatException("The PNG's image data is cut short.");
                read += n;
            }
        }
        catch (InvalidDataException)
        {
            throw new FormatException("The PNG's image data is damaged.");
        }

        // undo the per-row filters in place
        var previous = new byte[stride];
        var rows = new byte[height * stride];
        for (int y = 0; y < height; y++)
        {
            int filter = raw[y * (stride + 1)];
            var line = raw.AsSpan(y * (stride + 1) + 1, stride);
            for (int x = 0; x < stride; x++)
            {
                int left = x >= channels ? line[x - channels] : 0;
                int up = previous[x];
                int upLeft = x >= channels ? previous[x - channels] : 0;
                int predictor = filter switch
                {
                    0 => 0,
                    1 => left,
                    2 => up,
                    3 => (left + up) / 2,
                    4 => Paeth(left, up, upLeft),
                    _ => throw new FormatException("The PNG uses an unknown filter."),
                };
                line[x] = (byte)(line[x] + predictor);
            }
            line.CopyTo(previous);
            line.CopyTo(rows.AsSpan(y * stride));
        }

        var rgb = new byte[width * height * 3];
        for (int i = 0, o = 0; i < width * height; i++, o += 3)
        {
            int p = i * channels;
            switch (colourType)
            {
                case 0:
                    rgb[o] = rgb[o + 1] = rgb[o + 2] = rows[p];
                    break;
                case 2:
                    rgb[o] = rows[p]; rgb[o + 1] = rows[p + 1]; rgb[o + 2] = rows[p + 2];
                    break;
                case 3:
                    int entry = rows[p] * 3;
                    if (entry + 2 >= palette!.Length) throw new FormatException("The PNG refers to a colour outside its palette.");
                    rgb[o] = palette[entry]; rgb[o + 1] = palette[entry + 1]; rgb[o + 2] = palette[entry + 2];
                    break;
                case 4:
                    rgb[o] = rgb[o + 1] = rgb[o + 2] = OverWhite(rows[p], rows[p + 1]);
                    break;
                default:
                    rgb[o] = OverWhite(rows[p], rows[p + 3]);
                    rgb[o + 1] = OverWhite(rows[p + 1], rows[p + 3]);
                    rgb[o + 2] = OverWhite(rows[p + 2], rows[p + 3]);
                    break;
            }
        }
        return (width, height, rgb);
    }

    private static byte OverWhite(byte value, byte alpha) =>
        (byte)((value * alpha + 255 * (255 - alpha) + 127) / 255);

    private static int Paeth(int a, int b, int c)
    {
        int p = a + b - c;
        int pa = Math.Abs(p - a), pb = Math.Abs(p - b), pc = Math.Abs(p - c);
        return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
    }

    private static void WriteChunk(Stream output, string type, ReadOnlySpan<byte> body)
    {
        Span<byte> four = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(four, (uint)body.Length);
        output.Write(four);
        var typeBytes = System.Text.Encoding.ASCII.GetBytes(type);
        output.Write(typeBytes);
        output.Write(body);
        uint crc = Crc(Crc(0xFFFFFFFF, typeBytes), body) ^ 0xFFFFFFFF;
        BinaryPrimitives.WriteUInt32BigEndian(four, crc);
        output.Write(four);
    }

    private static uint Crc(uint crc, ReadOnlySpan<byte> bytes)
    {
        foreach (byte b in bytes)
            crc = CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
        return crc;
    }

    private static uint[] BuildCrcTable()
    {
        var table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            uint c = n;
            for (int k = 0; k < 8; k++)
                c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
            table[n] = c;
        }
        return table;
    }
}
