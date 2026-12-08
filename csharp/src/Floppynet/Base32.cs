namespace Floppynet;

/// <summary>RFC 4648 base32, lowercase, no padding.</summary>
internal static class Base32
{
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz234567";

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var chars = new char[(data.Length * 8 + 4) / 5];
        int buffer = 0, bits = 0, n = 0;
        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                chars[n++] = Alphabet[(buffer >> (bits - 5)) & 31];
                bits -= 5;
            }
        }
        if (bits > 0)
            chars[n++] = Alphabet[(buffer << (5 - bits)) & 31];
        return new string(chars, 0, n);
    }

    /// <summary>Case-insensitive for ASCII letters only, so a look-alike such as the Kelvin sign is not read as k.
    /// Rejects characters outside the alphabet and non-zero leftover bits.</summary>
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] data)
    {
        data = [];
        var result = new byte[text.Length * 5 / 8];
        int buffer = 0, bits = 0, n = 0;
        foreach (char raw in text)
        {
            char c = raw is >= 'A' and <= 'Z' ? (char)(raw + 32) : raw;
            int value = c is >= 'a' and <= 'z' ? c - 'a'
                : c is >= '2' and <= '7' ? c - '2' + 26
                : -1;
            if (value < 0) return false;
            buffer = ((buffer << 5) | value) & 0xFFFF;
            bits += 5;
            if (bits >= 8)
            {
                result[n++] = (byte)(buffer >> (bits - 8));
                bits -= 8;
            }
        }
        if (bits >= 5) return false;                       // a whole unused character
        if ((buffer & ((1 << bits) - 1)) != 0) return false; // leftover bits must be zero
        if (n != result.Length) return false;
        data = result;
        return true;
    }
}
