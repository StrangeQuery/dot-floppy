using System.Text;

namespace Floppynet;

/// <summary>
/// The two things the library needs to do with a message body: write plain text as RTF, and read any RTF body
/// as plain text by the rule in the format's description. Showing a body with its styling is an app's job; on
/// Windows a rich text box reads and writes these bytes directly.
/// </summary>
public static class Rtf
{
    /// <summary>Windows-1252 for bytes 0x80 to 0x9F. The five unassigned bytes map to themselves.</summary>
    private static readonly char[] Cp1252High =
    {
        '\u20AC', '\u0081', '\u201A', '\u0192', '\u201E', '\u2026', '\u2020', '\u2021',
        '\u02C6', '\u2030', '\u0160', '\u2039', '\u0152', '\u008D', '\u017D', '\u008F',
        '\u0090', '\u2018', '\u2019', '\u201C', '\u201D', '\u2022', '\u2013', '\u2014',
        '\u02DC', '\u2122', '\u0161', '\u203A', '\u0153', '\u009D', '\u017E', '\u0178',
    };

    /// <summary>Groups whose text is never shown. Any group that starts with \* is skipped as well.</summary>
    private static readonly HashSet<string> Skipped = new(StringComparer.Ordinal)
    {
        "fonttbl", "colortbl", "stylesheet", "info", "pict", "object",
        "header", "headerl", "headerr", "headerf", "footer", "footerl", "footerr", "footerf",
        "footnote", "annotation", "filetbl", "revtbl", "listtable", "listoverridetable",
        "fldinst", "themedata", "datastore", "generator",
    };

    /// <summary>Control words that stand for one character.</summary>
    private static readonly Dictionary<string, char> Characters = new(StringComparer.Ordinal)
    {
        ["par"] = '\n', ["line"] = '\n', ["tab"] = '\t',
        ["emdash"] = '\u2014', ["endash"] = '\u2013', ["bullet"] = '\u2022',
        ["lquote"] = '\u2018', ["rquote"] = '\u2019', ["ldblquote"] = '\u201C', ["rdblquote"] = '\u201D',
    };

    public static bool IsRtf(ReadOnlySpan<byte> body) => body.StartsWith(Format.RtfSignature);

    /// <summary>The message as plain text. Never throws: a body that is cut off or malformed is read as far as it goes.</summary>
    public static string ToPlainText(ReadOnlySpan<byte> rtf)
    {
        var text = new StringBuilder();
        var groups = new Stack<(bool Skip, int Uc)>();
        bool skip = false;   // inside a group whose text is not shown
        int uc = 1;          // how many characters follow each \u as its stand-in
        int pending = 0;     // stand-in characters still to pass over
        bool star = false;   // just saw \*: the next control word names a group to skip
        int paragraphEnd = -1;  // where the text stood after the last \par, so a final one adds no empty paragraph

        int i = 0, n = rtf.Length;
        while (i < n)
        {
            byte b = rtf[i++];
            if (b == '{')
            {
                groups.Push((skip, uc));
                pending = 0;
                star = false;
            }
            else if (b == '}')
            {
                if (groups.Count > 0) (skip, uc) = groups.Pop();
                pending = 0;
                star = false;
            }
            else if (b == '\\')
            {
                if (i >= n) break;
                byte c = rtf[i];
                if (IsLetter(c))
                {
                    int start = i;
                    while (i < n && i - start < 32 && IsLetter(rtf[i])) i++;
                    string word = Encoding.ASCII.GetString(rtf[start..i]);
                    bool negative = false, hasNumber = false;
                    long number = 0;
                    if (i < n && rtf[i] == '-' && i + 1 < n && IsDigit(rtf[i + 1])) { negative = true; i++; }
                    int digits = 0;
                    while (i < n && digits < 10 && IsDigit(rtf[i])) { number = number * 10 + (rtf[i] - '0'); i++; digits++; hasNumber = true; }
                    if (negative) number = -number;
                    if (i < n && rtf[i] == ' ') i++;

                    if (word == "bin")
                    {
                        // raw bytes follow; step over them so they are not read as RTF
                        if (hasNumber && number > 0) i = (int)Math.Min(n, i + number);
                        star = false;
                        continue;
                    }
                    if (star)
                    {
                        skip = true;
                        star = false;
                        continue;
                    }
                    if (pending > 0) { pending--; continue; }
                    if (word == "uc") { uc = hasNumber ? (int)Math.Clamp(number, 0, 1000) : 1; }
                    else if (word == "u")
                    {
                        if (hasNumber)
                        {
                            if (!skip) text.Append((char)(ushort)(((number % 65536) + 65536) % 65536));
                            pending = uc;
                        }
                    }
                    else if (Characters.TryGetValue(word, out char ch))
                    {
                        if (skip) continue;
                        text.Append(ch);
                        if (word == "par") paragraphEnd = text.Length;
                    }
                    else if (Skipped.Contains(word)) skip = true;
                }
                else
                {
                    i++;
                    if (c == '*') { star = true; continue; }
                    star = false;
                    char? shown = null;
                    switch ((char)c)
                    {
                        case '\'':
                            if (i + 1 < n && Hex(rtf[i]) >= 0 && Hex(rtf[i + 1]) >= 0)
                            {
                                shown = FromCp1252((byte)(Hex(rtf[i]) * 16 + Hex(rtf[i + 1])));
                                i += 2;
                            }
                            break;
                        case '\\': case '{': case '}': shown = (char)c; break;
                        case '~': shown = '\u00A0'; break;
                        case '_': shown = '\u2011'; break;
                        case '\r': case '\n': shown = '\n'; break; // a backslash at the end of a line is \par
                    }
                    if (shown is char s)
                    {
                        if (pending > 0) pending--;
                        else if (!skip)
                        {
                            text.Append(s);
                            if (c is (byte)'\r' or (byte)'\n') paragraphEnd = text.Length;
                        }
                    }
                }
            }
            else if (b == '\r' || b == '\n')
            {
                // line breaks in the file mean nothing
            }
            else if (b >= 0x20)
            {
                star = false;
                if (pending > 0) pending--;
                else if (!skip) text.Append(FromCp1252(b));
            }
        }

        // \u writes UTF-16 one unit at a time; a half of a pair on its own cannot be shown
        for (int k = 0; k < text.Length; k++)
        {
            char ch = text[k];
            if (char.IsHighSurrogate(ch) && k + 1 < text.Length && char.IsLowSurrogate(text[k + 1])) k++;
            else if (char.IsSurrogate(ch)) text[k] = '\uFFFD';
        }
        // each \par ends a paragraph, and paragraphs are joined by line feeds, so a \par at the very end adds none;
        // a \line there is a line break inside the last paragraph, and stays
        if (text.Length > 0 && text.Length == paragraphEnd) text.Length--;
        return text.ToString();
    }

    /// <summary>Writes plain text as an RTF body. Empty text gives an empty body.</summary>
    public static byte[] FromPlainText(string text)
    {
        if (string.IsNullOrEmpty(text)) return Array.Empty<byte>();
        var rtf = new StringBuilder(text.Length + 96);
        rtf.Append("{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fswiss Helvetica;}}\\pard\\f0\\fs24 ");
        foreach (var line in text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
        {
            AppendEscaped(rtf, line);
            rtf.Append("\\par\n");
        }
        rtf.Append('}');
        return Encoding.ASCII.GetBytes(rtf.ToString());
    }

    /// <summary>One run of text as RTF: the three special characters escaped, everything outside printable ASCII as \uN?.</summary>
    public static void AppendEscaped(StringBuilder rtf, string text)
    {
        foreach (char c in text)
        {
            if (c == '\\' || c == '{' || c == '}') rtf.Append('\\').Append(c);
            else if (c == '\t') rtf.Append("\\tab ");
            else if (c == '\n') rtf.Append("\\line ");
            else if (c >= 0x20 && c < 0x7F) rtf.Append(c);
            else if (c >= 0x7F) rtf.Append("\\u").Append((short)c).Append('?');
            // other control characters are dropped
        }
    }

    private static char FromCp1252(byte b) => b is >= 0x80 and <= 0x9F ? Cp1252High[b - 0x80] : (char)b;
    private static bool IsLetter(byte b) => (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');
    private static bool IsDigit(byte b) => b >= '0' && b <= '9';
    private static int Hex(byte b) => b switch
    {
        >= (byte)'0' and <= (byte)'9' => b - '0',
        >= (byte)'a' and <= (byte)'f' => b - 'a' + 10,
        >= (byte)'A' and <= (byte)'F' => b - 'A' + 10,
        _ => -1,
    };
}
