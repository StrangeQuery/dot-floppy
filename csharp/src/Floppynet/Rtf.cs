using System.Text;
using System.Text.RegularExpressions;

namespace Floppynet;

/// <summary>A README as a reader shows it: paragraphs of styled runs. Everything else in the RTF is skipped.</summary>
public sealed record RtfDocument(IReadOnlyList<RtfParagraph> Paragraphs)
{
    public RtfDocument() : this(Array.Empty<RtfParagraph>()) { }

    /// <summary>Runs joined, paragraphs joined by line feeds.</summary>
    public string PlainText => string.Join("\n", Paragraphs.Select(p => string.Concat(p.Runs.Select(r => r.Text))));

    public bool Equals(RtfDocument? other) => other is not null && Paragraphs.SequenceEqual(other.Paragraphs);
    public override int GetHashCode() => Paragraphs.Count;
}

public enum RtfAlignment { Left, Center, Right }

public sealed record RtfParagraph(RtfAlignment Alignment, IReadOnlyList<RtfRun> Runs)
{
    public RtfParagraph() : this(RtfAlignment.Left, Array.Empty<RtfRun>()) { }
    public RtfParagraph(params RtfRun[] runs) : this(RtfAlignment.Left, runs) { }

    public bool Equals(RtfParagraph? other) => other is not null && Alignment == other.Alignment && Runs.SequenceEqual(other.Runs);
    public override int GetHashCode() => HashCode.Combine(Alignment, Runs.Count);
}

/// <param name="Size">Half points.</param>
/// <param name="Color">Red, green, blue; null is the reader's own ink.</param>
/// <param name="Link">A live link: only http, https and mailto addresses are ever set here.</param>
public sealed record RtfRun(string Text, bool Bold = false, bool Italic = false, bool Underline = false, bool Strike = false,
                            int Size = Rtf.DefaultSize, RtfColor? Color = null, string? Link = null);

public readonly record struct RtfColor(byte Red, byte Green, byte Blue);

/// <summary>
/// Reading and writing READMEs by the rules in the spec (section 7, "The README", and 7.3, "Reading, Exactly").
/// An app shows a README from <see cref="Parse"/> and saves one through <see cref="Write"/>; it never hands the
/// bytes to a system's own RTF reader, which would show or fetch things the format does not allow.
/// </summary>
public static class Rtf
{
    public const int DefaultSize = 24;

    /// <summary>Windows-1252 for bytes 0x80 to 0x9F. The five unassigned bytes map to themselves.</summary>
    private static readonly char[] Cp1252High =
    {
        '\u20AC', '\u0081', '\u201A', '\u0192', '\u201E', '\u2026', '\u2020', '\u2021',
        '\u02C6', '\u2030', '\u0160', '\u2039', '\u0152', '\u008D', '\u017D', '\u008F',
        '\u0090', '\u2018', '\u2019', '\u201C', '\u201D', '\u2022', '\u2013', '\u2014',
        '\u02DC', '\u2122', '\u0161', '\u203A', '\u0153', '\u009D', '\u017E', '\u0178',
    };

    /// <summary>Groups whose text is never shown. Any other group that starts with \* is skipped as well.</summary>
    private static readonly HashSet<string> Skipped = new(StringComparer.Ordinal)
    {
        "fonttbl", "stylesheet", "info", "pict", "object", "header", "headerl", "headerr", "headerf", "footer", "footerl",
        "footerr", "footerf", "footnote", "annotation", "filetbl", "revtbl", "listtable", "listoverridetable", "themedata",
        "datastore", "generator",
    };

    /// <summary>Control words that stand for one character.</summary>
    private static readonly Dictionary<string, char> Characters = new(StringComparer.Ordinal)
    {
        ["line"] = '\n', ["tab"] = '\t', ["emdash"] = '\u2014', ["endash"] = '\u2013', ["bullet"] = '\u2022',
        ["lquote"] = '\u2018', ["rquote"] = '\u2019', ["ldblquote"] = '\u201C', ["rdblquote"] = '\u201D',
    };

    private static readonly Regex Hyperlink = new(@"HYPERLINK\s+(?:""[^""]*""|\S+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static bool IsRtf(ReadOnlySpan<byte> rtf) => rtf.StartsWith(Format.RtfSignature);

    /// <summary>A link is live only for http, https and mailto, and only without characters that could break out of it.</summary>
    public static bool IsSafeLink(string? url)
    {
        if (url is null) return false;
        if (!(url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
              || url.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))) return false;
        foreach (char c in url)
            if (c <= ' ' || c is '"' or '<' or '>' or '\\' or '{' or '}') return false;
        return true;
    }

    /// <summary>The README as plain text. Never throws: RTF that is cut off or malformed is read as far as it goes.</summary>
    public static string ToPlainText(ReadOnlySpan<byte> rtf) => Parse(rtf).PlainText;

    // ---- reading

    private sealed class Field
    {
        public readonly List<char> Instruction = new();
        public string? Url;
    }

    private enum Destination { Shown, Skip, ColorTable, FieldInstruction }

    private struct Group
    {
        public Destination Destination;
        public int Uc;
        public bool Bold, Italic, Underline, Strike;
        public int Size;
        public int Cf;
        public Field? Field;
        public Field? Link;
        public bool InstructionRoot;

        public static Group Start => new() { Destination = Destination.Shown, Uc = 1, Size = DefaultSize };
    }

    private readonly record struct Style(bool Bold, bool Italic, bool Underline, bool Strike, int Size, RtfColor? Color, string? Link);

    private sealed class Run
    {
        public readonly List<char> Units = new();
        public required Style Style;
    }

    /// <summary>Reads a README into paragraphs of styled runs. Never throws: RTF that is cut off or malformed is read as far as it goes.</summary>
    public static RtfDocument Parse(ReadOnlySpan<byte> rtf)
    {
        var paragraphs = new List<(RtfAlignment Alignment, List<Run> Runs)>();
        var runs = new List<Run>();
        var alignment = RtfAlignment.Left;
        var colors = new List<RtfColor?>();
        (int R, int G, int B)? colorPart = null;
        var stack = new Stack<Group>();
        var g = Group.Start;
        int pending = 0;     // stand-in characters still to pass over after a \u
        bool star = false;   // just saw \*: the next control word names a group to skip

        void EndParagraph()
        {
            paragraphs.Add((alignment, runs));
            runs = new List<Run>();
        }

        void Emit(char code)
        {
            if (pending > 0) { pending--; return; }
            switch (g.Destination)
            {
                case Destination.Skip:
                    return;
                case Destination.ColorTable:
                    if (code == ';')
                    {
                        colors.Add(colorPart is { } p ? new RtfColor((byte)p.R, (byte)p.G, (byte)p.B) : null);
                        colorPart = null;
                    }
                    return;
                case Destination.FieldInstruction:
                    if (g.Field is { } field && field.Instruction.Count < 4096) field.Instruction.Add(code);
                    return;
                default:
                    var style = new Style(g.Bold, g.Italic, g.Underline, g.Strike, g.Size,
                                          g.Cf < colors.Count ? colors[g.Cf] : null, g.Link?.Url);
                    if (runs.Count > 0 && runs[^1].Style == style) runs[^1].Units.Add(code);
                    else
                    {
                        var run = new Run { Style = style };
                        run.Units.Add(code);
                        runs.Add(run);
                    }
                    return;
            }
        }

        void CloseGroup()
        {
            if (g.InstructionRoot && g.Field is { } field)
            {
                var url = HyperlinkTarget(new string(field.Instruction.ToArray()));
                field.Url = IsSafeLink(url) ? url : null;
            }
            if (stack.Count > 0) g = stack.Pop();
        }

        int i = 0, n = rtf.Length;
        while (i < n)
        {
            byte b = rtf[i++];
            if (b == '{')
            {
                stack.Push(g);
                g.InstructionRoot = false;
                pending = 0;
                star = false;
            }
            else if (b == '}')
            {
                CloseGroup();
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
                    if (i + 1 < n && rtf[i] == '-' && IsDigit(rtf[i + 1])) { negative = true; i++; }
                    int digits = 0;
                    while (i < n && digits < 10 && IsDigit(rtf[i])) { number = number * 10 + (rtf[i] - '0'); i++; digits++; hasNumber = true; }
                    if (negative) number = -number;
                    if (i < n && rtf[i] == ' ') i++;
                    bool on = !hasNumber || number != 0;

                    if (word == "bin")
                    {
                        // raw bytes follow; step over them so they are not read as RTF
                        if (hasNumber && number > 0) i = (int)Math.Min(n, i + number);
                        star = false;
                        continue;
                    }
                    if (star)
                    {
                        star = false;
                        if (word == "fldinst" && g.Destination != Destination.Skip)
                        {
                            g.Destination = Destination.FieldInstruction;
                            g.InstructionRoot = true;
                        }
                        else g.Destination = Destination.Skip;
                        continue;
                    }
                    if (pending > 0) { pending--; continue; }

                    if (word == "uc") g.Uc = hasNumber ? (int)Math.Clamp(number, 0, 1000) : 1;
                    else if (word == "u")
                    {
                        if (hasNumber)
                        {
                            Emit((char)(ushort)(((number % 65536) + 65536) % 65536));
                            pending = g.Uc;
                        }
                    }
                    else if (word == "par") { if (g.Destination == Destination.Shown) EndParagraph(); }
                    else if (Characters.TryGetValue(word, out char ch)) Emit(ch);
                    else if (Skipped.Contains(word)) g.Destination = Destination.Skip;
                    else if (word == "colortbl")
                    {
                        if (g.Destination != Destination.Skip)
                        {
                            g.Destination = Destination.ColorTable;
                            colors.Clear();
                            colorPart = null;
                        }
                    }
                    else if (word == "fldinst")
                    {
                        if (g.Destination != Destination.Skip)
                        {
                            g.Destination = Destination.FieldInstruction;
                            g.InstructionRoot = true;
                        }
                    }
                    else if (g.Destination == Destination.ColorTable)
                    {
                        int value = (int)Math.Clamp(hasNumber ? number : 0, 0, 255);
                        var p = colorPart ?? (0, 0, 0);
                        if (word == "red") colorPart = (value, p.G, p.B);
                        else if (word == "green") colorPart = (p.R, value, p.B);
                        else if (word == "blue") colorPart = (p.R, p.G, value);
                    }
                    else if (g.Destination == Destination.Shown)
                    {
                        switch (word)
                        {
                            case "field": g.Field = new Field(); break;
                            case "fldrslt": g.Link = g.Field; break;
                            case "b": g.Bold = on; break;
                            case "i": g.Italic = on; break;
                            case "ul": g.Underline = on; break;
                            case "ulnone": g.Underline = false; break;
                            case "strike": g.Strike = on; break;
                            case "fs": g.Size = hasNumber ? (int)Math.Clamp(number, 2, 400) : DefaultSize; break;
                            case "cf": g.Cf = hasNumber ? (int)Math.Clamp(number, 0, int.MaxValue) : 0; break;
                            case "plain":
                                g.Bold = g.Italic = g.Underline = g.Strike = false;
                                g.Size = DefaultSize;
                                g.Cf = 0;
                                break;
                            case "pard": case "ql": case "qj": alignment = RtfAlignment.Left; break;
                            case "qc": alignment = RtfAlignment.Center; break;
                            case "qr": alignment = RtfAlignment.Right; break;
                        }
                    }
                }
                else
                {
                    i++;
                    if (c == '*') { star = true; continue; }
                    star = false;
                    if (c == '\'')
                    {
                        if (i + 1 < n && Hex(rtf[i]) >= 0 && Hex(rtf[i + 1]) >= 0)
                        {
                            Emit(FromCp1252((byte)(Hex(rtf[i]) * 16 + Hex(rtf[i + 1]))));
                            i += 2;
                        }
                    }
                    else if (c is (byte)'\\' or (byte)'{' or (byte)'}') Emit((char)c);
                    else if (c == '~') Emit('\u00A0');
                    else if (c == '_') Emit('\u2011');
                    else if (c is (byte)'\r' or (byte)'\n')
                    {
                        // a backslash at the end of a line is \par
                        if (pending > 0) pending--;
                        else if (g.Destination == Destination.Shown) EndParagraph();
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
                Emit(FromCp1252(b));
            }
        }
        if (runs.Count > 0) EndParagraph();

        return new RtfDocument(paragraphs.Select(p => new RtfParagraph(p.Alignment,
            RepairSurrogates(p.Runs).Select(r => new RtfRun(r.Text, r.Style.Bold, r.Style.Italic, r.Style.Underline, r.Style.Strike,
                                                            r.Style.Size, r.Style.Color, r.Style.Link)).ToArray())).ToArray());
    }

    /// <summary>\u writes UTF-16 one unit at a time; half of a pair on its own becomes U+FFFD. Pairs may span runs.</summary>
    private static List<(string Text, Style Style)> RepairSurrogates(List<Run> runs)
    {
        var all = runs.SelectMany(r => r.Units).ToArray();
        var fixedUnits = (char[])all.Clone();
        for (int k = 0; k < all.Length; k++)
        {
            char u = all[k];
            if (char.IsHighSurrogate(u)) { if (!(k + 1 < all.Length && char.IsLowSurrogate(all[k + 1]))) fixedUnits[k] = '\uFFFD'; }
            else if (char.IsLowSurrogate(u)) { if (!(k > 0 && char.IsHighSurrogate(all[k - 1]))) fixedUnits[k] = '\uFFFD'; }
        }
        // Split back into runs, keeping a pair that spans two runs whole in the first.
        var output = new List<(string, Style)>();
        int start = 0, offset = 0;
        foreach (var run in runs)
        {
            offset += run.Units.Count;
            int end = offset;
            if (end > start && end < fixedUnits.Length && char.IsHighSurrogate(fixedUnits[end - 1]) && char.IsLowSurrogate(fixedUnits[end])) end++;
            end = Math.Max(start, end);
            output.Add((new string(fixedUnits, start, end - start), run.Style));
            start = end;
        }
        return output.Where(r => r.Item1.Length > 0).ToList();
    }

    private static string? HyperlinkTarget(string instruction)
    {
        var match = Hyperlink.Match(instruction);
        if (!match.Success) return null;
        var target = match.Value.AsSpan();
        int k = 0;
        while (k < target.Length && !char.IsWhiteSpace(target[k])) k++;
        while (k < target.Length && char.IsWhiteSpace(target[k])) k++;
        target = target[k..];
        // Quotes come off only when there are two of them; an unclosed quote stays, so the link is not live.
        if (target.Length >= 2 && target[0] == '"' && target[^1] == '"') target = target[1..^1];
        return target.ToString();
    }

    // ---- writing

    private const string Head = "{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fswiss Helvetica;}}";

    /// <summary>Writes plain text as an RTF README. Empty text gives an empty README.</summary>
    public static byte[] FromPlainText(string text)
    {
        if (string.IsNullOrEmpty(text)) return Array.Empty<byte>();
        var rtf = new StringBuilder(text.Length + 96);
        rtf.Append(Head).Append("\\pard\\f0\\fs24 ");
        foreach (var line in text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
        {
            AppendEscaped(rtf, line);
            rtf.Append("\\par\n");
        }
        rtf.Append('}');
        return Encoding.ASCII.GetBytes(rtf.ToString());
    }

    /// <summary>Paragraphs of styled runs as a README, using only the styling readers show. Nothing to say gives an empty README.</summary>
    public static byte[] Write(RtfDocument document)
    {
        if (!document.Paragraphs.Any(p => p.Runs.Any(r => r.Text.Length > 0))) return Array.Empty<byte>();
        var colors = new List<RtfColor>();
        foreach (var p in document.Paragraphs)
            foreach (var r in p.Runs)
                if (r.Color is { } c && !colors.Contains(c)) colors.Add(c);
        var rtf = new StringBuilder(Head);
        if (colors.Count > 0)
        {
            rtf.Append("{\\colortbl ;");
            foreach (var c in colors) rtf.Append($"\\red{c.Red}\\green{c.Green}\\blue{c.Blue};");
            rtf.Append('}');
        }
        foreach (var p in document.Paragraphs)
        {
            rtf.Append("\\pard").Append(p.Alignment switch { RtfAlignment.Center => "\\qc", RtfAlignment.Right => "\\qr", _ => "" }).Append("\\f0\\fs24 ");
            foreach (var r in p.Runs)
            {
                if (r.Text.Length == 0) continue;
                var words = new StringBuilder();
                if (r.Bold) words.Append("\\b");
                if (r.Italic) words.Append("\\i");
                if (r.Underline) words.Append("\\ul");
                if (r.Strike) words.Append("\\strike");
                if (r.Size != DefaultSize && r.Size is >= 2 and <= 400) words.Append("\\fs").Append(r.Size);
                if (r.Color is { } c) words.Append("\\cf").Append(colors.IndexOf(c) + 1);
                var inner = new StringBuilder();
                if (words.Length == 0) AppendEscaped(inner, r.Text);
                else
                {
                    inner.Append('{').Append(words).Append(' ');
                    AppendEscaped(inner, r.Text);
                    inner.Append('}');
                }
                if (IsSafeLink(r.Link)) rtf.Append("{\\field{\\*\\fldinst HYPERLINK \"").Append(r.Link).Append("\"}{\\fldrslt ").Append(inner).Append("}}");
                else rtf.Append(inner);
            }
            rtf.Append("\\par\n");
        }
        rtf.Append('}');
        return Encoding.ASCII.GetBytes(rtf.ToString());
    }

    /// <summary>One run of text as RTF: the three special characters escaped, tab and line feed as control words,
    /// everything outside printable ASCII as \uN?, and other control characters dropped.</summary>
    public static void AppendEscaped(StringBuilder rtf, string text)
    {
        foreach (char c in text)
        {
            if (c == '\\' || c == '{' || c == '}') rtf.Append('\\').Append(c);
            else if (c == '\t') rtf.Append("\\tab ");
            else if (c == '\n') rtf.Append("\\line ");
            else if (c >= 0x20 && c < 0x7F) rtf.Append(c);
            else if (c >= 0x7F) rtf.Append("\\u").Append((short)c).Append('?');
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
