using System.Diagnostics;
using System.Text;
using Floppynet;
using Floppynet.Tests;

if (args is ["--write-vectors"])
{
    Vectors.Write(Vectors.Folder());
    Console.WriteLine($"Wrote {Vectors.Folder()}");
    return 0;
}

// Cheap stamps so the suite runs in seconds. One test below uses the real cost.
var cheap = new StampParams(MemoryKiB: 64, Iterations: 1, DifficultyBits: 2);
var verify = new VerifyOptions { Stamp = cheap };
SendOptions Sending(bool sealedUp = true) => new() { Stamp = cheap, Sealed = sealedUp };

var alice = KeyPair.Generate();
var bob = KeyPair.Generate();
var carol = KeyPair.Generate();
var mallory = KeyPair.Generate();
var t0 = DateTimeOffset.FromUnixTimeSeconds(1_796_000_000);

byte[] Solid(byte r, byte g, byte b)
{
    var px = new byte[Format.LabelPixelBytes];
    for (int i = 0; i < px.Length; i += 3) { px[i] = r; px[i + 1] = g; px[i + 2] = b; }
    return px;
}
byte[] Text(string s) => Encoding.UTF8.GetBytes(s);
byte[] FromHex(string hex) => Convert.FromHexString(hex);
string RtfVectors()
{
    for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
    {
        var candidate = Path.Combine(dir.FullName, "spec", "rtf-vectors.json");
        if (File.Exists(candidate)) return candidate;
    }
    throw new FileNotFoundException("spec/rtf-vectors.json was not found above the test program.");
}

// =============================================================================
Check.Section("Format constants");

Check.Run("record sizes match the sketch", () =>
{
    Check.Equal(125, Size.Genesis);
    Check.Equal(3, Format.Version);
    Check.Equal(193, Size.Hop);
    Check.Equal(127, Size.HopSigned);
    Check.Equal(128, Format.HopDetailsSize);
    Check.Equal(321, Size.StoredHop);
    Check.Equal(119, Size.HopNonce);
    Check.Equal(1_474_560, Format.ContentCapBytes);
    Check.Equal(224, Format.MaxEntries);
    Check.Equal(255, Format.MaxNameBytes);
});

Check.Run("label is 320x320 in three bands that add up", () =>
{
    Check.Equal(320, Format.LabelBackRows + Format.LabelEdgeRows + Format.LabelFrontRows);
    Check.Equal(247, Format.LabelFrontRows);
    Check.Equal(15, Format.LabelEdgeRows);
    Check.Equal(58, Format.LabelBackRows);
    Check.Equal(307_200, Format.LabelPixelBytes);
    Check.Equal(307_333, Size.Label);
    Check.Equal(73, Format.LabelFrontFirstRow);
});

Check.Run("free metadata is bounded", () =>
{
    Check.Equal(1_534_598, Format.MaxVolumeBytes);
    Check.Equal(57_120, Format.MaxEntries * Format.MaxNameBytes);
});

// =============================================================================
Check.Section("Keys");

Check.Run("Ed25519 matches RFC 8032 test vector 1", () =>
{
    var key = KeyPair.FromSeed(FromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    Check.Bytes(FromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), key.Public.Bytes, "public key");
    var signature = key.Sign(ReadOnlySpan<byte>.Empty);
    Check.Bytes(FromHex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"), signature, "signature");
    Check.True(key.Public.Verify(ReadOnlySpan<byte>.Empty, signature), "signature verifies");
});

Check.Run("public key string round-trips and is one line of text", () =>
{
    var text = alice.Public.ToString();
    Check.True(text.StartsWith("floppy:"), "prefix");
    Check.Equal(63, text.Length, "length");
    Check.True(PublicKey.Parse(text).Equals(alice.Public), "round trip");
    Check.True(PublicKey.Parse("  " + text.ToUpperInvariant().Replace("FLOPPY:", "floppy:") + "\n").Equals(alice.Public), "case and whitespace tolerated");
});

Check.Run("a typo in a key is caught by the checksum", () =>
{
    var text = alice.Public.ToString().ToCharArray();
    int at = 20;
    text[at] = text[at] == 'a' ? 'b' : 'a';
    Check.Throws(DiskError.BadKey, () => PublicKey.Parse(new string(text)));
    Check.Throws(DiskError.BadKey, () => PublicKey.Parse(alice.Public.ToString()[..^1]));
    Check.Throws(DiskError.BadKey, () => PublicKey.Parse("disk:" + alice.Public.ToString()[7..]));
});

Check.Run("a secret key string cannot be mistaken for a public one", () =>
{
    var secret = alice.ToSecretString();
    Check.True(secret.StartsWith("floppy-secret:"), "prefix");
    Check.True(KeyPair.ParseSecret(secret).Public.Equals(alice.Public), "round trip");
    Check.Throws(DiskError.BadKey, () => PublicKey.Parse(secret));
    Check.Throws(DiskError.BadKey, () => KeyPair.ParseSecret(alice.Public.ToString()));
});

Check.Run("degenerate public keys are refused", () =>
{
    var identity = new byte[32];
    identity[0] = 1; // the neutral point: nobody holds its secret
    Check.Throws(DiskError.BadKey, () => new PublicKey(identity));
    Check.Throws(DiskError.BadKey, () => new PublicKey(new byte[32]));
    Check.Throws(DiskError.BadKey, () => new PublicKey(new byte[31]));
});

Check.Run("the sealing key derived from each half of a key pair agrees", () =>
{
    for (int i = 0; i < 20; i++)
    {
        var key = KeyPair.Generate();
        var fromPublic = Primitives.X25519PublicFromEd25519(key.Public.Bytes);
        var fromSecret = new byte[32];
        Org.BouncyCastle.Math.EC.Rfc7748.X25519.ScalarMultBase(key.X25519Secret(), 0, fromSecret, 0);
        Check.Bytes(fromSecret, fromPublic, "X25519 public key");
    }
});

Check.Run("sealing: only the recipient opens it, and the envelope is bound to it", () =>
{
    var aad = Text("header and hop");
    var secret = Text("the contents");
    var box = Primitives.Seal(bob.Public, aad, secret);
    Check.Equal(secret.Length + 48, box.Length, "overhead");
    Check.Bytes(secret, Primitives.Unseal(bob, aad, box));
    Check.Throws(DiskError.CannotOpen, () => Primitives.Unseal(carol, aad, box));
    Check.Throws(DiskError.CannotOpen, () => Primitives.Unseal(bob, Text("another envelope"), box));
    box[40] ^= 1;
    Check.Throws(DiskError.CannotOpen, () => Primitives.Unseal(bob, aad, box));
});

// =============================================================================
Check.Section("Contents");

Check.Run("attachments go on, come off, and get replaced", () =>
{
    var v = new Volume();
    Check.True(v.IsEmpty, "starts empty");
    v.Put("hello.txt", Text("hello"), t0);
    v.Put("goodbye.txt", Text("goodbye"), t0);
    Check.Equal(2, v.Count);
    Check.Equal(12, v.UsedBytes);
    Check.Bytes(Text("hello"), v.Find("hello.txt")!.Data.Span);
    v.Put("hello.txt", Text("hello again"), t0.AddHours(1));
    Check.Equal(2, v.Count, "replace keeps the count");
    Check.Equal(18, v.UsedBytes);
    Check.Equal(t0.AddHours(1).ToUnixTimeSeconds(), v.Find("hello.txt")!.Modified);
    Check.True(v.Remove("hello.txt"), "remove");
    Check.True(!v.Remove("hello.txt"), "remove twice");
    Check.Equal(7, v.UsedBytes);
    v.Clear();
    Check.Equal(0, v.Count);
    Check.Equal(0, v.UsedBytes);
    Check.Bytes(Volume.EmptyHash, v.Hash(), "empty hash");
    Check.Bytes(new byte[6], v.Serialize(), "an empty disk is six zero bytes");
});

Check.Run("the README is set, replaced and cleared, and counts against the disk", () =>
{
    var v = new Volume();
    v.SetReadmeText("hello");
    Check.Equal("hello", v.ReadmeText);
    Check.True(Rtf.IsRtf(v.Readme.Span), "stored as RTF");
    Check.Equal(v.Readme.Length, v.UsedBytes, "the README is counted");
    v.Put("a.txt", Text("12345"), t0);
    int withBoth = v.UsedBytes;
    Check.Equal(v.Readme.Length + 5, withBoth);
    v.SetReadme(Text(@"{\rtf1\ansi replaced\par}"));
    Check.Equal("replaced", v.ReadmeText);
    Check.Equal(v.Readme.Length + 5, v.UsedBytes, "replacing frees the old README first");
    v.SetReadme(ReadOnlySpan<byte>.Empty);
    Check.Equal(5, v.UsedBytes);
    Check.Equal("", v.ReadmeText);
    Check.Throws(DiskError.BadReadme, () => v.SetReadme(Text("just some words")));
    Check.Throws(DiskError.BadReadme, () => v.SetReadme(Text("<html>")));
    v.SetReadmeText("again");
    v.Clear();
    Check.True(v.IsEmpty, "erasing takes the README too");
});

Check.Run("exactly 1,474,560 bytes fit; one more does not", () =>
{
    var v = new Volume();
    v.Put("full.bin", new byte[1_474_560], t0);
    Check.Equal(0, v.FreeBytes);
    Check.Throws(DiskError.DiskFull, () => v.Put("one-more.bin", new byte[1], t0));
    Check.Throws(DiskError.DiskFull, () => v.Put("full.bin", new byte[1_474_561], t0));
    Check.Throws(DiskError.DiskFull, () => v.SetReadmeText("x"));
    v.Put("empty.txt", ReadOnlySpan<byte>.Empty, t0); // zero bytes still fits
    v.Put("full.bin", new byte[1_474_559], t0);       // replacing frees the old copy first
    v.Put("one-more.bin", new byte[1], t0);
    Check.Equal(0, v.FreeBytes);

    // the README and the attachments share the one limit
    var w = new Volume();
    var readme = Text(@"{\rtf1 " + new string('m', 1000) + "}");
    w.SetReadme(readme);
    w.Put("rest.bin", new byte[1_474_560 - readme.Length], t0);
    Check.Equal(0, w.FreeBytes);
    Check.Throws(DiskError.DiskFull, () => w.SetReadme(Text(@"{\rtf1 " + new string('m', 1001) + "}")));
    w.SetReadme(Text(@"{\rtf1 " + new string('m', 999) + "}"));
    Check.Equal(1, w.FreeBytes);
    var whole = new byte[1_474_560];
    Text(@"{\rtf1").CopyTo(whole, 0);
    var onlyReadme = new Volume();
    onlyReadme.SetReadme(whole); // a README alone can fill the disk
    Check.Equal(0, onlyReadme.FreeBytes);
});

Check.Run("names are free: a full disk with 224 maximum-length names", () =>
{
    var v = new Volume();
    int each = Format.ContentCapBytes / Format.MaxEntries;
    for (int i = 0; i < Format.MaxEntries; i++)
    {
        var name = i.ToString("000") + new string('n', Format.MaxNameBytes - 3);
        int size = i == 0 ? Format.ContentCapBytes - each * (Format.MaxEntries - 1) : each;
        v.Put(name, new byte[size], t0);
    }
    Check.Equal(Format.ContentCapBytes, v.UsedBytes);
    Check.Equal(Format.MaxVolumeBytes, v.Serialize().Length, "this is the largest a volume can be");
    Check.Throws(DiskError.TooManyFiles, () => v.Put("x", ReadOnlySpan<byte>.Empty, t0));
    var copy = Volume.Parse(v.Serialize());
    Check.Bytes(v.Hash(), copy.Hash());
});

Check.Run("name length is counted in UTF-8 bytes", () =>
{
    var v = new Volume();
    v.Put(new string('a', 255), Text("x"), t0);
    Check.Throws(DiskError.BadName, () => v.Put(new string('b', 256), Text("x"), t0));
    v.Put(new string('é', 127), Text("x"), t0);                 // 254 bytes
    Check.Throws(DiskError.BadName, () => v.Put(new string('é', 128), Text("x"), t0)); // 256 bytes
    v.Put("写真 東京 2026.jpg", Text("x"), t0);
});

Check.Run("there are no folders: a slash in a name is refused, and so are unsafe names", () =>
{
    var v = new Volume();
    foreach (var bad in new[] { "", "docs/notes.txt", "/etc/passwd", "../up.txt", "a\\b", "folder/", ".", "..", "tab\there", "nul\0", "/", "del\u007f" })
        Check.Throws(DiskError.BadName, () => v.Put(bad, Text("x"), t0));
    Check.Throws(DiskError.BadName, () => v.Put("lone\ud800surrogate", Text("x"), t0));
    Check.Equal(0, v.Count);
    foreach (var fine in new[] { "...", ".hidden", "a..b", "notes (final).txt", "archive.zip" })
        v.Put(fine, Text("x"), t0);
    Check.Equal(5, v.Count);
});

Check.Run("serialization is canonical: order of adding does not matter", () =>
{
    var names = new[] { "b.txt", "a.txt", "Z.txt", "é.txt", "\U0001F4BE.txt", "�.txt" };
    var one = new Volume();
    one.SetReadmeText("same README");
    foreach (var n in names) one.Put(n, Text(n), t0);
    var two = new Volume();
    foreach (var n in names.Reverse()) two.Put(n, Text(n), t0);
    two.SetReadmeText("same README");
    Check.Bytes(one.Serialize(), two.Serialize());
    var order = one.Entries.Select(e => e.Name).ToArray();
    // UTF-8 byte order, which puts U+FFFD before U+1F4BE (UTF-16 order would not)
    Check.True(Array.IndexOf(order, "�.txt") < Array.IndexOf(order, "\U0001F4BE.txt"), "UTF-8 byte order");
    var parsed = Volume.Parse(one.Serialize());
    Check.Bytes(one.Serialize(), parsed.Serialize(), "round trip");
    Check.Equal("same README", parsed.ReadmeText);
});

Check.Run("a reader rejects volumes a writer could never produce", () =>
{
    byte[] Entry(string name, int length, byte[]? data = null)
    {
        var p = Text(name);
        var e = new List<byte> { (byte)p.Length };
        e.AddRange(p);
        e.AddRange(BitConverter.GetBytes(0L));
        e.AddRange(BitConverter.GetBytes((uint)length));
        e.AddRange(data ?? new byte[length]);
        return e.ToArray();
    }
    byte[] VolB(byte[] readme, int count, params byte[][] entries) =>
        BitConverter.GetBytes((uint)readme.Length).Concat(readme).Concat(BitConverter.GetBytes((ushort)count)).Concat(entries.SelectMany(x => x)).ToArray();
    byte[] Vol(int count, params byte[][] entries) => VolB(Array.Empty<byte>(), count, entries);

    Volume.Parse(Vol(2, Entry("a", 1), Entry("b", 1)));                                                   // the shape itself is right
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(2, Entry("b", 1), Entry("a", 1))));          // out of order
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(2, Entry("a", 1), Entry("a", 1))));          // duplicate
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(1, Entry("a/b", 1))));                       // a folder
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(1, Entry("..", 1))));                        // not a name
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(225)));                                      // too many
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(2, Entry("a", 1))));                         // count lies
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(1, Entry("a", 1)).Append((byte)0).ToArray())); // trailing byte
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(1, Entry("a", 5, new byte[2]))));            // data cut short
    Check.Throws(DiskError.Malformed, () => Volume.Parse(Vol(1, new byte[] { 2, 0xC3, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }))); // bad UTF-8
    Check.Throws(DiskError.Malformed, () => Volume.Parse(VolB(Text("not rtf"), 0)));                      // README is not RTF
    Check.Throws(DiskError.Malformed, () => Volume.Parse(new byte[] { 9, 0, 0, 0, (byte)'{', (byte)'\\', (byte)'r' })); // README cut short
    Check.Throws(DiskError.Malformed, () => Volume.Parse(new byte[] { 0x01, 0x80, 0x16, 0x00 }));          // README longer than a disk: stop at the length
    Check.Throws(DiskError.Malformed, () => Volume.Parse(new byte[5]));                                   // no count
    // over the cap: the reader must stop at the length that crosses it, before reading that data
    var big = Vol(2, Entry("a", 1_474_560), new byte[] { 1, (byte)'b', 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0 });
    Check.Throws(DiskError.Malformed, () => Volume.Parse(big));
    var readmeAndFile = VolB(Text(@"{\rtf1 x}"), 1, new byte[] { 1, (byte)'a', 0, 0, 0, 0, 0, 0, 0, 0 }.Concat(BitConverter.GetBytes((uint)(1_474_560 - 8))).ToArray());
    Check.Throws(DiskError.Malformed, () => Volume.Parse(readmeAndFile));
});

Check.Run("RTF is read as plain text by the shared vectors", () =>
{
    using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(RtfVectors()));
    int n = 0;
    foreach (var v in doc.RootElement.GetProperty("plainText").EnumerateArray())
    {
        var rtf = System.Text.Encoding.Latin1.GetBytes(v.GetProperty("rtf").GetString()!);
        Check.Equal(v.GetProperty("text").GetString()!, Rtf.ToPlainText(rtf), v.GetProperty("name").GetString()!);
        n++;
    }
    Check.Equal(46, n, "vectors");
});

Check.Run("plain text is written as RTF by the shared vectors, and reads back", () =>
{
    using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(RtfVectors()));
    foreach (var v in doc.RootElement.GetProperty("fromText").EnumerateArray())
    {
        var text = v.GetProperty("text").GetString()!;
        var rtf = Rtf.FromPlainText(text);
        Check.Equal(v.GetProperty("rtf").GetString()!, System.Text.Encoding.Latin1.GetString(rtf), v.GetProperty("name").GetString()!);
        Check.Equal(text.Replace("\r\n", "\n").Replace('\r', '\n'), Rtf.ToPlainText(rtf), "reads back");
    }
    Check.Equal(0, Rtf.FromPlainText("").Length, "no text, no README");
});

Check.Run("styled runs survive writing and reading, in the bytes the other libraries write", () =>
{
    var red = new RtfColor(200, 30, 40);
    var doc = new RtfDocument(new[]
    {
        new RtfParagraph(RtfAlignment.Center, new[] { new RtfRun("Title", Bold: true, Size: 36) }),
        new RtfParagraph(
            new RtfRun("plain, "), new RtfRun("italic", Italic: true), new RtfRun(" and "),
            new RtfRun("red struck", Strike: true, Color: red), new RtfRun(" naïve \U0001F4BE "),
            new RtfRun("a link", Underline: true, Link: "https://floppynet.org")),
        new RtfParagraph(RtfAlignment.Right, new[] { new RtfRun("end") }),
    });
    var rtf = Rtf.Write(doc);
    Check.Equal("{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fswiss Helvetica;}}{\\colortbl ;\\red200\\green30\\blue40;}"
        + "\\pard\\qc\\f0\\fs24 {\\b\\fs36 Title}\\par\n\\pard\\f0\\fs24 plain, {\\i italic} and {\\strike\\cf1 red struck} na\\u239?ve "
        + "\\u-10179?\\u-9026? {\\field{\\*\\fldinst HYPERLINK \"https://floppynet.org\"}{\\fldrslt {\\ul a link}}}\\par\n"
        + "\\pard\\qr\\f0\\fs24 end\\par\n}", System.Text.Encoding.Latin1.GetString(rtf), "written");
    Check.Equal(doc, Rtf.Parse(rtf), "read back");
    Check.Equal(0, Rtf.Write(new RtfDocument(new[] { new RtfParagraph() })).Length, "nothing to say, no README");
});

Check.Run("RTF is read into styled runs whose text is the shared vectors' plain text", () =>
{
    using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(RtfVectors()));
    foreach (var v in doc.RootElement.GetProperty("plainText").EnumerateArray())
    {
        var rtf = System.Text.Encoding.Latin1.GetBytes(v.GetProperty("rtf").GetString()!);
        Check.Equal(v.GetProperty("text").GetString()!, Rtf.Parse(rtf).PlainText, v.GetProperty("name").GetString()!);
    }
});

Check.Run("only http, https and mailto links are live", () =>
{
    foreach (var (url, live) in new[] { ("https://a.example", true), ("http://a", true), ("MAILTO:x@y", true), ("javascript:alert(1)", false),
                                        ("file:///etc/passwd", false), ("https://a b", false), ("ftp://x", false) })
    {
        var rtf = System.Text.Encoding.UTF8.GetBytes($"{{\\rtf1 {{\\field{{\\*\\fldinst HYPERLINK \"{url}\"}}{{\\fldrslt go}}}}\\par}}");
        var run = Rtf.Parse(rtf).Paragraphs[0].Runs[0];
        Check.Equal("go", run.Text, url);
        Check.Equal(live, run.Link is not null, url);
    }
    var unclosed = System.Text.Encoding.UTF8.GetBytes("{\\rtf1 {\\field{\\*\\fldinst HYPERLINK \"https://e.com}{\\fldrslt go}}\\par}");
    Check.True(Rtf.Parse(unclosed).Paragraphs[0].Runs[0].Link is null, "a link with an unclosed quote is not live");
    // the shape Apple's text system writes
    var nested = System.Text.Encoding.UTF8.GetBytes("{\\rtf1 {\\field{\\*\\fldinst{HYPERLINK \"https://floppynet.org/\"}}{\\fldrslt here}}\\par}");
    Check.Equal("https://floppynet.org/", Rtf.Parse(nested).Paragraphs[0].Runs[0].Link, "a nested field instruction is read");
});

Check.Run("reading RTF never throws, whatever the bytes", () =>
{
    var random = new Random(1989);
    var pieces = new[] { "{", "}", "\\", "\\u", "\\uc", "\\'", "\\*", "\\bin", "\\par", "-", "9", "99999999999", " ", "a", "\\fonttbl", "é", "\n" };
    for (int round = 0; round < 3000; round++)
    {
        var sb = new System.Text.StringBuilder(@"{\rtf1");
        int count = random.Next(0, 40);
        for (int k = 0; k < count; k++) sb.Append(pieces[random.Next(pieces.Length)]);
        Rtf.Parse(System.Text.Encoding.Latin1.GetBytes(sb.ToString()));
    }
    var noise = new byte[4096];
    for (int round = 0; round < 200; round++)
    {
        random.NextBytes(noise);
        Rtf.Parse(noise);
    }
});

// =============================================================================
Check.Section("Stamps");

Check.Run("leading zero bits are counted from the first byte", () =>
{
    Check.Equal(0, Stamp.LeadingZeroBits(new byte[] { 0x80, 0 }));
    Check.Equal(3, Stamp.LeadingZeroBits(new byte[] { 0x1F, 0 }));
    Check.Equal(11, Stamp.LeadingZeroBits(new byte[] { 0x00, 0x1F }));
    Check.Equal(16, Stamp.LeadingZeroBits(new byte[] { 0, 0 }));
});

Check.Run("a mined stamp checks out; a different nonce almost never does", () =>
{
    var hard = new StampParams(64, 1, 10);
    var body = new byte[Size.HopSigned];
    Random.Shared.NextBytes(body.AsSpan(0, Size.HopNonce));
    long tries = 0;
    Stamp.Mine(body, hard, default, new Counter(n => tries = n));
    Check.True(Stamp.Check(body, hard), "mined stamp");
    Check.True(tries >= 1, "tries reported");
    int stillValid = 0;
    for (int i = 0; i < 64; i++)
    {
        var other = (byte[])body.Clone();
        other[Size.HopNonce] ^= (byte)(i + 1);
        if (Stamp.Check(other, hard)) stillValid++;
    }
    Check.True(stillValid <= 2, $"other nonces should fail at 10 bits ({stillValid} of 64 passed)");
    body[0] ^= 1;
    Check.True(!Stamp.Check(body, hard) || Stamp.LeadingZeroBits(Stamp.Hash(body, hard)) >= 10, "stamp is bound to the hop");
});

// =============================================================================
Check.Section("A disk's life");

Disk FirstTrip(out byte[] file, bool sealedUp = true)
{
    var disk = Disk.Mint(alice, Solid(200, 30, 30), t0);
    disk.Volume.Put("hello.txt", Text("hello"), t0);
    disk.Volume.SetReadmeText("Bob,\nthe file is attached.\n- Alice");
    file = disk.Send(alice, bob.Public, new SendOptions { Stamp = cheap, Sealed = sealedUp, Now = t0.AddMinutes(1) });
    return disk;
}

Check.Run("a new disk is empty, blank and held by its maker", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    disk.Verify(verify);
    Check.True(disk.Holder.Equals(alice.Public), "holder is maker");
    Check.Equal(0, disk.Chain.Count);
    Check.Equal(0, disk.Volume.Count);
    Check.Bytes(Label.BlankPixels(), disk.Label.Pixels, "blank label");
    Check.Bytes(disk.Id, disk.Tip, "tip is the disk ID before any hop");
    Check.Equal(64, disk.IdHex.Length);
    var other = Disk.Mint(alice, now: t0);
    Check.True(!disk.Id.SequenceEqual(other.Id), "two disks minted in the same second are different disks");
});

Check.Run("alice to bob to carol and back, with history to show for it", () =>
{
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    Check.True(atBob.Holder.Equals(bob.Public), "bob holds it");
    Check.Equal(1, atBob.Chain.Count);
    Check.Bytes(Text("hello"), atBob.Volume.Find("hello.txt")!.Data.Span);
    Check.Equal("Bob,\nthe file is attached.\n- Alice", atBob.Volume.ReadmeText, "the README arrives");
    Check.Bytes(Solid(200, 30, 30), atBob.Label.Pixels, "label arrived");

    atBob.Volume.Put("goodbye.txt", Text("goodbye"), t0.AddMinutes(2));
    atBob.Volume.SetReadmeText("Carol, passing this on.");
    var toCarol = atBob.Send(bob, carol.Public, new SendOptions { Stamp = cheap, Sealed = false, Now = t0.AddMinutes(3) });
    var atCarol = Disk.Receive(toCarol, carol, verify);
    Check.Equal(2, atCarol.Chain.Count);
    Check.Equal(0, atCarol.LabelSetByCustodyIndex, "label is still the maker's");
    Check.True(atCarol.Label.Setter.Equals(alice.Public), "attributed to alice two holders back");

    atCarol.SetLabel(carol, Solid(30, 30, 200));
    atCarol.Volume.Clear(); // erase leaves the outside alone
    var toAlice = atCarol.Send(carol, alice.Public, new SendOptions { Stamp = cheap, Now = t0.AddMinutes(5) });
    var home = Disk.Receive(toAlice, alice, verify with { Stamps = StampCheck.All });
    home.Verify(verify);

    var custody = home.Custody();
    Check.Equal(4, custody.Count);
    Check.True(custody[0].Holder.Equals(alice.Public) && custody[0].ReceivedFrom is null, "maker first");
    Check.True(custody[1].Holder.Equals(bob.Public) && custody[1].ReceivedFrom!.Equals(alice.Public), "then bob");
    Check.True(custody[2].Holder.Equals(carol.Public), "then carol");
    Check.True(custody[3].Holder.Equals(alice.Public), "then alice again");
    Check.Equal(t0.AddMinutes(3).ToUnixTimeSeconds(), custody[2].Since);
    Check.Equal<bool?>(true, custody[1].SenderChangedContents, "alice put a file on");
    Check.Equal<bool?>(true, custody[2].SenderChangedContents, "bob added a file");
    Check.Equal<bool?>(false, custody[2].SenderChangedLabel, "bob left the label alone");
    Check.Equal<bool?>(true, custody[3].SenderChangedContents, "carol erased it");
    Check.Equal<bool?>(true, custody[3].SenderChangedLabel, "carol relabelled it");
    Check.Equal(2, home.LabelSetByCustodyIndex, "label is carol's");
    Check.Equal(0, home.Volume.Count);
    Check.True(home.Volume.IsEmpty, "erased: no README either");
    Check.Bytes(Solid(30, 30, 200), home.Label.Pixels);
});

Check.Run("a disk with no files changed reports no change", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    var atBob = Disk.Receive(disk.Send(alice, bob.Public, Sending()), bob, verify);
    var atCarol = Disk.Receive(atBob.Send(bob, carol.Public, Sending()), carol, verify);
    var custody = atCarol.Custody();
    Check.Equal<bool?>(false, custody[1].SenderChangedContents, "blank disk from the maker");
    Check.Equal<bool?>(false, custody[2].SenderChangedContents);
    Check.Equal<bool?>(false, custody[2].SenderChangedLabel);
});

Check.Run("saving and loading a disk at rest changes nothing", () =>
{
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    atBob.Volume.Put("mine.txt", Text("bob's own file, not signed until sent"), t0);
    var saved = DiskFile.Save(atBob);
    var loaded = DiskFile.Load(saved, verify);
    Check.Bytes(atBob.SerializeState(), loaded.SerializeState(), "state");
    Check.Bytes(saved, DiskFile.Save(loaded), "file");
    Check.True(loaded.Holder.Equals(bob.Public), "holder");
    DiskFile.Load(saved, VerifyOptions.Reload); // no stamp work
});

Check.Run("an almost-empty disk is a small file; a full one of noise is not", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    Check.True(DiskFile.Save(disk).Length < 2_000, "blank disk compresses to almost nothing");
    var noise = new byte[Format.ContentCapBytes];
    new Random(7).NextBytes(noise);
    disk.Volume.Put("noise.bin", noise, t0);
    var full = disk.Send(alice, bob.Public, Sending());
    Check.True(full.Length > Format.ContentCapBytes, "incompressible data is carried in full");
    Check.Bytes(noise, Disk.Receive(full, bob, verify).Volume.Find("noise.bin")!.Data.Span);
});

// =============================================================================
Check.Section("Who can do what");

Check.Run("only the holder can send or relabel", () =>
{
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    var bobsFile = DiskFile.Save(atBob);

    var asAlice = DiskFile.Load(bobsFile, verify); // alice can read bob's disk if she gets the bytes...
    Check.Throws(DiskError.NotHolder, () => asAlice.Send(alice, carol.Public, Sending())); // ...but cannot move it
    Check.Throws(DiskError.NotHolder, () => asAlice.SetLabel(alice, Solid(0, 0, 0)));
    Check.Throws(DiskError.NotHolder, () => asAlice.Send(mallory, mallory.Public, Sending()));
});

Check.Run("a sealed disk opens for its recipient and nobody else", () =>
{
    FirstTrip(out var toBob);
    var envelope = Envelope.Parse(toBob);
    Check.True(envelope.InTransit && envelope.IsSealed, "sealed in transit");
    Check.Throws(DiskError.NotRecipient, () => Disk.Receive(toBob, carol, verify));
    Check.Throws(DiskError.CannotOpen, () => envelope.OpenCarried(carol, 100));
    Check.Throws(DiskError.CannotOpen, () => envelope.OpenCarried(null, 100));
    Check.Throws(DiskError.CannotOpen, () => Disk.ReadOpenTransit(toBob, verify));
    Check.Throws(DiskError.CannotOpen, () => envelope.OpenCarried(alice, 100)); // not even the sender
    // nothing readable leaks: the file name and contents do not appear in the bytes
    Check.True(toBob.AsSpan().IndexOf(Text("hello.txt")) < 0, "file name is not visible");
    Check.True(toBob.AsSpan().IndexOf(Text("the file is attached")) < 0, "the README is not visible");
});

Check.Run("a carrier can check sender, recipient and stamp without opening anything", () =>
{
    FirstTrip(out var toBob);
    var envelope = Envelope.Parse(toBob);
    Check.True(envelope.Hop!.From.Equals(alice.Public), "from");
    Check.True(envelope.Hop.To.Equals(bob.Public), "to");
    Check.Equal(t0.AddMinutes(1).ToUnixTimeSeconds(), envelope.Hop.Time);
    var (signature, stamp) = envelope.CheckOutside(cheap);
    Check.True(signature && stamp, "signature and stamp");
});

Check.Run("an open disk can be read by anyone but received only by its recipient", () =>
{
    FirstTrip(out var toBob, sealedUp: false);
    var (carried, hop) = Disk.ReadOpenTransit(toBob, verify);
    Check.Bytes(Text("hello"), carried.Volume.Find("hello.txt")!.Data.Span);
    Check.True(carried.Holder.Equals(alice.Public), "as the sender held it");
    Check.True(hop.To.Equals(bob.Public), "addressed to bob");
    Check.Throws(DiskError.NotRecipient, () => Disk.Receive(toBob, carol, verify));
    Check.True(Disk.Receive(toBob, bob, verify).Holder.Equals(bob.Public), "bob receives it");
});

Check.Run("state is checked: a disk at rest cannot be received, one in transit cannot be loaded", () =>
{
    var disk = FirstTrip(out var toBob);
    Check.Throws(DiskError.WrongState, () => DiskFile.Load(toBob, verify));
    Check.Throws(DiskError.WrongState, () => Disk.Receive(DiskFile.Save(disk), alice, verify));
});

// =============================================================================
Check.Section("Stamps on the wire");

// A hop that states a stamp it did not pay for: its nonce does not meet the stated bits. Properly signed.
Hop Unpaid(KeyPair from, PublicKey to, HopDetails details, StampParams stated)
{
    byte[] signed = [.. from.Public.Encoded, .. to.Encoded, .. details.Commitment(),
        .. BitConverter.GetBytes(t0.ToUnixTimeSeconds()), .. StampValue.Kind1Template(stated)];
    ulong nonce = 0;
    do BitConverter.GetBytes(nonce++).CopyTo(signed, signed.Length - 8);
    while (Stamp.Check(signed, stated));
    return Hop.Parse([.. signed, .. from.SignEncoded([.. Format.HopTag, .. signed])]).WithDetails(details);
}

Check.Run("a stamp below the recipient's minimum is refused before it is opened", () =>
{
    var strict = new StampParams(64, 1, 12);
    var free = new SendOptions { Stamp = new StampParams(64, 1, 0) };
    var file = Disk.Mint(alice, now: t0).Send(alice, bob.Public, free);
    Check.True(Envelope.Parse(file).Hop!.VerifyStamp(), "valid at the 0 bits it states");
    Check.Throws(DiskError.BadStamp, () => Disk.Receive(file, bob, new VerifyOptions { Stamp = strict }));
    Check.True(!Envelope.Parse(file).CheckOutside(strict).StampValid, "carrier sees it too");
    Disk.Receive(file, bob, new VerifyOptions { Stamp = strict, Stamps = StampCheck.None });
});

Check.Run("a stamp that claims more work than it did is refused", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    var details = HopDetails.Create(disk.Tip, disk.Volume.Hash(), disk.Label.HashSpan);
    var file = Envelope.Build(Unpaid(alice, bob.Public, details, new StampParams(64, 1, 12)), disk.SerializeState(details), true);
    Check.Throws(DiskError.BadStamp, () => Disk.Receive(file, bob, verify));
});

Check.Run("a stamp above the ceiling is refused without being computed", () =>
{
    var file = Disk.Mint(alice, now: t0).Send(alice, bob.Public, new SendOptions { Stamp = new StampParams(64, 2, 2) });
    Check.Throws(DiskError.BadStamp, () => Disk.Receive(file, bob, verify with { StampCeiling = new StampParams(64, 1, 255) }));
    Disk.Receive(file, bob, verify);
});

Check.Run("the stamp's parameters are signed: lowering one breaks the signature", () =>
{
    var file = Disk.Mint(alice, now: t0).Send(alice, bob.Public, Sending());
    file[Format.HeaderSize + Size.HopStamp + 8] ^= 1; // bits
    Check.Throws(DiskError.BadSignature, () => Disk.Receive(file, bob, verify));
});

Check.Run("a stamp of a kind this reader doesn't know is unsupported, not malformed", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    var details = HopDetails.Create(disk.Tip, disk.Volume.Hash(), disk.Label.HashSpan);
    byte[] signed = [.. alice.Public.Encoded, .. bob.Public.Encoded, .. details.Commitment(),
        .. BitConverter.GetBytes(t0.ToUnixTimeSeconds()), 7, 4, 0, 1, 2, 3, 4];
    var hop = Hop.Parse([.. signed, .. alice.SignEncoded([.. Format.HopTag, .. signed])]);
    Check.Equal(7, hop.Stamp.Kind);
    var file = Envelope.Build(hop, disk.SerializeState(details), true);
    Check.Throws(DiskError.Unsupported, () => Disk.Receive(file, bob, verify));
    Check.Throws(DiskError.Malformed, () => Hop.Parse([.. signed[..^7], 0, 4, 0, 1, 2, 3, 4, .. alice.SignEncoded([0])]));
});

Check.Run("history stamps are checked when asked, skipped when not", () =>
{
    var strict = new StampParams(64, 1, 12);
    var disk = Disk.Mint(alice, now: t0);
    var details = HopDetails.Create(disk.Tip, disk.Volume.Hash(), disk.Label.HashSpan);
    var unpaid = Envelope.Build(Unpaid(alice, bob.Public, details, strict), disk.SerializeState(details), true);
    var atBob = Disk.Receive(unpaid, bob, new VerifyOptions { Stamps = StampCheck.None });
    // bob pays properly for the second hop; the first hop in the history is still unpaid
    var toCarol = atBob.Send(bob, carol.Public, new SendOptions { Stamp = strict });
    Disk.Receive(toCarol, carol, new VerifyOptions { Stamp = strict, Stamps = StampCheck.Latest });
    Check.Throws(DiskError.BadStamp, () => Disk.Receive(toCarol, carol, new VerifyOptions { Stamp = strict, Stamps = StampCheck.All }));
});

Check.Run("the real stamp: mint it and check it", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    disk.Volume.Put("hello.txt", Text("hello"), t0);
    long tries = 0;
    var clock = Stopwatch.StartNew();
    var file = disk.Send(alice, bob.Public, new SendOptions { StampTries = new Counter(n => tries = n) });
    var sendMs = clock.ElapsedMilliseconds;
    clock.Restart();
    var (signature, stamp) = Envelope.Parse(file).CheckOutside();
    var checkMs = clock.ElapsedMilliseconds;
    Check.True(signature && stamp, "valid under StampParams.Standard");
    Check.True(Disk.Receive(file, bob).Holder.Equals(bob.Public), "received with default options");
    Console.WriteLine($"        (send: {tries} tries, {sendMs} ms; carrier check: {checkMs} ms)");
});

// =============================================================================
Check.Section("Tampering");

Check.Run("every single-byte change to a sealed file is rejected", () =>
{
    FirstTrip(out var toBob);
    int tested = 0;
    for (int i = 0; i < toBob.Length; i += i < Format.HeaderSize + Size.Hop + 40 ? 1 : 7)
    {
        var copy = (byte[])toBob.Clone();
        copy[i] ^= 0x01;
        Check.Rejects(() => Disk.Receive(copy, bob, verify), $"byte {i}");
        tested++;
    }
    Check.True(tested > 300, "covered header, hop and payload");
});

Check.Run("a change to an open file is rejected, or changes nothing", () =>
{
    FirstTrip(out var toBob, sealedUp: false);
    var original = Disk.Receive(toBob, bob, verify).SerializeState();
    int rejected = 0, harmless = 0;
    for (int i = 0; i < toBob.Length; i++)
    {
        for (int bit = 0; bit < 8; bit += 3)
        {
            var copy = (byte[])toBob.Clone();
            copy[i] ^= (byte)(1 << bit);
            try
            {
                var got = Disk.Receive(copy, bob, verify);
                Check.Bytes(original, got.SerializeState(), $"byte {i} bit {bit} was accepted with different contents");
                harmless++;
            }
            catch (FloppynetException)
            {
                rejected++;
            }
        }
    }
    Check.True(rejected > 0, "changes are caught");
    Console.WriteLine($"        ({rejected} rejected, {harmless} decoded to the identical disk)");
});

Check.Run("truncated, padded and garbage files are rejected cleanly", () =>
{
    FirstTrip(out var toBob, sealedUp: false);
    for (int length = 0; length < toBob.Length; length += length < 300 ? 1 : 13)
        Check.Rejects(() => Disk.Receive(toBob.AsSpan(0, length), bob, verify), $"truncated to {length}");
    Check.Rejects(() => Disk.Receive(toBob.Append((byte)0).ToArray(), bob, verify), "one byte appended");

    var atRest = DiskFile.Save(Disk.Mint(alice, now: t0));
    for (int length = 0; length < atRest.Length; length++)
        Check.Rejects(() => DiskFile.Load(atRest.AsSpan(0, length), verify), $"at rest truncated to {length}");

    var random = new Random(1234);
    for (int i = 0; i < 300; i++)
    {
        var junk = new byte[random.Next(0, 600)];
        random.NextBytes(junk);
        if (i % 2 == 0 && junk.Length >= 16)
        {
            Format.Magic.CopyTo(junk); // get past the signature so the parser is exercised
            junk[8] = Format.Version; junk[9] = (byte)(i % 4); junk[10] = 0; junk[11] = 0;
            BitConverter.GetBytes((uint)(junk.Length - 16 - ((i % 4 & 1) != 0 ? Size.Hop : 0))).CopyTo(junk, 12);
        }
        Check.Rejects(() => Disk.Receive(junk, bob, verify), $"junk {i}");
        Check.Rejects(() => DiskFile.Load(junk, verify), $"junk {i} at rest");
    }
});

Check.Run("header: wrong magic, future version and undefined flags", () =>
{
    FirstTrip(out var toBob);
    var copy = (byte[])toBob.Clone();
    copy[1] = (byte)'X';
    Check.Throws(DiskError.Malformed, () => Envelope.Parse(copy));
    copy = (byte[])toBob.Clone();
    copy[8] = 4;
    Check.Throws(DiskError.UnsupportedVersion, () => Envelope.Parse(copy));
    copy[8] = 2;
    Check.Throws(DiskError.UnsupportedVersion, () => Envelope.Parse(copy));
    copy[8] = 0;
    Check.Throws(DiskError.UnsupportedVersion, () => Envelope.Parse(copy));
    copy = (byte[])toBob.Clone();
    copy[9] |= 0x80;
    Check.Throws(DiskError.Malformed, () => Envelope.Parse(copy));
    copy = (byte[])toBob.Clone();
    copy[9] = Format.FlagSealed; // sealed but not in transit
    Check.Throws(DiskError.Malformed, () => Envelope.Parse(copy));
    // a file mangled by a text-mode transfer: CRLF turned into LF
    copy = toBob.Take(4).Concat(toBob.Skip(5)).ToArray();
    Check.Throws(DiskError.Malformed, () => Envelope.Parse(copy));
});

Check.Run("an envelope cannot be moved onto a different disk", () =>
{
    FirstTrip(out var one);
    FirstTrip(out var two);
    int head = Format.HeaderSize + Size.Hop;
    var swappedSealed = one.Take(head).Concat(two.Skip(head)).ToArray();
    BitConverter.GetBytes((uint)(two.Length - head)).CopyTo(swappedSealed, 12);
    Check.Rejects(() => Disk.Receive(swappedSealed, bob, verify), "sealed");

    FirstTrip(out var openOne, sealedUp: false);
    FirstTrip(out var openTwo, sealedUp: false);
    var swappedOpen = openOne.Take(head).Concat(openTwo.Skip(head)).ToArray();
    BitConverter.GetBytes((uint)(openTwo.Length - head)).CopyTo(swappedOpen, 12);
    // the other disk's details do not open this hop's commitment
    Check.Throws(DiskError.Tampered, () => Disk.Receive(swappedOpen, bob, verify));
});

Check.Run("contents or label swapped in transit are caught by the hop's hashes", () =>
{
    var disk = FirstTrip(out _);
    var hop = Disk.ReadOpenTransit(disk.Send(alice, bob.Public, Sending(false)), verify).Hop;
    Check.True(Disk.Receive(Envelope.Build(hop, disk.SerializeState(hop.Details), false), bob, verify).Holder.Equals(bob.Public), "rebuilt as sent");

    var changed = Disk.ParseState(disk.SerializeState(), 100);
    changed.Volume.Put("hello.txt", Text("HELLO"), t0);
    Check.Throws(DiskError.Tampered, () => Disk.Receive(Envelope.Build(hop, changed.SerializeState(hop.Details), false), bob, verify));

    var state = disk.SerializeState(hop.Details);
    int labelAt = Size.Genesis + 4 + Format.HopDetailsSize;
    state[labelAt] ^= 0xFF; // one pixel
    Check.Rejects(() => Disk.Receive(Envelope.Build(hop, state, false), bob, verify), "pixel changed");
});

// =============================================================================
Check.Section("Hop details");

Check.Run("a hop commits to its details, and is signed and stamped over everything before its signature", () =>
{
    var disk = FirstTrip(out var toBob, sealedUp: false);
    var (_, hop) = Disk.ReadOpenTransit(toBob, verify);
    var details = hop.Details!;
    var bytes = hop.Serialize();
    Check.Equal(Size.Hop, bytes.Length, "hop size");
    Check.Equal(Format.HopDetailsSize, details.Serialize().Length, "details size");
    Check.Bytes(bytes, toBob.AsSpan(Format.HeaderSize, Size.Hop), "the hop is the 193 bytes after the header");
    Check.Bytes([1, 32, 0, .. alice.Public.Bytes], bytes.AsSpan(Size.HopFrom, Size.Key), "from at 0: suite 1, length 32, the key");
    Check.Bytes(bob.Public.Encoded, bytes.AsSpan(Size.HopTo, Size.Key), "to at 35");
    Check.Bytes(System.Security.Cryptography.SHA256.HashData([.. "floppynet/details/v3\0"u8, .. details.Serialize()]), bytes.AsSpan(Size.HopCommitment, 32), "commitment at 70");
    Check.Equal(t0.AddMinutes(1).ToUnixTimeSeconds(), BitConverter.ToInt64(bytes, Size.HopTime));
    Check.Bytes([1, 14, 0, .. BitConverter.GetBytes((uint)cheap.MemoryKiB), (byte)cheap.Iterations, (byte)cheap.DifficultyBits],
        bytes.AsSpan(Size.HopStamp, 3 + 6), "stamp at 110: kind 1, length 14, memory, passes, bits");
    Check.Bytes(System.Security.Cryptography.SHA256.HashData(bytes), hop.Hash(), "hash of the whole hop");
    Check.Bytes([64, 0], bytes.AsSpan(Size.HopSigned, 2), "signature length");
    Check.True(alice.Public.Verify([.. "floppynet/hop/v3\0"u8, .. bytes.AsSpan(0, Size.HopSigned)], bytes.AsSpan(Size.HopSigned + 2, 64)), "signature over the tag and bytes 0..127");
    Check.Bytes(Primitives.Argon2id(bytes[..Size.HopSigned], "floppynet-stamp3"u8.ToArray(), (int)cheap.MemoryKiB, cheap.Iterations, 32),
        Stamp.Hash(bytes.AsSpan(0, Size.HopSigned), cheap), "stamp over bytes 0..127 with the stamp3 salt");

    Check.Bytes(disk.Tip, details.Prev, "prev is the tip");
    Check.Bytes(disk.Volume.Hash(), details.VolumeHash, "volume hash");
    Check.Bytes(disk.Label.Hash(), details.LabelHash, "label hash");
    Check.Bytes(details.Serialize().AsSpan(0, 32), details.Salt, "salt first");

    // in transit the state carries the envelope's details after the hops; at rest every hop is stored with its details
    var transit = disk.SerializeState(details);
    Check.Bytes(details.Serialize(), transit.AsSpan(Size.Genesis + 4, Format.HopDetailsSize), "transit details after the hops");
    var atBob = Disk.Receive(toBob, bob, verify);
    var rest = atBob.SerializeState();
    Check.Bytes(bytes, rest.AsSpan(Size.Genesis + 4, Size.Hop), "stored hop");
    Check.Bytes(details.Serialize(), rest.AsSpan(Size.Genesis + 4 + Size.Hop, Format.HopDetailsSize), "stored details");
    Check.Equal(Size.Genesis + 4 + Size.StoredHop + Size.Label + atBob.Volume.Serialize().Length, rest.Length, "no trailing details at rest");
});

Check.Run("two sends of the same disk have different commitments, from different salts", () =>
{
    var disk = FirstTrip(out _);
    var one = disk.Send(alice, bob.Public, new SendOptions { Stamp = cheap, Sealed = false, Now = t0 });
    var two = disk.Send(alice, bob.Public, new SendOptions { Stamp = cheap, Sealed = false, Now = t0 });
    var a = Disk.ReadOpenTransit(one, verify).Hop;
    var b = Disk.ReadOpenTransit(two, verify).Hop;
    Check.True(!a.Details!.Salt.SequenceEqual(b.Details!.Salt), "fresh salt");
    Check.Bytes(a.Details.Prev, b.Details.Prev, "same prev");
    Check.Bytes(a.Details.VolumeHash, b.Details.VolumeHash, "same contents");
    Check.Bytes(a.Details.LabelHash, b.Details.LabelHash, "same label");
    Check.True(!a.Commitment.SequenceEqual(b.Commitment), "different commitments");
    Check.True(Forks.IsForkPair(a, b), "and the two are a fork");

    var salts = new HashSet<string>();
    for (int i = 0; i < 16; i++) salts.Add(Convert.ToHexString(HopDetails.Create(disk.Tip, disk.Volume.Hash(), disk.Label.HashSpan).Salt));
    Check.Equal(16, salts.Count, "no salt repeats");
});

Check.Run("a sealed envelope shows nothing about what it holds", () =>
{
    var disk = FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    var details = atBob.Chain[0].Details!;
    foreach (var (name, value) in new[] { ("disk ID", disk.Id.ToArray()), ("volume hash", disk.Volume.Hash()), ("label hash", disk.Label.Hash()), ("salt", details.Salt.ToArray()) })
        Check.True(toBob.AsSpan().IndexOf(value) < 0, $"the {name} is not in the file");
});

Check.Run("a commitment that does not match its details is refused", () =>
{
    var disk = FirstTrip(out var open, sealedUp: false);
    var hop = Disk.ReadOpenTransit(open, verify).Hop;
    foreach (int at in new[] { 0, 31, 32, 64, 96, 127 }) // salt, prev, volume hash, label hash
    {
        var wrong = hop.Details!.Serialize();
        wrong[at] ^= 0x01;
        var state = disk.SerializeState(HopDetails.Parse(wrong));
        Check.Throws(DiskError.Tampered, () => Disk.Receive(Envelope.Build(hop, state, false), bob, verify));
        Check.Throws(DiskError.Tampered, () => Disk.Receive(Envelope.Build(hop, state, true), bob, verify));
        Check.Throws(DiskError.Tampered, () => Disk.ReadOpenTransit(Envelope.Build(hop, state, false), verify));
    }

    // in a chain at rest: a stored hop's details changed, even to claim different contents
    var atBob = Disk.Receive(open, bob, verify);
    var atCarol = Disk.Receive(atBob.Send(bob, carol.Public, Sending()), carol, verify);
    var rest = atCarol.SerializeState();
    int secondDetails = Size.Genesis + 4 + Size.StoredHop + Size.Hop;
    foreach (int at in new[] { 0, 64, 96 })
    {
        var copy = (byte[])rest.Clone();
        copy[secondDetails + at] ^= 0x01;
        var e = Check.Throws(DiskError.Tampered, () => Disk.ParseState(copy, 100).Verify(verify));
        Check.True(e.Message.Contains("hop 2"), "names the hop");
    }

    // a fork proof needs each hop with its own details
    var other = Disk.ReadOpenTransit(disk.Send(alice, carol.Public, Sending(false)), verify).Hop;
    Check.True(Forks.IsForkPair(hop, other), "a proof with the right details");
    Check.True(!Forks.IsForkPair(hop, other.WithDetails(hop.Details!)), "not with another hop's details");
    Check.True(!Forks.IsForkPair(Envelope.Parse(open).Hop!, other), "not without details");
});

Check.Run("details whose prev does not chain are refused, though signed and stamped", () =>
{
    var disk = FirstTrip(out _);
    foreach (var prev in new[] { new byte[32], Disk.Mint(alice, now: t0).Id.ToArray() })
    {
        var details = HopDetails.Create(prev, disk.Volume.Hash(), disk.Label.HashSpan);
        var hop = Hop.Create(alice, bob.Public, details, t0, cheap, default, null);
        Check.True(hop.VerifySignature() && hop.VerifyStamp() && hop.MatchesDetails, "a well-made hop");
        Check.Throws(DiskError.BrokenChain, () => Disk.Receive(Envelope.Build(hop, disk.SerializeState(details), true), bob, verify));
    }

    // in a chain at rest: bob signs hop 2 as if hop 1 had never happened
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    var atCarol = Disk.Receive(atBob.Send(bob, carol.Public, Sending()), carol, verify);
    var skipping = HopDetails.Create(atBob.Id, atBob.Volume.Hash(), atBob.Label.HashSpan);
    var skippingHop = Hop.Create(bob, carol.Public, skipping, t0, cheap, default, null);
    var state = atCarol.SerializeState();
    int second = Size.Genesis + 4 + Size.StoredHop;
    skippingHop.Serialize().CopyTo(state, second);
    skipping.Serialize().CopyTo(state, second + Size.Hop);
    var e = Check.Throws(DiskError.BrokenChain, () => Disk.ParseState(state, 100).Verify(verify));
    Check.True(e.Message.Contains("Hop 2"), "names the hop");
});

Check.Run("a version-1 file is refused as an unsupported version", () =>
{
    // A version-1 file in transit has a 240-byte hop on the envelope. The version byte is read before anything that depends on it.
    byte[] V1(byte flags, int hopBytes, int payload)
    {
        var file = new byte[Format.HeaderSize + hopBytes + payload];
        Format.Magic.CopyTo(file);
        file[8] = 1;
        file[9] = flags;
        BitConverter.GetBytes((uint)payload).CopyTo(file, 12);
        new Random(1).NextBytes(file.AsSpan(Format.HeaderSize));
        return file;
    }
    foreach (var file in new[] { V1(0, 0, 500), V1(1, 240, 500), V1(3, 240, 500) })
    {
        Check.Throws(DiskError.UnsupportedVersion, () => Envelope.Parse(file));
        Check.Throws(DiskError.UnsupportedVersion, () => Disk.Receive(file, bob, verify));
        Check.Throws(DiskError.UnsupportedVersion, () => DiskFile.Load(file, verify));
    }
    FirstTrip(out var current);
    current[8] = 1;
    Check.Throws(DiskError.UnsupportedVersion, () => Disk.Receive(current, bob, verify));
});

// =============================================================================
Check.Section("Labels");

Check.Run("a label must be exactly 320x320 RGB", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    Check.Throws(DiskError.BadLabel, () => disk.SetLabel(alice, new byte[Format.LabelPixelBytes - 3]));
    Check.Throws(DiskError.BadLabel, () => disk.SetLabel(alice, new byte[Format.LabelPixelBytes + 3]));
    Check.Throws(DiskError.BadLabel, () => Disk.Mint(alice, new byte[100], t0));
    disk.SetLabel(alice, Solid(1, 2, 3));
    disk.SetLabel(alice, Solid(4, 5, 6)); // relabel as often as you like; only the last one exists
    disk.Verify(verify);
    Check.Bytes(Solid(4, 5, 6), disk.Label.Pixels);
    Check.Equal(Size.Genesis + 4 + Size.Label + 6, disk.SerializeState().Length, "one label, not a history of them");
});

Check.Run("a label set by someone who never held the disk is refused", () =>
{
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    var forged = Label.Create(mallory, atBob.Id, atBob.Tip, Solid(0, 0, 0));
    var state = atBob.SerializeState();
    forged.Serialize().CopyTo(state, Size.Genesis + 4 + Size.StoredHop);
    Check.Throws(DiskError.BadLabel, () => Disk.ParseState(state, 100).Verify(verify));

    // signed by a real past holder, but claiming a moment they were not holding it
    var misdated = Label.Create(alice, atBob.Id, atBob.Tip, Solid(0, 0, 0));
    misdated.Serialize().CopyTo(state, Size.Genesis + 4 + Size.StoredHop);
    Check.Throws(DiskError.BadLabel, () => Disk.ParseState(state, 100).Verify(verify));

    // set at a point that is not in this disk's history at all
    var nowhere = Label.Create(bob, atBob.Id, new byte[32], Solid(0, 0, 0));
    nowhere.Serialize().CopyTo(state, Size.Genesis + 4 + Size.StoredHop);
    Check.Throws(DiskError.BadLabel, () => Disk.ParseState(state, 100).Verify(verify));
});

Check.Run("a label from another disk cannot be transplanted", () =>
{
    var one = Disk.Mint(alice, Solid(9, 9, 9), t0);
    var two = Disk.Mint(alice, Solid(1, 1, 1), t0);
    var state = two.SerializeState();
    one.Label.Serialize().CopyTo(state, Size.Genesis + 4);
    Check.Rejects(() => Disk.ParseState(state, 100).Verify(verify), "transplanted label");
});

Check.Run("putting an old label back does not restore its 'untouched since' claim", () =>
{
    FirstTrip(out var toBob);                       // alice's red label
    var atBob = Disk.Receive(toBob, bob, verify);
    var alicesLabel = atBob.Label.Serialize();
    atBob.SetLabel(bob, Solid(0, 200, 0));          // bob relabels
    var atCarol = Disk.Receive(atBob.Send(bob, carol.Public, Sending()), carol, verify);

    // carol peels bob's label and sticks alice's original record back on, signature and all
    var state = atCarol.SerializeState();
    alicesLabel.CopyTo(state, Size.Genesis + 4 + 2 * Size.StoredHop);
    var e = Check.Throws(DiskError.BadLabel, () => Disk.ParseState(state, 100).Verify(verify));
    Check.True(e.Message.Contains("hop 2"), "names the hop that carried a different label");

    // the honest way to do it is to set it herself, which attributes it to her
    atCarol.SetLabel(carol, Solid(200, 30, 30));
    atCarol.Verify(verify);
    Check.Equal(2, atCarol.LabelSetByCustodyIndex);
});

// =============================================================================
Check.Section("Chains and forks");

Check.Run("hops that do not link, or are signed by the wrong key, break the chain", () =>
{
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    var atCarol = Disk.Receive(atBob.Send(bob, carol.Public, Sending()), carol, verify);
    var state = atCarol.SerializeState();
    int hops = Size.Genesis + 4;

    const int stored = Size.StoredHop;

    // swap the two hops, each with its details
    var swapped = (byte[])state.Clone();
    state.AsSpan(hops, stored).CopyTo(swapped.AsSpan(hops + stored));
    state.AsSpan(hops + stored, stored).CopyTo(swapped.AsSpan(hops));
    Check.Throws(DiskError.BrokenChain, () => Disk.ParseState(swapped, 100).Verify(verify));

    // drop the first hop: bob's hop now follows the genesis, which bob never held
    var dropped = state.Take(hops - 4).Concat(BitConverter.GetBytes(1u)).Concat(state.Skip(hops + stored)).ToArray();
    Check.Throws(DiskError.BrokenChain, () => Disk.ParseState(dropped, 100).Verify(verify));

    // mallory appends a hop of her own, with its own matching details, from a disk she does not hold
    var other = Disk.Mint(mallory, now: t0);
    var malloryHop = Disk.ReadOpenTransit(other.Send(mallory, mallory.Public, Sending(false)), verify).Hop;
    var appended = state.Take(hops - 4).Concat(BitConverter.GetBytes(3u)).Concat(state.Skip(hops).Take(2 * stored))
        .Concat(malloryHop.Serialize()).Concat(malloryHop.Details!.Serialize()).Concat(state.Skip(hops + 2 * stored)).ToArray();
    Check.Throws(DiskError.BrokenChain, () => Disk.ParseState(appended, 100).Verify(verify));

    // a different genesis under the same chain
    var regenesis = (byte[])state.Clone();
    Disk.Mint(alice, now: t0).Genesis.Serialize().CopyTo(regenesis, 0);
    Check.Throws(DiskError.BrokenChain, () => Disk.ParseState(regenesis, 100).Verify(verify));
});

Check.Run("a reader can refuse absurdly long chains", () =>
{
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    var toCarol = atBob.Send(bob, carol.Public, Sending());
    Check.Throws(DiskError.Malformed, () => Disk.Receive(toCarol, carol, verify with { MaxHops = 0 }));
    // One earlier hop is carried inside and the envelope adds a second, so a ceiling of 1 refuses it: otherwise
    // Carol would hold a disk that the same reader refuses the next time it is opened.
    Check.Throws(DiskError.Malformed, () => Disk.Receive(toCarol, carol, verify with { MaxHops = 1 }));
    var atCarol = Disk.Receive(toCarol, carol, verify with { MaxHops = 2 });
    Disk.ParseState(atCarol.SerializeState(), 2).Verify(verify with { MaxHops = 2 });
});

Check.Run("handing the same disk to two people is provable, and names the key that did it", () =>
{
    var disk = Disk.Mint(alice, now: t0);
    disk.Volume.Put("hello.txt", Text("hello"), t0);
    var atBob = Disk.Receive(disk.Send(alice, bob.Public, Sending()), bob, verify);
    // alice kept a copy and sends "the same disk" to carol as well
    var atCarol = Disk.Receive(disk.Send(alice, carol.Public, Sending()), carol, verify);
    atBob.Verify(verify);
    atCarol.Verify(verify); // each copy is valid on its own; that is why forks cannot be prevented

    var fork = Forks.Find(atBob, atCarol);
    Check.True(fork is not null, "fork found");
    Check.True(fork!.By.Equals(alice.Public), "alice did it");
    Check.Equal(1, fork.HopNumber);
    Check.True(Forks.IsForkPair(fork.First, fork.Second), "the two hops alone are the proof");

    // the fork is still found further down both branches
    var further = Disk.Receive(atCarol.Send(carol, mallory.Public, Sending()), mallory, verify);
    Check.True(Forks.Find(atBob, further)!.By.Equals(alice.Public), "found from a descendant");
});

Check.Run("an older copy of the same history is not a fork", () =>
{
    FirstTrip(out var toBob);
    var atBob = Disk.Receive(toBob, bob, verify);
    var older = DiskFile.Load(DiskFile.Save(atBob), verify);
    var atCarol = Disk.Receive(atBob.Send(bob, carol.Public, Sending()), carol, verify);
    Check.True(Forks.Find(older, atCarol) is null, "prefix");
    Check.True(Forks.Find(atCarol, atCarol) is null, "identical");
    Check.Throws(DiskError.WrongState, () => Forks.Find(atCarol, Disk.Mint(alice, now: t0)));
});

Check.Run("two unrelated hops are not a fork proof", () =>
{
    FirstTrip(out var one, sealedUp: false);
    FirstTrip(out var two, sealedUp: false);
    var a = Disk.ReadOpenTransit(one, verify).Hop;
    var b = Disk.ReadOpenTransit(two, verify).Hop;
    Check.True(!Forks.IsForkPair(a, b), "different disks");
    Check.True(!Forks.IsForkPair(a, a), "the same hop twice");
});

// =============================================================================
Check.Section("Wrappers");

Check.Run("armored text unwraps to the same bytes, whatever a mail client did to it", () =>
{
    FirstTrip(out var file);
    var armored = Wrappers.Armor(file);
    Check.True(armored.StartsWith("-----BEGIN FLOPPY-----\n") && armored.EndsWith("-----END FLOPPY-----\n"), "marker lines");
    Check.True(armored.Split('\n').All(line => line.Length <= 64), "lines of at most 64 characters");
    Check.Bytes(file, Wrappers.Unarmor(armored));
    Check.Bytes(file, Wrappers.Unarmor("Here you go:\r\n\r\n> " + armored.Replace("\n", "\r\n> ") + "\r\nthanks"), "quoted, with CRLF");
    Check.Bytes(file, Wrappers.Unwrap(Encoding.ASCII.GetBytes(armored)), "Unwrap");
    Check.True(Disk.Receive(Wrappers.Unwrap(Encoding.ASCII.GetBytes(armored)), bob, verify).Holder.Equals(bob.Public), "still a valid disk");
    Check.Throws(DiskError.Malformed, () => Wrappers.Unarmor("no disk in here"));
    Check.Throws(DiskError.Malformed, () => Wrappers.Unarmor("-----BEGIN FLOPPY-----\nAAA\n-----END FLOPPY-----"));
    Check.Rejects(() => Disk.Receive(Wrappers.Unarmor(armored.Replace("\n", "").Insert(40, "QQQQ")), bob, verify), "edited text");
});

Check.Run("a zip holding one disk unwraps to it; anything else is refused", () =>
{
    FirstTrip(out var file);
    byte[] Zip(params (string Name, byte[] Data)[] entries)
    {
        using var buffer = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(buffer, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, data) in entries)
            {
                using var entry = zip.CreateEntry(name).Open();
                entry.Write(data);
            }
        }
        return buffer.ToArray();
    }
    Check.Bytes(file, Wrappers.Unwrap(Zip(("taxes.to-bob.floppy", file))));
    Check.Bytes(file, Wrappers.Unwrap(Zip(("readme.txt", Text("hi")), ("TAXES.FLOPPY", file))), "other files are ignored");
    Check.Bytes(file, Wrappers.Unwrap(Zip(("taxes.floppy", file), ("__MACOSX/._taxes.floppy", Text("attributes")))), "a zip made by macOS Finder");
    Check.Bytes(file, Wrappers.Unwrap(file), "a raw disk file passes through");
    Check.Throws(DiskError.Malformed, () => Wrappers.Unwrap(Zip(("notes.txt", Text("not a disk")))));
    Check.Throws(DiskError.Malformed, () => Wrappers.Unwrap(Zip(("a.floppy", file), ("b.floppy", file))));
    Check.Throws(DiskError.Malformed, () => Wrappers.Unwrap(Text("just some text")));
    Check.Throws(DiskError.Malformed, () => Wrappers.Unwrap(new byte[] { 0x50, 0x4B, 0x03, 0x04, 1, 2, 3 }));
});

// =============================================================================
Check.Section("Spec test vectors");

Check.Run("every file in spec/vectors reads as vectors.json says, and every bad one is refused", () => Vectors.CheckAll(Vectors.Folder()));

// =============================================================================
Console.WriteLine();
if (Check.Failures.Count == 0)
{
    Console.WriteLine($"All {Check.Passed} checks passed.");
    return 0;
}
Console.WriteLine($"{Check.Failures.Count} FAILED, {Check.Passed} passed:");
foreach (var name in Check.Failures) Console.WriteLine($"  - {name}");
return Check.Failures.Count;

internal sealed class Counter(Action<long> report) : IProgress<long>
{
    public void Report(long value) => report(value);
}
