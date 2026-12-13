using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace Floppynet.Tests;

/// <summary>
/// The test vectors in spec/vectors: disk files made by this library, with everything a new implementation needs
/// to check itself against them, down to the intermediate values of sealing and stamping. Written once with
/// --write-vectors; every test run then checks the files still read as vectors.json says.
/// </summary>
internal static class Vectors
{
    public const string About =
        "Test vectors for the .floppy format, version 3 (spec/dot-floppy.txt). Every byte string is lowercase hex. Times are Unix seconds. " +
        "The keys are fixed suite 1 test keys whose seeds are public: never use them for anything else. Keys in records are written " +
        "as their whole encoding, suite(1) length(u16) bytes. Each disk file is described by what a reader must find in it; each file " +
        "under 'unsupported' must be parsed and then refused as unsupported, and each under 'invalid' refused, for the reason given.";

    private static readonly DateTimeOffset Minted = DateTimeOffset.FromUnixTimeSeconds(1_796_000_000);
    private static readonly DateTimeOffset Written = DateTimeOffset.FromUnixTimeSeconds(1_796_000_600);
    private static readonly DateTimeOffset Sent = DateTimeOffset.FromUnixTimeSeconds(1_796_001_200);
    private static readonly DateTimeOffset Modified = DateTimeOffset.FromUnixTimeSeconds(1_795_990_000);

    private static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
    private static byte[] FromHex(string hex) => Convert.FromHexString(hex);

    /// <summary>A test key from a public seed: SHA-256 of its name.</summary>
    private static KeyPair TestKey(string name) => KeyPair.FromSeed(SHA256.HashData(Encoding.ASCII.GetBytes("floppynet test key " + name)));

    public static string Folder()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "spec");
            if (File.Exists(Path.Combine(candidate, "dot-floppy.xml"))) return Path.Combine(candidate, "vectors");
        }
        throw new DirectoryNotFoundException("spec/ was not found above the test program.");
    }

    // ---- writing ------------------------------------------------------------------

    public static void Write(string folder)
    {
        Directory.CreateDirectory(folder);
        var alice = TestKey("alice");
        var bob = TestKey("bob");
        var json = new JsonObject
        {
            ["about"] = About,
            ["keys"] = new JsonObject { ["alice"] = Key(alice), ["bob"] = Key(bob) },
        };
        var disks = new JsonArray();
        var invalid = new JsonArray();
        var unsupported = new JsonArray();

        // 1. A new disk, as minted: a blank white label set by the maker.
        var disk = Disk.Mint(alice, now: Minted);
        File.WriteAllBytes(Path.Combine(folder, "minted.floppy"), DiskFile.Save(disk));
        disks.Add(Describe("minted.floppy", "at rest", disk));

        // 2. Written on: a README, an attachment and a label, still at rest.
        disk.Volume.SetReadmeText("Hello, Bob.\nThe figures are attached. Café ☕");
        disk.Volume.Put("figures.csv", Encoding.UTF8.GetBytes("year,total\n2026,1474560\n"), Modified);
        var pixels = new byte[Format.LabelPixelBytes];
        for (int i = 0; i < pixels.Length; i += 3) { pixels[i] = 0xF5; pixels[i + 1] = 0xE0; pixels[i + 2] = 0x8A; }
        disk.SetLabel(alice, pixels);
        File.WriteAllBytes(Path.Combine(folder, "written.floppy"), DiskFile.Save(disk));
        disks.Add(Describe("written.floppy", "at rest", disk));

        // 3. Sent to Bob open, and 4. sealed. Both carry the disk as Alice held it, plus the hop.
        var open = disk.Send(alice, bob.Public, new SendOptions { Sealed = false, Now = Sent });
        File.WriteAllBytes(Path.Combine(folder, "open-to-bob.floppy"), open);
        disks.Add(DescribeTransit("open-to-bob.floppy", open, disk, bob, "bob"));

        var sealedFile = disk.Send(alice, bob.Public, new SendOptions { Sealed = true, Now = Sent });
        File.WriteAllBytes(Path.Combine(folder, "sealed-to-bob.floppy"), sealedFile);
        disks.Add(DescribeTransit("sealed-to-bob.floppy", sealedFile, disk, bob, "bob"));

        // 5. The sealed one as Bob holds it after receiving it.
        var received = Disk.Receive(sealedFile, bob);
        File.WriteAllBytes(Path.Combine(folder, "received-by-bob.floppy"), DiskFile.Save(received));
        var receivedEntry = Describe("received-by-bob.floppy", "at rest", received);
        receivedEntry["from"] = "sealed-to-bob.floppy, received by bob";
        disks.Add(receivedEntry);

        // 6. Bob puts on a label of his own, set at the hop that brought him the disk, and sends it to Alice.
        var pink = new byte[Format.LabelPixelBytes];
        for (int i = 0; i < pink.Length; i += 3) { pink[i] = 0xF3; pink[i + 1] = 0xB7; pink[i + 2] = 0xC0; }
        received.SetLabel(bob, pink);
        File.WriteAllBytes(Path.Combine(folder, "relabelled-by-bob.floppy"), DiskFile.Save(received));
        disks.Add(Describe("relabelled-by-bob.floppy", "at rest", received));
        var toAlice = received.Send(bob, alice.Public, new SendOptions { Sealed = false, Now = Sent.AddMinutes(10) });
        File.WriteAllBytes(Path.Combine(folder, "relabelled-to-alice.floppy"), toAlice);
        disks.Add(DescribeTransit("relabelled-to-alice.floppy", toAlice, received, alice, "alice"));

        // Alice puts the old label record back, still validly signed by her at the disk ID, and sends it on.
        // Label rule 4 refuses it: hop 2 carried Bob's label, not this one.
        var aliceHolds = Disk.Receive(toAlice, alice);
        var state = aliceHolds.SerializeState();
        disk.Label.Serialize().CopyTo(state, Size.Genesis + 4 + aliceHolds.Chain.Count * Size.StoredHop);
        var putBack = Disk.ParseState(state, 100_000).Send(alice, bob.Public, new SendOptions { Sealed = false, Now = Sent.AddMinutes(20) });

        // 6. The sealed file in both wrappers.
        File.WriteAllText(Path.Combine(folder, "sealed-to-bob.txt"), Wrappers.Armor(sealedFile));
        disks.Add(new JsonObject { ["file"] = "sealed-to-bob.txt", ["wraps"] = "sealed-to-bob.floppy", ["form"] = "armored text" });
        File.WriteAllBytes(Path.Combine(folder, "sealed-to-bob.zip"), Zip(("sealed-to-bob.floppy", sealedFile)));
        disks.Add(new JsonObject { ["file"] = "sealed-to-bob.zip", ["wraps"] = "sealed-to-bob.floppy", ["form"] = "zip" });
        File.WriteAllBytes(Path.Combine(folder, "sealed-to-bob-finder.zip"),
            Zip(("sealed-to-bob.floppy", sealedFile), ("__MACOSX/._sealed-to-bob.floppy", "Mac file attributes"u8.ToArray())));
        disks.Add(new JsonObject
        {
            ["file"] = "sealed-to-bob-finder.zip",
            ["wraps"] = "sealed-to-bob.floppy",
            ["form"] = "zip as macOS Finder makes one, with a __MACOSX/._ entry that is not a disk",
        });

        // Files that must be refused.
        var tampered = (byte[])sealedFile.Clone();
        tampered[^20] ^= 0x01;
        Bad(folder, invalid, "bad-tampered.floppy", tampered, "bob", "one byte of the sealed payload is changed, so it does not open");
        Bad(folder, invalid, "bad-signature.floppy", Resigned(open, alice, flipSignature: true), "bob", "the hop's signature has one bit changed");
        Bad(folder, invalid, "bad-stamp.floppy", Resigned(open, alice, flipSignature: false), "bob",
            "the hop is validly signed, but its nonce does not give a stamp with 5 leading zero bits");
        Bad(folder, invalid, "sealed-to-bob.floppy", null, "alice", "it is addressed to Bob, and Alice cannot open it");
        Bad(folder, invalid, "bad-old-label.floppy", putBack, "bob",
            "after Bob set his own label, Alice put her earlier label record back; label rule 4 fails at hop 2");
        Bad(folder, invalid, "bad-commitment.floppy", Recommitted(open), "bob",
            "the hop is validly signed and stamped, but one byte of the salt in the carried details is changed, so they do not hash to its commitment");
        Bad(folder, invalid, "bad-prev.floppy", Unchained(disk, alice, bob.Public), "bob",
            "the hop is validly signed and stamped and its details hash to its commitment, but their prev is 32 zero bytes, not the carried disk's tip");

        // A disk whose chain holds a key of a suite no reader implements: refused as unsupported, not as malformed.
        File.WriteAllBytes(Path.Combine(folder, "unknown-suite.floppy"), UnknownSuite(alice, bob));
        unsupported.Add(new JsonObject
        {
            ["file"] = "unknown-suite.floppy",
            ["load"] = true,
            ["why"] = "alice handed it to a key of suite 254, which handed it to bob; the second hop's signature is by a key of a suite " +
                "the reader does not implement. Suite 254 is used only here: its key is 32 bytes and its signature 64 bytes of no meaning.",
        });

        json["disks"] = disks;
        json["unsupported"] = unsupported;
        json["invalid"] = invalid;
        json["stamp"] = StampVector(open);
        json["badKeys"] = BadKeys();
        json["badSignatures"] = BadSignatures(alice);
        File.WriteAllText(Path.Combine(folder, "vectors.json"),
            json.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }) + "\n");
    }

    private static JsonObject Key(KeyPair key)
    {
        var x = new byte[32];
        X25519.ScalarMultBase(key.X25519Secret(), 0, x, 0);
        return new JsonObject
        {
            ["suite"] = key.Suite,
            ["seed"] = Hex(SeedOf(key)),
            ["secretText"] = key.ToSecretString(),
            ["public"] = Hex(key.Public.Bytes),
            ["encoded"] = Hex(key.Public.Encoded),
            ["publicText"] = key.Public.ToString(),
            ["x25519Secret"] = Hex(key.X25519Secret()),
            ["x25519Public"] = Hex(x),
        };
    }

    private static byte[] SeedOf(KeyPair key) => KeyText.Decode(Format.SecretKeyPrefix, key.ToSecretString(), "secret key").Key;

    private static JsonObject Describe(string file, string state, Disk disk)
    {
        var volume = disk.Volume;
        return new JsonObject
        {
            ["file"] = file,
            ["state"] = state,
            ["diskId"] = disk.IdHex,
            ["shellColour"] = new[] { "#23252b", "#5b6470", "#d8d2c2", "#c0392b", "#dd7a1e", "#e6b422", "#2e8b57", "#1f8a8a", "#2456c5", "#6b4bb0" }[disk.Id[0] % 10],
            ["genesis"] = new JsonObject
            {
                ["bytes"] = Hex(disk.Genesis.Serialize()),
                ["maker"] = Hex(disk.Maker.Encoded),
                ["time"] = disk.Genesis.Time,
            },
            ["holder"] = Hex(disk.Holder.Encoded),
            ["hops"] = new JsonArray(disk.Chain.Select(h => (JsonNode)Hex(h.Hash())).ToArray()),
            ["label"] = new JsonObject
            {
                ["setter"] = Hex(disk.Label.Setter.Encoded),
                ["setAt"] = Hex(disk.Label.SetAt),
                ["pixelsSha256"] = Hex(SHA256.HashData(disk.Label.Pixels)),
                ["recordSha256"] = Hex(disk.Label.Hash()),
            },
            ["volume"] = new JsonObject
            {
                ["bytes"] = Hex(volume.Serialize()),
                ["sha256"] = Hex(volume.Hash()),
                ["readme"] = Hex(volume.Readme.Span),
                ["plainText"] = volume.ReadmeText,
                ["attachments"] = new JsonArray(volume.Entries.Select(e => (JsonNode)new JsonObject
                {
                    ["name"] = e.Name,
                    ["modified"] = e.Modified,
                    ["data"] = Hex(e.Data.Span),
                }).ToArray()),
            },
        };
    }

    private static JsonObject DescribeTransit(string file, byte[] bytes, Disk carried, KeyPair recipient, string recipientName)
    {
        var envelope = Envelope.Parse(bytes);
        var hop = envelope.Hop!;
        var details = envelope.OpenCarried(recipient, 100_000).Details!;
        var described = Describe(file, envelope.IsSealed ? "in transit, sealed" : "in transit, open", carried);
        described["note"] = "The fields above describe the disk as carried, before the hop is appended. Receiving it appends the hop with its details.";
        described["receiveAs"] = recipientName;
        described["header"] = Hex(bytes.AsSpan(0, Format.HeaderSize));
        var hopBytes = hop.Serialize();
        described["hop"] = new JsonObject
        {
            ["bytes"] = Hex(hopBytes),
            ["from"] = Hex(hop.From.Encoded),
            ["to"] = Hex(hop.To.Encoded),
            ["commitment"] = Hex(hop.Commitment),
            ["time"] = hop.Time,
            ["stamp"] = new JsonObject
            {
                ["bytes"] = Hex(hopBytes.AsSpan(Size.HopStamp, Size.Stamp)),
                ["kind"] = hop.Stamp.Kind,
                ["memoryKiB"] = hop.Stamp.Params!.MemoryKiB,
                ["passes"] = hop.Stamp.Params.Iterations,
                ["bits"] = hop.Stamp.Params.DifficultyBits,
                ["nonce"] = Hex(hopBytes.AsSpan(Size.HopNonce, 8)),
            },
            ["hash"] = Hex(hop.Hash()),
            ["signedMessage"] = Hex([.. Format.HopTag, .. hop.SignedBytes]),
            ["stampHash"] = Hex(Stamp.Hash(hop.SignedBytes, StampParams.Standard)),
        };
        described["details"] = new JsonObject
        {
            ["bytes"] = Hex(details.Serialize()),
            ["salt"] = Hex(details.Salt),
            ["prev"] = Hex(details.Prev),
            ["volumeHash"] = Hex(details.VolumeHash),
            ["labelHash"] = Hex(details.LabelHash),
        };
        var state = carried.SerializeState(details);
        described["stateBytesSha256"] = Hex(SHA256.HashData(state));
        if (envelope.IsSealed)
        {
            var payload = bytes.AsSpan(Format.HeaderSize + hop.Length).ToArray();
            var ephemeral = payload[..32];
            var recipientX = Primitives.X25519PublicFromEd25519(recipient.Public.Bytes);
            var shared = new byte[32];
            X25519.CalculateAgreement(recipient.X25519Secret(), 0, ephemeral, 0, shared, 0);
            var salt = ephemeral.Concat(recipientX).ToArray();
            var info = Format.SealInfo.ToArray();
            var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, info);
            described["seal"] = new JsonObject
            {
                ["openWith"] = recipientName,
                ["ephemeralPublic"] = Hex(ephemeral),
                ["recipientX25519"] = Hex(recipientX),
                ["shared"] = Hex(shared),
                ["hkdfSalt"] = Hex(salt),
                ["hkdfInfo"] = Hex(info),
                ["key"] = Hex(key),
                ["aad"] = Hex(bytes.AsSpan(0, Format.HeaderSize + hop.Length)),
                ["deflatedStateLength"] = payload.Length - 48,
            };
        }
        return described;
    }

    /// <summary>An open file with its hop re-signed: either with a nonce whose stamp fails, or with the signature spoiled.</summary>
    private static byte[] Resigned(byte[] open, KeyPair from, bool flipSignature)
    {
        var file = (byte[])open.Clone();
        var hop = file.AsSpan(Format.HeaderSize, Size.Hop);
        if (flipSignature)
        {
            hop[Size.HopSigned + 2] ^= 0x01;
            return file;
        }
        ulong nonce = 0;
        do
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(hop.Slice(Size.HopNonce, 8), nonce++);
        } while (Stamp.Check(hop[..Size.HopSigned], StampParams.Standard));
        byte[] message = [.. Format.HopTag, .. hop[..Size.HopSigned]];
        from.Sign(message).CopyTo(hop[(Size.HopSigned + 2)..]);
        return file;
    }

    /// <summary>An open file whose hop is untouched and whose carried details have one salt byte changed.</summary>
    private static byte[] Recommitted(byte[] open)
    {
        var envelope = Envelope.Parse(open);
        var (carried, details) = envelope.OpenCarried(null, 100_000);
        var wrong = details!.Serialize();
        wrong[0] ^= 0x01;
        return Envelope.Build(envelope.Hop!, carried.SerializeState(HopDetails.Parse(wrong)), isSealed: false);
    }

    /// <summary>An open file with a properly made hop whose details name a prev that is not the disk's tip.</summary>
    private static byte[] Unchained(Disk disk, KeyPair from, PublicKey to)
    {
        var details = HopDetails.Create(new byte[32], disk.Volume.Hash(), disk.Label.HashSpan);
        var hop = Hop.Create(from, to, details, Sent, StampParams.Standard, default, null);
        return Envelope.Build(hop, disk.SerializeState(details), isSealed: false);
    }

    /// <summary>
    /// A disk at rest made by alice, handed to a suite 254 key, then by that key to bob. The second hop is stamped
    /// properly, but its "signature" is 64 bytes of nothing, since suite 254 has no algorithms: no reader can check it.
    /// </summary>
    private static byte[] UnknownSuite(KeyPair alice, KeyPair bob)
    {
        var disk = Disk.Mint(alice, now: Minted);
        disk.Volume.SetReadmeText("This disk passed through a key of suite 254.");
        var stranger = new PublicKey(254, SHA256.HashData("floppynet test key suite 254"u8));
        var volumeHash = disk.Volume.Hash();
        var labelHash = disk.Label.Hash();

        var first = HopDetails.Create(disk.Id, volumeHash, labelHash);
        var hop1 = Hop.Create(alice, stranger, first, Sent, StampParams.Standard, default, null).WithDetails(first);

        var second = HopDetails.Create(hop1.Hash(), volumeHash, labelHash);
        var signed = new MemoryStream();
        signed.Write(stranger.Encoded);
        signed.Write(bob.Public.Encoded);
        signed.Write(second.Commitment());
        signed.Write(BitConverter.GetBytes(Sent.AddMinutes(5).ToUnixTimeSeconds()));
        signed.Write(StampValue.Kind1Template(StampParams.Standard));
        var hopBytes = signed.ToArray();
        Stamp.Mine(hopBytes, StampParams.Standard);
        byte[] nothing = [0x40, 0x00, .. SHA256.HashData("suite 254 signature, part 1"u8), .. SHA256.HashData("suite 254 signature, part 2"u8)];
        var hop2 = Hop.Parse([.. hopBytes, .. nothing]).WithDetails(second);

        using var state = new MemoryStream();
        state.Write(disk.Genesis.Serialize());
        state.Write(BitConverter.GetBytes(2u));
        foreach (var hop in new[] { hop1, hop2 })
        {
            state.Write(hop.Serialize());
            state.Write(hop.Details!.Serialize());
        }
        state.Write(disk.Label.Serialize());
        state.Write(disk.Volume.Serialize());
        return Envelope.Build(null, state.ToArray(), isSealed: false);
    }

    private static void Bad(string folder, JsonArray invalid, string file, byte[]? bytes, string receiveAs, string why)
    {
        if (bytes is not null) File.WriteAllBytes(Path.Combine(folder, file), bytes);
        invalid.Add(new JsonObject { ["file"] = file, ["receiveAs"] = receiveAs, ["why"] = why });
    }

    private static JsonObject StampVector(byte[] open)
    {
        var signed = Envelope.Parse(open).Hop!.SignedBytes;
        var hash = Stamp.Hash(signed, StampParams.Standard);
        return new JsonObject
        {
            ["about"] = "A kind 1 stamp: Argon2id version 0x13, memory 32768 KiB, 1 pass, 1 lane, 32-byte output, no secret and no associated data.",
            ["password"] = Hex(signed),
            ["salt"] = Hex("floppynet-stamp3"u8),
            ["hash"] = Hex(hash),
            ["leadingZeroBits"] = Stamp.LeadingZeroBits(hash),
        };
    }

    private static JsonArray BadKeys()
    {
        // Key text for 32 bytes that are not a usable key: the checksum is right, so only the point check refuses them.
        static string Text(byte[] key, byte suite = 1) => KeyText.Encode(Format.PublicKeyPrefix, suite, key);
        var identity = new byte[32];
        identity[0] = 1;                                       // y = 1: the neutral point, order 1
        var orderTwo = new byte[32];
        orderTwo[0] = 0xEC;                                    // y = p - 1: order 2
        for (int i = 1; i < 31; i++) orderTwo[i] = 0xFF;
        orderTwo[31] = 0x7F;
        var notOnCurve = new byte[32];
        notOnCurve[0] = 2;                                     // y = 2 has no x
        var goodText = TestKey("alice").Public.ToString();
        var badChecksum = goodText[..^1] + (goodText[^1] == 'a' ? 'b' : 'a');
        // U+212A KELVIN SIGN in place of a k: only ASCII letters fold, so this is outside the alphabet. The first test key
        // whose text has a k is used.
        var withK = Enumerable.Range(0, 100).Select(i => TestKey(i == 0 ? "alice" : $"kelvin {i}").Public.ToString())
            .First(t => t.IndexOf('k', Format.PublicKeyPrefix.Length) > 0);
        int k = withK.IndexOf('k', Format.PublicKeyPrefix.Length);
        var kelvin = withK[..k] + '\u212A' + withK[(k + 1)..];
        // Suite 1 is only ever written in the short form; the same key in the long form is refused.
        var alice = TestKey("alice").Public.Bytes.ToArray();
        byte[] longBody = [1, .. alice];
        var longChecksum = SHA256.HashData([.. Format.KeyTextTag, .. Encoding.ASCII.GetBytes(Format.PublicKeyPrefix), .. longBody]).AsSpan(0, 2).ToArray();
        var suite1Long = Format.PublicKeyPrefix + Base32.Encode([.. longBody, .. longChecksum]);
        return
        [
            new JsonObject { ["text"] = Text(identity), ["why"] = "the neutral point (small order)" },
            new JsonObject { ["text"] = Text(orderTwo), ["why"] = "a point of order 2 (small order)" },
            new JsonObject { ["text"] = Text(notOnCurve), ["why"] = "not a point on the curve" },
            new JsonObject { ["text"] = badChecksum, ["why"] = "the checksum does not match" },
            new JsonObject { ["text"] = kelvin, ["why"] = "a Kelvin sign (U+212A) where a k belongs; only ASCII letters fold" },
            new JsonObject { ["text"] = Text(alice, 0), ["why"] = "suite 0, which is reserved, in the long form" },
            new JsonObject { ["text"] = suite1Long, ["why"] = "suite 1 in the long form, which is never written; suite 1 keys use the short form" },
            new JsonObject { ["text"] = Text(alice, 254), ["why"] = "a well-formed long-form key of suite 254, which no reader implements", ["unsupported"] = true },
        ];
    }

    private static JsonArray BadSignatures(KeyPair alice)
    {
        var message = "floppynet test message"u8.ToArray();
        var good = alice.Sign(message);
        // S + L: the same signature with a non-canonical S, which a strict verifier refuses.
        var s = new System.Numerics.BigInteger(good.AsSpan(32), isUnsigned: true, isBigEndian: false);
        var l = System.Numerics.BigInteger.Pow(2, 252) + System.Numerics.BigInteger.Parse("27742317777372353535851937790883648493");
        var big = (s + l).ToByteArray(isUnsigned: true, isBigEndian: false);
        var nonCanonical = (byte[])good.Clone();
        Array.Clear(nonCanonical, 32, 32);
        big.CopyTo(nonCanonical, 32);
        return
        [
            new JsonObject { ["publicKey"] = Hex(alice.Public.Bytes), ["message"] = Hex(message), ["signature"] = Hex(good), ["valid"] = true, ["why"] = "a good signature" },
            new JsonObject { ["publicKey"] = Hex(alice.Public.Bytes), ["message"] = Hex(message), ["signature"] = Hex(nonCanonical), ["valid"] = false, ["why"] = "S is not below L (the good signature with L added to S)" },
        ];
    }

    private static byte[] Zip(params (string Name, byte[] Data)[] files)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, data) in files)
            {
                var entry = zip.CreateEntry(name);
                entry.LastWriteTime = Sent;
                using var stream = entry.Open();
                stream.Write(data);
            }
        }
        return buffer.ToArray();
    }

    // ---- checking -------------------------------------------------------------------

    /// <summary>Reads every vector file back and checks it against vectors.json, as a new implementation would.</summary>
    public static void CheckAll(string folder)
    {
        var json = JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "vectors.json")))!;
        var keys = new Dictionary<string, KeyPair>();
        foreach (var (name, node) in json["keys"]!.AsObject())
        {
            var key = KeyPair.ParseSecret((string)node!["secretText"]!);
            Check.Equal((string)node["publicText"]!, key.Public.ToString(), $"{name}'s public key");
            Check.Equal((string)node["encoded"]!, Hex(key.Public.Encoded), $"{name}'s key encoding");
            Check.Equal((string)node["x25519Secret"]!, Hex(key.X25519Secret()), $"{name}'s X25519 secret");
            Check.Equal((string)node["x25519Public"]!, Hex(Primitives.X25519PublicFromEd25519(key.Public.Bytes)), $"{name}'s X25519 public key");
            keys[name] = key;
        }

        foreach (var node in json["disks"]!.AsArray())
        {
            var file = (string)node!["file"]!;
            var bytes = File.ReadAllBytes(Path.Combine(folder, file));
            if (node["wraps"] is { } wraps)
            {
                Check.Bytes(File.ReadAllBytes(Path.Combine(folder, (string)wraps!)), Wrappers.Unwrap(bytes), file);
                continue;
            }
            var envelope = Envelope.Parse(bytes);
            Disk disk;
            if (envelope.InTransit)
            {
                var hop = envelope.Hop!;
                var recipient = keys[(string?)node["receiveAs"] ?? "bob"];
                var hopNode = node["hop"]!;
                var hopBytes = hop.Serialize();
                Check.Equal((string)node["header"]!, Hex(bytes.AsSpan(0, Format.HeaderSize)), $"{file} header");
                Check.Equal((string)hopNode["bytes"]!, Hex(bytes.AsSpan(Format.HeaderSize, hop.Length)), $"{file} hop bytes");
                Check.Equal((string)hopNode["from"]!, Hex(hop.From.Encoded), $"{file} hop from");
                Check.Equal((string)hopNode["to"]!, Hex(hop.To.Encoded), $"{file} hop to");
                Check.Equal((string)hopNode["commitment"]!, Hex(hop.Commitment), $"{file} hop commitment");
                Check.Equal((long)hopNode["time"]!, hop.Time, $"{file} hop time");
                Check.Equal((string)hopNode["stamp"]!["nonce"]!, Hex(hopBytes.AsSpan(Size.HopNonce, 8)), $"{file} hop nonce");
                Check.Equal((int)hopNode["stamp"]!["memoryKiB"]!, hop.Stamp.Params!.MemoryKiB, $"{file} stamp memory");
                Check.Equal((string)hopNode["hash"]!, Hex(hop.Hash()), $"{file} hop hash");
                Check.Equal((string)hopNode["signedMessage"]!, Hex([.. Format.HopTag, .. hop.SignedBytes]), $"{file} signed message");
                Check.True(hop.From.Verify(FromHex((string)hopNode["signedMessage"]!), hop.Signature), $"{file} signature over the signed message");
                Check.Equal((string)hopNode["stampHash"]!, Hex(Stamp.Hash(hop.SignedBytes, StampParams.Standard)), $"{file} stamp");

                // The details are inside the payload: open it as the recipient and compare them field by field.
                var (carried, details) = envelope.OpenCarried(recipient, 100_000);
                var detailsNode = node["details"]!;
                Check.Equal((string)detailsNode["bytes"]!, Hex(details!.Serialize()), $"{file} details");
                Check.Equal((string)detailsNode["salt"]!, Hex(details.Salt), $"{file} details salt");
                Check.Equal((string)detailsNode["prev"]!, Hex(details.Prev), $"{file} details prev");
                Check.Equal((string)detailsNode["volumeHash"]!, Hex(details.VolumeHash), $"{file} details volumeHash");
                Check.Equal((string)detailsNode["labelHash"]!, Hex(details.LabelHash), $"{file} details labelHash");
                Check.Equal(Hex(hop.Commitment), Hex(SHA256.HashData([.. "floppynet/details/v3\0"u8, .. FromHex((string)detailsNode["bytes"]!)])), $"{file} commitment is the hash of the details");
                Check.Equal(Hex(carried.Tip), (string)detailsNode["prev"]!, $"{file} prev is the carried tip");
                Check.Equal((string)node["stateBytesSha256"]!, Hex(SHA256.HashData(carried.SerializeState(details))), $"{file} state");

                if (node["seal"] is { } seal)
                {
                    Check.Equal((string)seal["aad"]!, Hex(bytes.AsSpan(0, Format.HeaderSize + hop.Length)), $"{file} associated data");
                    Check.Equal((string)seal["hkdfInfo"]!, Hex("floppynet/seal/v3"u8), $"{file} HKDF info");
                    var ephemeral = bytes.AsSpan(Format.HeaderSize + hop.Length, 32).ToArray();
                    var sealer = keys[(string)seal["openWith"]!];
                    var shared = new byte[32];
                    X25519.CalculateAgreement(sealer.X25519Secret(), 0, ephemeral, 0, shared, 0);
                    Check.Equal((string)seal["ephemeralPublic"]!, Hex(ephemeral), $"{file} ephemeral key");
                    Check.Equal((string)seal["shared"]!, Hex(shared), $"{file} shared secret");
                    var salt = FromHex((string)seal["hkdfSalt"]!);
                    Check.Equal((string)seal["key"]!, Hex(HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, "floppynet/seal/v3"u8.ToArray())), $"{file} seal key");
                }

                var received = Disk.Receive(bytes, recipient);
                Check.Equal(Hex(hop.Hash()), Hex(received.Chain[^1].Hash()), $"{file} received");
                Check.Bytes(details.Serialize(), received.Chain[^1].Details!.Serialize(), $"{file} received with its details");
                if (envelope.IsSealed && File.Exists(Path.Combine(folder, "received-by-bob.floppy")))
                    Check.Bytes(DiskFile.Load(File.ReadAllBytes(Path.Combine(folder, "received-by-bob.floppy"))).SerializeState(),
                        received.SerializeState(), $"{file} received is received-by-bob.floppy");
                if (!envelope.IsSealed)
                    Check.Bytes(details.Serialize(), Disk.ReadOpenTransit(bytes).Hop.Details!.Serialize(), $"{file} read open");
                disk = carried;
            }
            else
            {
                disk = DiskFile.Load(bytes);
            }
            Check.Equal((string)node["diskId"]!, disk.IdHex, $"{file} disk ID");
            Check.Equal((string)node["holder"]!, Hex(disk.Holder.Encoded), $"{file} holder");
            Check.Equal((string)node["label"]!["recordSha256"]!, Hex(disk.Label.Hash()), $"{file} label");
            Check.Equal((string)node["volume"]!["sha256"]!, Hex(disk.Volume.Hash()), $"{file} volume");
            Check.Equal((string)node["volume"]!["plainText"]!, disk.Volume.ReadmeText, $"{file} README");
            Check.Equal(string.Join(",", node["hops"]!.AsArray().Select(h => (string)h!)),
                string.Join(",", disk.Chain.Select(h => Hex(h.Hash()))), $"{file} hops");
        }

        foreach (var node in json["unsupported"]!.AsArray())
        {
            var file = (string)node!["file"]!;
            var bytes = File.ReadAllBytes(Path.Combine(folder, file));
            Envelope.Parse(bytes);
            Check.Throws(DiskError.Unsupported, () => DiskFile.Load(bytes));
        }

        foreach (var node in json["invalid"]!.AsArray())
        {
            var file = (string)node!["file"]!;
            var who = keys[(string)node["receiveAs"]!];
            var bytes = Wrappers.Unwrap(File.ReadAllBytes(Path.Combine(folder, file)));
            // The error kinds are this library's; the vectors only say that each file is refused.
            DiskError? expected = file switch
            {
                "bad-tampered.floppy" => DiskError.CannotOpen,
                "bad-signature.floppy" => DiskError.BadSignature,
                "bad-stamp.floppy" => DiskError.BadStamp,
                "bad-old-label.floppy" => DiskError.BadLabel,
                "bad-commitment.floppy" => DiskError.Tampered,
                "bad-prev.floppy" => DiskError.BrokenChain,
                _ => null,
            };
            if (expected is { } error)
                Check.Throws(error, () => Disk.Receive(bytes, who));
            else
                Check.Rejects(() => Disk.Receive(bytes, who), $"{file} is refused when {(string)node["receiveAs"]!} receives it");
        }

        var stamp = json["stamp"]!;
        Check.Equal((string)stamp["hash"]!, Hex(Stamp.Hash(FromHex((string)stamp["password"]!), StampParams.Standard)), "stamp vector");

        foreach (var node in json["badKeys"]!.AsArray())
        {
            var text = (string)node!["text"]!;
            Check.Throws((bool?)node["unsupported"] == true ? DiskError.Unsupported : DiskError.BadKey, () => PublicKey.Parse(text));
        }

        foreach (var node in json["badSignatures"]!.AsArray())
        {
            var key = new PublicKey(FromHex((string)node!["publicKey"]!));
            Check.Equal((bool)node["valid"]!, key.Verify(FromHex((string)node["message"]!), FromHex((string)node["signature"]!)), (string)node["why"]!);
        }
    }
}
