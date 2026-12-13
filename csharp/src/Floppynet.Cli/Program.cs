using System.Diagnostics;
using System.Globalization;
using Floppynet;
using Floppynet.Cli;

return Cli.Run(args);

internal static class Cli
{
    private const string Usage = """
        floppy - virtual 3.5" diskettes

        Identity
          floppy keygen [--force]                 make your key
          floppy keygen --out <keyfile>           make a key in a file of its own, for reply --as
          floppy whoami                           print your public key, to give to people
          floppy contact add <name> <key>         remember whose key that is
          floppy contact rm <name>
          floppy contact list

        A disk you hold
          floppy mint <disk> [--label <png> | --fill <rrggbb>]
          floppy info <disk>
          floppy read <disk> [--rtf <out.rtf>]    the README, then what is attached
          floppy write <disk> (--text <words> | --file <text file> | --rtf <rtf file> | --clear)
          floppy attach <disk> <file>... [--as <name>]
          floppy detach <disk> <name>...
          floppy save <disk> <name> [--out <path>] [--force]
          floppy extract <disk> <folder> [--force] copy every attachment out
          floppy erase <disk>                     README and attachments; label and history stay
          floppy label set <disk> (--png <file> | --fill <rrggbb>)
          floppy label get <disk> <out.png>
          floppy label template <out.png>

        Passing it on
          floppy send <disk> <contact|key> [--open] [--text] [--out <file>] [--keep]
          floppy receive <file> [--out <disk>] [--stranger] [--fast] [--keep]
          floppy reply <file> [--as <keyfile>] [--line <words>] [--open] [--keep]
                                                  take in a disk, add one line, send it back

        A disk can also arrive as text (--text writes one) or inside a zip. Every command reads all three.

        History
          floppy chain <disk>                     everyone who has held it
          floppy verify <file> [--fast]           check everything that can be checked
          floppy fork <disk> <disk>               were these two signed over from the same point?

        Your contacts live in $FLOPPYNET_HOME, or ~/.floppynet. Your secret key lives with them, except without
        $FLOPPYNET_HOME on Windows, where it is in Windows Credential Manager, and on macOS, where it is in the
        login keychain, as the app keeps it.
        """;

    private const int ExitOk = 0, ExitError = 1, ExitUsage = 2, ExitFork = 3;

    private static readonly Home Home = new();

    public static int Run(string[] args)
    {
        try
        {
            return Dispatch(args);
        }
        catch (UsageError e)
        {
            Console.Error.WriteLine($"floppy: {e.Message}");
            Console.Error.WriteLine("Run \"floppy help\" for the list of commands.");
            return ExitUsage;
        }
        catch (Exception e) when (e is UserError or FloppynetException or FormatException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"floppy: {e.Message}");
            return ExitError;
        }
    }

    private static int Dispatch(string[] args)
    {
        if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
        {
            Console.WriteLine(Usage);
            return ExitOk;
        }
        var rest = args[1..];
        switch (args[0])
        {
            case "keygen": return Keygen(rest);
            case "whoami": return WhoAmI(rest);
            case "contact": return Contact(rest);
            case "mint": return Mint(rest);
            case "info": return Info(rest);
            case "read": return Read(rest);
            case "write": return Write(rest);
            case "attach": return Attach(rest);
            case "detach": return Detach(rest);
            case "save": return Save(rest);
            case "extract": return Extract(rest);
            case "erase": return Erase(rest);
            case "label": return LabelCommand(rest);
            case "send": return Send(rest);
            case "receive": return Receive(rest);
            case "reply": return Reply(rest);
            case "chain": return Chain(rest);
            case "verify": return Verify(rest);
            case "fork": return ForkCommand(rest);
            default: throw new UsageError($"\"{args[0]}\" is not a command.");
        }
    }

    // ---- identity -----------------------------------------------------------------

    private static int Keygen(string[] args)
    {
        var a = Args.Parse(args, flags: ["--force"], values: ["--out"]);
        a.Expect(0);
        if (a.Value("--out") is { } path)
        {
            if (File.Exists(path) && !a.Has("--force")) throw new UserError($"{path} already exists. Pass --force to replace it.");
            var made = KeyPair.Generate();
            File.WriteAllText(path, made.ToSecretString() + "\n");
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            Console.WriteLine($"{path}: a secret key. Its public key, to give to people:");
            Console.WriteLine($"  {made.Public}");
            return ExitOk;
        }
        var key = Home.CreateKey(a.Has("--force"));
        Console.WriteLine("Your public key. Give it to anyone you want disks from:");
        Console.WriteLine($"  {key.Public}");
        Console.WriteLine($"Your secret key is in {Home.Store.Where}. Whoever has it holds your disks.");
        return ExitOk;
    }

    private static int WhoAmI(string[] args)
    {
        Args.Parse(args).Expect(0);
        Console.WriteLine(Home.Key().Public);
        return ExitOk;
    }

    private static int Contact(string[] args)
    {
        if (args.Length == 0) throw new UsageError("contact needs add, rm or list.");
        var a = Args.Parse(args[1..]);
        var contacts = Home.Contacts();
        switch (args[0])
        {
            case "add":
                a.Expect(2);
                var key = PublicKey.Parse(a[1]);
                if (a[0].Contains('\t') || a[0].StartsWith(Format.PublicKeyPrefix, StringComparison.OrdinalIgnoreCase))
                    throw new UserError("Pick a plain name for the contact.");
                contacts[a[0]] = key;
                Home.SaveContacts(contacts);
                Console.WriteLine($"{a[0]} is {key.ToShortString()}");
                return ExitOk;
            case "rm":
                a.Expect(1);
                if (!contacts.Remove(a[0])) throw new UserError($"There is no contact called \"{a[0]}\".");
                Home.SaveContacts(contacts);
                return ExitOk;
            case "list":
                a.Expect(0);
                foreach (var (name, k) in contacts) Console.WriteLine($"{name,-16} {k}");
                return ExitOk;
            default:
                throw new UsageError("contact needs add, rm or list.");
        }
    }

    // ---- a disk you hold ------------------------------------------------------------

    private static int Mint(string[] args)
    {
        var a = Args.Parse(args, values: ["--label", "--fill"]);
        a.Expect(1);
        if (File.Exists(a[0])) throw new UserError($"{a[0]} already exists.");
        var me = Home.Key();
        var pixels = LabelPixelsFrom(a.Value("--label"), a.Value("--fill"));
        var disk = pixels is null ? Disk.Mint(me) : Disk.Mint(me, pixels);
        WriteAtomic(a[0], DiskFile.Save(disk));
        Console.WriteLine($"Made disk {ShortId(disk)}: blank, {Format.ContentCapBytes:N0} bytes free.");
        return ExitOk;
    }

    private static int Info(string[] args)
    {
        var a = Args.Parse(args);
        a.Expect(1);
        var file = ReadFile(a[0]);
        var envelope = Envelope.Parse(file);
        if (!envelope.InTransit)
        {
            PrintDisk(DiskFile.Load(file, VerifyOptions.Reload), "at rest");
            return ExitOk;
        }

        var hop = envelope.Hop!;
        var (signature, stamp) = envelope.CheckOutside();
        Row("State", envelope.IsSealed ? "in transit, sealed" : "in transit, open");
        Row("From", Describe(hop.From));
        Row("To", Describe(hop.To));
        Row("Sent", When(hop.Time) + " (sender's claim)");
        Row("Signature", signature ? "valid" : "NOT VALID");
        Row("Stamp", stamp ? "valid" : "NOT STAMPED");
        Row("File size", $"{file.Length:N0} bytes");
        if (!envelope.IsSealed)
        {
            var (carried, _) = Disk.ReadOpenTransit(file, new VerifyOptions { Stamps = StampCheck.Latest });
            Row("Disk", ShortId(carried));
            Row("Contents", Summary(carried.Volume));
        }
        else if (Home.KeyOrNull() is { } me && me.Public.Equals(hop.To))
        {
            Console.WriteLine($"Sealed to you. To take it: floppy receive {a[0]}");
        }
        else
        {
            Console.WriteLine("Sealed. Only its recipient can see inside.");
        }
        return signature && stamp ? ExitOk : ExitError;
    }

    private static int Read(string[] args)
    {
        var a = Args.Parse(args, values: ["--rtf"]);
        a.Expect(1);
        var volume = LoadReadable(a[0]).Disk.Volume;
        if (a.Value("--rtf") is { } rtfOut)
        {
            File.WriteAllBytes(rtfOut, volume.Readme.ToArray());
            Console.WriteLine($"{rtfOut} ({volume.Readme.Length:N0} bytes)");
            return ExitOk;
        }
        if (volume.Readme.Length > 0)
        {
            Console.WriteLine(volume.ReadmeText);
            Console.WriteLine();
        }
        foreach (var e in volume.Entries)
            Console.WriteLine($"{e.Data.Length.ToString("N0", CultureInfo.InvariantCulture),10}  {When(e.Modified)}  {e.Name}");
        Console.WriteLine(Summary(volume));
        return ExitOk;
    }

    private static int Write(string[] args)
    {
        var a = Args.Parse(args, flags: ["--clear"], values: ["--text", "--file", "--rtf"]);
        a.Expect(1);
        int given = new[] { a.Has("--clear"), a.Value("--text") is not null, a.Value("--file") is not null, a.Value("--rtf") is not null }.Count(x => x);
        if (given != 1) throw new UsageError("Give exactly one of --text, --file, --rtf or --clear.");
        var disk = LoadMine(a[0]);
        if (a.Has("--clear")) disk.Volume.SetReadme(ReadOnlySpan<byte>.Empty);
        else if (a.Value("--text") is { } words) disk.Volume.SetReadmeText(words);
        else if (a.Value("--file") is { } textFile) disk.Volume.SetReadmeText(File.ReadAllText(textFile));
        else disk.Volume.SetReadme(File.ReadAllBytes(a.Value("--rtf")!));
        WriteAtomic(a[0], DiskFile.Save(disk));
        Console.WriteLine(Summary(disk.Volume));
        return ExitOk;
    }

    private static int Attach(string[] args)
    {
        var a = Args.Parse(args, values: ["--as"]);
        a.ExpectAtLeast(2);
        var rename = a.Value("--as");
        if (rename is not null && a.Count != 2) throw new UsageError("--as renames one file; give exactly one file with it.");
        var disk = LoadMine(a[0]);

        for (int i = 1; i < a.Count; i++)
        {
            var source = a[i];
            if (Directory.Exists(source))
                throw new UserError($"{source} is a folder. A disk has no folders: attach an archive of it instead.");
            if (!File.Exists(source))
                throw new UserError($"{source} does not exist.");
            disk.Volume.Put(rename ?? Path.GetFileName(source), File.ReadAllBytes(source), File.GetLastWriteTimeUtc(source));
        }
        WriteAtomic(a[0], DiskFile.Save(disk));
        int added = a.Count - 1;
        Console.WriteLine($"Attached {added} file{(added == 1 ? "" : "s")}. {Summary(disk.Volume)}");
        return ExitOk;
    }

    private static int Detach(string[] args)
    {
        var a = Args.Parse(args);
        a.ExpectAtLeast(2);
        var disk = LoadMine(a[0]);
        for (int i = 1; i < a.Count; i++)
        {
            if (!disk.Volume.Remove(a[i]))
                throw new UserError($"There is no \"{a[i]}\" attached to the disk.");
        }
        WriteAtomic(a[0], DiskFile.Save(disk));
        Console.WriteLine(Summary(disk.Volume));
        return ExitOk;
    }

    private static int Save(string[] args)
    {
        var a = Args.Parse(args, flags: ["--force"], values: ["--out"]);
        a.Expect(2);
        var entry = LoadReadable(a[0]).Disk.Volume.Find(a[1])
            ?? throw new UserError($"There is no \"{a[1]}\" attached to the disk.");
        var target = a.Value("--out") ?? SafeName(a[1]);
        if (File.Exists(target) && !a.Has("--force")) throw new UserError($"{target} already exists. Pass --force to replace it.");
        File.WriteAllBytes(target, entry.Data.ToArray());
        File.SetLastWriteTimeUtc(target, DateTimeOffset.FromUnixTimeSeconds(ClampTime(entry.Modified)).UtcDateTime);
        Console.WriteLine($"{target} ({entry.Data.Length:N0} bytes)");
        return ExitOk;
    }

    private static int Extract(string[] args)
    {
        var a = Args.Parse(args, flags: ["--force"]);
        a.Expect(2);
        var volume = LoadReadable(a[0]).Disk.Volume;
        var root = Path.GetFullPath(a[1]);
        Directory.CreateDirectory(root);
        // Work out every target first, so a name this system cannot hold stops the whole thing before anything is written.
        var targets = volume.Entries.Select(e => (Entry: e, Target: SafeTarget(root, e.Name))).ToList();
        foreach (var (_, target) in targets)
        {
            if (File.Exists(target) && !a.Has("--force"))
                throw new UserError($"{target} already exists. Pass --force to replace files.");
        }
        foreach (var (entry, target) in targets)
        {
            File.WriteAllBytes(target, entry.Data.ToArray());
            File.SetLastWriteTimeUtc(target, DateTimeOffset.FromUnixTimeSeconds(ClampTime(entry.Modified)).UtcDateTime);
        }
        Console.WriteLine($"Copied {targets.Count} {(targets.Count == 1 ? "file" : "files")} to {root}");
        return ExitOk;
    }

    private static int Erase(string[] args)
    {
        var a = Args.Parse(args);
        a.Expect(1);
        var disk = LoadMine(a[0]);
        disk.Volume.Clear();
        WriteAtomic(a[0], DiskFile.Save(disk));
        Console.WriteLine("Erased: no README, nothing attached. The label and the history stay.");
        return ExitOk;
    }

    private static int LabelCommand(string[] args)
    {
        if (args.Length == 0) throw new UsageError("label needs set, get or template.");
        switch (args[0])
        {
            case "set":
            {
                var a = Args.Parse(args[1..], values: ["--png", "--fill"]);
                a.Expect(1);
                var pixels = LabelPixelsFrom(a.Value("--png"), a.Value("--fill"))
                    ?? throw new UsageError("label set needs --png <file> or --fill <rrggbb>.");
                var disk = LoadMine(a[0]);
                disk.SetLabel(Home.Key(), pixels);
                WriteAtomic(a[0], DiskFile.Save(disk));
                Console.WriteLine("New label on. The old one is gone.");
                return ExitOk;
            }
            case "get":
            {
                var a = Args.Parse(args[1..]);
                a.Expect(2);
                var disk = LoadReadable(a[0]).Disk;
                File.WriteAllBytes(a[1], Png.Encode(Format.LabelWidth, Format.LabelHeight, disk.Label.Pixels));
                Console.WriteLine($"{a[1]} (label set by {Home.Name(disk.Label.Setter)})");
                return ExitOk;
            }
            case "template":
            {
                var a = Args.Parse(args[1..]);
                a.Expect(1);
                File.WriteAllBytes(a[0], Png.Encode(Format.LabelWidth, Format.LabelHeight, LabelTemplate()));
                Console.WriteLine($"{a[0]}: {Format.LabelWidth}x{Format.LabelHeight}. Top {Format.LabelBackRows} rows wrap onto the back, " +
                                  $"the next {Format.LabelEdgeRows} are the top edge, the bottom {Format.LabelFrontRows} are the front.");
                return ExitOk;
            }
            default:
                throw new UsageError("label needs set, get or template.");
        }
    }

    // ---- passing it on ---------------------------------------------------------------

    private static int Send(string[] args)
    {
        var a = Args.Parse(args, flags: ["--open", "--keep", "--text"], values: ["--out"]);
        a.Expect(2);
        var me = Home.Key();
        var disk = LoadMine(a[0]);
        var to = Home.Resolve(a[1]);
        var toName = Home.Name(to);

        var target = a.Value("--out")
            ?? TransitName(a[0], Home.Contacts().Any(c => c.Value.Equals(to)) ? toName : to.ToString()[Format.PublicKeyPrefix.Length..][..8])
               + (a.Has("--text") ? ".txt" : "");
        if (File.Exists(target)) throw new UserError($"{target} already exists.");

        long tries = 0;
        var clock = Stopwatch.StartNew();
        Console.Error.Write("Stamping");
        var file = disk.Send(me, to, new SendOptions
        {
            Sealed = !a.Has("--open"),
            StampTries = new Progress(n =>
            {
                tries = n;
                Console.Error.Write('.');
            }),
        });
        Console.Error.WriteLine();
        WriteAtomic(target, a.Has("--text") ? System.Text.Encoding.ASCII.GetBytes(Wrappers.Armor(file)) : file);
        Console.WriteLine($"Stamped in {clock.Elapsed.TotalSeconds:F1} s ({tries} {(tries == 1 ? "try" : "tries")}).");
        Console.WriteLine($"{target}: {(a.Has("--open") ? "open, readable by anyone who sees it" : $"sealed to {toName}")}, {file.Length:N0} bytes.");
        Console.WriteLine("Get that file to them any way you like.");

        if (a.Has("--keep"))
        {
            Console.WriteLine($"Kept {a[0]}. It is now a copy. Sending it again would fork the disk, and the fork would carry your signature.");
        }
        else
        {
            File.Delete(a[0]);
            Console.WriteLine($"Removed {a[0]}: the disk has left your hands.");
        }
        return ExitOk;
    }

    private static int Receive(string[] args)
    {
        var a = Args.Parse(args, flags: ["--stranger", "--fast", "--keep"], values: ["--out"]);
        a.Expect(1);
        var me = Home.Key();
        var file = ReadFile(a[0]);
        var envelope = Envelope.Parse(file);
        var hop = envelope.Hop ?? throw new UserError("That disk is not in transit. There is nothing to receive.");
        if (!hop.To.Equals(me.Public))
            throw new UserError($"That disk is addressed to {Home.Name(hop.To)}, not to you.");
        if (!Home.Knows(hop.From) && !a.Has("--stranger"))
            throw new UserError("That disk is from a key you don't know:\n" +
                                $"  {hop.From}\n" +
                                "If you know whose it is: floppy contact add <name> <key>\n" +
                                "To open it anyway: floppy receive --stranger");

        var disk = Disk.Receive(file, me, new VerifyOptions { Stamps = a.Has("--fast") ? StampCheck.Latest : StampCheck.All });
        var target = a.Value("--out") ?? RestName(a[0], disk);
        if (File.Exists(target)) throw new UserError($"{target} already exists. Choose another name with --out.");
        WriteAtomic(target, DiskFile.Save(disk));
        if (!a.Has("--keep")) File.Delete(a[0]);

        Console.WriteLine($"{target}: disk {ShortId(disk)} from {Home.Name(hop.From)}. It is yours now.");
        Console.WriteLine($"{Summary(disk.Volume)} {disk.Chain.Count} {(disk.Chain.Count == 1 ? "hop" : "hops")} of history.");
        return ExitOk;
    }

    /// <summary>
    /// Takes in a disk sent to this identity (or the one in --as), adds one line to its README, and sends it straight
    /// back to whoever sent it: their key is on the outside. Disks from strangers are answered too. No copy is kept.
    /// </summary>
    private static int Reply(string[] args)
    {
        var a = Args.Parse(args, flags: ["--open", "--keep"], values: ["--as", "--line"]);
        a.Expect(1);
        var me = a.Value("--as") is { } keyFile
            ? File.Exists(keyFile) ? KeyPair.ParseKeptSecret(File.ReadAllText(keyFile), out _) : throw new UserError($"{keyFile} does not exist.")
            : Home.Key();
        var file = ReadFile(a[0]);
        var hop = Envelope.Parse(file).Hop ?? throw new UserError("That disk is not in transit. There is nothing to reply to.");
        if (!hop.To.Equals(me.Public))
            throw new UserError($"That disk is addressed to {Home.Name(hop.To)}, not to {(a.Has("--as") ? "the key in " + a.Value("--as") : "you")}.");

        var disk = Disk.Receive(file, me, new VerifyOptions { Stamps = StampCheck.Latest });
        var line = a.Value("--line") ?? $"Got it on {DateTime.Now.ToString("d MMM yyyy 'at' HH:mm", CultureInfo.InvariantCulture)} and sent it back.";
        disk.Volume.SetReadme(AddLine(disk.Volume.Readme.Span, line));

        var target = TransitName(RestName(a[0], disk), Home.Contacts().Any(c => c.Value.Equals(hop.From)) ? Home.Name(hop.From) : hop.From.ToString()[Format.PublicKeyPrefix.Length..][..8]);
        if (File.Exists(target)) throw new UserError($"{target} already exists.");
        Console.Error.Write("Stamping");
        var reply = disk.Send(me, hop.From, new SendOptions { Sealed = !a.Has("--open"), StampTries = new Progress(_ => Console.Error.Write('.')) });
        Console.Error.WriteLine();
        WriteAtomic(target, reply);
        if (!a.Has("--keep")) File.Delete(a[0]);
        Console.WriteLine($"{target}: disk {ShortId(disk)} back to {Home.Name(hop.From)}, {(a.Has("--open") ? "open" : "sealed to them")}, with \"{line}\" added.");
        return ExitOk;
    }

    /// <summary>A README with one more line at the end. A styled README keeps its styling; the line is plain.</summary>
    private static byte[] AddLine(ReadOnlySpan<byte> readme, string line)
    {
        if (readme.IsEmpty) return Rtf.FromPlainText(line);
        var rtf = System.Text.Encoding.Latin1.GetString(readme);
        int close = rtf.LastIndexOf('}');
        if (close < 0) return Rtf.FromPlainText(Rtf.ToPlainText(readme) + "\n" + line);
        var added = new System.Text.StringBuilder();
        if (!rtf[..close].TrimEnd().EndsWith("\\par", StringComparison.Ordinal)) added.Append("\\par\n");
        added.Append("\\pard\\plain ");
        Rtf.AppendEscaped(added, line);
        added.Append("\\par\n");
        return System.Text.Encoding.Latin1.GetBytes(rtf.Insert(close, added.ToString()));
    }

    // ---- history -------------------------------------------------------------------

    private static int Chain(string[] args)
    {
        var a = Args.Parse(args);
        a.Expect(1);
        var (disk, pending) = LoadReadable(a[0]);
        var custody = disk.Custody();
        Console.WriteLine($"Disk {ShortId(disk)}");
        Console.WriteLine($"{"#",3}  {"holder",-22} {"from",-22} {"since (as claimed)",-22} sender changed");
        for (int i = 0; i < custody.Count; i++)
        {
            var c = custody[i];
            Console.WriteLine($"{i,3}  {Home.Name(c.Holder),-22} {(c.ReceivedFrom is null ? "(made it)" : Home.Name(c.ReceivedFrom)),-22} {When(c.Since),-22} {Changes(c)}");
        }
        if (pending is not null)
        {
            var details = pending.Details!; // a pending hop comes from an open file, whose details are inside
            bool contents = !details.VolumeHash.SequenceEqual(disk.Chain.Count == 0 ? Volume.EmptyHash : disk.Chain[^1].Details!.VolumeHash);
            bool? label = disk.Chain.Count == 0 ? null : !details.LabelHash.SequenceEqual(disk.Chain[^1].Details!.LabelHash);
            var entry = new CustodyEntry(pending.To, pending.Time, pending.From, contents, label);
            Console.WriteLine($"{"->",3}  {Home.Name(pending.To),-22} {Home.Name(pending.From),-22} {When(pending.Time),-22} {Changes(entry)}  (in transit)");
        }
        int setBy = disk.LabelSetByCustodyIndex;
        Console.WriteLine($"Label set by {Home.Name(disk.Label.Setter)} (#{setBy}).");
        return ExitOk;
    }

    private static int Verify(string[] args)
    {
        var a = Args.Parse(args, flags: ["--fast"]);
        a.Expect(1);
        var file = ReadFile(a[0]);
        var options = new VerifyOptions { Stamps = a.Has("--fast") ? StampCheck.Latest : StampCheck.All };
        var envelope = Envelope.Parse(file);
        string stamps = a.Has("--fast") ? "the latest stamp" : "every stamp";

        if (!envelope.InTransit)
        {
            var disk = DiskFile.Load(file, options);
            Console.WriteLine($"OK. Disk {ShortId(disk)}: the maker's signature, {disk.Chain.Count} {(disk.Chain.Count == 1 ? "hop" : "hops")}, {stamps} and the label all check out.");
            Console.WriteLine("The contents of a disk at rest are not signed. They are signed when it is sent.");
            return ExitOk;
        }

        var (signature, stamp) = envelope.CheckOutside();
        if (!signature) throw new UserError("NOT VALID: the sender's signature on the envelope does not check out.");
        if (!stamp) throw new UserError("NOT VALID: the envelope is not stamped.");
        if (!envelope.IsSealed)
        {
            var (carried, hop) = Disk.ReadOpenTransit(file, options);
            Console.WriteLine($"OK. Disk {ShortId(carried)} in transit from {Home.Name(hop.From)} to {Home.Name(hop.To)}: envelope, history, {stamps}, label and contents all check out.");
        }
        else if (Home.KeyOrNull() is { } me && me.Public.Equals(envelope.Hop!.To))
        {
            var disk = Disk.Receive(file, me, options); // a dry run: nothing is written
            Console.WriteLine($"OK. Disk {ShortId(disk)}, sealed to you: envelope, history, {stamps}, label and contents all check out.");
        }
        else
        {
            Console.WriteLine("OK from the outside: the sender's signature and the stamp check out. It is sealed, so that is all anyone but the recipient can check.");
        }
        return ExitOk;
    }

    private static int ForkCommand(string[] args)
    {
        var a = Args.Parse(args);
        a.Expect(2);
        var (first, firstPending) = LoadReadable(a[0]);
        var (second, secondPending) = LoadReadable(a[1]);
        if (!first.Id.SequenceEqual(second.Id))
            throw new UserError("Those are two different disks, so there is nothing to compare.");

        var one = first.Chain.ToList();
        if (firstPending is not null) one.Add(firstPending);
        var two = second.Chain.ToList();
        if (secondPending is not null) two.Add(secondPending);

        var fork = Forks.Find(one, two);
        if (fork is null)
        {
            Console.WriteLine(one.Count == two.Count
                ? "No fork. Both have the same history."
                : $"No fork. {(one.Count < two.Count ? a[0] : a[1])} is an older copy of the same history.");
            return ExitOk;
        }
        Console.WriteLine($"FORK. Disk {ShortId(first)} was signed over twice at hop {fork.HopNumber} by {Describe(fork.By)}.");
        Console.WriteLine($"  {a[0]}: to {Home.Name(fork.First.To)}, {When(fork.First.Time)}");
        Console.WriteLine($"  {a[1]}: to {Home.Name(fork.Second.To)}, {When(fork.Second.Time)}");
        Console.WriteLine("Both hops carry that key's signature and start from the same point. The pair is the proof.");
        return ExitFork;
    }

    // ---- helpers -------------------------------------------------------------------

    /// <summary>A disk at rest, or one sent open. For anything that only reads.</summary>
    private static (Disk Disk, Hop? Pending) LoadReadable(string path)
    {
        var file = ReadFile(path);
        var envelope = Envelope.Parse(file);
        if (!envelope.InTransit)
            return (DiskFile.Load(file, VerifyOptions.Reload), null);
        if (envelope.IsSealed)
            throw new UserError(Home.KeyOrNull() is { } me && me.Public.Equals(envelope.Hop!.To)
                ? $"That disk is sealed to you and still in its envelope. First: floppy receive {path}"
                : "That disk is sealed. Only its recipient can see inside.");
        var (carried, hop) = Disk.ReadOpenTransit(file, new VerifyOptions { Stamps = StampCheck.Latest });
        return (carried, hop);
    }

    /// <summary>A disk at rest that you hold. For anything that changes it.</summary>
    private static Disk LoadMine(string path)
    {
        var me = Home.Key();
        var file = ReadFile(path);
        if (Envelope.Parse(file).InTransit)
            throw new UserError($"That disk is in transit. If it is for you: floppy receive {path}");
        var disk = DiskFile.Load(file, VerifyOptions.Reload);
        if (!disk.Holder.Equals(me.Public))
            throw new UserError($"That disk is held by {Home.Name(disk.Holder)}. You can read this copy, but only its holder can change it or pass it on.");
        return disk;
    }

    private static byte[] ReadFile(string path)
    {
        if (!File.Exists(path)) throw new UserError($"{path} does not exist.");
        return Wrappers.Unwrap(File.ReadAllBytes(path)); // a raw disk file, one in a zip, or one as text
    }

    private static void WriteAtomic(string path, byte[] bytes)
    {
        var full = Path.GetFullPath(path);
        var temporary = full + ".tmp-" + Environment.ProcessId;
        File.WriteAllBytes(temporary, bytes);
        File.Move(temporary, full, overwrite: true);
    }

    private static void PrintDisk(Disk disk, string state)
    {
        Row("Disk", ShortId(disk));
        Row("State", state);
        Row("Holder", Describe(disk.Holder));
        Row("Maker", Describe(disk.Maker));
        int setBy = disk.LabelSetByCustodyIndex;
        int since = disk.Chain.Count - setBy;
        Row("Label", $"set by {Home.Name(disk.Label.Setter)}" + (since == 0 ? "" : $", untouched for {since} {(since == 1 ? "hop" : "hops")} since"));
        Row("Contents", Summary(disk.Volume));
        Row("History", $"{disk.Chain.Count} {(disk.Chain.Count == 1 ? "hop" : "hops")}, made {When(disk.Genesis.Time)}");
    }

    private static void Row(string name, string value) => Console.WriteLine($"{name,-10} {value}");

    private static string Describe(PublicKey key)
    {
        var name = Home.Name(key);
        return name == key.ToShortString() ? key.ToString() : $"{name} ({key.ToShortString()})";
    }

    private static string Summary(Volume volume)
    {
        string N(int n) => n.ToString("N0", CultureInfo.InvariantCulture);
        string readme = volume.Readme.Length == 0 ? "No README" : $"A README of {N(volume.Readme.Length)} bytes";
        return $"{readme}, {volume.Count} {(volume.Count == 1 ? "attachment" : "attachments")}, {N(volume.UsedBytes)} bytes used, {N(volume.FreeBytes)} free.";
    }

    private static string Changes(CustodyEntry entry)
    {
        if (entry.ReceivedFrom is null) return "";
        var changed = new List<string>();
        if (entry.SenderChangedContents == true) changed.Add("contents");
        if (entry.SenderChangedLabel == true) changed.Add("label");
        return changed.Count == 0 ? "nothing" : string.Join(", ", changed);
    }

    private static string ShortId(Disk disk) => disk.IdHex[..16];

    private static long ClampTime(long unixSeconds) =>
        Math.Clamp(unixSeconds, 0, 253_402_300_799); // year 9999: a claimed time can be any 64-bit number

    private static string When(long unixSeconds)
    {
        if (unixSeconds < 0 || unixSeconds > 253_402_300_799) return $"(time {unixSeconds})";
        return DateTimeOffset.FromUnixTimeSeconds(unixSeconds).ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
    }

    private static string TransitName(string diskPath, string recipient)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(diskPath))!;
        var stem = Path.GetFileName(diskPath);
        if (stem.EndsWith(Format.FileExtension, StringComparison.OrdinalIgnoreCase)) stem = stem[..^Format.FileExtension.Length];
        return Path.Combine(folder, $"{stem}.to-{SafeName(recipient)}{Format.FileExtension}");
    }

    private static string RestName(string transitPath, Disk disk)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(transitPath))!;
        var stem = Path.GetFileName(transitPath);
        foreach (var wrapper in new[] { ".zip", ".txt" })
            if (stem.EndsWith(wrapper, StringComparison.OrdinalIgnoreCase)) stem = stem[..^wrapper.Length];
        if (stem.EndsWith(Format.FileExtension, StringComparison.OrdinalIgnoreCase)) stem = stem[..^Format.FileExtension.Length];
        int marker = stem.LastIndexOf(".to-", StringComparison.Ordinal);
        stem = marker > 0 ? stem[..marker] : $"disk-{disk.IdHex[..8]}";
        return Path.Combine(folder, stem + Format.FileExtension);
    }

    /// <summary>A single file name this system can hold, or an error.</summary>
    private static string SafeName(string segment)
    {
        if (segment.Length == 0 || segment is "." or ".." || segment.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0
            || segment.IndexOfAny(['/', '\\', ':']) >= 0 && OperatingSystem.IsWindows())
            throw new UserError($"\"{segment}\" cannot be used as a file name on this system.");
        if (segment.Contains('/') || segment.Contains('\\'))
            throw new UserError($"\"{segment}\" cannot be used as a file name on this system.");
        return segment;
    }

    /// <summary>Where an entry lands under a folder. Refuses anything that would land outside it.</summary>
    private static string SafeTarget(string root, string name)
    {
        var target = Path.GetFullPath(Path.Combine(root, SafeName(name)));
        var prefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
        if (!target.StartsWith(prefix, StringComparison.Ordinal))
            throw new UserError($"\"{name}\" would be written outside {root}.");
        return target;
    }

    private static byte[]? LabelPixelsFrom(string? pngPath, string? fill)
    {
        if (pngPath is not null && fill is not null)
            throw new UsageError("Give a PNG or a fill colour for the label, not both.");
        if (fill is not null)
        {
            var hex = fill.TrimStart('#');
            if (hex.Length != 6 || !int.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int rgb))
                throw new UserError("A fill colour is six hex digits, like ffcc00.");
            var pixels = new byte[Format.LabelPixelBytes];
            for (int i = 0; i < pixels.Length; i += 3)
            {
                pixels[i] = (byte)(rgb >> 16);
                pixels[i + 1] = (byte)(rgb >> 8);
                pixels[i + 2] = (byte)rgb;
            }
            return pixels;
        }
        if (pngPath is not null)
        {
            if (!File.Exists(pngPath)) throw new UserError($"{pngPath} does not exist.");
            var (width, height, pixels) = Png.Decode(File.ReadAllBytes(pngPath));
            if (width != Format.LabelWidth || height != Format.LabelHeight)
                throw new UserError($"A label is {Format.LabelWidth}x{Format.LabelHeight} pixels; {pngPath} is {width}x{height}. " +
                                    "\"floppy label template\" writes a blank one to draw on.");
            return pixels;
        }
        return null;
    }

    /// <summary>White front, tinted edge and back flap, with a line where the sticker folds.</summary>
    private static byte[] LabelTemplate()
    {
        var pixels = new byte[Format.LabelPixelBytes];
        for (int y = 0; y < Format.LabelHeight; y++)
        {
            (byte r, byte g, byte b) = y < Format.LabelEdgeFirstRow ? ((byte)226, (byte)232, (byte)240)
                : y < Format.LabelFrontFirstRow ? ((byte)203, (byte)213, (byte)225)
                : ((byte)255, (byte)255, (byte)255);
            if (y == Format.LabelEdgeFirstRow || y == Format.LabelFrontFirstRow) (r, g, b) = (100, 116, 139);
            for (int x = 0; x < Format.LabelWidth; x++)
            {
                int i = (y * Format.LabelWidth + x) * 3;
                pixels[i] = r;
                pixels[i + 1] = g;
                pixels[i + 2] = b;
            }
        }
        return pixels;
    }

    private sealed class Progress(Action<long> report) : IProgress<long>
    {
        public void Report(long value) => report(value);
    }
}

internal sealed class UsageError(string message) : Exception(message);

/// <summary>Positional arguments plus the flags and valued options a command declares.</summary>
internal sealed class Args
{
    private readonly List<string> _positional = new();
    private readonly Dictionary<string, string?> _options = new();

    public int Count => _positional.Count;
    public string this[int index] => _positional[index];
    public bool Has(string flag) => _options.ContainsKey(flag);
    public string? Value(string option) => _options.GetValueOrDefault(option);

    public static Args Parse(string[] args, string[]? flags = null, string[]? values = null)
    {
        var parsed = new Args();
        bool optionsEnded = false;
        for (int i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (optionsEnded || !arg.StartsWith("--", StringComparison.Ordinal))
            {
                parsed._positional.Add(arg);
            }
            else if (arg == "--")
            {
                optionsEnded = true;
            }
            else if (flags is not null && flags.Contains(arg))
            {
                parsed._options[arg] = null;
            }
            else if (values is not null && values.Contains(arg))
            {
                if (i + 1 >= args.Length) throw new UsageError($"{arg} needs a value.");
                parsed._options[arg] = args[++i];
            }
            else
            {
                throw new UsageError($"{arg} is not an option here.");
            }
        }
        return parsed;
    }

    public void Expect(int count)
    {
        if (_positional.Count != count)
            throw new UsageError(_positional.Count < count ? "Something is missing from that command." : "That command has too many arguments.");
    }

    public void ExpectAtLeast(int count)
    {
        if (_positional.Count < count) throw new UsageError("Something is missing from that command.");
    }
}
