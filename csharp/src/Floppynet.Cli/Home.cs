namespace Floppynet.Cli;

/// <summary>
/// The user's key and address book. Names are local: they never go on a disk, so the same disk shows a different
/// history to different people.
/// Location: $FLOPPYNET_HOME, or ~/.floppynet.
/// </summary>
internal sealed class Home
{
    public string Directory { get; }
    private string KeyPath => Path.Combine(Directory, "key");
    private string ContactsPath => Path.Combine(Directory, "contacts");

    public Home()
    {
        var overridden = Environment.GetEnvironmentVariable("FLOPPYNET_HOME");
        Directory = !string.IsNullOrWhiteSpace(overridden)
            ? Path.GetFullPath(overridden)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".floppynet");
    }

    public bool HasKey => File.Exists(KeyPath);

    public KeyPair CreateKey(bool overwrite)
    {
        if (HasKey && !overwrite)
            throw new UserError($"You already have a key in {Directory}. Replacing it would strand every disk you hold. Pass --force if you mean it.");
        System.IO.Directory.CreateDirectory(Directory);
        var key = KeyPair.Generate();
        File.WriteAllText(KeyPath, key.ToSecretString() + "\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return key;
    }

    public KeyPair Key()
    {
        if (!HasKey)
            throw new UserError("You don't have a key yet. Run: floppy keygen");
        return KeyPair.ParseSecret(File.ReadAllText(KeyPath));
    }

    public KeyPair? KeyOrNull() => HasKey ? Key() : null;

    public SortedDictionary<string, PublicKey> Contacts()
    {
        var contacts = new SortedDictionary<string, PublicKey>(StringComparer.OrdinalIgnoreCase);
        if (!File.Exists(ContactsPath)) return contacts;
        foreach (var line in File.ReadAllLines(ContactsPath))
        {
            var parts = line.Split('\t', 2);
            if (parts.Length == 2 && PublicKey.TryParse(parts[1], out var key))
                contacts[parts[0]] = key!;
        }
        return contacts;
    }

    public void SaveContacts(SortedDictionary<string, PublicKey> contacts)
    {
        System.IO.Directory.CreateDirectory(Directory);
        File.WriteAllLines(ContactsPath, contacts.Select(c => $"{c.Key}\t{c.Value}"));
    }

    /// <summary>"you", a contact's name, or a shortened key.</summary>
    public string Name(PublicKey key)
    {
        if (KeyOrNull() is { } mine && mine.Public.Equals(key)) return "you";
        foreach (var (name, known) in Contacts())
            if (known.Equals(key)) return name;
        return key.ToShortString();
    }

    public bool Knows(PublicKey key) =>
        (KeyOrNull() is { } mine && mine.Public.Equals(key)) || Contacts().Values.Any(k => k.Equals(key));

    /// <summary>A contact name or a pasted key.</summary>
    public PublicKey Resolve(string nameOrKey)
    {
        if (Contacts().TryGetValue(nameOrKey, out var contact)) return contact;
        if (nameOrKey.StartsWith(Format.PublicKeyPrefix, StringComparison.OrdinalIgnoreCase))
            return PublicKey.Parse(nameOrKey);
        throw new UserError($"\"{nameOrKey}\" is not a contact and not a public key. Add them with: floppy contact add <name> <key>");
    }
}

/// <summary>Something the person at the keyboard can fix.</summary>
internal sealed class UserError(string message) : Exception(message);
