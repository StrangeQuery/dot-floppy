namespace Floppynet.Cli;

/// <summary>
/// The user's key and address book. Names are local: they never go on a disk, so the same disk shows a different
/// history to different people.
/// Location: $FLOPPYNET_HOME, or ~/.floppynet. The key is kept by <see cref="KeyStore"/>, where the app keeps it.
/// </summary>
internal sealed class Home
{
    public string Directory { get; }
    private string ContactsPath => Path.Combine(Directory, "contacts");
    public KeyStore Store { get; }
    private KeyPair? _key;
    private bool _read;

    public Home()
    {
        var overridden = Environment.GetEnvironmentVariable("FLOPPYNET_HOME");
        Directory = !string.IsNullOrWhiteSpace(overridden)
            ? Path.GetFullPath(overridden)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".floppynet");
        Store = KeyStore.For(Directory, !string.IsNullOrWhiteSpace(overridden));
    }

    public bool HasKey => KeyOrNull() is not null;

    public KeyPair CreateKey(bool overwrite)
    {
        if (HasKey && !overwrite)
            throw new UserError($"You already have a key in {Store.Where}. Replacing it would strand every disk you hold. Pass --force if you mean it.");
        var key = KeyPair.Generate();
        Store.Write(key.ToSecretString());
        _key = key;
        _read = true;
        return key;
    }

    public KeyPair Key() => KeyOrNull() ?? throw new UserError("You don't have a key yet. Run: floppy keygen");

    public KeyPair? KeyOrNull()
    {
        if (!_read)
        {
            _key = null;
            if (Store.Read() is { } secret)
            {
                _key = KeyPair.ParseKeptSecret(secret, out bool old);
                if (old)
                    Store.Write(_key.ToSecretString());
            }
            _read = true;
        }
        return _key;
    }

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
