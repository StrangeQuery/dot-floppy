using System.Runtime.InteropServices;
using System.Text;

namespace Floppynet.Cli;

/// <summary>
/// Where the secret key is kept: the same place the app on this computer keeps it, so the command line and the app
/// are the same person. $FLOPPYNET_HOME means the key file in that folder on every system; otherwise Windows keeps
/// it in Credential Manager, macOS in the login keychain, and anything else in ~/.floppynet/key.
/// </summary>
internal abstract class KeyStore
{
    /// <summary>The secret key text, or null if there is none.</summary>
    public abstract string? Read();

    public abstract void Write(string secret);

    /// <summary>Where the key is, to finish "Your secret key is in …".</summary>
    public abstract string Where { get; }

    public static KeyStore For(string directory, bool overridden)
    {
        var file = new FileKeyStore(Path.Combine(directory, "key"));
        if (overridden) return file;
        if (OperatingSystem.IsWindows()) return new CredentialKeyStore(file);
        if (OperatingSystem.IsMacOS()) return new KeychainKeyStore(file);
        return file;
    }
}

/// <summary>A key file holding the secret key text on one line.</summary>
internal sealed class FileKeyStore(string path) : KeyStore
{
    public string Path { get; } = path;

    public override string? Read() => File.Exists(Path) ? File.ReadAllText(Path) : null;

    public override void Write(string secret)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(Path)!);
        File.WriteAllText(Path, secret + "\n");
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(Path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    public void Delete() => File.Delete(Path);

    public override string Where => System.IO.Path.GetDirectoryName(Path)!;
}

/// <summary>
/// A store the system keeps. A key file left from before is moved in when the store has none: written, read back,
/// checked, then deleted.
/// </summary>
internal abstract class SystemKeyStore(FileKeyStore leftover, string name) : KeyStore
{
    protected abstract string? ReadStored();

    public override string? Read()
    {
        if (ReadStored() is { } secret) return secret;
        if (leftover.Read() is not { } old) return null;
        var key = KeyPair.ParseKeptSecret(old, out _);
        Write(key.ToSecretString());
        if (ReadStored() is not { } kept || !KeyPair.ParseSecret(kept).Public.Equals(key.Public))
            throw new IOException($"The key in {leftover.Path} could not be moved into {name}.");
        leftover.Delete();
        return kept;
    }
}

/// <summary>
/// Windows Credential Manager, where the Windows app keeps the key: a generic credential named "Floppynet secret key",
/// the secret key text in UTF-16, kept on this computer only.
/// </summary>
internal sealed class CredentialKeyStore(FileKeyStore leftover) : SystemKeyStore(leftover, "Windows Credential Manager")
{
    private const string Target = "Floppynet secret key";

    public override string Where => $"Windows Credential Manager as “{Target}”";

    protected override string? ReadStored() => Credentials.Read(Target);

    public override void Write(string secret) => Credentials.Write(Target, "Floppynet", secret);
}

/// <summary>
/// The login keychain, where the Mac app keeps the key: a generic password with service "org.floppynet.key" and
/// account "secret", the secret key text in UTF-8. The keychain asks before letting this tool read an item the app made.
/// </summary>
internal sealed class KeychainKeyStore(FileKeyStore leftover) : SystemKeyStore(leftover, "the login keychain")
{
    public override string Where => "the login keychain as “Floppynet secret key”";

    protected override string? ReadStored() => Keychain.Read();

    public override void Write(string secret) => Keychain.Write(secret);
}

/// <summary>CredReadW and CredWriteW, for generic credentials.</summary>
internal static class Credentials
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public long LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", SetLastError = true)]
    private static extern bool CredWrite(ref Credential credential, uint flags);

    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr buffer);

    private const uint CRED_TYPE_GENERIC = 1, CRED_PERSIST_LOCAL_MACHINE = 2;
    private const int ERROR_NOT_FOUND = 1168;

    public static string? Read(string target)
    {
        if (!CredRead(target, CRED_TYPE_GENERIC, 0, out var pointer))
        {
            int error = Marshal.GetLastWin32Error();
            if (error == ERROR_NOT_FOUND) return null;
            throw new IOException($"Windows Credential Manager could not be read (error {error}).");
        }
        try
        {
            var credential = Marshal.PtrToStructure<Credential>(pointer);
            var blob = new byte[credential.CredentialBlobSize];
            Marshal.Copy(credential.CredentialBlob, blob, 0, blob.Length);
            try { return Encoding.Unicode.GetString(blob); }
            finally { Array.Clear(blob); }
        }
        finally { CredFree(pointer); }
    }

    public static void Write(string target, string user, string secret)
    {
        var blob = Encoding.Unicode.GetBytes(secret);
        var handle = GCHandle.Alloc(blob, GCHandleType.Pinned);
        var targetText = Marshal.StringToHGlobalUni(target);
        var userText = Marshal.StringToHGlobalUni(user);
        try
        {
            var credential = new Credential
            {
                Type = CRED_TYPE_GENERIC, TargetName = targetText, UserName = userText,
                CredentialBlobSize = (uint)blob.Length, CredentialBlob = handle.AddrOfPinnedObject(), Persist = CRED_PERSIST_LOCAL_MACHINE,
            };
            if (!CredWrite(ref credential, 0))
                throw new IOException($"Windows Credential Manager could not keep the key (error {Marshal.GetLastWin32Error()}).");
        }
        finally
        {
            Array.Clear(blob);
            handle.Free();
            Marshal.FreeHGlobal(targetText);
            Marshal.FreeHGlobal(userText);
        }
    }
}

/// <summary>The login keychain's generic passwords, through the Security framework.</summary>
internal static class Keychain
{
    private const string Library = "/System/Library/Frameworks/Security.framework/Security";
    private const string Service = "org.floppynet.key", Account = "secret", Label = "Floppynet secret key";
    private const int errSecItemNotFound = -25300;
    private const uint kSecLabelItemAttr = 0x6C61626C;    // 'labl'

    [StructLayout(LayoutKind.Sequential)]
    private struct Attribute { public uint Tag; public uint Length; public IntPtr Data; }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeList { public uint Count; public IntPtr Attributes; }

    [DllImport(Library)]
    private static extern int SecKeychainFindGenericPassword(IntPtr keychain, uint serviceLength, byte[] service,
        uint accountLength, byte[] account, out uint passwordLength, out IntPtr password, out IntPtr item);

    [DllImport(Library)]
    private static extern int SecKeychainAddGenericPassword(IntPtr keychain, uint serviceLength, byte[] service,
        uint accountLength, byte[] account, uint passwordLength, byte[] password, out IntPtr item);

    [DllImport(Library)]
    private static extern int SecKeychainItemModifyAttributesAndData(IntPtr item, ref AttributeList attributes, uint length, byte[]? data);

    [DllImport(Library)]
    private static extern int SecKeychainItemFreeContent(IntPtr attributes, IntPtr data);

    [DllImport("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")]
    private static extern void CFRelease(IntPtr item);

    private static readonly byte[] service = Encoding.UTF8.GetBytes(Service), account = Encoding.UTF8.GetBytes(Account);

    public static string? Read()
    {
        int status = SecKeychainFindGenericPassword(IntPtr.Zero, (uint)service.Length, service, (uint)account.Length, account,
            out var length, out var data, out var item);
        if (status == errSecItemNotFound) return null;
        if (status != 0) throw new IOException($"The login keychain could not be read (error {status}).");
        try
        {
            var bytes = new byte[length];
            Marshal.Copy(data, bytes, 0, bytes.Length);
            try { return Encoding.UTF8.GetString(bytes); }
            finally { Array.Clear(bytes); }
        }
        finally
        {
            SecKeychainItemFreeContent(IntPtr.Zero, data);
            CFRelease(item);
        }
    }

    /// <summary>Replaces the stored key, or adds it, labelled as the app labels it.</summary>
    public static void Write(string secret)
    {
        var bytes = Encoding.UTF8.GetBytes(secret);
        var label = Encoding.UTF8.GetBytes(Label);
        var labelData = GCHandle.Alloc(label, GCHandleType.Pinned);
        var attribute = GCHandle.Alloc(new Attribute { Tag = kSecLabelItemAttr, Length = (uint)label.Length, Data = labelData.AddrOfPinnedObject() }, GCHandleType.Pinned);
        try
        {
            int status = SecKeychainFindGenericPassword(IntPtr.Zero, (uint)service.Length, service, (uint)account.Length, account,
                out _, out var old, out var item);
            if (status == 0) SecKeychainItemFreeContent(IntPtr.Zero, old);
            else if (status == errSecItemNotFound)
                status = SecKeychainAddGenericPassword(IntPtr.Zero, (uint)service.Length, service, (uint)account.Length, account,
                    (uint)bytes.Length, bytes, out item);
            if (status != 0) throw new IOException($"The login keychain could not keep the key (error {status}).");
            try
            {
                var list = new AttributeList { Count = 1, Attributes = attribute.AddrOfPinnedObject() };
                status = SecKeychainItemModifyAttributesAndData(item, ref list, (uint)bytes.Length, bytes);
                if (status != 0) throw new IOException($"The login keychain could not keep the key (error {status}).");
            }
            finally { CFRelease(item); }
        }
        finally
        {
            Array.Clear(bytes);
            attribute.Free();
            labelData.Free();
        }
    }
}
