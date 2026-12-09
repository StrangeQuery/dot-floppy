using System.Runtime.InteropServices;
using System.Text;

namespace Floppynet.Cli;

/// <summary>
/// Where the secret key is kept: the same place the app on this computer keeps it, so the command line and the app
/// are the same person. $FLOPPYNET_HOME means the key file in that folder on every system; otherwise Windows keeps
/// it in Credential Manager, and anything else in ~/.floppynet/key.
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
/// Windows Credential Manager, where the Windows app keeps the key: a generic credential named "Floppynet secret key",
/// the secret key text in UTF-16, kept on this computer only. A key file left from before is moved in: written,
/// read back, checked, then deleted.
/// </summary>
internal sealed class CredentialKeyStore(FileKeyStore leftover) : KeyStore
{
    private const string Target = "Floppynet secret key";

    public override string Where => $"Windows Credential Manager as “{Target}”";

    public override string? Read()
    {
        if (Credentials.Read(Target) is { } secret) return secret;
        if (leftover.Read() is not { } old) return null;
        var key = KeyPair.ParseSecret(old);
        Write(key.ToSecretString());
        if (Credentials.Read(Target) is not { } kept || !KeyPair.ParseSecret(kept).Public.Equals(key.Public))
            throw new IOException($"The key in {leftover.Path} could not be moved into Windows Credential Manager.");
        leftover.Delete();
        return kept;
    }

    public override void Write(string secret) => Credentials.Write(Target, "Floppynet", secret);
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
