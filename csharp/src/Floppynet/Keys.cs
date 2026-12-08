using System.Security.Cryptography;
using System.Text;

namespace Floppynet;

/// <summary>
/// An identity. There are no names in the format; a name is whatever the reader's own address book says about a key.
/// </summary>
public sealed class PublicKey : IEquatable<PublicKey>
{
    private readonly byte[] _bytes;

    public PublicKey(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Format.KeySize)
            throw new FloppynetException(DiskError.BadKey, "A public key is 32 bytes.");
        var copy = bytes.ToArray();
        if (!Primitives.IsValidEd25519PublicKey(copy))
            throw new FloppynetException(DiskError.BadKey, "Not a valid public key.");
        _bytes = copy;
    }

    public ReadOnlySpan<byte> Bytes => _bytes;

    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) =>
        Primitives.Ed25519Verify(_bytes, message, signature);

    /// <summary>The string people paste to each other: prefix, then base32 of the key and a two-byte checksum.</summary>
    public override string ToString() => KeyText.Encode(Format.PublicKeyPrefix, _bytes);

    /// <summary>Shortened form for display only.</summary>
    public string ToShortString()
    {
        var full = ToString();
        var body = full[Format.PublicKeyPrefix.Length..];
        return $"{Format.PublicKeyPrefix}{body[..6]}..{body[^4..]}";
    }

    public static PublicKey Parse(string text)
    {
        var bytes = KeyText.Decode(Format.PublicKeyPrefix, text, "public key");
        return new PublicKey(bytes);
    }

    public static bool TryParse(string? text, out PublicKey? key)
    {
        key = null;
        if (string.IsNullOrWhiteSpace(text)) return false;
        try
        {
            key = Parse(text);
            return true;
        }
        catch (FloppynetException)
        {
            return false;
        }
    }

    public bool Equals(PublicKey? other) => other is not null && _bytes.AsSpan().SequenceEqual(other._bytes);
    public override bool Equals(object? obj) => Equals(obj as PublicKey);
    public override int GetHashCode() => BitConverter.ToInt32(_bytes, 0);
}

/// <summary>A signing key. The same key opens disks sealed to its public half.</summary>
public sealed class KeyPair
{
    private readonly byte[] _seed;

    public PublicKey Public { get; }

    private KeyPair(byte[] seed)
    {
        _seed = seed;
        Public = new PublicKey(Primitives.Ed25519PublicFromSeed(seed));
    }

    public static KeyPair Generate() => new(RandomNumberGenerator.GetBytes(32));

    public static KeyPair FromSeed(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != 32)
            throw new FloppynetException(DiskError.BadKey, "A secret key seed is 32 bytes.");
        return new KeyPair(seed.ToArray());
    }

    public byte[] Sign(ReadOnlySpan<byte> message) => Primitives.Ed25519Sign(_seed, message);

    public string ToSecretString() => KeyText.Encode(Format.SecretKeyPrefix, _seed);

    public static KeyPair ParseSecret(string text) =>
        new(KeyText.Decode(Format.SecretKeyPrefix, text, "secret key"));

    internal byte[] X25519Secret() => Primitives.X25519SecretFromSeed(_seed);
}

/// <summary>prefix + base32(key || checksum), checksum = first two bytes of SHA-256(prefix || key).</summary>
internal static class KeyText
{
    public static string Encode(string prefix, ReadOnlySpan<byte> key)
    {
        Span<byte> buffer = stackalloc byte[34];
        key.CopyTo(buffer);
        Checksum(prefix, key).CopyTo(buffer[32..]);
        return prefix + Base32.Encode(buffer);
    }

    public static byte[] Decode(string prefix, string text, string what)
    {
        var trimmed = text.Trim();
        if (!trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            throw new FloppynetException(DiskError.BadKey, $"A {what} starts with \"{prefix}\".");
        if (!Base32.TryDecode(trimmed.AsSpan(prefix.Length), out var decoded) || decoded.Length != 34)
            throw new FloppynetException(DiskError.BadKey, $"That {what} is the wrong length or has characters that don't belong.");
        var key = decoded.AsSpan(0, 32);
        if (!decoded.AsSpan(32, 2).SequenceEqual(Checksum(prefix, key)))
            throw new FloppynetException(DiskError.BadKey, $"That {what} has a typo in it: the checksum doesn't match.");
        return key.ToArray();
    }

    private static byte[] Checksum(string prefix, ReadOnlySpan<byte> key) =>
        Primitives.Sha256(Encoding.ASCII.GetBytes(prefix), key).AsSpan(0, 2).ToArray();
}
