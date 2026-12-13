using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Floppynet;

/// <summary>
/// An identity: a public key of some suite. There are no names in the format; a name is whatever the reader's own
/// address book says about a key.
///
/// A key of a suite this reader does not implement can still be read, compared and shown; anything that needs its
/// cryptography throws <see cref="DiskError.Unsupported"/>.
/// </summary>
public sealed class PublicKey : IEquatable<PublicKey>
{
    private readonly byte[] _bytes;
    private byte[]? _encoded;

    public byte Suite { get; }

    /// <summary>A suite 1 (Ed25519) public key.</summary>
    public PublicKey(ReadOnlySpan<byte> bytes) : this(Format.Suite1, bytes)
    {
    }

    public PublicKey(byte suite, ReadOnlySpan<byte> bytes)
    {
        if (suite == 0 || suite == 255)
            throw new FloppynetException(DiskError.BadKey, $"Suite {suite} is reserved.");
        if (bytes.Length > ushort.MaxValue)
            throw new FloppynetException(DiskError.BadKey, "A key is at most 65,535 bytes.");
        var copy = bytes.ToArray();
        if (suite == Format.Suite1)
        {
            if (copy.Length != Format.Suite1KeySize)
                throw new FloppynetException(DiskError.BadKey, "A suite 1 public key is 32 bytes.");
            if (!Primitives.IsValidEd25519PublicKey(copy))
                throw new FloppynetException(DiskError.BadKey, "Not a valid public key.");
        }
        Suite = suite;
        _bytes = copy;
    }

    /// <summary>The key's own bytes, without its suite and length.</summary>
    public ReadOnlySpan<byte> Bytes => _bytes;

    /// <summary>True if this reader implements the key's suite.</summary>
    public bool IsSupported => Suites.IsSupported(Suite);

    /// <summary>The key as records write it: suite(1) length(u16) bytes.</summary>
    public ReadOnlySpan<byte> Encoded => _encoded ??= Encode();

    private byte[] Encode()
    {
        var encoded = new byte[3 + _bytes.Length];
        encoded[0] = Suite;
        BinaryPrimitives.WriteUInt16LittleEndian(encoded.AsSpan(1), (ushort)_bytes.Length);
        _bytes.CopyTo(encoded, 3);
        return encoded;
    }

    /// <summary>The length of a signature by this key, for a suite this reader implements.</summary>
    internal int SignatureSize => Suite switch
    {
        Format.Suite1 => Format.Suite1SignatureSize,
        _ => throw Suites.NotImplemented(Suite),
    };

    /// <summary>Verifies a signature under the key's suite. Throws <see cref="DiskError.Unsupported"/> for a suite this reader does not implement.</summary>
    public bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) => Suite switch
    {
        Format.Suite1 => Primitives.Ed25519Verify(_bytes, message, signature),
        _ => throw Suites.NotImplemented(Suite),
    };

    /// <summary>The string people paste to each other: prefix, then base32 of the suite, the key and a two-byte checksum.</summary>
    public override string ToString() => KeyText.Encode(Format.PublicKeyPrefix, Suite, _bytes);

    /// <summary>Shortened form for display only.</summary>
    public string ToShortString()
    {
        var full = ToString();
        var body = full[Format.PublicKeyPrefix.Length..];
        return $"{Format.PublicKeyPrefix}{body[..6]}..{body[^4..]}";
    }

    /// <summary>Reads key text. Throws <see cref="DiskError.BadKey"/>, or <see cref="DiskError.Unsupported"/> for a well-formed key of a suite this reader does not implement.</summary>
    public static PublicKey Parse(string text)
    {
        var (suite, bytes) = KeyText.Decode(Format.PublicKeyPrefix, text, "public key");
        return new PublicKey(suite, bytes);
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

    /// <summary>Two keys are the same key when their suites and bytes are the same.</summary>
    public bool Equals(PublicKey? other) => other is not null && Suite == other.Suite && _bytes.AsSpan().SequenceEqual(other._bytes);
    public override bool Equals(object? obj) => Equals(obj as PublicKey);
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Suite);
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }
}

/// <summary>A suite 1 signing key: an Ed25519 seed. The same key opens disks sealed to its public half.</summary>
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
        if (seed.Length != Format.Suite1KeySize)
            throw new FloppynetException(DiskError.BadKey, "A secret key seed is 32 bytes.");
        return new KeyPair(seed.ToArray());
    }

    public byte Suite => Format.Suite1;

    public byte[] Sign(ReadOnlySpan<byte> message) => Primitives.Ed25519Sign(_seed, message);

    /// <summary>The signature as records write it: length(u16) bytes.</summary>
    internal byte[] SignEncoded(ReadOnlySpan<byte> message)
    {
        var signature = Sign(message);
        var encoded = new byte[2 + signature.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(encoded, (ushort)signature.Length);
        signature.CopyTo(encoded, 2);
        return encoded;
    }

    public string ToSecretString() => KeyText.Encode(Format.SecretKeyPrefix, Suite, _seed);

    public static KeyPair ParseSecret(string text)
    {
        var (_, seed) = KeyText.Decode(Format.SecretKeyPrefix, text, "secret key");
        return new KeyPair(seed);
    }

    /// <summary>
    /// Reads a secret key an app kept for its own user: key text of this version, or the version 2 form (prefix, then
    /// base32 of seed(32) and SHA-256(prefix || seed)[0..2]), which older apps wrote. The seed is the same either way.
    /// <paramref name="old"/> says the text was the old form, so the caller can write it back as <see cref="ToSecretString"/>.
    /// For keys an app kept, not for text a person pastes.
    /// </summary>
    public static KeyPair ParseKeptSecret(string text, out bool old)
    {
        old = false;
        try
        {
            return ParseSecret(text);
        }
        catch (FloppynetException e) when (e.Error == DiskError.BadKey)
        {
            var trimmed = text.Trim();
            var prefix = Format.SecretKeyPrefix;
            if (!trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                || !Base32.TryDecode(trimmed.AsSpan(prefix.Length), out var decoded) || decoded.Length != 34
                || !decoded.AsSpan(32).SequenceEqual(Primitives.Sha256(Encoding.ASCII.GetBytes(prefix), decoded.AsSpan(0, 32)).AsSpan(0, 2)))
                throw;
            old = true;
            return new KeyPair(decoded[..32]);
        }
    }

    internal byte[] X25519Secret() => Primitives.X25519SecretFromSeed(_seed);
}

/// <summary>The suites this reader implements.</summary>
public static class Suites
{
    public static bool IsSupported(byte suite) => suite == Format.Suite1;

    /// <summary>The length of a key of this suite in key text, or -1 for a suite this reader does not implement.</summary>
    internal static int KeyTextSize(byte suite) => suite == Format.Suite1 ? Format.Suite1KeySize : -1;

    internal static FloppynetException NotImplemented(byte suite) =>
        new(DiskError.Unsupported, $"This uses a key of suite {suite}, which this version of Floppynet doesn't know. A newer version may.");
}

/// <summary>
/// prefix + base32(suite || key || checksum), checksum = first two bytes of
/// SHA-256(tag("floppynet/key/v3") || prefix || suite || key). Key text has no length field: the suite gives the key's
/// length. The tag keeps version 2 key text, whose bytes would otherwise check out, from reading as a key of some suite.
/// </summary>
internal static class KeyText
{
    public static string Encode(string prefix, byte suite, ReadOnlySpan<byte> key)
    {
        var buffer = new byte[1 + key.Length + 2];
        buffer[0] = suite;
        key.CopyTo(buffer.AsSpan(1));
        Checksum(prefix, buffer.AsSpan(0, 1 + key.Length)).CopyTo(buffer, 1 + key.Length);
        return prefix + Base32.Encode(buffer);
    }

    public static (byte Suite, byte[] Key) Decode(string prefix, string text, string what)
    {
        var trimmed = text.Trim();
        if (!trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            throw new FloppynetException(DiskError.BadKey, $"A {what} starts with \"{prefix}\".");
        if (!Base32.TryDecode(trimmed.AsSpan(prefix.Length), out var decoded) || decoded.Length < 4)
            throw new FloppynetException(DiskError.BadKey, $"That {what} is the wrong length or has characters that don't belong.");
        var body = decoded.AsSpan(0, decoded.Length - 2);
        if (!decoded.AsSpan(decoded.Length - 2).SequenceEqual(Checksum(prefix, body)))
            throw new FloppynetException(DiskError.BadKey, $"That {what} has a typo in it: the checksum doesn't match.");
        byte suite = body[0];
        if (suite == 0 || suite == 255)
            throw new FloppynetException(DiskError.BadKey, $"That {what} names suite {suite}, which is reserved.");
        int size = Suites.KeyTextSize(suite);
        if (size < 0)
            throw Suites.NotImplemented(suite);
        if (body.Length - 1 != size)
            throw new FloppynetException(DiskError.BadKey, $"That {what} is the wrong length.");
        return (suite, body[1..].ToArray());
    }

    private static byte[] Checksum(string prefix, ReadOnlySpan<byte> body) =>
        Primitives.Sha256([.. Format.KeyTextTag, .. Encoding.ASCII.GetBytes(prefix)], body).AsSpan(0, 2).ToArray();
}
