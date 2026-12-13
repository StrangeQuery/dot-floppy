using System.Numerics;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace Floppynet;

/// <summary>
/// The only place that touches cryptographic primitives.
/// Ed25519, X25519, ChaCha20-Poly1305 and Argon2id come from BouncyCastle (managed, so it runs wherever .NET does);
/// SHA-256, SHA-512 and HKDF come from the base class library.
/// </summary>
internal static class Primitives
{
    private static readonly BigInteger FieldPrime = BigInteger.Pow(2, 255) - 19;

    public static byte[] Sha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    public static byte[] Sha256(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(a);
        h.AppendData(b);
        return h.GetHashAndReset();
    }

    /// <summary>Bytes from the system's cryptographically secure random source.</summary>
    public static byte[] RandomBytes(int count) => RandomNumberGenerator.GetBytes(count);

    public static bool FixedTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) =>
        CryptographicOperations.FixedTimeEquals(a, b);

    // ---- Ed25519 --------------------------------------------------------------

    /// <summary>True for a point on the curve with full order. Rejects the identity and other small-order points.</summary>
    public static bool IsValidEd25519PublicKey(byte[] publicKey) =>
        publicKey.Length == 32 && Ed25519.ValidatePublicKeyFull(publicKey, 0);

    public static byte[] Ed25519PublicFromSeed(byte[] seed)
    {
        var pk = new byte[32];
        Ed25519.GeneratePublicKey(seed, 0, pk, 0);
        return pk;
    }

    public static byte[] Ed25519Sign(byte[] seed, ReadOnlySpan<byte> message)
    {
        var m = message.ToArray();
        var sig = new byte[64];
        Ed25519.Sign(seed, 0, m, 0, m.Length, sig, 0);
        return sig;
    }

    public static bool Ed25519Verify(byte[] publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != 64) return false;
        var m = message.ToArray();
        return Ed25519.Verify(signature.ToArray(), 0, publicKey, 0, m, 0, m.Length);
    }

    // ---- Ed25519 -> X25519 ----------------------------------------------------
    // One key string covers signing and sealing. The sealing key is the same point in Montgomery form.

    /// <summary>u = (1 + y) / (1 - y) mod p. Operates on public data only.</summary>
    public static byte[] X25519PublicFromEd25519(ReadOnlySpan<byte> edPublic)
    {
        var yBytes = edPublic.ToArray();
        yBytes[31] &= 0x7F; // drop the sign bit of x
        var y = new BigInteger(yBytes, isUnsigned: true, isBigEndian: false);
        var denominator = ((1 - y) % FieldPrime + FieldPrime) % FieldPrime;
        var u = (1 + y) * BigInteger.ModPow(denominator, FieldPrime - 2, FieldPrime) % FieldPrime;
        var little = u.ToByteArray(isUnsigned: true, isBigEndian: false);
        var result = new byte[32];
        little.AsSpan(0, Math.Min(little.Length, 32)).CopyTo(result);
        return result;
    }

    /// <summary>The first half of SHA-512(seed), clamped: the same scalar Ed25519 signs with.</summary>
    public static byte[] X25519SecretFromSeed(ReadOnlySpan<byte> seed)
    {
        var h = SHA512.HashData(seed);
        var secret = h.AsSpan(0, 32).ToArray();
        CryptographicOperations.ZeroMemory(h);
        secret[0] &= 248;
        secret[31] &= 127;
        secret[31] |= 64;
        return secret;
    }

    // ---- sealing --------------------------------------------------------------
    // ephemeral X25519 key, HKDF-SHA256, ChaCha20-Poly1305.
    // Output: ephemeralPublic(32) || ciphertext || tag(16)

    public const int SealOverhead = 32 + 16;

    /// <summary>Suite 1 sealing. Throws <see cref="DiskError.Unsupported"/> for a recipient of another suite.</summary>
    public static byte[] Seal(PublicKey recipient, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> plaintext)
    {
        if (recipient.Suite != Format.Suite1)
            throw Suites.NotImplemented(recipient.Suite);
        var ephemeralSecret = RandomNumberGenerator.GetBytes(32);
        var ephemeralPublic = new byte[32];
        X25519.ScalarMultBase(ephemeralSecret, 0, ephemeralPublic, 0);
        var recipientX = X25519PublicFromEd25519(recipient.Bytes);

        var key = DeriveSealKey(ephemeralSecret, recipientX, ephemeralPublic, recipientX);
        CryptographicOperations.ZeroMemory(ephemeralSecret);
        if (key is null)
            throw new FloppynetException(DiskError.BadKey, "The recipient's key cannot be sealed to.");

        try
        {
            var cipher = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
            cipher.Init(true, new AeadParameters(new KeyParameter(key), 128, new byte[12], associatedData.ToArray()));
            var pt = plaintext.ToArray();
            var output = new byte[32 + cipher.GetOutputSize(pt.Length)];
            ephemeralPublic.CopyTo(output, 0);
            int n = cipher.ProcessBytes(pt, 0, pt.Length, output, 32);
            cipher.DoFinal(output, 32 + n);
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static byte[] Unseal(KeyPair recipient, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> sealedBytes)
    {
        if (sealedBytes.Length < SealOverhead)
            throw new FloppynetException(DiskError.Malformed, "Sealed payload is too short.");

        var ephemeralPublic = sealedBytes[..32].ToArray();
        var mySecret = recipient.X25519Secret();
        var myPublic = new byte[32];
        X25519.ScalarMultBase(mySecret, 0, myPublic, 0);

        var key = DeriveSealKey(mySecret, ephemeralPublic, ephemeralPublic, myPublic);
        CryptographicOperations.ZeroMemory(mySecret);
        if (key is null)
            throw new FloppynetException(DiskError.CannotOpen, "This key cannot open the disk.");

        try
        {
            var cipher = new Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305();
            cipher.Init(false, new AeadParameters(new KeyParameter(key), 128, new byte[12], associatedData.ToArray()));
            var ct = sealedBytes[32..].ToArray();
            var output = new byte[cipher.GetOutputSize(ct.Length)];
            int n = cipher.ProcessBytes(ct, 0, ct.Length, output, 0);
            n += cipher.DoFinal(output, n);
            return n == output.Length ? output : output.AsSpan(0, n).ToArray();
        }
        catch (Org.BouncyCastle.Crypto.InvalidCipherTextException)
        {
            throw new FloppynetException(DiskError.CannotOpen, "This key cannot open the disk, or the file was altered.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Null if the shared secret is all zero (a degenerate public key).</summary>
    private static byte[]? DeriveSealKey(byte[] secret, byte[] peerPublic, byte[] ephemeralPublic, byte[] recipientPublic)
    {
        var shared = new byte[32];
        if (!X25519.CalculateAgreement(secret, 0, peerPublic, 0, shared, 0))
            return null;
        var salt = new byte[64];
        ephemeralPublic.CopyTo(salt, 0);
        recipientPublic.CopyTo(salt, 32);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 32, salt, Format.SealInfo.ToArray());
        CryptographicOperations.ZeroMemory(shared);
        return key;
    }

    // ---- Argon2id -------------------------------------------------------------

    public static byte[] Argon2id(byte[] password, byte[] salt, int memoryKiB, int iterations, int outputLength)
    {
        var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithIterations(iterations)
            .WithMemoryAsKB(memoryKiB)
            .WithParallelism(1)
            .WithSalt(salt)
            .Build();
        var generator = new Argon2BytesGenerator();
        generator.Init(parameters);
        var output = new byte[outputLength];
        generator.GenerateBytes(password, output);
        return output;
    }
}
