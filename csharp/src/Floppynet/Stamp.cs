using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Floppynet;

/// <summary>
/// The cost of a kind 1 stamp. A sender tries nonces until an Argon2id hash of the hop has enough leading zero bits;
/// a checker computes one hash. The expected number of tries is 2^DifficultyBits.
/// </summary>
public sealed record StampParams(long MemoryKiB, int Iterations, int DifficultyBits)
{
    /// <summary>
    /// The recommended stamp, and this reader's minimum: 32 MiB, one pass, 5 bits (32 tries on average).
    /// One hash took about 50 ms on a 2-core cloud VM with the managed Argon2, so a send averages under two seconds there.
    /// These numbers are a starting point to tune on real phones, not a measured optimum.
    /// </summary>
    public static readonly StampParams Standard = new(32 * 1024, 1, 5);

    /// <summary>This reader's ceiling: checking a stamp costs one hash at its own parameters, so it refuses costlier ones.</summary>
    public static readonly StampParams Ceiling = new(1024 * 1024, 16, 255);

    /// <summary>True if every parameter is at least <paramref name="minimum"/>'s.</summary>
    public bool Meets(StampParams minimum) =>
        MemoryKiB >= minimum.MemoryKiB && Iterations >= minimum.Iterations && DifficultyBits >= minimum.DifficultyBits;

    /// <summary>True if memory and passes are at most <paramref name="ceiling"/>'s.</summary>
    public bool Within(StampParams ceiling) => MemoryKiB <= ceiling.MemoryKiB && Iterations <= ceiling.Iterations;
}

/// <summary>A hop's stamp as written: kind(1) length(u16) bytes. Kind 1 is memoryKiB(u32) passes(1) bits(1) nonce(8).</summary>
public sealed class StampValue
{
    private readonly byte[] _bytes;

    public byte Kind { get; }
    /// <summary>The parameters of a kind 1 stamp; null for a kind this reader does not implement.</summary>
    public StampParams? Params { get; }
    /// <summary>The nonce of a kind 1 stamp.</summary>
    public ulong Nonce { get; }

    private StampValue(byte kind, byte[] bytes, StampParams? parameters, ulong nonce)
    {
        Kind = kind;
        _bytes = bytes;
        Params = parameters;
        Nonce = nonce;
    }

    public bool IsSupported => Kind == Format.StampKind1;

    /// <summary>The stamp's bytes after its kind and length.</summary>
    public ReadOnlySpan<byte> Bytes => _bytes;

    internal static StampValue Parse(byte kind, byte[] bytes)
    {
        if (kind == 0 || kind == 255)
            throw new FloppynetException(DiskError.Malformed, $"Stamp kind {kind} is reserved.");
        if (kind != Format.StampKind1)
            return new StampValue(kind, bytes, null, 0);
        if (bytes.Length != Format.StampKind1Size)
            throw new FloppynetException(DiskError.Malformed, "A kind 1 stamp is 14 bytes.");
        uint memory = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        if (memory < 8 || bytes[4] == 0)
            throw new FloppynetException(DiskError.Malformed, "A kind 1 stamp needs at least 8 KiB and one pass.");
        return new StampValue(kind, bytes, new StampParams(memory, bytes[4], bytes[5]),
            BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(6)));
    }

    /// <summary>A kind 1 stamp's encoding with a zero nonce: kind(1) length(u16) memory(4) passes(1) bits(1) nonce(8).</summary>
    internal static byte[] Kind1Template(StampParams parameters)
    {
        if (parameters.MemoryKiB is < 8 or > uint.MaxValue || parameters.Iterations is < 1 or > 255 || parameters.DifficultyBits is < 0 or > 255)
            throw new ArgumentException("A kind 1 stamp needs at least 8 KiB, 1 to 255 passes and 0 to 255 bits.", nameof(parameters));
        var encoded = new byte[3 + Format.StampKind1Size];
        encoded[0] = Format.StampKind1;
        BinaryPrimitives.WriteUInt16LittleEndian(encoded.AsSpan(1), Format.StampKind1Size);
        BinaryPrimitives.WriteUInt32LittleEndian(encoded.AsSpan(3), (uint)parameters.MemoryKiB);
        encoded[7] = (byte)parameters.Iterations;
        encoded[8] = (byte)parameters.DifficultyBits;
        return encoded;
    }
}

public static class Stamp
{
    /// <summary>Argon2id over a hop's bytes from its start through the nonce: everything the signature covers.</summary>
    public static byte[] Hash(ReadOnlySpan<byte> hopSignedBytes, StampParams parameters) =>
        Primitives.Argon2id(hopSignedBytes.ToArray(), Format.StampSalt.ToArray(),
            checked((int)parameters.MemoryKiB), parameters.Iterations, Format.HashSize);

    public static bool Check(ReadOnlySpan<byte> hopSignedBytes, StampParams parameters) =>
        LeadingZeroBits(Hash(hopSignedBytes, parameters)) >= parameters.DifficultyBits;

    /// <summary>
    /// Fills in the 8-byte nonce that ends <paramref name="hopSignedBytes"/> so that the stamp checks out, and returns it.
    /// </summary>
    public static ulong Mine(Span<byte> hopSignedBytes, StampParams parameters,
        CancellationToken cancellation = default, IProgress<long>? tries = null)
    {
        var nonceField = hopSignedBytes[^8..];
        ulong nonce = BinaryPrimitives.ReadUInt64LittleEndian(RandomNumberGenerator.GetBytes(8));
        long count = 0;
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            BinaryPrimitives.WriteUInt64LittleEndian(nonceField, nonce);
            count++;
            if (Check(hopSignedBytes, parameters))
            {
                tries?.Report(count);
                return nonce;
            }
            tries?.Report(count);
            nonce++;
        }
    }

    internal static int LeadingZeroBits(ReadOnlySpan<byte> hash)
    {
        int bits = 0;
        foreach (byte b in hash)
        {
            if (b == 0)
            {
                bits += 8;
                continue;
            }
            bits += System.Numerics.BitOperations.LeadingZeroCount(b) - 24;
            break;
        }
        return bits;
    }
}
