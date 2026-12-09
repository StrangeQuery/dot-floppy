using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Floppynet;

/// <summary>
/// The cost of a stamp. A sender tries nonces until an Argon2id hash of the hop has enough leading zero bits;
/// a checker computes one hash. The expected number of tries is 2^DifficultyBits.
/// </summary>
public sealed record StampParams(int MemoryKiB, int Iterations, int DifficultyBits)
{
    /// <summary>
    /// The format's stamp: 32 MiB, one pass, 5 bits (32 tries on average).
    /// One hash took about 50 ms on a 2-core cloud VM with the managed Argon2, so a send averages under two seconds there.
    /// These numbers are a starting point to tune on real phones, not a measured optimum.
    /// </summary>
    public static readonly StampParams Standard = new(32 * 1024, 1, 5);
}

public static class Stamp
{
    /// <summary>Argon2id over the 112 signed bytes of a hop (nonce included).</summary>
    public static byte[] Hash(ReadOnlySpan<byte> hopSignedBytes, StampParams parameters)
    {
        if (hopSignedBytes.Length != Format.HopSignedSize)
            throw new ArgumentException("A stamp is computed over the 112 signed bytes of a hop.", nameof(hopSignedBytes));
        return Primitives.Argon2id(hopSignedBytes.ToArray(), Format.StampSalt.ToArray(),
            parameters.MemoryKiB, parameters.Iterations, Format.HashSize);
    }

    public static bool Check(ReadOnlySpan<byte> hopSignedBytes, StampParams parameters) =>
        LeadingZeroBits(Hash(hopSignedBytes, parameters)) >= parameters.DifficultyBits;

    /// <summary>
    /// Fills in the nonce field of <paramref name="hopSignedBytes"/> so that the stamp checks out, and returns the nonce.
    /// </summary>
    public static ulong Mine(Span<byte> hopSignedBytes, StampParams parameters,
        CancellationToken cancellation = default, IProgress<long>? tries = null)
    {
        if (hopSignedBytes.Length != Format.HopSignedSize)
            throw new ArgumentException("A stamp is computed over the 112 signed bytes of a hop.", nameof(hopSignedBytes));

        var nonceField = hopSignedBytes.Slice(Format.HopNonceOffset, 8);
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
