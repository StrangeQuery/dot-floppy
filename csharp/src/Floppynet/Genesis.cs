using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Floppynet;

/// <summary>
/// The record that brings a disk into existence. 120 bytes:
/// maker(32) random(16) time(8) signature(64). The disk's ID is the SHA-256 of the record.
/// </summary>
public sealed class Genesis
{
    private readonly byte[] _bytes;
    private byte[]? _id;

    public PublicKey Maker { get; }
    /// <summary>Unix seconds, as claimed by the maker.</summary>
    public long Time { get; }

    private Genesis(byte[] bytes)
    {
        _bytes = bytes;
        Maker = new PublicKey(bytes.AsSpan(0, 32));
        Time = BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(48, 8));
    }

    public static Genesis Create(KeyPair maker, DateTimeOffset now)
    {
        var bytes = new byte[Format.GenesisSize];
        maker.Public.Bytes.CopyTo(bytes);
        RandomNumberGenerator.Fill(bytes.AsSpan(32, 16));
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(48, 8), now.ToUnixTimeSeconds());
        maker.Sign(SignedMessage(bytes)).CopyTo(bytes, 56);
        return new Genesis(bytes);
    }

    public static Genesis Parse(ReadOnlySpan<byte> record)
    {
        if (record.Length != Format.GenesisSize)
            throw new FloppynetException(DiskError.Malformed, "A genesis record is 120 bytes.");
        try
        {
            return new Genesis(record.ToArray());
        }
        catch (FloppynetException e) when (e.Error == DiskError.BadKey)
        {
            throw new FloppynetException(DiskError.Malformed, "The genesis record names an invalid maker key.");
        }
    }

    public byte[] Serialize() => (byte[])_bytes.Clone();

    /// <summary>The disk ID.</summary>
    public byte[] DiskId => (byte[])(_id ??= Primitives.Sha256(_bytes)).Clone();

    public bool VerifySignature() => Maker.Verify(SignedMessage(_bytes), _bytes.AsSpan(56, 64));

    private static byte[] SignedMessage(ReadOnlySpan<byte> record)
    {
        var tag = Format.GenesisTag;
        var message = new byte[tag.Length + 56];
        tag.CopyTo(message);
        record[..56].CopyTo(message.AsSpan(tag.Length));
        return message;
    }
}
