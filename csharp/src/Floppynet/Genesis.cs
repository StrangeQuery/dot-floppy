using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Floppynet;

/// <summary>
/// The record that brings a disk into existence: maker(key) random(16) time(8) signature, 125 bytes for a suite 1
/// maker. The disk's ID is the SHA-256 of the record.
/// </summary>
public sealed class Genesis
{
    private readonly byte[] _bytes;
    private readonly int _signedLength;
    private byte[]? _id;

    public PublicKey Maker { get; }
    /// <summary>Unix seconds, as claimed by the maker.</summary>
    public long Time { get; }

    private Genesis(byte[] bytes)
    {
        _bytes = bytes;
        var reader = new RecordReader(new MemoryStream(bytes, writable: false));
        Maker = reader.ReadKey("The maker's key");
        reader.Read(16);
        Time = BinaryPrimitives.ReadInt64LittleEndian(reader.Read(8));
        _signedLength = reader.Position;
        reader.ReadSignature(Maker);
        if (reader.Position != bytes.Length)
            throw new FloppynetException(DiskError.Malformed, "The genesis record has extra bytes after its signature.");
    }

    public static Genesis Create(KeyPair maker, DateTimeOffset now)
    {
        var signed = new byte[maker.Public.Encoded.Length + 16 + 8];
        maker.Public.Encoded.CopyTo(signed);
        int at = maker.Public.Encoded.Length;
        RandomNumberGenerator.Fill(signed.AsSpan(at, 16));
        BinaryPrimitives.WriteInt64LittleEndian(signed.AsSpan(at + 16, 8), now.ToUnixTimeSeconds());
        return new Genesis([.. signed, .. maker.SignEncoded(SignedMessage(signed))]);
    }

    internal static Genesis Read(RecordReader reader)
    {
        reader.Begin();
        var maker = reader.ReadKey("The maker's key");
        reader.Read(16 + 8);
        reader.ReadSignature(maker);
        return new Genesis(reader.Bytes);
    }

    /// <summary>Reads a genesis record that fills <paramref name="record"/> exactly.</summary>
    public static Genesis Parse(ReadOnlySpan<byte> record)
    {
        var stream = new MemoryStream(record.ToArray(), writable: false);
        var genesis = Read(new RecordReader(stream));
        if (stream.Position != stream.Length)
            throw new FloppynetException(DiskError.Malformed, "The genesis record has extra bytes after its signature.");
        return genesis;
    }

    public byte[] Serialize() => (byte[])_bytes.Clone();

    internal void WriteTo(Stream stream) => stream.Write(_bytes);

    /// <summary>The disk ID.</summary>
    public byte[] DiskId => (byte[])(_id ??= Primitives.Sha256(_bytes)).Clone();

    /// <summary>Throws <see cref="DiskError.Unsupported"/> if the maker's suite is one this reader does not implement.</summary>
    public bool VerifySignature() => Maker.Verify(SignedMessage(_bytes.AsSpan(0, _signedLength)), _bytes.AsSpan(_signedLength + 2));

    private static byte[] SignedMessage(ReadOnlySpan<byte> signedBytes) => [.. Format.GenesisTag, .. signedBytes];
}
