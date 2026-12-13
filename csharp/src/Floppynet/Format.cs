namespace Floppynet;

/// <summary>
/// Constants of format version 3.
/// Everything that carries the name (magic bytes, extension, key prefixes, domain tags) is in this file.
/// </summary>
public static class Format
{
    // ---- naming -------------------------------------------------------------
    public const string FileExtension = ".floppy";
    public const string MediaType = "application/vnd.floppynet.floppy";
    public const string PublicKeyPrefix = "floppy:";
    public const string SecretKeyPrefix = "floppy-secret:";

    /// <summary>PNG-style signature: a high bit, a name, and line endings that break if a channel mangles the file as text.</summary>
    public static ReadOnlySpan<byte> Magic => [0x89, 0x46, 0x4C, 0x50, 0x0D, 0x0A, 0x1A, 0x0A];

    internal static ReadOnlySpan<byte> KeyTextTag => "floppynet/key/v3\0"u8;
    internal static ReadOnlySpan<byte> GenesisTag => "floppynet/genesis/v3\0"u8;
    internal static ReadOnlySpan<byte> HopTag => "floppynet/hop/v3\0"u8;
    internal static ReadOnlySpan<byte> DetailsTag => "floppynet/details/v3\0"u8;
    internal static ReadOnlySpan<byte> LabelTag => "floppynet/label/v3\0"u8;
    /// <summary>HKDF info for suite 1 sealing.</summary>
    internal static ReadOnlySpan<byte> SealInfo => "floppynet/seal/v3"u8;
    /// <summary>Argon2id salt for kind 1 stamps. Exactly 16 bytes.</summary>
    internal static ReadOnlySpan<byte> StampSalt => "floppynet-stamp3"u8;

    // ---- container ------------------------------------------------------------
    public const byte Version = 3;
    /// <summary>magic(8) version(1) flags(1) reserved(2) payloadLength(4)</summary>
    public const int HeaderSize = 16;
    public const byte FlagInTransit = 0x01;
    public const byte FlagSealed = 0x02;

    // ---- contents -------------------------------------------------------------
    /// <summary>What a disk can hold: the README plus the attachments' data. Names and timestamps are not counted.</summary>
    public const int ContentCapBytes = 1_474_560;
    public const int MaxEntries = 224;
    public const int MaxNameBytes = 255;
    /// <summary>Largest possible serialized volume: README length, count, 224 full-length names, and a full disk of data.</summary>
    public const int MaxVolumeBytes = 4 + 2 + MaxEntries * (1 + MaxNameBytes + 8 + 4) + ContentCapBytes;
    /// <summary>A README that is not empty starts with these bytes.</summary>
    public static ReadOnlySpan<byte> RtfSignature => "{\\rtf1"u8;

    // ---- label ----------------------------------------------------------------
    // The label is the flat wraparound sticker, 24-bit RGB, rows top to bottom.
    // Row 0 is the far end of the back flap; the front is the bottom 247 rows.
    public const int LabelWidth = 320;
    public const int LabelHeight = 320;
    public const int LabelBackRows = 58;
    public const int LabelEdgeRows = 15;
    public const int LabelFrontRows = 247;
    public const int LabelBackFirstRow = 0;
    public const int LabelEdgeFirstRow = LabelBackRows;
    public const int LabelFrontFirstRow = LabelBackRows + LabelEdgeRows;
    public const int LabelPixelBytes = LabelWidth * LabelHeight * 3;

    // ---- suites and records ---------------------------------------------------
    // A key in a record is suite(1) length(u16) bytes; a signature is length(u16) bytes; a stamp is kind(1) length(u16)
    // bytes. Every record says its own length through them.
    /// <summary>Ed25519 signing, X25519 sealing with HKDF-SHA256 and ChaCha20-Poly1305.</summary>
    public const byte Suite1 = 1;
    /// <summary>Argon2id over the hop.</summary>
    public const byte StampKind1 = 1;
    public const int HashSize = 32;
    /// <summary>A suite 1 public key or seed.</summary>
    public const int Suite1KeySize = 32;
    public const int Suite1SignatureSize = 64;
    /// <summary>memoryKiB(u32) passes(1) bits(1) nonce(8)</summary>
    public const int StampKind1Size = 14;
    /// <summary>salt(32) prev(32) volumeHash(32) labelHash(32). The hop commits to them; they travel inside the payload.</summary>
    public const int HopDetailsSize = 128;

    // ---- this reader's ceilings (not format limits) ---------------------------------
    /// <summary>The longest key, signature or stamp this reader takes, whatever its suite or kind.</summary>
    public const int MaxFieldBytes = 16_384;
    /// <summary>The most bytes of hops, details included, this reader takes in one state.</summary>
    public const long MaxChainBytes = 64L * 1024 * 1024;
}
