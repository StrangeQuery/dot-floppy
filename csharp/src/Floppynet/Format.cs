namespace Floppynet;

/// <summary>
/// Constants of format version 2.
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

    internal static ReadOnlySpan<byte> GenesisTag => "floppynet/genesis/v1\0"u8;
    internal static ReadOnlySpan<byte> HopTag => "floppynet/hop/v2\0"u8;
    internal static ReadOnlySpan<byte> DetailsTag => "floppynet/details/v2\0"u8;
    internal static ReadOnlySpan<byte> LabelTag => "floppynet/label/v1\0"u8;
    internal static ReadOnlySpan<byte> SealInfo => "floppynet/seal/v2"u8;
    /// <summary>Argon2id salt for stamps. Exactly 16 bytes.</summary>
    internal static ReadOnlySpan<byte> StampSalt => "floppynet-stamp2"u8;

    // ---- container ------------------------------------------------------------
    public const byte Version = 2;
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
    /// <summary>pixels, setter key(32), set-at(32), signature(64)</summary>
    public const int LabelRecordSize = LabelPixelBytes + 32 + 32 + 64;

    // ---- records --------------------------------------------------------------
    public const int HashSize = 32;
    public const int KeySize = 32;
    public const int SignatureSize = 64;
    /// <summary>maker(32) random(16) time(8) signature(64)</summary>
    public const int GenesisSize = 120;
    /// <summary>from(32) to(32) commitment(32) time(8) nonce(8) signature(64)</summary>
    public const int HopSize = 176;
    /// <summary>Everything in a hop before the signature. This is what is signed and what is stamped.</summary>
    public const int HopSignedSize = 112;
    public const int HopCommitmentOffset = 64;
    public const int HopTimeOffset = 96;
    public const int HopNonceOffset = 104;
    /// <summary>salt(32) prev(32) volumeHash(32) labelHash(32). The hop commits to them; they travel inside the payload.</summary>
    public const int HopDetailsSize = 128;
    /// <summary>A hop as the state stores it: hop(176) followed by its details(128).</summary>
    public const int StoredHopSize = HopSize + HopDetailsSize;
}
