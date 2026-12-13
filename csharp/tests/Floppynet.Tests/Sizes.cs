namespace Floppynet.Tests;

/// <summary>
/// Record sizes for suite 1 keys and a kind 1 stamp, from the spec's layouts. The format itself has no fixed sizes:
/// keys, signatures and stamps say their own lengths.
/// </summary>
internal static class Size
{
    public const int Key = 3 + 32;
    public const int Signature = 2 + 64;
    public const int Stamp = 3 + 14;
    public const int Genesis = Key + 16 + 8 + Signature;                // 125
    public const int HopFrom = 0;
    public const int HopTo = Key;                                       // 35
    public const int HopCommitment = 2 * Key;                           // 70
    public const int HopTime = HopCommitment + 32;                      // 102
    public const int HopStamp = HopTime + 8;                            // 110
    public const int HopNonce = HopStamp + Stamp - 8;                   // 119
    public const int HopSigned = HopStamp + Stamp;                      // 127
    public const int Hop = HopSigned + Signature;                       // 193
    public const int StoredHop = Hop + Format.HopDetailsSize;           // 321
    public const int Label = Format.LabelPixelBytes + Key + 32 + Signature; // 307,333
}
