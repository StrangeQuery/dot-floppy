// Constants of format version 2. Everything that carries the name (magic bytes, extension, key
// prefixes, domain tags) is in this file.

public enum Format {
    public static let fileExtension = "floppy"
    public static let mediaType = "application/vnd.floppynet.floppy"
    public static let publicKeyPrefix = "floppy:"
    public static let secretKeyPrefix = "floppy-secret:"

    /// PNG-style signature: a high bit, a name, and line endings that break if a channel mangles the file as text.
    public static let magic: [UInt8] = [0x89, 0x46, 0x4C, 0x50, 0x0D, 0x0A, 0x1A, 0x0A]

    static let genesisTag = domainTag("floppynet/genesis/v1")
    static let hopTag = domainTag("floppynet/hop/v2")
    static let detailsTag = domainTag("floppynet/details/v2")
    static let labelTag = domainTag("floppynet/label/v1")
    static let sealInfo = Array("floppynet/seal/v2".utf8)
    /// Argon2id salt for stamps. Exactly 16 bytes, no terminator.
    static let stampSalt = Array("floppynet-stamp2".utf8)

    // ---- container
    public static let version: UInt8 = 2
    /// magic(8) version(1) flags(1) reserved(2) payloadLength(4)
    public static let headerSize = 16
    static let flagInTransit: UInt8 = 0x01
    static let flagSealed: UInt8 = 0x02

    // ---- contents
    /// What a disk holds: the README plus the attachments' data. Names and timestamps are not counted.
    public static let contentCapBytes = 1_474_560
    public static let maxEntries = 224
    public static let maxNameBytes = 255
    /// The largest possible serialized volume.
    static let maxVolumeBytes = 4 + 2 + maxEntries * (1 + maxNameBytes + 8 + 4) + contentCapBytes
    static let rtfSignature = Array("{\\rtf1".utf8)

    // ---- label: the flat wraparound sticker, 24-bit RGB, rows top to bottom
    public static let labelWidth = 320
    public static let labelHeight = 320
    public static let labelBackRows = 58
    public static let labelEdgeRows = 15
    public static let labelFrontRows = 247
    public static let labelEdgeFirstRow = labelBackRows
    public static let labelFrontFirstRow = labelBackRows + labelEdgeRows
    public static let labelPixelBytes = labelWidth * labelHeight * 3
    /// pixels, setter(32), setAt(32), signature(64)
    static let labelRecordSize = labelPixelBytes + 32 + 32 + 64

    // ---- records
    static let genesisSize = 120
    /// from(32) to(32) commitment(32) time(8) nonce(8) signature(64)
    static let hopSize = 176
    /// Everything in a hop before the signature: what is signed and what is stamped.
    static let hopSignedSize = 112
    static let hopCommitmentOffset = 64
    static let hopTimeOffset = 96
    static let hopNonceOffset = 104
    /// salt(32) prev(32) volumeHash(32) labelHash(32). The hop commits to them; they travel inside the payload.
    static let hopDetailsSize = 128
    /// A hop as the state stores it: hop(176) followed by its details(128).
    static let storedHopSize = hopSize + hopDetailsSize

    private static func domainTag(_ text: String) -> [UInt8] { Array(text.utf8) + [0] }
}

public enum DiskError: Sendable {
    /// The bytes are not a well-formed file of this format.
    case malformed
    /// A format version other than this one, older or newer.
    case unsupportedVersion
    case badKey
    case badSignature
    case badStamp
    /// Hops do not link up, or one is signed by a key that did not hold the disk.
    case brokenChain
    /// The label is not attributable to a holder, or does not match what the chain carried.
    case badLabel
    /// A hop's details, or the contents or label, differ from what the sender signed.
    case tampered
    /// Only the current holder can do this.
    case notHolder
    /// The disk is addressed to a different key.
    case notRecipient
    /// Sealed, and the key given cannot open it.
    case cannotOpen
    /// Expected a disk in transit and got one at rest, or the reverse.
    case wrongState
    case diskFull
    case tooManyFiles
    case badName
    /// A README that is not empty and is not RTF.
    case badReadme
    case cancelled
}

public struct FloppynetError: Error, CustomStringConvertible, Sendable {
    public let code: DiskError
    public let message: String

    init(_ code: DiskError, _ message: String) {
        self.code = code
        self.message = message
    }

    public var description: String { message }
}
