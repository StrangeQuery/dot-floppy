// Constants of format version 3. Everything that carries the name (magic bytes, extension, key
// prefixes, domain tags) is in this file.

public enum Format {
    public static let fileExtension = "floppy"
    public static let mediaType = "application/vnd.floppynet.floppy"
    public static let publicKeyPrefix = "floppy:"
    public static let secretKeyPrefix = "floppy-secret:"

    /// PNG-style signature: a high bit, a name, and line endings that break if a channel mangles the file as text.
    public static let magic: [UInt8] = [0x89, 0x46, 0x4C, 0x50, 0x0D, 0x0A, 0x1A, 0x0A]

    static let keyTextTag = domainTag("floppynet/key/v3")
    static let genesisTag = domainTag("floppynet/genesis/v3")
    static let hopTag = domainTag("floppynet/hop/v3")
    static let detailsTag = domainTag("floppynet/details/v3")
    static let labelTag = domainTag("floppynet/label/v3")
    /// HKDF info for suite 1 sealing.
    static let sealInfo = Array("floppynet/seal/v3".utf8)
    /// Argon2id salt for kind 1 stamps. Exactly 16 bytes, no terminator.
    static let stampSalt = Array("floppynet-stamp3".utf8)

    // ---- container
    public static let version: UInt8 = 3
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

    // ---- suites and records
    // A key in a record is suite(1) length(u16) bytes; a signature is length(u16) bytes; a stamp is kind(1) length(u16)
    // bytes. Every record says its own length through them.
    /// Ed25519 signing, X25519 sealing with HKDF-SHA256 and ChaCha20-Poly1305.
    public static let suite1: UInt8 = 1
    /// Argon2id over the hop.
    public static let stampKind1: UInt8 = 1
    /// A suite 1 public key or seed.
    static let suite1KeySize = 32
    static let suite1SignatureSize = 64
    /// memoryKiB(u32) passes(1) bits(1) nonce(8)
    static let stampKind1Size = 14
    /// salt(32) prev(32) volumeHash(32) labelHash(32). The hop commits to them; they travel inside the payload.
    static let hopDetailsSize = 128

    // ---- this reader's ceilings (not format limits)
    /// The longest key, signature or stamp this reader takes, whatever its suite or kind.
    static let maxFieldBytes = 16_384
    /// The most bytes of hops, details included, this reader takes in one state.
    static let maxChainBytes = 64 * 1024 * 1024

    private static func domainTag(_ text: String) -> [UInt8] { Array(text.utf8) + [0] }
}

public enum DiskError: Sendable {
    /// The bytes are not a well-formed file of this format.
    case malformed
    /// A format version other than this one, older or newer.
    case unsupportedVersion
    /// A key of a suite, or a stamp of a kind, that this reader does not implement. A newer reader may accept it.
    case unsupported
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
