/// The 320x320 RGB sticker that wraps the disk, with who set it and the chain tip they set it under.
/// Rows 0-57 are the back flap, 58-72 the top edge, 73-319 the front.
///
/// Record: pixels(307,200) setter(key) setAt(32) signature; 307,333 bytes for a suite 1 setter.
public struct Label: Sendable {
    public let pixels: [UInt8]
    public let setter: PublicKey
    /// The disk ID if the maker set it before any hop, otherwise the hash of the hop that delivered the disk to the setter.
    let setAt: [UInt8]
    let signature: [UInt8]
    /// The whole record.
    let serialized: [UInt8]

    public static func blankPixels() -> [UInt8] { [UInt8](repeating: 0xFF, count: Format.labelPixelBytes) }

    static func create(_ setter: KeyPair, diskId: [UInt8], setAt: [UInt8], pixels: [UInt8]) throws -> Label {
        guard pixels.count == Format.labelPixelBytes else {
            throw FloppynetError(.badLabel, "A label is \(Format.labelWidth) x \(Format.labelHeight) RGB pixels.")
        }
        let signature = setter.signEncoded(signedBytes(diskId: diskId, setter: setter.publicKey, setAt: setAt, pixels: pixels))
        return try parse(pixels + setter.publicKey.encoded + setAt + signature)
    }

    /// tag("floppynet/label/v3") || diskId || setter's key encoding || setAt || SHA-256(pixels)
    private static func signedBytes(diskId: [UInt8], setter: PublicKey, setAt: [UInt8], pixels: [UInt8]) -> [UInt8] {
        Format.labelTag + diskId + setter.encoded + setAt + sha256(pixels)
    }

    /// Throws `.unsupported` if the setter's suite is one this reader does not implement.
    func verifySignature(diskId: [UInt8]) throws -> Bool {
        try setter.verify(Label.signedBytes(diskId: diskId, setter: setter, setAt: setAt, pixels: pixels), signature: signature)
    }

    /// SHA-256 of the whole record. This is what each hop's details hold as labelHash.
    var hash: [UInt8] { sha256(serialized) }

    /// Reads one label record, leaving the reader after it.
    static func read(_ r: inout ByteReader) throws -> Label {
        let start = r.position
        let pixels = try r.take(Format.labelPixelBytes)
        let setter = try r.key("The label's setter")
        let setAt = try r.take(32)
        let signature = try r.signature(by: setter)
        return Label(pixels: pixels, setter: setter, setAt: setAt, signature: signature, serialized: r.bytes(from: start))
    }

    /// Reads a label record that fills `bytes` exactly.
    static func parse(_ bytes: [UInt8]) throws -> Label {
        var r = ByteReader(bytes)
        let label = try read(&r)
        guard r.atEnd else { throw FloppynetError(.malformed, "The label has extra bytes after its signature.") }
        return label
    }
}
