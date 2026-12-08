/// The 320x320 RGB sticker that wraps the disk, with who set it and the chain tip they set it under.
/// Rows 0-57 are the back flap, 58-72 the top edge, 73-319 the front.
public struct Label: Sendable {
    public let pixels: [UInt8]
    public let setter: PublicKey
    /// The disk ID if the maker set it before any hop, otherwise the hash of the hop that delivered the disk to the setter.
    let setAt: [UInt8]
    let signature: [UInt8]

    public static func blankPixels() -> [UInt8] { [UInt8](repeating: 0xFF, count: Format.labelPixelBytes) }

    static func create(_ setter: KeyPair, diskId: [UInt8], setAt: [UInt8], pixels: [UInt8]) throws -> Label {
        guard pixels.count == Format.labelPixelBytes else {
            throw FloppynetError(.badLabel, "A label is \(Format.labelWidth) x \(Format.labelHeight) RGB pixels.")
        }
        let signature = setter.sign(signedBytes(diskId: diskId, setAt: setAt, pixels: pixels))
        return Label(pixels: pixels, setter: setter.publicKey, setAt: setAt, signature: signature)
    }

    private static func signedBytes(diskId: [UInt8], setAt: [UInt8], pixels: [UInt8]) -> [UInt8] {
        Format.labelTag + diskId + setAt + sha256(pixels)
    }

    func verifySignature(diskId: [UInt8]) -> Bool {
        setter.verify(Label.signedBytes(diskId: diskId, setAt: setAt, pixels: pixels), signature: signature)
    }

    var serialized: [UInt8] { pixels + setter.bytes + setAt + signature }
    var hash: [UInt8] { sha256(serialized) }

    static func parse(_ bytes: [UInt8]) throws -> Label {
        guard bytes.count == Format.labelRecordSize else { throw FloppynetError(.malformed, "The label is the wrong size.") }
        let p = Format.labelPixelBytes
        return Label(pixels: Array(bytes[0..<p]), setter: try PublicKey.read(Array(bytes[p..<p + 32])),
                     setAt: Array(bytes[p + 32..<p + 64]), signature: Array(bytes[p + 64..<p + 128]))
    }
}
