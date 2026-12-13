/// The maker's record: maker(key) random(16) time(8) signature, 125 bytes for a suite 1 maker.
/// The disk ID is SHA-256 of the whole record.
public struct Genesis: Sendable {
    public let maker: PublicKey
    /// Unix seconds, the maker's claim.
    public let time: Int64
    /// The whole record.
    let bytes: [UInt8]
    /// How many bytes come before the signature.
    private let signedLength: Int
    let signature: [UInt8]

    public var diskId: [UInt8] { sha256(bytes) }

    static func create(_ maker: KeyPair, time: Int64) -> Genesis {
        var signed = ByteWriter()
        signed.append(maker.publicKey.encoded)
        signed.append(randomBytes(16))
        signed.i64(time)
        let signature = maker.signEncoded(Format.genesisTag + signed.bytes)
        return try! parse(signed.bytes + signature)
    }

    /// Reads one genesis record, leaving the reader after it.
    static func read(_ r: inout ByteReader) throws -> Genesis {
        let start = r.position
        let maker = try r.key("The maker's key")
        _ = try r.take(16)
        let time = try r.i64()
        let signedLength = r.position - start
        let signature = try r.signature(by: maker)
        return Genesis(maker: maker, time: time, bytes: r.bytes(from: start), signedLength: signedLength, signature: signature)
    }

    /// Reads a genesis record that fills `bytes` exactly.
    static func parse(_ bytes: [UInt8]) throws -> Genesis {
        var r = ByteReader(bytes)
        let genesis = try read(&r)
        guard r.atEnd else { throw FloppynetError(.malformed, "The maker's record has extra bytes after its signature.") }
        return genesis
    }

    /// Throws `.unsupported` if the maker's suite is one this reader does not implement.
    func verifySignature() throws -> Bool {
        try maker.verify(Format.genesisTag + bytes[0..<signedLength], signature: signature)
    }
}
