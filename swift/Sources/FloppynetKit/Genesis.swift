/// The maker's record: who made the disk, 16 random bytes, when, and the maker's signature.
/// The disk ID is SHA-256 of these 120 bytes.
public struct Genesis: Sendable {
    public let maker: PublicKey
    let random: [UInt8]
    /// Unix seconds, the maker's claim.
    public let time: Int64
    let signature: [UInt8]
    let bytes: [UInt8]

    public var diskId: [UInt8] { sha256(bytes) }

    static func create(_ maker: KeyPair, time: Int64) -> Genesis {
        let random = randomBytes(16)
        var signed = ByteWriter()
        signed.append(maker.publicKey.bytes)
        signed.append(random)
        signed.i64(time)
        let signature = maker.sign(Format.genesisTag + signed.bytes)
        return Genesis(maker: maker.publicKey, random: random, time: time, signature: signature,
                       bytes: signed.bytes + signature)
    }

    static func parse(_ bytes: [UInt8]) throws -> Genesis {
        guard bytes.count == Format.genesisSize else { throw FloppynetError(.malformed, "The maker's record is the wrong size.") }
        return Genesis(maker: try PublicKey.read(Array(bytes[0..<32])), random: Array(bytes[32..<48]),
                       time: bytes.i64(at: 48), signature: Array(bytes[56..<120]), bytes: bytes)
    }

    func verifySignature() -> Bool {
        maker.verify(Format.genesisTag + bytes[0..<56], signature: signature)
    }
}
