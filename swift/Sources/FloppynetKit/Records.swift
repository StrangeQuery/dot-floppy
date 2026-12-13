/// Reads the fields records are made of: keys, signatures and stamps, each of which says its own length. Lengths are
/// checked against this reader's ceilings before anything is taken for them, and every failure is malformed.
extension ByteReader {
    private mutating func field(_ length: Int) throws -> [UInt8] {
        guard length <= Format.maxFieldBytes else {
            throw FloppynetError(.malformed, "A key, signature or stamp of \(length) bytes is longer than this reader accepts.")
        }
        return try take(length)
    }

    /// suite(1) length(u16) bytes. A key of a suite this reader implements is checked here.
    mutating func key(_ what: String) throws -> PublicKey {
        let suite = try u8()
        let bytes = try field(Int(try u16()))
        do {
            return try PublicKey(suite: suite, bytes: bytes)
        } catch let error as FloppynetError where error.code == .badKey {
            throw FloppynetError(.malformed, "\(what) is not a valid key.")
        }
    }

    /// length(u16) bytes, by `signer`; for a suite this reader implements the length is checked.
    mutating func signature(by signer: PublicKey) throws -> [UInt8] {
        let length = Int(try u16())
        if let size = signer.signatureSize, length != size {
            throw FloppynetError(.malformed, "A signature is the wrong length for its key.")
        }
        return try field(length)
    }

    /// kind(1) length(u16) bytes.
    mutating func stamp() throws -> StampValue {
        let kind = try u8()
        let bytes = try field(Int(try u16()))
        return try StampValue(kind: kind, bytes: bytes)
    }
}
