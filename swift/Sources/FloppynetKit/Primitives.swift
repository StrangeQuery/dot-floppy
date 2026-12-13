import Compression
import CryptoKit
import Foundation

/// Suite 1 sealing (X25519, HKDF-SHA256, ChaCha20-Poly1305) and raw DEFLATE.
/// Sealed output: ephemeralPublic(32) || ciphertext || tag(16).
enum Primitives {
    static let sealOverhead = 32 + 16

    /// Throws `.unsupported` for a recipient of a suite other than 1.
    static func seal(to recipient: PublicKey, associatedData: [UInt8], plaintext: [UInt8]) throws -> [UInt8] {
        guard recipient.suite == Format.suite1 else { throw Suites.notImplemented(recipient.suite) }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let ephemeralPublic = Array(ephemeral.publicKey.rawRepresentation)
        let recipientX = Edwards25519.montgomeryU(fromEdwards: recipient.bytes)
        guard let key = try? sealKey(ephemeral, peer: recipientX, ephemeralPublic: ephemeralPublic, recipientX: recipientX) else {
            throw FloppynetError(.badKey, "The recipient's key cannot be sealed to.")
        }
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: zeroNonce, authenticating: associatedData)
        return ephemeralPublic + Array(box.ciphertext) + Array(box.tag)
    }

    static func unseal(with me: KeyPair, associatedData: [UInt8], sealed: [UInt8]) throws -> [UInt8] {
        guard sealed.count >= sealOverhead else { throw FloppynetError(.malformed, "Sealed payload is too short.") }
        let ephemeralPublic = Array(sealed[0..<32])
        let mine = me.sealingKey()
        guard let key = try? sealKey(mine, peer: ephemeralPublic, ephemeralPublic: ephemeralPublic,
                                     recipientX: Array(mine.publicKey.rawRepresentation)) else {
            throw FloppynetError(.cannotOpen, "This key cannot open the disk.")
        }
        do {
            let box = try ChaChaPoly.SealedBox(nonce: zeroNonce, ciphertext: sealed[32..<sealed.count - 16],
                                               tag: sealed[(sealed.count - 16)...])
            return Array(try ChaChaPoly.open(box, using: key, authenticating: associatedData))
        } catch {
            throw FloppynetError(.cannotOpen, "This key cannot open the disk, or the file was altered.")
        }
    }

    /// The key is used once, so the fixed all-zero nonce is safe.
    private static let zeroNonce = try! ChaChaPoly.Nonce(data: [UInt8](repeating: 0, count: 12))

    private struct DegenerateKey: Error {}

    private static func sealKey(_ secret: Curve25519.KeyAgreement.PrivateKey, peer: [UInt8],
                                ephemeralPublic: [UInt8], recipientX: [UInt8]) throws -> SymmetricKey {
        let shared = try secret.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer))
        let allZero = shared.withUnsafeBytes { $0.allSatisfy { $0 == 0 } }
        if allZero { throw DegenerateKey() }
        return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeralPublic + recipientX,
                                              sharedInfo: Format.sealInfo, outputByteCount: 32)
    }

    // ---- raw DEFLATE (RFC 1951, no zlib or gzip wrapper)

    static func deflate(_ data: [UInt8]) -> [UInt8] {
        try! run(COMPRESSION_STREAM_ENCODE, data, limit: Int.max)
    }

    /// Inflates, refusing to produce more than `limit` bytes.
    static func inflate(_ data: [UInt8], limit: Int) throws -> [UInt8] {
        try run(COMPRESSION_STREAM_DECODE, data, limit: limit)
    }

    private static func run(_ operation: compression_stream_operation, _ input: [UInt8], limit: Int) throws -> [UInt8] {
        let malformed = FloppynetError(.malformed, "The disk's contents do not decompress.")
        var stream = compression_stream(dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!, dst_size: 0,
                                        src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!, src_size: 0, state: nil)
        guard compression_stream_init(&stream, operation, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else { throw malformed }
        defer { compression_stream_destroy(&stream) }

        let chunk = 64 * 1024
        var output: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: chunk)
        return try input.withUnsafeBufferPointer { source in
            stream.src_ptr = source.baseAddress ?? UnsafePointer<UInt8>(bitPattern: 1)!
            stream.src_size = source.count
            while true {
                let status = buffer.withUnsafeMutableBufferPointer { out -> compression_status in
                    stream.dst_ptr = out.baseAddress!
                    stream.dst_size = chunk
                    let flags = Int32(COMPRESSION_STREAM_FINALIZE.rawValue)
                    return compression_stream_process(&stream, flags)
                }
                let produced = chunk - stream.dst_size
                if output.count + produced > limit { throw FloppynetError(.malformed, "The disk's contents are larger than a disk can be.") }
                output += buffer[0..<produced]
                switch status {
                case COMPRESSION_STATUS_END: return output
                case COMPRESSION_STATUS_OK:
                    if produced == 0 && stream.src_size == 0 { throw malformed }
                default: throw malformed
                }
            }
        }
    }
}
