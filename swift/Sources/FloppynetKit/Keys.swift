import CryptoKit
import Foundation

/// An identity: a public key of some suite. Suite 1 is an Ed25519 public key of full order, written as `floppy:` and
/// 56 base32 characters.
///
/// A key of a suite this reader does not implement can still be read, compared and shown; anything that needs its
/// cryptography throws `.unsupported`. Two keys are the same key when their suites and bytes are the same.
public struct PublicKey: Hashable, Sendable, CustomStringConvertible {
    public let suite: UInt8
    /// The key's own bytes, without its suite and length.
    public let bytes: [UInt8]

    /// A suite 1 (Ed25519) public key. Accepts only a point of full order.
    public init(bytes: [UInt8]) throws {
        try self.init(suite: Format.suite1, bytes: bytes)
    }

    /// A key of any suite. Suites 0 and 255 are never valid; a suite 1 key must be 32 bytes and of full order.
    public init(suite: UInt8, bytes: [UInt8]) throws {
        guard suite != 0, suite != 255 else { throw FloppynetError(.badKey, "Suite \(suite) is reserved.") }
        guard bytes.count <= Int(UInt16.max) else { throw FloppynetError(.badKey, "A key is at most 65,535 bytes.") }
        if suite == Format.suite1 {
            guard bytes.count == Format.suite1KeySize else { throw FloppynetError(.badKey, "A suite 1 public key is 32 bytes.") }
            guard Edwards25519.isValidPublicKey(bytes) else { throw FloppynetError(.badKey, "Not a valid public key.") }
        }
        self.suite = suite
        self.bytes = bytes
    }

    /// Reads key text, in either case, ignoring surrounding whitespace. Throws `.badKey`, or `.unsupported` for
    /// well-formed text of a suite this reader does not implement.
    public init(text: String) throws {
        let (suite, key) = try KeyText.parse(Format.publicKeyPrefix, text, what: "public key")
        try self.init(suite: suite, bytes: key)
    }

    init(unchecked suite: UInt8, _ bytes: [UInt8]) {
        self.suite = suite
        self.bytes = bytes
    }

    /// True if this reader implements the key's suite.
    public var isSupported: Bool { Suites.isSupported(suite) }

    /// The key as records write it: suite(1) length(u16) bytes.
    public var encoded: [UInt8] {
        var w = ByteWriter(capacity: 3 + bytes.count)
        w.u8(suite)
        w.u16(UInt16(bytes.count))
        w.append(bytes)
        return w.bytes
    }

    public var text: String { KeyText.format(Format.publicKeyPrefix, suite, bytes) }
    public var description: String { text }

    /// The prefix, the first six and the last four characters: enough to tell keys apart at a glance.
    public var short: String {
        let body = text.dropFirst(Format.publicKeyPrefix.count)
        return "\(Format.publicKeyPrefix)\(body.prefix(6))..\(body.suffix(4))"
    }

    /// The length of a signature by this key, for a suite this reader implements.
    var signatureSize: Int? { suite == Format.suite1 ? Format.suite1SignatureSize : nil }

    /// Verifies a signature under the key's suite. Throws `.unsupported` for a suite this reader does not implement.
    func verify(_ message: [UInt8], signature: [UInt8]) throws -> Bool {
        guard suite == Format.suite1 else { throw Suites.notImplemented(suite) }
        return Edwards25519.verify(publicKey: bytes, message: message, signature: signature)
    }
}

/// A suite 1 secret key: the 32-byte Ed25519 seed. The same key signs and, converted, opens sealed disks.
public struct KeyPair: Sendable {
    private let seed: [UInt8]
    public let publicKey: PublicKey

    public init(seed: [UInt8]) throws {
        guard seed.count == Format.suite1KeySize else { throw FloppynetError(.badKey, "A secret key seed is 32 bytes.") }
        self.seed = seed
        let signing = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        publicKey = PublicKey(unchecked: Format.suite1, Array(signing.publicKey.rawRepresentation))
    }

    /// Reads secret key text. Throws `.badKey`, or `.unsupported` for well-formed text of a suite this reader does
    /// not implement.
    public init(secretText: String) throws {
        let (suite, seed) = try KeyText.parse(Format.secretKeyPrefix, secretText, what: "secret key")
        guard suite == Format.suite1 else { throw Suites.notImplemented(suite) }
        try self.init(seed: seed)
    }

    /// Reads a secret key an app kept for its own user: key text of this version, or the version 2 form (prefix, then
    /// base32 of seed(32) and SHA-256(prefix || seed)[0..2]), which older apps wrote. The seed is the same either way.
    /// `old` says the text was the old form, so the caller can write it back as `secretText`. For keys an app kept,
    /// not for text a person pastes.
    public static func parseKeptSecret(_ text: String) throws -> (key: KeyPair, old: Bool) {
        do {
            return (try KeyPair(secretText: text), false)
        } catch let error as FloppynetError where error.code == .badKey {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            let prefix = Format.secretKeyPrefix
            guard trimmed.lowercased().hasPrefix(prefix),
                  let decoded = Base32.decode(String(trimmed.dropFirst(prefix.count))), decoded.count == 34,
                  Array(decoded[32...]) == Array(sha256(Array(prefix.utf8), Array(decoded[0..<32])).prefix(2)) else {
                throw error
            }
            return (try KeyPair(seed: Array(decoded[0..<32])), true)
        }
    }

    public static func generate() -> KeyPair {
        // A seed whose public key is not of full order cannot happen in practice; loop for form's sake.
        while true {
            if let pair = try? KeyPair(seed: randomBytes(32)), Edwards25519.isValidPublicKey(pair.publicKey.bytes) {
                return pair
            }
        }
    }

    public var suite: UInt8 { Format.suite1 }

    public var secretText: String { KeyText.format(Format.secretKeyPrefix, suite, seed) }

    func sign(_ message: [UInt8]) -> [UInt8] {
        let signing = try! Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        return Array(try! signing.signature(for: message))
    }

    /// The signature as records write it: length(u16) bytes.
    func signEncoded(_ message: [UInt8]) -> [UInt8] {
        let signature = sign(message)
        var w = ByteWriter(capacity: 2 + signature.count)
        w.u16(UInt16(signature.count))
        w.append(signature)
        return w.bytes
    }

    /// The X25519 secret that opens disks sealed to this key: the first half of SHA-512(seed), clamped.
    func sealingKey() -> Curve25519.KeyAgreement.PrivateKey {
        var scalar = Array(SHA512.hash(data: seed)).prefix(32).map { $0 }
        scalar[0] &= 248
        scalar[31] &= 127
        scalar[31] |= 64
        return try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: scalar)
    }
}

/// The suites this reader implements.
public enum Suites {
    public static func isSupported(_ suite: UInt8) -> Bool { suite == Format.suite1 }

    /// The length of a key of this suite in key text, or nil for a suite this reader does not implement.
    static func keyTextSize(_ suite: UInt8) -> Int? { suite == Format.suite1 ? Format.suite1KeySize : nil }

    static func notImplemented(_ suite: UInt8) -> FloppynetError {
        FloppynetError(.unsupported, "This uses a key of suite \(suite), which this version of Floppynet doesn't know. A newer version may.")
    }
}

/// Key text: a prefix, then lowercase base32 without padding of suite(1) || key || checksum(2), where the checksum is
/// the first two bytes of SHA-256(tag("floppynet/key/v3") || prefix || suite || key). Key text has no length field:
/// the suite gives the key's length. The tag keeps version 2 key text, whose bytes would otherwise check out, from
/// reading as a key of some suite.
enum KeyText {
    static func format(_ prefix: String, _ suite: UInt8, _ key: [UInt8]) -> String {
        let body = [suite] + key
        return prefix + Base32.encode(body + checksum(prefix, body))
    }

    /// Returns the suite and the key. Throws `.unsupported` for a well-formed text of a suite this reader does not
    /// implement, `.badKey` for anything else that is wrong.
    static func parse(_ prefix: String, _ text: String, what: String) throws -> (suite: UInt8, key: [UInt8]) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix(prefix) else {
            throw FloppynetError(.badKey, "That is not a \(what). It should start with \(prefix)")
        }
        guard let decoded = Base32.decode(String(trimmed.dropFirst(prefix.count))), decoded.count >= 3 else {
            throw FloppynetError(.badKey, "That \(what) is the wrong length or has characters that don't belong.")
        }
        let body = Array(decoded[0..<decoded.count - 2])
        guard Array(decoded[(decoded.count - 2)...]) == checksum(prefix, body) else {
            throw FloppynetError(.badKey, "That \(what) has a typo in it: the checksum doesn't match.")
        }
        let suite = body[0]
        guard suite != 0, suite != 255 else { throw FloppynetError(.badKey, "That \(what) names suite \(suite), which is reserved.") }
        guard let size = Suites.keyTextSize(suite) else { throw Suites.notImplemented(suite) }
        guard body.count - 1 == size else { throw FloppynetError(.badKey, "That \(what) is the wrong length.") }
        return (suite, Array(body[1...]))
    }

    private static func checksum(_ prefix: String, _ body: [UInt8]) -> [UInt8] {
        Array(sha256(Format.keyTextTag, Array(prefix.utf8), body).prefix(2))
    }
}

/// RFC 4648 base32, lowercase, no padding.
enum Base32 {
    private static let alphabet = Array("abcdefghijklmnopqrstuvwxyz234567".utf8)

    static func encode(_ data: [UInt8]) -> String {
        var out: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0
        for byte in data {
            buffer = buffer << 8 | UInt32(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                out.append(alphabet[Int(buffer >> UInt32(bits) & 31)])
            }
        }
        if bits > 0 { out.append(alphabet[Int(buffer << UInt32(5 - bits) & 31)]) }
        return String(decoding: out, as: UTF8.self)
    }

    /// Either case of ASCII letters only, so a look-alike such as the Kelvin sign is not read as k. Nil for any
    /// character outside the alphabet, or leftover bits that are not zero.
    static func decode(_ text: String) -> [UInt8]? {
        var out: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0
        for byte in text.utf8 {
            let c = (0x41...0x5A).contains(byte) ? byte + 0x20 : byte
            guard let value = alphabet.firstIndex(of: c) else { return nil }
            buffer = buffer << 5 | UInt32(value)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8(buffer >> UInt32(bits) & 0xFF))
            }
        }
        if bits >= 5 || buffer & ((1 << UInt32(bits)) - 1) != 0 { return nil }
        return out
    }
}
