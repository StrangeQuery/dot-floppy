import CryptoKit
import Foundation

/// An identity: an Ed25519 public key of full order. Written as `floppy:` and 55 base32 characters.
public struct PublicKey: Hashable, Sendable, CustomStringConvertible {
    public let bytes: [UInt8]

    /// Accepts only a point of full order.
    public init(bytes: [UInt8]) throws {
        guard Edwards25519.isValidPublicKey(bytes) else { throw FloppynetError(.badKey, "Not a valid public key.") }
        self.bytes = bytes
    }

    /// Reads key text, in either case, ignoring surrounding whitespace.
    public init(text: String) throws {
        try self.init(bytes: KeyText.parse(Format.publicKeyPrefix, text, what: "public key"))
    }

    init(unchecked bytes: [UInt8]) { self.bytes = bytes }

    /// Reads a key out of a file. A key that is not of full order makes the file malformed.
    static func read(_ bytes: [UInt8]) throws -> PublicKey {
        guard Edwards25519.isValidPublicKey(bytes) else { throw FloppynetError(.malformed, "The file names an invalid key.") }
        return PublicKey(unchecked: bytes)
    }

    public var text: String { KeyText.format(Format.publicKeyPrefix, bytes) }
    public var description: String { text }

    /// The prefix, the first six and the last four characters: enough to tell keys apart at a glance.
    public var short: String {
        let body = text.dropFirst(Format.publicKeyPrefix.count)
        return "\(Format.publicKeyPrefix)\(body.prefix(6))..\(body.suffix(4))"
    }

    func verify(_ message: [UInt8], signature: [UInt8]) -> Bool {
        Edwards25519.verify(publicKey: bytes, message: message, signature: signature)
    }
}

/// A secret key: the 32-byte Ed25519 seed. The same key signs and, converted, opens sealed disks.
public struct KeyPair: Sendable {
    private let seed: [UInt8]
    public let publicKey: PublicKey

    public init(seed: [UInt8]) throws {
        guard seed.count == 32 else { throw FloppynetError(.badKey, "A secret key seed is 32 bytes.") }
        self.seed = seed
        let signing = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        publicKey = PublicKey(unchecked: Array(signing.publicKey.rawRepresentation))
    }

    public init(secretText: String) throws {
        try self.init(seed: KeyText.parse(Format.secretKeyPrefix, secretText, what: "secret key"))
    }

    public static func generate() -> KeyPair {
        // A seed whose public key is not of full order cannot happen in practice; loop for form's sake.
        while true {
            if let pair = try? KeyPair(seed: randomBytes(32)), Edwards25519.isValidPublicKey(pair.publicKey.bytes) {
                return pair
            }
        }
    }

    public var secretText: String { KeyText.format(Format.secretKeyPrefix, seed) }

    func sign(_ message: [UInt8]) -> [UInt8] {
        let signing = try! Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        return Array(try! signing.signature(for: message))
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

/// Key text: a prefix, then lowercase base32 without padding of key(32) || checksum(2), where the
/// checksum is the first two bytes of SHA-256(prefix || key).
enum KeyText {
    static func format(_ prefix: String, _ key: [UInt8]) -> String {
        prefix + Base32.encode(key + checksum(prefix, key))
    }

    static func parse(_ prefix: String, _ text: String, what: String) throws -> [UInt8] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix(prefix) else {
            throw FloppynetError(.badKey, "That is not a \(what). It should start with \(prefix)")
        }
        guard let decoded = Base32.decode(String(trimmed.dropFirst(prefix.count))), decoded.count == 34 else {
            throw FloppynetError(.badKey, "That \(what) is the wrong length or has characters that don't belong.")
        }
        let key = Array(decoded[0..<32])
        guard Array(decoded[32...]) == checksum(prefix, key) else {
            throw FloppynetError(.badKey, "That \(what) has a typo in it: the checksum doesn't match.")
        }
        return key
    }

    private static func checksum(_ prefix: String, _ key: [UInt8]) -> [UInt8] {
        Array(sha256(Array(prefix.utf8), key).prefix(2))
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
