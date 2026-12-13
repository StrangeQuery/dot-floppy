import CryptoKit
import Foundation

/// Little-endian writes into a growing byte array.
struct ByteWriter {
    private(set) var bytes: [UInt8] = []

    init(capacity: Int = 0) { bytes.reserveCapacity(capacity) }

    mutating func append(_ data: [UInt8]) { bytes += data }
    mutating func append<C: Collection>(contentsOf data: C) where C.Element == UInt8 { bytes += data }
    mutating func u8(_ v: UInt8) { bytes.append(v) }
    mutating func u16(_ v: UInt16) { withUnsafeBytes(of: v.littleEndian) { bytes += $0 } }
    mutating func u32(_ v: UInt32) { withUnsafeBytes(of: v.littleEndian) { bytes += $0 } }
    mutating func i64(_ v: Int64) { withUnsafeBytes(of: v.littleEndian) { bytes += $0 } }
    mutating func u64(_ v: UInt64) { withUnsafeBytes(of: v.littleEndian) { bytes += $0 } }
}

/// Little-endian reads that fail as malformed when the bytes run out.
struct ByteReader {
    private let bytes: [UInt8]
    private(set) var position: Int
    private let end: Int

    init(_ bytes: [UInt8], from start: Int = 0, to end: Int? = nil) {
        self.bytes = bytes
        position = start
        self.end = end ?? bytes.count
    }

    var remaining: Int { end - position }
    var atEnd: Bool { position == end }

    /// The bytes from `start` up to the current position: a record as it was read.
    func bytes(from start: Int) -> [UInt8] { Array(bytes[start..<position]) }

    mutating func take(_ count: Int) throws -> [UInt8] {
        guard count >= 0, count <= remaining else {
            throw FloppynetError(.malformed, "The file ends before the disk does.")
        }
        defer { position += count }
        return Array(bytes[position..<position + count])
    }

    mutating func u8() throws -> UInt8 { try take(1)[0] }
    mutating func u16() throws -> UInt16 { UInt16(littleEndian: try integer()) }
    mutating func u32() throws -> UInt32 { UInt32(littleEndian: try integer()) }
    mutating func i64() throws -> Int64 { Int64(littleEndian: try integer()) }
    mutating func u64() throws -> UInt64 { UInt64(littleEndian: try integer()) }

    private mutating func integer<T: FixedWidthInteger>() throws -> T {
        let raw = try take(MemoryLayout<T>.size)
        return raw.withUnsafeBytes { $0.loadUnaligned(as: T.self) }
    }
}

extension Array where Element == UInt8 {
    func u32(at offset: Int) -> UInt32 {
        self[offset..<offset + 4].reversed().reduce(0) { $0 << 8 | UInt32($1) }
    }

    func i64(at offset: Int) -> Int64 {
        Int64(bitPattern: self[offset..<offset + 8].reversed().reduce(UInt64(0)) { $0 << 8 | UInt64($1) })
    }

    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        self = out
    }
}

func sha256(_ parts: [UInt8]...) -> [UInt8] {
    var hasher = SHA256()
    for part in parts { hasher.update(data: part) }
    return Array(hasher.finalize())
}

func randomBytes(_ count: Int) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: count)
    let status = SecRandomCopyBytes(kSecRandomDefault, count, &out)
    precondition(status == errSecSuccess, "The system random number generator failed.")
    return out
}

func unixNow() -> Int64 { Int64(Date().timeIntervalSince1970.rounded(.down)) }
