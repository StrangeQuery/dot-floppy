import Foundation

/// The two ways a disk file travels through channels that only carry text or common file types: armored
/// text and a zip with one `.floppy` entry. Both unwrap to exactly the bytes that were wrapped.
public enum Wrappers {
    static let begin = "-----BEGIN FLOPPY-----"
    static let end = "-----END FLOPPY-----"
    /// Larger than any disk file this reader accepts.
    static let maxFileBytes = 64 * 1024 * 1024

    /// Standard base64 in lines of at most 64 characters between the two marker lines.
    public static func armor(_ file: [UInt8]) -> String {
        let base64 = Data(file).base64EncodedString()
        var lines = [begin]
        var index = base64.startIndex
        while index < base64.endIndex {
            let next = base64.index(index, offsetBy: 64, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        lines.append(end)
        return lines.joined(separator: "\n") + "\n"
    }

    /// Finds the markers anywhere in the text and ignores every character between them outside the base64 alphabet.
    public static func unarmor(_ text: String) throws -> [UInt8] {
        guard let start = text.range(of: begin), let stop = text.range(of: end, range: start.upperBound..<text.endIndex) else {
            throw FloppynetError(.malformed, "That text does not contain a disk.")
        }
        let body = text[start.upperBound..<stop.lowerBound].unicodeScalars.filter {
            ("A"..."Z").contains($0) || ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "+" || $0 == "/" || $0 == "="
        }
        guard let data = Data(base64Encoded: String(String.UnicodeScalarView(body))) else {
            throw FloppynetError(.malformed, "The disk text is damaged.")
        }
        return Array(data)
    }

    /// A raw disk file, a zip holding one, or text holding an armored one: returns the disk file.
    public static func unwrap(_ bytes: [UInt8]) throws -> [UInt8] {
        if bytes.starts(with: Format.magic) { return bytes }
        if bytes.starts(with: [0x50, 0x4B, 0x03, 0x04]) { return try Zip.readDisk(bytes) }
        if let text = String(validating: bytes, as: UTF8.self), text.contains(begin) { return try unarmor(text) }
        throw FloppynetError(.malformed, "This is not a disk file.")
    }

    /// An ordinary zip holding the disk file under `name`, deflated.
    public static func zip(_ file: [UInt8], name: String) -> [UInt8] { Zip.write(name: name, data: file) }
}

/// The smallest zip reader and writer that serves: one deflated entry out, any stored or deflated entry in.
enum Zip {
    static func write(name: String, data: [UInt8]) -> [UInt8] {
        let nameBytes = Array(name.utf8)
        let deflated = Primitives.deflate(data)
        let crc = crc32(data)
        let (dosTime, dosDate) = dosDateTime(Date())

        func common(_ w: inout ByteWriter) {
            w.u16(20)       // version needed
            w.u16(0x0800)   // flags: UTF-8 name
            w.u16(8)        // deflate
            w.u16(dosTime)
            w.u16(dosDate)
            w.u32(crc)
            w.u32(UInt32(deflated.count))
            w.u32(UInt32(data.count))
            w.u16(UInt16(nameBytes.count))
            w.u16(0)        // extra length
        }

        var w = ByteWriter(capacity: deflated.count + 2 * nameBytes.count + 100)
        w.u32(0x04034B50)
        common(&w)
        w.append(nameBytes)
        w.append(deflated)

        let centralStart = w.bytes.count
        w.u32(0x02014B50)
        w.u16(20)           // version made by
        common(&w)
        w.u16(0)            // comment length
        w.u16(0)            // disk number
        w.u16(0)            // internal attributes
        w.u32(0)            // external attributes
        w.u32(0)            // local header offset
        w.append(nameBytes)
        let centralSize = w.bytes.count - centralStart

        w.u32(0x06054B50)
        w.u16(0)
        w.u16(0)
        w.u16(1)
        w.u16(1)
        w.u32(UInt32(centralSize))
        w.u32(UInt32(centralStart))
        w.u16(0)
        return w.bytes
    }

    /// Reads the one entry whose name ends in `.floppy`, by the central directory.
    static func readDisk(_ zip: [UInt8]) throws -> [UInt8] {
        let damaged = FloppynetError(.malformed, "That zip file is damaged.")
        guard zip.count >= 22 else { throw damaged }
        var eocd: Int?
        for i in stride(from: zip.count - 22, through: max(0, zip.count - 22 - 65_535), by: -1)
        where zip[i] == 0x50 && zip.u32(at: i) == 0x06054B50 {
            eocd = i
            break
        }
        guard let eocd else { throw damaged }
        let entries = Int(u16(zip, eocd + 10))
        var at = Int(zip.u32(at: eocd + 16))

        struct Entry { let method: UInt16; let crc: UInt32; let compressed: Int; let size: Int; let offset: Int }
        var disks: [Entry] = []
        for _ in 0..<entries {
            guard at + 46 <= zip.count, zip.u32(at: at) == 0x02014B50 else { throw damaged }
            let nameLength = Int(u16(zip, at + 28))
            let extraLength = Int(u16(zip, at + 30))
            let commentLength = Int(u16(zip, at + 32))
            guard at + 46 + nameLength <= zip.count else { throw damaged }
            let name = String(decoding: zip[at + 46..<at + 46 + nameLength], as: UTF8.self)
            // macOS adds __MACOSX/ and "._" files holding each file's extra attributes to a zip it makes; they are not disks.
            let isMacMetadata = name.hasPrefix("__MACOSX/") || (name.split(separator: "/").last ?? "").hasPrefix("._")
            if name.lowercased().hasSuffix(".floppy") && !name.hasSuffix("/") && !isMacMetadata {
                disks.append(Entry(method: u16(zip, at + 10), crc: zip.u32(at: at + 16), compressed: Int(zip.u32(at: at + 20)),
                                   size: Int(zip.u32(at: at + 24)), offset: Int(zip.u32(at: at + 42))))
            }
            at += 46 + nameLength + extraLength + commentLength
        }
        guard !disks.isEmpty else { throw FloppynetError(.malformed, "That zip does not hold a disk.") }
        guard disks.count == 1 else {
            throw FloppynetError(.malformed, "That zip holds more than one disk. Unzip it and open them one at a time.")
        }
        let entry = disks[0]
        guard entry.size <= Wrappers.maxFileBytes else { throw FloppynetError(.malformed, "The file in that zip is too large to be a disk.") }

        let local = entry.offset
        guard local + 30 <= zip.count, zip.u32(at: local) == 0x04034B50 else { throw damaged }
        let dataStart = local + 30 + Int(u16(zip, local + 26)) + Int(u16(zip, local + 28))
        guard dataStart + entry.compressed <= zip.count else { throw damaged }
        let raw = Array(zip[dataStart..<dataStart + entry.compressed])
        let data: [UInt8]
        switch entry.method {
        case 0: data = raw
        case 8: data = (try? Primitives.inflate(raw, limit: Wrappers.maxFileBytes)) ?? []
        default: throw FloppynetError(.malformed, "That zip uses a compression method this reader does not know.")
        }
        guard data.count == entry.size, crc32(data) == entry.crc else { throw damaged }
        return data
    }

    private static func u16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) | UInt16(b[i + 1]) << 8 }

    private static let crcTable: [UInt32] = (0..<256).map { n in
        var c = UInt32(n)
        for _ in 0..<8 { c = c & 1 != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1 }
        return c
    }

    static func crc32(_ data: [UInt8]) -> UInt32 {
        var c: UInt32 = 0xFFFF_FFFF
        for b in data { c = crcTable[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFF_FFFF
    }

    private static func dosDateTime(_ date: Date) -> (UInt16, UInt16) {
        let c = Calendar(identifier: .gregorian).dateComponents(in: .current, from: date)
        let time = UInt16((c.hour ?? 0) << 11 | (c.minute ?? 0) << 5 | (c.second ?? 0) / 2)
        let day = UInt16(max(0, (c.year ?? 1980) - 1980) << 9 | (c.month ?? 1) << 5 | (c.day ?? 1))
        return (time, day)
    }
}
