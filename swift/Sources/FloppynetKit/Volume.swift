/// One file attached to the README.
public struct Attachment: Sendable, Equatable {
    public let name: String
    /// Unix seconds.
    public let modified: Int64
    public let data: [UInt8]

    var nameBytes: [UInt8] { Array(name.utf8) }
}

/// What is on a disk: one README (RTF, or empty) and up to 224 attachments in a flat list,
/// kept in ascending order of name bytes. The README and the attachments' data share 1,474,560 bytes.
public struct Volume: Sendable, Equatable {
    public private(set) var readme: [UInt8] = []
    public private(set) var attachments: [Attachment] = []

    public init() {}

    public var usedBytes: Int { readme.count + attachments.reduce(0) { $0 + $1.data.count } }
    public var freeBytes: Int { Format.contentCapBytes - usedBytes }
    public var isEmpty: Bool { readme.isEmpty && attachments.isEmpty }
    public var readmeText: String { Rtf.plainText(readme) }

    /// Replaces the README. It must be empty or start with `{\rtf1`.
    public mutating func setReadme(_ rtf: [UInt8]) throws {
        try Volume.checkReadme(rtf)
        guard usedBytes - readme.count + rtf.count <= Format.contentCapBytes else {
            throw FloppynetError(.diskFull, "That README does not fit on the disk.")
        }
        readme = rtf
    }

    public mutating func setReadmeText(_ text: String) throws { try setReadme(Rtf.fromPlainText(text)) }

    /// Adds a file, or replaces the one with the same name.
    public mutating func put(_ name: String, data: [UInt8], modified: Int64) throws {
        let key = Array(name.utf8)
        try Volume.checkName(key)
        let existing = attachments.first { $0.nameBytes == key }
        guard existing != nil || attachments.count < Format.maxEntries else {
            throw FloppynetError(.tooManyFiles, "A disk holds at most \(Format.maxEntries) attachments.")
        }
        guard usedBytes - (existing?.data.count ?? 0) + data.count <= Format.contentCapBytes else {
            throw FloppynetError(.diskFull, "\(name) does not fit on the disk.")
        }
        attachments.removeAll { $0.nameBytes == key }
        attachments.append(Attachment(name: name, modified: modified, data: data))
        attachments.sort { $0.nameBytes.lexicographicallyPrecedes($1.nameBytes) }
    }

    @discardableResult
    public mutating func remove(_ name: String) -> Bool {
        let before = attachments.count
        let key = Array(name.utf8)
        attachments.removeAll { $0.nameBytes == key }
        return attachments.count != before
    }

    public mutating func clear() {
        readme = []
        attachments = []
    }

    /// Names are compared as bytes, without Unicode normalization.
    public func find(_ name: String) -> Attachment? {
        let key = Array(name.utf8)
        return attachments.first { $0.nameBytes == key }
    }

    // ---- bytes: readmeLength(u32) readme count(u16) then per attachment nameLength(1) name modified(8) dataLength(u32) data

    func serialize() -> [UInt8] {
        var w = ByteWriter(capacity: usedBytes + 6 + attachments.count * 270)
        w.u32(UInt32(readme.count))
        w.append(readme)
        w.u16(UInt16(attachments.count))
        for a in attachments {
            let name = a.nameBytes
            w.u8(UInt8(name.count))
            w.append(name)
            w.i64(a.modified)
            w.u32(UInt32(a.data.count))
            w.append(a.data)
        }
        return w.bytes
    }

    var hash: [UInt8] { sha256(serialize()) }
    static let emptyHash = sha256([UInt8](repeating: 0, count: 6))

    /// Reads a volume from the reader, leaving it just after the volume.
    static func read(_ r: inout ByteReader) throws -> Volume {
        var volume = Volume()
        var used = 0
        let readmeLength = Int(try r.u32())
        guard readmeLength <= Format.contentCapBytes else { throw FloppynetError(.diskFull, "The contents are larger than a disk holds.") }
        volume.readme = try r.take(readmeLength)
        try checkReadme(volume.readme)
        used += readmeLength

        let count = Int(try r.u16())
        guard count <= Format.maxEntries else { throw FloppynetError(.tooManyFiles, "The disk lists more than \(Format.maxEntries) attachments.") }
        var previous: [UInt8]?
        for _ in 0..<count {
            let nameLength = Int(try r.u8())
            let nameBytes = try r.take(nameLength)
            try checkName(nameBytes)
            if let previous, !previous.lexicographicallyPrecedes(nameBytes) {
                throw FloppynetError(.malformed, "The attachments are out of order or listed twice.")
            }
            previous = nameBytes
            let modified = try r.i64()
            let dataLength = Int(try r.u32())
            guard used + dataLength <= Format.contentCapBytes else {
                throw FloppynetError(.diskFull, "The contents are larger than a disk holds.")
            }
            used += dataLength
            volume.attachments.append(Attachment(name: String(decoding: nameBytes, as: UTF8.self), modified: modified,
                                                 data: try r.take(dataLength)))
        }
        return volume
    }

    static func parse(_ bytes: [UInt8]) throws -> Volume {
        var r = ByteReader(bytes)
        let volume = try read(&r)
        guard r.atEnd else { throw FloppynetError(.malformed, "There is extra data after the disk's contents.") }
        return volume
    }

    private static func checkReadme(_ readme: [UInt8]) throws {
        guard readme.isEmpty || readme.starts(with: Format.rtfSignature) else {
            throw FloppynetError(.badReadme, "A README is empty or RTF, and this is neither.")
        }
    }

    /// Valid UTF-8, 1 to 255 bytes, no slash or backslash, not "." or "..", nothing below U+0020 and no U+007F.
    static func checkName(_ name: [UInt8]) throws {
        func bad(_ why: String) -> FloppynetError { FloppynetError(.badName, why) }
        guard !name.isEmpty, name.count <= Format.maxNameBytes else { throw bad("A name is 1 to \(Format.maxNameBytes) bytes.") }
        guard String(validating: name, as: UTF8.self) != nil else { throw bad("A name must be valid UTF-8.") }
        guard name != [0x2E], name != [0x2E, 0x2E] else { throw bad("\".\" and \"..\" are not names.") }
        for b in name {
            if b == 0x2F || b == 0x5C { throw bad("A name cannot contain a slash or a backslash. Attach an archive for folders.") }
            if b < 0x20 || b == 0x7F { throw bad("A name cannot contain control characters.") }
        }
    }
}
