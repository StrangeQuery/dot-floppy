public enum StampCheck: Sendable {
    /// Every hop in the chain.
    case all
    /// Only the newest hop: the one that was paid to reach you.
    case latest
    /// None. For reloading a disk you already verified when it arrived.
    case none
}

public struct VerifyOptions: Sendable {
    public var stamp: StampParams = .v1
    public var stamps: StampCheck = .all
    /// An implementation limit, not a format limit: chains longer than this are refused.
    public var maxHops = 100_000

    public init(stamp: StampParams = .v1, stamps: StampCheck = .all, maxHops: Int = 100_000) {
        self.stamp = stamp
        self.stamps = stamps
        self.maxHops = maxHops
    }

    public static let standard = VerifyOptions()
    /// For your own caddy: signatures and chain rules are checked, stamps are not recomputed.
    public static let reload = VerifyOptions(stamps: .none)
}

public struct SendOptions: Sendable {
    /// Sealed to the recipient by default. Sending open is a deliberate act.
    public var sealed = true
    public var stamp: StampParams = .v1
    public var now: Int64?
    public var control: StampControl = .none

    public init(sealed: Bool = true, stamp: StampParams = .v1, now: Int64? = nil, control: StampControl = .none) {
        self.sealed = sealed
        self.stamp = stamp
        self.now = now
        self.control = control
    }
}

/// One line of a disk's history.
public struct CustodyEntry: Sendable {
    /// The key that held the disk from this point.
    public let holder: PublicKey
    /// Unix seconds: the maker's claim for the first entry, otherwise the sender's.
    public let since: Int64
    /// Nil for the maker.
    public let receivedFrom: PublicKey?
    /// Whether the sender's contents differed from what they received. Nil for the maker.
    public let senderChangedContents: Bool?
    /// Whether the sender's label differed from what they received. Nil where there is nothing to compare.
    public let senderChangedLabel: Bool?
}

/// A disk at rest: the maker's record, the chain of hops so far, the label and the contents.
/// The holder is the last hop's recipient, or the maker. Only the holder can sign the next hop.
public struct Disk: Sendable {
    public let genesis: Genesis
    public private(set) var chain: [Hop]
    public private(set) var label: Label
    public var volume: Volume

    public let id: [UInt8]
    public var idHex: String { id.hex }
    public var maker: PublicKey { genesis.maker }
    public var holder: PublicKey { chain.last?.to ?? genesis.maker }
    /// What the next hop's prev must be: the last hop's hash, or the disk ID.
    var tip: [UInt8] { chain.last?.hash ?? id }

    private init(genesis: Genesis, chain: [Hop], label: Label, volume: Volume) {
        self.genesis = genesis
        id = genesis.diskId
        self.chain = chain
        self.label = label
        self.volume = volume
    }

    // ---- making and changing

    /// Makes a new, empty disk. Minting is free; the first cost comes at the first send.
    public static func mint(_ maker: KeyPair, labelPixels: [UInt8]? = nil, now: Int64? = nil) throws -> Disk {
        let genesis = Genesis.create(maker, time: now ?? unixNow())
        let id = genesis.diskId
        let label = try Label.create(maker, diskId: id, setAt: id, pixels: labelPixels ?? Label.blankPixels())
        return Disk(genesis: genesis, chain: [], label: label, volume: Volume())
    }

    /// Replaces the label. The old one is gone; the new one is attributed to the holder.
    public mutating func setLabel(_ holder: KeyPair, pixels: [UInt8]) throws {
        try requireHolder(holder)
        label = try Label.create(holder, diskId: id, setAt: tip, pixels: pixels)
    }

    /// Signs the disk over to `to` and returns the file to send. This computes the stamp, so it takes a few
    /// seconds. The disk is unchanged: an honest client removes it from the caddy once the file is written.
    public func send(_ holder: KeyPair, to: PublicKey, options: SendOptions = SendOptions()) throws -> [UInt8] {
        try requireHolder(holder)
        let hop = try Hop.create(holder: holder, to: to, prev: tip, volumeHash: volume.hash, labelHash: label.hash,
                                 time: options.now ?? unixNow(), stamp: options.stamp, control: options.control)
        return try Envelope.build(hop: hop, state: serializeState(), sealed: options.sealed)
    }

    private func requireHolder(_ key: KeyPair) throws {
        guard key.publicKey == holder else {
            throw FloppynetError(.notHolder, "Only the current holder can do that. This disk's chain ends at a different key.")
        }
    }

    // ---- receiving

    /// Takes delivery of a disk in transit: checks the envelope, opens it, verifies the whole history and that the
    /// contents and label are what the sender signed, then appends the hop. The result is held by `me`.
    public static func receive(_ file: [UInt8], as me: KeyPair, options: VerifyOptions = .standard) throws -> Disk {
        let envelope = try Envelope.parse(file)
        guard let hop = envelope.hop else {
            throw FloppynetError(.wrongState, "This disk is not in transit, so there is nothing to receive.")
        }
        guard hop.to == me.publicKey else { throw FloppynetError(.notRecipient, "This disk is addressed to a different key.") }
        // Cheapest checks first, so junk is rejected before anything is decrypted.
        guard hop.verifySignature() else { throw FloppynetError(.badSignature, "The sender's signature on the envelope is not valid.") }
        if options.stamps != .none && !hop.verifyStamp(options.stamp) {
            throw FloppynetError(.badStamp, "The envelope is not stamped.")
        }
        var disk = try envelope.openCarried(me, maxHops: options.maxHops)
        try disk.accept(hop, options: options)
        return disk
    }

    /// Reads a disk that was sent open, without being its recipient: the disk as the sender held it, and the hop.
    public static func readOpenTransit(_ file: [UInt8], options: VerifyOptions = .standard) throws -> (carried: Disk, hop: Hop) {
        let envelope = try Envelope.parse(file)
        guard let hop = envelope.hop else { throw FloppynetError(.wrongState, "This disk is not in transit.") }
        guard !envelope.sealed else { throw FloppynetError(.cannotOpen, "This disk is sealed. Only its recipient can open it.") }
        guard hop.verifySignature() else { throw FloppynetError(.badSignature, "The sender's signature on the envelope is not valid.") }
        if options.stamps != .none && !hop.verifyStamp(options.stamp) {
            throw FloppynetError(.badStamp, "The envelope is not stamped.")
        }
        let carried = try envelope.openCarried(nil, maxHops: options.maxHops)
        var check = carried
        try check.accept(hop, options: options)
        return (carried, hop)
    }

    private mutating func accept(_ hop: Hop, options: VerifyOptions) throws {
        // The envelope's stamp was already checked. History stamps are checked only under .all.
        var history = options
        history.stamps = options.stamps == .all ? .all : .none
        try verify(history)
        guard hop.prev.elementsEqual(tip) else { throw FloppynetError(.brokenChain, "The envelope does not follow from the disk's history.") }
        guard hop.from == holder else { throw FloppynetError(.brokenChain, "The sender was not holding this disk.") }
        guard hop.volumeHash.elementsEqual(volume.hash) else { throw FloppynetError(.tampered, "The contents are not what the sender signed.") }
        guard hop.labelHash.elementsEqual(label.hash) else { throw FloppynetError(.tampered, "The label is not what the sender signed.") }
        // The incoming hop counts too, or a disk received at the ceiling would be refused the next time it is read.
        guard chain.count < options.maxHops else {
            throw FloppynetError(.malformed, "With this hop the chain would be longer than this reader accepts.")
        }
        chain.append(hop)
    }

    // ---- checking

    /// Checks the genesis signature, every hop's link, signer and signature, stamps as asked, and that the label
    /// belongs to a holder and has not changed since they set it. Contents at rest are not signed.
    public func verify(_ options: VerifyOptions = .standard) throws {
        guard genesis.verifySignature() else { throw FloppynetError(.badSignature, "The maker's signature on the disk is not valid.") }
        guard chain.count <= options.maxHops else { throw FloppynetError(.malformed, "The chain is longer than this reader accepts.") }

        var holder = genesis.maker
        var prev = id
        var labelPosition: Int? = label.setAt == id ? -1 : nil
        for (i, hop) in chain.enumerated() {
            guard hop.prev.elementsEqual(prev) else { throw FloppynetError(.brokenChain, "Hop \(i + 1) does not follow from the one before it.") }
            guard hop.from == holder else { throw FloppynetError(.brokenChain, "Hop \(i + 1) is signed by a key that was not holding the disk.") }
            guard hop.verifySignature() else { throw FloppynetError(.badSignature, "The signature on hop \(i + 1) is not valid.") }
            let checkStamp = options.stamps == .all || (options.stamps == .latest && i == chain.count - 1)
            if checkStamp && !hop.verifyStamp(options.stamp) { throw FloppynetError(.badStamp, "Hop \(i + 1) is not stamped.") }
            holder = hop.to
            prev = hop.hash
            if labelPosition == nil && label.setAt == prev { labelPosition = i }
        }

        guard let position = labelPosition else { throw FloppynetError(.badLabel, "The label was not set at any point in this disk's history.") }
        guard label.verifySignature(diskId: id) else { throw FloppynetError(.badSignature, "The signature on the label is not valid.") }
        let expectedSetter = position < 0 ? genesis.maker : chain[position].to
        guard label.setter == expectedSetter else {
            throw FloppynetError(.badLabel, "The label is signed by a key that was not holding the disk at the time.")
        }
        let labelHash = label.hash
        for i in (position + 1)..<max(position + 1, chain.count) where !chain[i].labelHash.elementsEqual(labelHash) {
            throw FloppynetError(.badLabel, "The label claims to be untouched since it was set, but hop \(i + 1) carried a different one.")
        }
    }

    // ---- history

    /// Index into `custody()` of the holder who set the current label.
    public var labelSetByCustodyIndex: Int {
        if label.setAt == id { return 0 }
        return chain.firstIndex { $0.hash == label.setAt }.map { $0 + 1 } ?? -1
    }

    /// Everyone who has held the disk, oldest first. Entry 0 is the maker.
    public func custody() -> [CustodyEntry] {
        var list = [CustodyEntry(holder: genesis.maker, since: genesis.time, receivedFrom: nil,
                                 senderChangedContents: nil, senderChangedLabel: nil)]
        for (i, hop) in chain.enumerated() {
            let changedContents = i == 0 ? !hop.volumeHash.elementsEqual(Volume.emptyHash)
                                         : !hop.volumeHash.elementsEqual(chain[i - 1].volumeHash)
            let changedLabel: Bool? = i == 0 ? nil : !hop.labelHash.elementsEqual(chain[i - 1].labelHash)
            list.append(CustodyEntry(holder: hop.to, since: hop.time, receivedFrom: hop.from,
                                     senderChangedContents: changedContents, senderChangedLabel: changedLabel))
        }
        return list
    }

    // ---- state: genesis(120) hopCount(u32) hops(240 each) label(307,328) volume

    func serializeState() -> [UInt8] {
        let volumeBytes = volume.serialize()
        var w = ByteWriter(capacity: Format.genesisSize + 4 + chain.count * Format.hopSize + Format.labelRecordSize + volumeBytes.count)
        w.append(genesis.bytes)
        w.u32(UInt32(chain.count))
        for hop in chain { w.append(hop.bytes) }
        w.append(label.serialized)
        w.append(volumeBytes)
        return w.bytes
    }

    static func parseState(_ state: [UInt8], maxHops: Int) throws -> Disk {
        var r = ByteReader(state)
        let genesis = try Genesis.parse(try r.take(Format.genesisSize))
        let count = try r.u32()
        guard count <= UInt32(maxHops) else { throw FloppynetError(.malformed, "The disk claims \(count) hops, more than this reader accepts.") }
        var chain: [Hop] = []
        chain.reserveCapacity(Int(min(count, 1024)))
        for _ in 0..<count { chain.append(try Hop.parse(try r.take(Format.hopSize))) }
        let label = try Label.parse(try r.take(Format.labelRecordSize))
        let volume = try Volume.read(&r)
        guard r.atEnd else { throw FloppynetError(.malformed, "There is extra data after the disk's contents.") }
        return Disk(genesis: genesis, chain: chain, label: label, volume: volume)
    }

    static func maxStateSize(maxHops: Int) -> Int {
        Format.genesisSize + 4 + maxHops * Format.hopSize + Format.labelRecordSize + Format.maxVolumeBytes
    }
}

/// The outside of a disk file: header, the hop if it is in transit, and the payload.
/// What a carrier sees without any key.
public struct Envelope: Sendable {
    let header: [UInt8]
    public let hop: Hop?
    public let sealed: Bool
    let payload: [UInt8]

    public var inTransit: Bool { hop != nil }

    public static func parse(_ file: [UInt8]) throws -> Envelope {
        guard file.count >= Format.headerSize, file.starts(with: Format.magic) else {
            throw FloppynetError(.malformed, "This is not a floppy disk file.")
        }
        guard file[8] == Format.version else { throw FloppynetError(.unsupportedVersion, "This disk was written in a newer format version.") }
        let flags = file[9]
        guard flags & ~(Format.flagInTransit | Format.flagSealed) == 0, file[10] == 0, file[11] == 0 else {
            throw FloppynetError(.malformed, "The file's header has bits set that this version does not use.")
        }
        let inTransit = flags & Format.flagInTransit != 0
        let sealed = flags & Format.flagSealed != 0
        guard !sealed || inTransit else { throw FloppynetError(.malformed, "A disk at rest cannot be sealed.") }
        let payloadLength = Int(file.u32(at: 12))
        let hopLength = inTransit ? Format.hopSize : 0
        guard file.count == Format.headerSize + hopLength + payloadLength else {
            throw FloppynetError(.malformed, "The file is not the length its header says.")
        }
        let hop = inTransit ? try Hop.parse(Array(file[16..<16 + Format.hopSize])) : nil
        return Envelope(header: Array(file[0..<16]), hop: hop, sealed: sealed,
                        payload: Array(file[(16 + hopLength)...]))
    }

    static func build(hop: Hop?, state: [UInt8], sealed: Bool) throws -> [UInt8] {
        let deflated = Primitives.deflate(state)
        let payloadLength = deflated.count + (sealed ? Primitives.sealOverhead : 0)
        var header = ByteWriter(capacity: 16)
        header.append(Format.magic)
        header.u8(Format.version)
        header.u8((hop != nil ? Format.flagInTransit : 0) | (sealed ? Format.flagSealed : 0))
        header.u16(0)
        header.u32(UInt32(payloadLength))
        let outside = header.bytes + (hop?.bytes ?? [])
        guard sealed, let hop else { return outside + deflated }
        return outside + (try Primitives.seal(to: hop.to, associatedData: outside, plaintext: deflated))
    }

    /// Opens the payload: unseals it with `me` if it is sealed, inflates it and reads the disk inside.
    func openCarried(_ me: KeyPair?, maxHops: Int) throws -> Disk {
        var deflated = payload
        if sealed {
            guard let me else { throw FloppynetError(.cannotOpen, "This disk is sealed. Only its recipient can open it.") }
            deflated = try Primitives.unseal(with: me, associatedData: header + (hop?.bytes ?? []), sealed: payload)
        }
        let state = try Primitives.inflate(deflated, limit: Disk.maxStateSize(maxHops: maxHops))
        return try Disk.parseState(state, maxHops: maxHops)
    }

    /// The checks anyone can make on the outside: the sender's signature and the stamp.
    public func checkOutside(stamp: StampParams = .v1) -> (signatureValid: Bool, stampValid: Bool) {
        guard let hop else { return (false, false) }
        return (hop.verifySignature(), hop.verifyStamp(stamp))
    }
}

/// A disk in its holder's own caddy: the at-rest file.
public enum DiskFile {
    public static func save(_ disk: Disk) -> [UInt8] {
        try! Envelope.build(hop: nil, state: disk.serializeState(), sealed: false)
    }

    public static func load(_ file: [UInt8], options: VerifyOptions = .reload) throws -> Disk {
        let envelope = try Envelope.parse(file)
        guard !envelope.inTransit else { throw FloppynetError(.wrongState, "This disk is in transit. Receive it instead.") }
        let disk = try envelope.openCarried(nil, maxHops: options.maxHops)
        try disk.verify(options)
        return disk
    }
}

/// Proof that one key signed the same disk over twice: two different hops with the same prev.
public struct Fork: Sendable {
    public let by: PublicKey
    /// 1-based position in the chain where the two histories split.
    public let hopNumber: Int
    public let first: Hop
    public let second: Hop
}

public enum Forks {
    public static func find(_ a: Disk, _ b: Disk) -> Fork? {
        guard a.id == b.id else { return nil }
        return find(a.chain, b.chain)
    }

    public static func find(_ a: [Hop], _ b: [Hop]) -> Fork? {
        for i in 0..<min(a.count, b.count) where a[i] != b[i] {
            return isForkPair(a[i], b[i]) ? Fork(by: a[i].from, hopNumber: i + 1, first: a[i], second: b[i]) : nil
        }
        return nil
    }

    public static func isForkPair(_ x: Hop, _ y: Hop) -> Bool {
        x != y && x.prev == y.prev && x.from == y.from && x.verifySignature() && y.verifySignature()
    }
}
