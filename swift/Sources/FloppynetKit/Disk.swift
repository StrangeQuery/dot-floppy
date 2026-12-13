public enum StampCheck: Sendable {
    /// Every hop in the chain.
    case all
    /// Only the newest hop: the one that was paid to reach you.
    case latest
    /// None. For reloading a disk you already verified when it arrived.
    case none
}

public struct VerifyOptions: Sendable {
    /// The least an envelope's stamp must cost to be accepted. Stamps further back are checked at what they state.
    public var stamp: StampParams = .standard
    /// The most a stamp may cost to check. An envelope's stamp above it is refused; one further back is not checked.
    public var stampCeiling: StampParams = .ceiling
    public var stamps: StampCheck = .all
    /// An implementation limit, not a format limit: chains longer than this are refused.
    public var maxHops = 100_000

    public init(stamp: StampParams = .standard, stampCeiling: StampParams = .ceiling, stamps: StampCheck = .all,
                maxHops: Int = 100_000) {
        self.stamp = stamp
        self.stampCeiling = stampCeiling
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
    /// The stamp's parameters, written into the hop.
    public var stamp: StampParams = .standard
    public var now: Int64?
    public var control: StampControl = .none

    public init(sealed: Bool = true, stamp: StampParams = .standard, now: Int64? = nil, control: StampControl = .none) {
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
    /// What the next hop's details must hold as prev: the last hop's hash, or the disk ID.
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
        let details = HopDetails.create(prev: tip, volumeHash: volume.hash, labelHash: label.hash)
        let hop = try Hop.create(holder: holder, to: to, details: details,
                                 time: options.now ?? unixNow(), stamp: options.stamp, control: options.control)
        return try Envelope.build(hop: hop, state: serializeState(transitDetails: details), sealed: options.sealed)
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
        try checkEnvelope(hop, options: options)
        let (carried, details) = try envelope.openCarried(me, maxHops: options.maxHops)
        var disk = carried
        try disk.accept(hop.with(details!), options: options)
        return disk
    }

    /// Reads a disk that was sent open, without being its recipient: the disk as the sender held it, and the hop with
    /// its details.
    public static func readOpenTransit(_ file: [UInt8], options: VerifyOptions = .standard) throws -> (carried: Disk, hop: Hop) {
        let envelope = try Envelope.parse(file)
        guard let hop = envelope.hop else { throw FloppynetError(.wrongState, "This disk is not in transit.") }
        guard !envelope.sealed else { throw FloppynetError(.cannotOpen, "This disk is sealed. Only its recipient can open it.") }
        try checkEnvelope(hop, options: options)
        let (carried, details) = try envelope.openCarried(nil, maxHops: options.maxHops)
        let full = hop.with(details!)
        var check = carried
        try check.accept(full, options: options)
        return (carried, full)
    }

    /// The envelope's signature, then its stamp: a kind this reader knows, costing at least the minimum and no more
    /// than the ceiling, and valid.
    private static func checkEnvelope(_ hop: Hop, options: VerifyOptions) throws {
        guard try hop.verifySignature() else {
            throw FloppynetError(.badSignature, "The sender's signature on the envelope is not valid.")
        }
        guard options.stamps != .none else { return }
        guard let stated = hop.stamp.params else {
            _ = try hop.verifyStamp() // throws .unsupported
            return
        }
        guard stated.meets(options.stamp) else {
            throw FloppynetError(.badStamp, "The envelope's stamp costs less than this reader accepts.")
        }
        guard stated.within(options.stampCeiling) else {
            throw FloppynetError(.badStamp, "The envelope's stamp would cost more to check than this reader allows.")
        }
        guard try hop.verifyStamp() else { throw FloppynetError(.badStamp, "The envelope is not stamped.") }
    }

    private mutating func accept(_ hop: Hop, options: VerifyOptions) throws {
        // The envelope's stamp was already checked. History stamps are checked only under .all.
        var history = options
        history.stamps = options.stamps == .all ? .all : .none
        try verify(history)
        guard hop.matchesDetails, let details = hop.details else {
            throw FloppynetError(.tampered, "The envelope's details are not what the sender signed.")
        }
        guard details.prev.elementsEqual(tip) else { throw FloppynetError(.brokenChain, "The envelope does not follow from the disk's history.") }
        guard hop.from == holder else { throw FloppynetError(.brokenChain, "The sender was not holding this disk.") }
        guard details.volumeHash.elementsEqual(volume.hash) else { throw FloppynetError(.tampered, "The contents are not what the sender signed.") }
        guard details.labelHash.elementsEqual(label.hash) else { throw FloppynetError(.tampered, "The label is not what the sender signed.") }
        // The incoming hop counts too, or a disk received at the ceiling would be refused the next time it is read.
        guard chain.count < options.maxHops else {
            throw FloppynetError(.malformed, "With this hop the chain would be longer than this reader accepts.")
        }
        chain.append(hop)
    }

    // ---- checking

    /// Checks the genesis signature, every hop's details, link, signer and signature, stamps as asked, and that the label
    /// belongs to a holder and has not changed since they set it. Contents at rest are not signed. A signature by a key
    /// of a suite this reader does not implement, or a stamp of a kind it does not, throws `.unsupported` where it
    /// would be checked.
    public func verify(_ options: VerifyOptions = .standard) throws {
        guard try genesis.verifySignature() else { throw FloppynetError(.badSignature, "The maker's signature on the disk is not valid.") }
        guard chain.count <= options.maxHops else { throw FloppynetError(.malformed, "The chain is longer than this reader accepts.") }

        var holder = genesis.maker
        var prev = id
        var labelPosition: Int? = label.setAt == id ? -1 : nil
        for (i, hop) in chain.enumerated() {
            guard hop.matchesDetails, let details = hop.details else {
                throw FloppynetError(.tampered, "The details of hop \(i + 1) are not what its sender signed.")
            }
            guard details.prev.elementsEqual(prev) else { throw FloppynetError(.brokenChain, "Hop \(i + 1) does not follow from the one before it.") }
            guard hop.from == holder else { throw FloppynetError(.brokenChain, "Hop \(i + 1) is signed by a key that was not holding the disk.") }
            guard try hop.verifySignature() else { throw FloppynetError(.badSignature, "The signature on hop \(i + 1) is not valid.") }
            // Stamps in the chain are checked at the parameters they state, and skipped above the ceiling.
            let checkStamp = (options.stamps == .all || (options.stamps == .latest && i == chain.count - 1))
                && hop.stamp.params.map { $0.within(options.stampCeiling) } ?? true
            if checkStamp, !(try hop.verifyStamp()) { throw FloppynetError(.badStamp, "Hop \(i + 1) is not stamped.") }
            holder = hop.to
            prev = hop.hash
            if labelPosition == nil && label.setAt == prev { labelPosition = i }
        }

        guard let position = labelPosition else { throw FloppynetError(.badLabel, "The label was not set at any point in this disk's history.") }
        guard try label.verifySignature(diskId: id) else { throw FloppynetError(.badSignature, "The signature on the label is not valid.") }
        let expectedSetter = position < 0 ? genesis.maker : chain[position].to
        guard label.setter == expectedSetter else {
            throw FloppynetError(.badLabel, "The label is signed by a key that was not holding the disk at the time.")
        }
        let labelHash = label.hash
        for i in (position + 1)..<max(position + 1, chain.count) where !chain[i].details!.labelHash.elementsEqual(labelHash) {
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
            let details = hop.details!
            let changedContents = i == 0 ? !details.volumeHash.elementsEqual(Volume.emptyHash)
                                         : !details.volumeHash.elementsEqual(chain[i - 1].details!.volumeHash)
            let changedLabel: Bool? = i == 0 ? nil : !details.labelHash.elementsEqual(chain[i - 1].details!.labelHash)
            list.append(CustodyEntry(holder: hop.to, since: hop.time, receivedFrom: hop.from,
                                     senderChangedContents: changedContents, senderChangedLabel: changedLabel))
        }
        return list
    }

    // ---- state: genesis hopCount(u32) hops(each hop then its details(128)) [details(128) in transit] label volume.
    //      Every record says its own length through its keys, signatures and stamp.

    /// The state as a file carries it. `transitDetails` are the details of the envelope's hop, written after the hops
    /// for a disk in transit; nil for a disk at rest.
    func serializeState(transitDetails: HopDetails? = nil) -> [UInt8] {
        var w = ByteWriter()
        w.append(genesis.bytes)
        w.u32(UInt32(chain.count))
        for hop in chain {
            w.append(hop.bytes)
            w.append(hop.details!.bytes)
        }
        if let transitDetails { w.append(transitDetails.bytes) }
        w.append(label.serialized)
        w.append(volume.serialize())
        return w.bytes
    }

    /// Parses the state of a disk at rest.
    static func parseState(_ state: [UInt8], maxHops: Int) throws -> Disk {
        try parseState(state, maxHops: maxHops, inTransit: false).disk
    }

    /// Parses a state front to back, within this reader's ceilings. A state in transit has the envelope's hop's details
    /// after the hops; they are returned beside the disk.
    static func parseState(_ state: [UInt8], maxHops: Int, inTransit: Bool) throws -> (disk: Disk, details: HopDetails?) {
        var r = ByteReader(state)
        let genesis = try Genesis.read(&r)
        let count = try r.u32()
        guard count <= UInt32(maxHops) else { throw FloppynetError(.malformed, "The disk claims \(count) hops, more than this reader accepts.") }
        var chain: [Hop] = []
        chain.reserveCapacity(Int(min(count, 1024)))
        let chainStart = r.position
        for _ in 0..<count {
            let hop = try Hop.read(&r)
            chain.append(hop.with(try HopDetails.parse(try r.take(Format.hopDetailsSize))))
            guard r.position - chainStart <= Format.maxChainBytes else {
                throw FloppynetError(.malformed, "The disk's history is larger than this reader accepts.")
            }
        }
        let transitDetails = inTransit ? try HopDetails.parse(try r.take(Format.hopDetailsSize)) : nil
        let label = try Label.read(&r)
        let volume = try Volume.read(&r)
        guard r.atEnd else { throw FloppynetError(.malformed, "There is extra data after the disk's contents.") }
        return (Disk(genesis: genesis, chain: chain, label: label, volume: volume), transitDetails)
    }

    /// The most a state can inflate to within this reader's ceilings: the largest genesis, the hops up to `maxHops`
    /// and the chain ceiling, the transit details, the largest label and the largest volume.
    static func maxStateSize(maxHops: Int) -> Int {
        let key = 3 + Format.maxFieldBytes, signature = 2 + Format.maxFieldBytes, stamp = 3 + Format.maxFieldBytes
        let genesis = key + 16 + 8 + signature
        let storedHop = 2 * key + 32 + 8 + stamp + signature + Format.hopDetailsSize
        let chain = min(Format.maxChainBytes, max(0, maxHops) * storedHop)
        let label = Format.labelPixelBytes + key + 32 + signature
        return genesis + 4 + chain + Format.hopDetailsSize + label + Format.maxVolumeBytes
    }
}

/// The outside of a disk file: header, the hop if it is in transit, and the payload.
/// What a carrier sees without any key.
public struct Envelope: Sendable {
    let header: [UInt8]
    /// Nil for a disk at rest. Read from the outside, so its details are nil.
    public let hop: Hop?
    public let sealed: Bool
    let payload: [UInt8]

    public var inTransit: Bool { hop != nil }

    public static func parse(_ file: [UInt8]) throws -> Envelope {
        guard file.count >= Format.headerSize, file.starts(with: Format.magic) else {
            throw FloppynetError(.malformed, "This is not a floppy disk file.")
        }
        guard file[8] == Format.version else {
            throw FloppynetError(.unsupportedVersion, "This disk uses format version \(file[8]); this reader knows version \(Format.version).")
        }
        let flags = file[9]
        guard flags & ~(Format.flagInTransit | Format.flagSealed) == 0, file[10] == 0, file[11] == 0 else {
            throw FloppynetError(.malformed, "The file's header has bits set that this version does not use.")
        }
        let inTransit = flags & Format.flagInTransit != 0
        let sealed = flags & Format.flagSealed != 0
        guard !sealed || inTransit else { throw FloppynetError(.malformed, "A disk at rest cannot be sealed.") }
        let payloadLength = Int(file.u32(at: 12))
        var hop: Hop?
        var bodyStart = Format.headerSize
        if inTransit {
            var r = ByteReader(file, from: Format.headerSize)
            hop = try Hop.read(&r)
            bodyStart = r.position
        }
        guard file.count == bodyStart + payloadLength else {
            throw FloppynetError(.malformed, "The file is not the length its header says.")
        }
        return Envelope(header: Array(file[0..<Format.headerSize]), hop: hop, sealed: sealed, payload: Array(file[bodyStart...]))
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

    /// Opens the payload: unseals it with `me` if it is sealed, inflates it and reads the disk inside. For a disk in
    /// transit this is the disk as the sender held it, with the details of the envelope's hop. Verifies nothing.
    func openCarried(_ me: KeyPair?, maxHops: Int) throws -> (disk: Disk, details: HopDetails?) {
        var deflated = payload
        if sealed {
            guard let me else { throw FloppynetError(.cannotOpen, "This disk is sealed. Only its recipient can open it.") }
            deflated = try Primitives.unseal(with: me, associatedData: header + (hop?.bytes ?? []), sealed: payload)
        }
        let state = try Primitives.inflate(deflated, limit: Disk.maxStateSize(maxHops: maxHops))
        return try Disk.parseState(state, maxHops: maxHops, inTransit: inTransit)
    }

    /// The checks anyone can make on the outside: the sender's signature, and whether the stamp is valid, meets
    /// `stamp` and is within `ceiling`. Throws `.unsupported` for a sender's suite or a stamp kind this reader does
    /// not implement.
    public func checkOutside(stamp minimum: StampParams = .standard,
                             ceiling: StampParams = .ceiling) throws -> (signatureValid: Bool, stampValid: Bool) {
        guard let hop else { return (false, false) }
        let signature = try hop.verifySignature()
        guard let stated = hop.stamp.params else {
            _ = try hop.verifyStamp() // throws .unsupported
            return (signature, false)
        }
        return (signature, try stated.meets(minimum) && stated.within(ceiling) && hop.verifyStamp())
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
        let disk = try envelope.openCarried(nil, maxHops: options.maxHops).disk
        try disk.verify(options)
        return disk
    }
}

/// Proof that one key signed the same disk over twice: two different hops whose details have the same prev.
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

    /// True if the two hops with their details, on their own, prove a double hand-off: each hop matches its details,
    /// the details have the same prev, the same key signed both, both signatures are valid, and the bytes of the hops
    /// differ. A hop whose details are not known, or whose signature this reader cannot check, proves nothing.
    public static func isForkPair(_ x: Hop, _ y: Hop) -> Bool {
        guard x != y, x.matchesDetails, y.matchesDetails, let a = x.details, let b = y.details else { return false }
        return a.prev == b.prev && x.from == y.from && x.from.isSupported
            && (try? x.verifySignature()) == true && (try? y.verifySignature()) == true
    }
}
