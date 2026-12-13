import Foundation

/// One hand-off: from(key) to(key) commitment(32) time(8) stamp signature. Keys, stamp and signature say their own
/// lengths, so the size of a hop follows from the suites of its keys and the kind of its stamp (193 bytes for suite 1
/// keys and a kind 1 stamp).
///
/// The commitment is a salted hash of the hop's `HopDetails`, which say which disk state is handed over. The details
/// travel inside the payload, so a sealed envelope shows who sent the disk to whom and nothing about it. The signature
/// is by `from`, under its suite, over every byte before it; a kind 1 stamp is an Argon2id hash of the same bytes.
///
/// Two hops are equal when their bytes are; the details are covered by the commitment.
public struct Hop: Sendable, Equatable {
    /// The whole hop.
    let bytes: [UInt8]
    public let from: PublicKey
    public let to: PublicKey
    let commitment: [UInt8]
    /// Unix seconds, the sender's claim.
    public let time: Int64
    public let stamp: StampValue
    /// How many bytes come before the signature.
    private let signedLength: Int
    /// The details this hop commits to, where they are known: always for a hop in a disk's chain, and for an
    /// envelope's hop once its payload has been opened. Nil for an envelope's hop read from the outside alone.
    public let details: HopDetails?

    /// Every byte before the signature: what is signed and what is stamped.
    var signedBytes: ArraySlice<UInt8> { bytes[0..<signedLength] }
    var signature: ArraySlice<UInt8> { bytes[(signedLength + 2)...] }
    /// The nonce of a kind 1 stamp, as written.
    var nonce: [UInt8] { stamp.kind == Format.stampKind1 ? Array(stamp.bytes[6..<14]) : [] }
    /// SHA-256 of the whole hop. This is what the next hop's details hold as prev.
    public var hash: [UInt8] { sha256(bytes) }

    public static func == (a: Hop, b: Hop) -> Bool { a.bytes == b.bytes }

    /// Reads one hop, leaving the reader after it.
    static func read(_ r: inout ByteReader) throws -> Hop {
        let start = r.position
        let from = try r.key("The sender's key")
        let to = try r.key("The recipient's key")
        let commitment = try r.take(32)
        let time = try r.i64()
        let stamp = try r.stamp()
        let signedLength = r.position - start
        _ = try r.signature(by: from)
        return Hop(bytes: r.bytes(from: start), from: from, to: to, commitment: commitment, time: time, stamp: stamp,
                   signedLength: signedLength, details: nil)
    }

    /// Reads a hop that fills `bytes` exactly.
    static func parse(_ bytes: [UInt8]) throws -> Hop {
        var r = ByteReader(bytes)
        let hop = try read(&r)
        guard r.atEnd else { throw FloppynetError(.malformed, "A hop has extra bytes after its signature.") }
        return hop
    }

    /// The same hop with its details attached. Whether they match the commitment is checked by `matchesDetails`, as
    /// part of verification, not here.
    func with(_ details: HopDetails) -> Hop {
        Hop(bytes: bytes, from: from, to: to, commitment: commitment, time: time, stamp: stamp, signedLength: signedLength,
            details: details)
    }

    /// Builds the hop over `details` up to its stamp, stamps it and signs it. Stamping is the slow part.
    static func create(holder: KeyPair, to: PublicKey, details: HopDetails,
                       time: Int64, stamp: StampParams, control: StampControl) throws -> Hop {
        var w = ByteWriter()
        w.append(holder.publicKey.encoded)
        w.append(to.encoded)
        w.append(details.commitment)
        w.i64(time)
        w.append(try StampValue.kind1Template(stamp))
        var signed = w.bytes
        let nonce = try Stamp.mine(signed, params: stamp, control: control)
        let nonceOffset = signed.count - 8
        signed.withUnsafeMutableBytes { $0.storeBytes(of: nonce.littleEndian, toByteOffset: nonceOffset, as: UInt64.self) }
        let signature = holder.signEncoded(Format.hopTag + signed)
        return try parse(signed + signature).with(details)
    }

    /// True if the hop's details are known and hash to its commitment.
    public var matchesDetails: Bool {
        guard let details else { return false }
        return details.commitment == commitment
    }

    /// Throws `.unsupported` if the sender's suite is one this reader does not implement.
    func verifySignature() throws -> Bool {
        try from.verify(Format.hopTag + signedBytes, signature: Array(signature))
    }

    /// True if the stamp is valid at the parameters it states. Throws `.unsupported` for a stamp kind this reader does
    /// not implement. Whether those parameters are enough is the caller's question.
    func verifyStamp() throws -> Bool {
        guard let params = stamp.params else {
            throw FloppynetError(.unsupported,
                                 "This disk carries a stamp of kind \(stamp.kind), which this version of Floppynet doesn't know. A newer version may.")
        }
        return Stamp.isValid(Array(signedBytes), params: params)
    }
}

/// What a hop hands over, 128 bytes: salt, prev, volumeHash, labelHash.
///
/// prev is the hash of the previous hop, or the disk ID for the first hop. The salt is fresh random bytes for every
/// hop, so the commitment on the outside cannot be checked against a guess at the contents.
public struct HopDetails: Sendable, Equatable {
    let bytes: [UInt8]
    /// SHA-256(tag("floppynet/details/v3") || details): the value the hop carries as its commitment.
    let commitment: [UInt8]

    var salt: ArraySlice<UInt8> { bytes[0..<32] }
    var prev: ArraySlice<UInt8> { bytes[32..<64] }
    var volumeHash: ArraySlice<UInt8> { bytes[64..<96] }
    var labelHash: ArraySlice<UInt8> { bytes[96..<128] }

    private init(bytes: [UInt8]) {
        self.bytes = bytes
        commitment = sha256(Format.detailsTag, bytes)
    }

    static func parse(_ bytes: [UInt8]) throws -> HopDetails {
        guard bytes.count == Format.hopDetailsSize else { throw FloppynetError(.malformed, "A hop's details are the wrong size.") }
        return HopDetails(bytes: bytes)
    }

    /// New details with a salt from the system's secure random source.
    static func create(prev: [UInt8], volumeHash: [UInt8], labelHash: [UInt8]) -> HopDetails {
        HopDetails(bytes: randomBytes(32) + prev + volumeHash + labelHash)
    }
}

/// What a kind 1 stamp costs: Argon2id memory and passes, and the number of leading zero bits the hash needs. The
/// expected number of tries is 2^bits.
public struct StampParams: Sendable, Equatable {
    public var memoryKiB: Int
    public var passes: Int
    public var bits: Int

    /// The recommended stamp, and this reader's minimum: 32 MiB, one pass, 5 bits.
    public static let standard = StampParams(memoryKiB: 32 * 1024, passes: 1, bits: 5)
    /// This reader's ceiling: checking a stamp costs one hash at its own parameters, so costlier ones are refused on
    /// an envelope and not checked further back.
    public static let ceiling = StampParams(memoryKiB: 1024 * 1024, passes: 16, bits: 255)

    public init(memoryKiB: Int, passes: Int = 1, bits: Int) {
        self.memoryKiB = memoryKiB
        self.passes = passes
        self.bits = bits
    }

    /// True if every parameter is at least `minimum`'s.
    public func meets(_ minimum: StampParams) -> Bool {
        memoryKiB >= minimum.memoryKiB && passes >= minimum.passes && bits >= minimum.bits
    }

    /// True if memory and passes are at most `ceiling`'s.
    public func within(_ ceiling: StampParams) -> Bool {
        memoryKiB <= ceiling.memoryKiB && passes <= ceiling.passes
    }
}

/// A hop's stamp as written: kind(1) length(u16) bytes. Kind 1 is memoryKiB(u32) passes(1) bits(1) nonce(8).
public struct StampValue: Sendable, Equatable {
    public let kind: UInt8
    /// The stamp's bytes after its kind and length.
    public let bytes: [UInt8]
    /// The parameters of a kind 1 stamp; nil for a kind this reader does not implement.
    public let params: StampParams?

    public var isSupported: Bool { kind == Format.stampKind1 }

    init(kind: UInt8, bytes: [UInt8]) throws {
        guard kind != 0, kind != 255 else { throw FloppynetError(.malformed, "Stamp kind \(kind) is reserved.") }
        self.kind = kind
        self.bytes = bytes
        guard kind == Format.stampKind1 else {
            params = nil
            return
        }
        guard bytes.count == Format.stampKind1Size else { throw FloppynetError(.malformed, "A kind 1 stamp is 14 bytes.") }
        let memory = bytes.u32(at: 0)
        guard memory >= 8, bytes[4] != 0 else { throw FloppynetError(.malformed, "A kind 1 stamp needs at least 8 KiB and one pass.") }
        params = StampParams(memoryKiB: Int(memory), passes: Int(bytes[4]), bits: Int(bytes[5]))
    }

    /// A kind 1 stamp's encoding with a zero nonce: kind(1) length(u16) memory(4) passes(1) bits(1) nonce(8).
    static func kind1Template(_ params: StampParams) throws -> [UInt8] {
        guard (8...Int(UInt32.max)).contains(params.memoryKiB), (1...255).contains(params.passes), (0...255).contains(params.bits) else {
            throw FloppynetError(.badStamp, "A kind 1 stamp needs at least 8 KiB, 1 to 255 passes and 0 to 255 bits.")
        }
        var w = ByteWriter(capacity: 3 + Format.stampKind1Size)
        w.u8(Format.stampKind1)
        w.u16(UInt16(Format.stampKind1Size))
        w.u32(UInt32(params.memoryKiB))
        w.u8(UInt8(params.passes))
        w.u8(UInt8(params.bits))
        w.u64(0)
        return w.bytes
    }
}

/// Lets a caller cancel stamping and see how many tries it has taken.
public struct StampControl: Sendable {
    public var isCancelled: @Sendable () -> Bool
    public var tries: @Sendable (Int) -> Void
    /// How many hashes run at once. One per core by default.
    public var workers: Int

    public init(isCancelled: @escaping @Sendable () -> Bool = { false }, tries: @escaping @Sendable (Int) -> Void = { _ in },
                workers: Int = ProcessInfo.processInfo.activeProcessorCount) {
        self.isCancelled = isCancelled
        self.tries = tries
        self.workers = max(1, workers)
    }

    public static let none = StampControl()
}

/// Proof of work on a hop, kind 1: Argon2id over every byte of the hop before its signature, which ends with the
/// nonce, must start with `bits` zero bits.
enum Stamp {
    static func hash(_ signed: [UInt8], params: StampParams) -> [UInt8] {
        Argon2.id(password: signed, salt: Format.stampSalt, memoryKiB: params.memoryKiB, passes: params.passes, lanes: 1, outputLength: 32)
    }

    static func leadingZeroBits(_ digest: [UInt8]) -> Int {
        var bits = 0
        for byte in digest {
            if byte == 0 { bits += 8; continue }
            return bits + byte.leadingZeroBitCount
        }
        return bits
    }

    static func isValid(_ signed: [UInt8], params: StampParams) -> Bool {
        leadingZeroBits(hash(signed, params: params)) >= params.bits
    }

    /// Tries nonces in the last 8 bytes of `signed` until one gives a valid stamp, on several threads. Each worker
    /// takes every `workers`-th nonce from a random start, so the counters cover all 64 bits.
    static func mine(_ signed: [UInt8], params: StampParams, control: StampControl) throws -> UInt64 {
        let start = randomBytes(8).withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }
        let state = MiningState()
        let workers = control.workers
        let nonceOffset = signed.count - 8
        DispatchQueue.concurrentPerform(iterations: workers) { worker in
            var attempt = signed
            var nonce = start &+ UInt64(worker)
            while !state.isDone {
                if control.isCancelled() { state.cancel(); return }
                attempt.withUnsafeMutableBytes { $0.storeBytes(of: nonce.littleEndian, toByteOffset: nonceOffset, as: UInt64.self) }
                let valid = isValid(attempt, params: params)
                control.tries(state.tried())
                if valid { state.found(nonce); return }
                nonce = nonce &+ UInt64(workers)
            }
        }
        guard let nonce = state.result else { throw FloppynetError(.cancelled, "Stamping was cancelled.") }
        return nonce
    }

    private final class MiningState: @unchecked Sendable {
        private let lock = NSLock()
        private var nonce: UInt64?
        private var cancelled = false
        private var count = 0

        var isDone: Bool { lock.withLock { nonce != nil || cancelled } }
        var result: UInt64? { lock.withLock { nonce } }
        func found(_ value: UInt64) { lock.withLock { if nonce == nil { nonce = value } } }
        func cancel() { lock.withLock { cancelled = true } }
        func tried() -> Int { lock.withLock { count += 1; return count } }
    }
}
