import Foundation

/// One hand-off, 176 bytes: from, to, commitment, time, nonce, signature.
///
/// The commitment is a salted hash of the hop's `HopDetails`, which say which disk state is handed over. The details
/// travel inside the payload, so a sealed envelope shows who sent the disk to whom and nothing about it. The signature
/// is by `from` over the first 112 bytes; the stamp is an Argon2id hash of the same 112 bytes.
///
/// Two hops are equal when their 176 bytes are; the details are covered by the commitment.
public struct Hop: Sendable, Equatable {
    let bytes: [UInt8]
    public let from: PublicKey
    public let to: PublicKey
    /// The details this hop commits to, where they are known: always for a hop in a disk's chain, and for an
    /// envelope's hop once its payload has been opened. Nil for an envelope's hop read from the outside alone.
    public let details: HopDetails?

    var commitment: ArraySlice<UInt8> { bytes[Format.hopCommitmentOffset..<Format.hopCommitmentOffset + 32] }
    /// Unix seconds, the sender's claim.
    public var time: Int64 { bytes.i64(at: Format.hopTimeOffset) }
    var nonce: ArraySlice<UInt8> { bytes[Format.hopNonceOffset..<Format.hopSignedSize] }
    var signature: ArraySlice<UInt8> { bytes[Format.hopSignedSize..<Format.hopSize] }
    /// SHA-256 of the 176 bytes. This is what the next hop's details hold as prev.
    public var hash: [UInt8] { sha256(bytes) }

    public static func == (a: Hop, b: Hop) -> Bool { a.bytes == b.bytes }

    /// Reads the 176-byte hop alone, as it appears on an envelope.
    static func parse(_ bytes: [UInt8]) throws -> Hop {
        guard bytes.count == Format.hopSize else { throw FloppynetError(.malformed, "A hop is the wrong size.") }
        return Hop(bytes: bytes, from: try PublicKey.read(Array(bytes[0..<32])), to: try PublicKey.read(Array(bytes[32..<64])),
                   details: nil)
    }

    /// The same hop with its details attached. Whether they match the commitment is checked by `matchesDetails`, as
    /// part of verification, not here.
    func with(_ details: HopDetails) -> Hop {
        Hop(bytes: bytes, from: from, to: to, details: details)
    }

    /// Builds the hop over `details`, stamps it and signs it. Stamping is the slow part.
    static func create(holder: KeyPair, to: PublicKey, details: HopDetails,
                       time: Int64, stamp: StampParams, control: StampControl) throws -> Hop {
        var w = ByteWriter(capacity: Format.hopSize)
        w.append(holder.publicKey.bytes)
        w.append(to.bytes)
        w.append(details.commitment)
        w.i64(time)
        w.u64(0)
        let nonce = try Stamp.mine(w.bytes, params: stamp, control: control)
        var unsigned = Array(w.bytes[0..<Format.hopNonceOffset])
        withUnsafeBytes(of: nonce.littleEndian) { unsigned += $0 }
        let signature = holder.sign(Format.hopTag + unsigned)
        return Hop(bytes: unsigned + signature, from: holder.publicKey, to: to, details: details)
    }

    /// True if the hop's details are known and hash to its commitment.
    public var matchesDetails: Bool {
        guard let details else { return false }
        return details.commitment.elementsEqual(commitment)
    }

    func verifySignature() -> Bool {
        from.verify(Format.hopTag + bytes[0..<Format.hopSignedSize], signature: Array(signature))
    }

    func verifyStamp(_ params: StampParams = .standard) -> Bool {
        Stamp.isValid(Array(bytes[0..<Format.hopSignedSize]), params: params)
    }
}

/// What a hop hands over, 128 bytes: salt, prev, volumeHash, labelHash.
///
/// prev is the hash of the previous hop, or the disk ID for the first hop. The salt is fresh random bytes for every
/// hop, so the commitment on the outside cannot be checked against a guess at the contents.
public struct HopDetails: Sendable, Equatable {
    let bytes: [UInt8]
    /// SHA-256(tag("floppynet/details/v2") || details): the value the hop carries as its commitment.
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

/// What a stamp costs: Argon2id memory and the number of leading zero bits the hash needs.
public struct StampParams: Sendable, Equatable {
    public var memoryKiB: Int
    public var bits: Int

    /// The format's stamp: 32 MiB, one pass, 5 bits.
    public static let standard = StampParams(memoryKiB: 32 * 1024, bits: 5)

    public init(memoryKiB: Int, bits: Int) {
        self.memoryKiB = memoryKiB
        self.bits = bits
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

/// Proof of work on a hop: Argon2id over the hop's first 112 bytes must start with `bits` zero bits.
enum Stamp {
    static func hash(_ signed: [UInt8], params: StampParams) -> [UInt8] {
        Argon2.id(password: signed, salt: Format.stampSalt, memoryKiB: params.memoryKiB, passes: 1, lanes: 1, outputLength: 32)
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

    /// Tries nonces until one gives a valid stamp, on several threads. Each worker takes every
    /// `workers`-th nonce from a random start, so the counters cover all 64 bits.
    static func mine(_ signed: [UInt8], params: StampParams, control: StampControl) throws -> UInt64 {
        let start = randomBytes(8).withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }
        let state = MiningState()
        let workers = control.workers
        DispatchQueue.concurrentPerform(iterations: workers) { worker in
            var attempt = signed
            var nonce = start &+ UInt64(worker)
            while !state.isDone {
                if control.isCancelled() { state.cancel(); return }
                attempt.withUnsafeMutableBytes { $0.storeBytes(of: nonce.littleEndian, toByteOffset: Format.hopNonceOffset, as: UInt64.self) }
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
