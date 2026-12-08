import Foundation

/// One hand-off, 240 bytes: prev, from, to, volumeHash, labelHash, time, nonce, signature.
public struct Hop: Sendable, Equatable {
    let bytes: [UInt8]
    public let from: PublicKey
    public let to: PublicKey

    var prev: ArraySlice<UInt8> { bytes[0..<32] }
    var volumeHash: ArraySlice<UInt8> { bytes[96..<128] }
    var labelHash: ArraySlice<UInt8> { bytes[128..<160] }
    /// Unix seconds, the sender's claim.
    public var time: Int64 { bytes.i64(at: 160) }
    var nonce: ArraySlice<UInt8> { bytes[168..<176] }
    var signature: ArraySlice<UInt8> { bytes[176..<240] }
    public var hash: [UInt8] { sha256(bytes) }

    static func parse(_ bytes: [UInt8]) throws -> Hop {
        guard bytes.count == Format.hopSize else { throw FloppynetError(.malformed, "A hop is the wrong size.") }
        return Hop(bytes: bytes, from: try PublicKey.read(Array(bytes[32..<64])), to: try PublicKey.read(Array(bytes[64..<96])))
    }

    /// Builds, stamps and signs a hop. Stamping is the slow part.
    static func create(holder: KeyPair, to: PublicKey, prev: [UInt8], volumeHash: [UInt8], labelHash: [UInt8],
                       time: Int64, stamp: StampParams, control: StampControl) throws -> Hop {
        var w = ByteWriter(capacity: Format.hopSize)
        w.append(prev)
        w.append(holder.publicKey.bytes)
        w.append(to.bytes)
        w.append(volumeHash)
        w.append(labelHash)
        w.i64(time)
        w.u64(0)
        let nonce = try Stamp.mine(Array(w.bytes[0..<Format.hopSignedSize]), params: stamp, control: control)
        var unsigned = Array(w.bytes[0..<Format.hopNonceOffset])
        withUnsafeBytes(of: nonce.littleEndian) { unsigned += $0 }
        let signature = holder.sign(Format.hopTag + unsigned)
        return Hop(bytes: unsigned + signature, from: holder.publicKey, to: to)
    }

    func verifySignature() -> Bool {
        from.verify(Format.hopTag + bytes[0..<Format.hopSignedSize], signature: Array(signature))
    }

    func verifyStamp(_ params: StampParams = .v1) -> Bool {
        Stamp.isValid(Array(bytes[0..<Format.hopSignedSize]), params: params)
    }
}

/// What a stamp costs: Argon2id memory and the number of leading zero bits the hash needs.
public struct StampParams: Sendable, Equatable {
    public var memoryKiB: Int
    public var bits: Int

    public static let v1 = StampParams(memoryKiB: 32 * 1024, bits: 5)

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

/// Proof of work on a hop: Argon2id over the hop's first 176 bytes must start with `bits` zero bits.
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
