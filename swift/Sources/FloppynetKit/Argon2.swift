// Argon2id (RFC 9106, version 0x13) and the unkeyed BLAKE2b it is built on.
// Pure Swift; lanes are filled sequentially on the calling thread.

/// Unkeyed BLAKE2b (RFC 7693) with an output length of 1 to 64 bytes.
enum Blake2b {
    private static let iv: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    /// Hashes `data` to `outputLength` bytes.
    static func hash(_ data: [UInt8], outputLength: Int) -> [UInt8] {
        precondition(outputLength >= 1 && outputLength <= 64, "BLAKE2b output must be 1 to 64 bytes")
        var h = iv
        h[0] ^= 0x0101_0000 ^ UInt64(outputLength)

        var counter: UInt64 = 0
        var offset = 0
        var m = [UInt64](repeating: 0, count: 16)
        // Every full block except the last is compressed as non-final.
        while data.count - offset > 128 {
            loadBlock(data, from: offset, count: 128, into: &m)
            counter &+= 128
            compress(&h, m, counter: counter, last: false)
            offset += 128
        }
        let remaining = data.count - offset
        loadBlock(data, from: offset, count: remaining, into: &m)
        counter &+= UInt64(remaining)
        compress(&h, m, counter: counter, last: true)

        var out = [UInt8](repeating: 0, count: 64)
        for i in 0..<8 {
            for j in 0..<8 { out[i * 8 + j] = UInt8(truncatingIfNeeded: h[i] >> (8 * UInt64(j))) }
        }
        return Array(out[0..<outputLength])
    }

    /// Reads up to 128 bytes as sixteen little-endian words, padding with zeros.
    private static func loadBlock(_ data: [UInt8], from offset: Int, count: Int, into m: inout [UInt64]) {
        for i in 0..<16 { m[i] = 0 }
        for i in 0..<count {
            m[i >> 3] |= UInt64(data[offset + i]) << (8 * UInt64(i & 7))
        }
    }

    private static func compress(_ h: inout [UInt64], _ m: [UInt64], counter: UInt64, last: Bool) {
        var v = h + iv
        v[12] ^= counter
        if last { v[14] = ~v[14] }

        @inline(__always) func mix(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = (v[d] ^ v[a]).rotateRight(32)
            v[c] = v[c] &+ v[d]
            v[b] = (v[b] ^ v[c]).rotateRight(24)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = (v[d] ^ v[a]).rotateRight(16)
            v[c] = v[c] &+ v[d]
            v[b] = (v[b] ^ v[c]).rotateRight(63)
        }

        for round in 0..<12 {
            let s = sigma[round % 10]
            mix(0, 4, 8, 12, m[s[0]], m[s[1]])
            mix(1, 5, 9, 13, m[s[2]], m[s[3]])
            mix(2, 6, 10, 14, m[s[4]], m[s[5]])
            mix(3, 7, 11, 15, m[s[6]], m[s[7]])
            mix(0, 5, 10, 15, m[s[8]], m[s[9]])
            mix(1, 6, 11, 12, m[s[10]], m[s[11]])
            mix(2, 7, 8, 13, m[s[12]], m[s[13]])
            mix(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
    }
}

extension UInt64 {
    @inline(__always) fileprivate func rotateRight(_ n: UInt64) -> UInt64 {
        (self >> n) | (self << (64 - n))
    }
}

/// Argon2id as specified in RFC 9106, version 0x13.
enum Argon2 {
    private static let version: UInt32 = 0x13
    private static let typeID: UInt32 = 2
    private static let blockWords = 128
    private static let syncPoints = 4

    /// Argon2id, version 0x13. Lanes are computed one after another on this thread.
    static func id(password: [UInt8], salt: [UInt8], memoryKiB: Int, passes: Int, lanes: Int,
                   outputLength: Int, secret: [UInt8] = [], associatedData: [UInt8] = []) -> [UInt8] {
        precondition(lanes >= 1 && passes >= 1 && outputLength >= 4, "invalid Argon2 parameters")
        precondition(memoryKiB >= 8 * lanes, "Argon2 memory must be at least 8 KiB per lane")

        // H0: the parameters and inputs, each length-prefixed, hashed to 64 bytes.
        var input: [UInt8] = []
        input.reserveCapacity(40 + password.count + salt.count + secret.count + associatedData.count)
        for value in [lanes, outputLength, memoryKiB, passes] { appendLE32(&input, UInt32(value)) }
        appendLE32(&input, version)
        appendLE32(&input, typeID)
        for field in [password, salt, secret, associatedData] {
            appendLE32(&input, UInt32(field.count))
            input += field
        }
        let h0 = Blake2b.hash(input, outputLength: 64)

        let segmentLength = memoryKiB / (syncPoints * lanes)
        let laneLength = segmentLength * syncPoints
        let blockCount = laneLength * lanes

        let memory = UnsafeMutableBufferPointer<UInt64>.allocate(capacity: blockCount * blockWords)
        memory.initialize(repeating: 0)
        defer { memory.deallocate() }
        let scratch = UnsafeMutableBufferPointer<UInt64>.allocate(capacity: 6 * blockWords)
        scratch.initialize(repeating: 0)
        defer { scratch.deallocate() }
        let base = memory.baseAddress!
        let s = scratch.baseAddress!

        // The first two blocks of each lane come from H'(H0 || index || lane).
        for lane in 0..<lanes {
            for index in 0..<2 {
                var seed = h0
                appendLE32(&seed, UInt32(index))
                appendLE32(&seed, UInt32(lane))
                let bytes = variableHash(seed, outputLength: 1024)
                let block = base + (lane * laneLength + index) * blockWords
                for w in 0..<blockWords { block[w] = readLE64(bytes, 8 * w) }
            }
        }

        let context = FillContext(
            memory: base, lanes: lanes, laneLength: laneLength, segmentLength: segmentLength,
            totalBlocks: blockCount, passes: passes,
            r: s, q: s + blockWords, zero: s + 2 * blockWords,
            addressInput: s + 3 * blockWords, addresses: s + 4 * blockWords, addressTemp: s + 5 * blockWords)

        for pass in 0..<passes {
            for slice in 0..<syncPoints {
                for lane in 0..<lanes {
                    context.fillSegment(pass: pass, slice: slice, lane: lane)
                }
            }
        }

        // The tag is H' of the XOR of every lane's last block.
        let final = s
        for w in 0..<blockWords { final[w] = 0 }
        for lane in 0..<lanes {
            let block = base + (lane * laneLength + laneLength - 1) * blockWords
            for w in 0..<blockWords { final[w] ^= block[w] }
        }
        var finalBytes = [UInt8](repeating: 0, count: 1024)
        for w in 0..<blockWords {
            for j in 0..<8 { finalBytes[8 * w + j] = UInt8(truncatingIfNeeded: final[w] >> (8 * UInt64(j))) }
        }
        return variableHash(finalBytes, outputLength: outputLength)
    }

    /// H', the variable-length hash built from BLAKE2b (RFC 9106 section 3.3).
    static func variableHash(_ data: [UInt8], outputLength: Int) -> [UInt8] {
        var input: [UInt8] = []
        appendLE32(&input, UInt32(outputLength))
        input += data
        if outputLength <= 64 {
            return Blake2b.hash(input, outputLength: outputLength)
        }
        let r = (outputLength + 31) / 32 - 2
        var out: [UInt8] = []
        out.reserveCapacity(outputLength)
        var v = Blake2b.hash(input, outputLength: 64)
        out += v[0..<32]
        for _ in 1..<r {
            v = Blake2b.hash(v, outputLength: 64)
            out += v[0..<32]
        }
        out += Blake2b.hash(v, outputLength: outputLength - 32 * r)
        return out
    }

    private static func appendLE32(_ bytes: inout [UInt8], _ value: UInt32) {
        for i in 0..<4 { bytes.append(UInt8(truncatingIfNeeded: value >> (8 * UInt32(i)))) }
    }

    private static func readLE64(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 { value |= UInt64(bytes[offset + i]) << (8 * UInt64(i)) }
        return value
    }
}

/// The memory matrix and scratch blocks shared by every segment of one hash.
private struct FillContext {
    let memory: UnsafeMutablePointer<UInt64>
    let lanes: Int
    let laneLength: Int
    let segmentLength: Int
    let totalBlocks: Int
    let passes: Int
    /// Scratch blocks: R and Q for the compression function, a zero block, and the
    /// input, output and intermediate blocks of data-independent address generation.
    let r: UnsafeMutablePointer<UInt64>
    let q: UnsafeMutablePointer<UInt64>
    let zero: UnsafeMutablePointer<UInt64>
    let addressInput: UnsafeMutablePointer<UInt64>
    let addresses: UnsafeMutablePointer<UInt64>
    let addressTemp: UnsafeMutablePointer<UInt64>

    @inline(__always) private func block(_ index: Int) -> UnsafeMutablePointer<UInt64> {
        memory + index * 128
    }

    /// Fills one segment. Argon2id uses data-independent addressing for the first two
    /// slices of the first pass and data-dependent addressing everywhere else.
    func fillSegment(pass: Int, slice: Int, lane: Int) {
        let independent = pass == 0 && slice < 2

        if independent {
            for w in 0..<128 { addressInput[w] = 0 }
            addressInput[0] = UInt64(pass)
            addressInput[1] = UInt64(lane)
            addressInput[2] = UInt64(slice)
            addressInput[3] = UInt64(totalBlocks)
            addressInput[4] = UInt64(passes)
            addressInput[5] = 2
        }

        let startIndex = (pass == 0 && slice == 0) ? 2 : 0
        if independent && startIndex != 0 { nextAddresses() }

        var current = lane * laneLength + slice * segmentLength + startIndex
        var previous = (current % laneLength == 0) ? current + laneLength - 1 : current - 1

        for index in startIndex..<segmentLength {
            let pseudoRandom: UInt64
            if independent {
                if index % 128 == 0 { nextAddresses() }
                pseudoRandom = addresses[index % 128]
            } else {
                pseudoRandom = block(previous)[0]
            }

            var refLane = Int((pseudoRandom >> 32) % UInt64(lanes))
            if pass == 0 && slice == 0 { refLane = lane }
            let refIndex = referenceIndex(pass: pass, slice: slice, index: index,
                                          j1: pseudoRandom & 0xFFFF_FFFF, sameLane: refLane == lane)
            let reference = refLane * laneLength + refIndex

            compress(block(previous), block(reference), into: block(current), xor: pass != 0)
            previous = current
            current += 1
        }
    }

    /// Maps J1 to a block index within the reference lane (RFC 9106 section 3.4.2).
    @inline(__always) private func referenceIndex(pass: Int, slice: Int, index: Int,
                                                  j1: UInt64, sameLane: Bool) -> Int {
        let areaSize: Int
        if pass == 0 {
            if slice == 0 {
                areaSize = index - 1
            } else if sameLane {
                areaSize = slice * segmentLength + index - 1
            } else {
                areaSize = slice * segmentLength + (index == 0 ? -1 : 0)
            }
        } else if sameLane {
            areaSize = laneLength - segmentLength + index - 1
        } else {
            areaSize = laneLength - segmentLength + (index == 0 ? -1 : 0)
        }

        var x = (j1 &* j1) >> 32
        x = UInt64(areaSize) &- 1 &- ((UInt64(areaSize) &* x) >> 32)
        let start = (pass != 0 && slice != 3) ? (slice + 1) * segmentLength : 0
        return (start + Int(x)) % laneLength
    }

    /// Advances the counter and computes the next 128 addresses as G(0, G(0, input)).
    private func nextAddresses() {
        addressInput[6] &+= 1
        compressInto(zero, addressInput, addressTemp)
        compressInto(zero, addressTemp, addresses)
    }

    @inline(__always) private func compressInto(_ x: UnsafeMutablePointer<UInt64>,
                                                _ y: UnsafeMutablePointer<UInt64>,
                                                _ out: UnsafeMutablePointer<UInt64>) {
        compress(x, y, into: out, xor: false)
    }

    /// The compression function G: out = P(x ^ y) ^ x ^ y, XORed into `out` when `xor` is set.
    private func compress(_ x: UnsafeMutablePointer<UInt64>, _ y: UnsafeMutablePointer<UInt64>,
                          into out: UnsafeMutablePointer<UInt64>, xor: Bool) {
        for w in 0..<128 {
            let value = x[w] ^ y[w]
            r[w] = value
            q[w] = value
        }
        // Rows: eight runs of sixteen consecutive words.
        for row in 0..<8 {
            let o = row * 16
            permute(q, o, o + 1, o + 2, o + 3, o + 4, o + 5, o + 6, o + 7,
                    o + 8, o + 9, o + 10, o + 11, o + 12, o + 13, o + 14, o + 15)
        }
        // Columns: word pairs 2i, 2i+1 taken from each of the eight rows.
        for column in 0..<8 {
            let o = column * 2
            permute(q, o, o + 1, o + 16, o + 17, o + 32, o + 33, o + 48, o + 49,
                    o + 64, o + 65, o + 80, o + 81, o + 96, o + 97, o + 112, o + 113)
        }
        if xor {
            for w in 0..<128 { out[w] ^= q[w] ^ r[w] }
        } else {
            for w in 0..<128 { out[w] = q[w] ^ r[w] }
        }
    }
}

/// The permutation P over sixteen words of a block, given by their offsets.
@inline(__always)
private func permute(_ p: UnsafeMutablePointer<UInt64>,
                     _ i0: Int, _ i1: Int, _ i2: Int, _ i3: Int, _ i4: Int, _ i5: Int, _ i6: Int, _ i7: Int,
                     _ i8: Int, _ i9: Int, _ i10: Int, _ i11: Int, _ i12: Int, _ i13: Int, _ i14: Int, _ i15: Int) {
    var v0 = p[i0], v1 = p[i1], v2 = p[i2], v3 = p[i3]
    var v4 = p[i4], v5 = p[i5], v6 = p[i6], v7 = p[i7]
    var v8 = p[i8], v9 = p[i9], v10 = p[i10], v11 = p[i11]
    var v12 = p[i12], v13 = p[i13], v14 = p[i14], v15 = p[i15]

    mixBlaMka(&v0, &v4, &v8, &v12)
    mixBlaMka(&v1, &v5, &v9, &v13)
    mixBlaMka(&v2, &v6, &v10, &v14)
    mixBlaMka(&v3, &v7, &v11, &v15)
    mixBlaMka(&v0, &v5, &v10, &v15)
    mixBlaMka(&v1, &v6, &v11, &v12)
    mixBlaMka(&v2, &v7, &v8, &v13)
    mixBlaMka(&v3, &v4, &v9, &v14)

    p[i0] = v0; p[i1] = v1; p[i2] = v2; p[i3] = v3
    p[i4] = v4; p[i5] = v5; p[i6] = v6; p[i7] = v7
    p[i8] = v8; p[i9] = v9; p[i10] = v10; p[i11] = v11
    p[i12] = v12; p[i13] = v13; p[i14] = v14; p[i15] = v15
}

/// GB: the BLAKE2b mixing step with each addition widened by 2 * lo32(a) * lo32(b).
@inline(__always)
private func mixBlaMka(_ a: inout UInt64, _ b: inout UInt64, _ c: inout UInt64, _ d: inout UInt64) {
    a = a &+ b &+ 2 &* (a & 0xFFFF_FFFF) &* (b & 0xFFFF_FFFF)
    d = (d ^ a).rotateRight(32)
    c = c &+ d &+ 2 &* (c & 0xFFFF_FFFF) &* (d & 0xFFFF_FFFF)
    b = (b ^ c).rotateRight(24)
    a = a &+ b &+ 2 &* (a & 0xFFFF_FFFF) &* (b & 0xFFFF_FFFF)
    d = (d ^ a).rotateRight(16)
    c = c &+ d &+ 2 &* (c & 0xFFFF_FFFF) &* (d & 0xFFFF_FFFF)
    b = (b ^ c).rotateRight(63)
}
