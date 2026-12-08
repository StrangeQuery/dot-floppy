import CryptoKit
import Foundation

/// Edwards25519 arithmetic for the checks CryptoKit does not expose: strict signature
/// verification, full-order public key validation, and the Edwards-to-Montgomery map.
///
/// Every input is public (keys, signatures, messages), so the code is variable-time.
enum Edwards25519 {
    /// A 32-byte encoding of a curve point with full order: y < p canonical, decodes (x exists;
    /// reject x == 0 with sign bit set), not small order, and [L]P is the identity.
    static func isValidPublicKey(_ key: [UInt8]) -> Bool {
        guard let point = Point(decoding: key) else { return false }
        return isFullOrder(point)
    }

    /// RFC 8032 strict decoding with the cofactored equation: signature 64 bytes; S < L;
    /// A must pass isValidPublicKey; R must be a canonical encoding (y < p, and not x == 0 with the
    /// sign bit set) that decodes; k = SHA-512(R || A || M) mod L;
    /// accept iff [8]([S]B - [k]A - R) is the identity.
    ///
    /// The cofactored check matches BouncyCastle's `Ed25519.Verify` and noble-curves'
    /// `ed25519.verify(..., { zip215: false })`. Both accept an R carrying a small-order
    /// component, which a cofactorless byte comparison would reject.
    static func verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
        guard signature.count == 64, publicKey.count == 32 else { return false }
        let rBytes = Array(signature[0..<32])
        let s = Array(signature[32..<64])
        guard Scalar.isCanonical(s) else { return false }
        guard let a = Point(decoding: publicKey), isFullOrder(a) else { return false }
        guard let r = Point(decoding: rBytes) else { return false }

        var hash = SHA512()
        hash.update(data: rBytes)
        hash.update(data: publicKey)
        hash.update(data: message)
        let k = Scalar.reduce(Array(hash.finalize()))

        let difference = Point.doubleScalarMultiply(s, .base, k, a.negated()) + r.negated()
        return difference.doubled().doubled().doubled().isIdentity
    }

    /// Montgomery u = (1 + y) / (1 - y) mod p from an Ed25519 public key, little-endian 32 bytes
    /// (sign bit of x dropped).
    static func montgomeryU(fromEdwards key: [UInt8]) -> [UInt8] {
        precondition(key.count == 32, "An Ed25519 public key is 32 bytes.")
        let y = FieldElement(bytes: key)
        let one = FieldElement.one
        return ((one + y) * (one - y).inverted()).bytes()
    }

    /// True when the point is neither of small order nor has a torsion component.
    static func isFullOrder(_ point: Point) -> Bool {
        let eight = point.doubled().doubled().doubled()
        if eight.isIdentity { return false }
        return point.multiplied(by: Scalar.order).isIdentity
    }
}

// MARK: - Field arithmetic mod p = 2^255 - 19

extension Edwards25519 {
    /// An element of GF(2^255 - 19) in five 51-bit limbs, least significant first.
    /// Limbs may exceed 51 bits slightly between operations; `bytes()` fully reduces.
    struct FieldElement: Equatable {
        var l0, l1, l2, l3, l4: UInt64

        static let mask51: UInt64 = (1 << 51) - 1
        static let zero = FieldElement(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0)
        static let one = FieldElement(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0)

        /// -121665 / 121666, the curve constant.
        static let d: FieldElement = {
            let num = FieldElement.zero - FieldElement(small: 121_665)
            return num * FieldElement(small: 121_666).inverted()
        }()
        static let d2 = d + d
        /// sqrt(-1) = 2^((p - 1) / 4).
        static let sqrtMinusOne: FieldElement = {
            // (p - 1) / 4 = 2^253 - 5, little-endian.
            var e = [UInt8](repeating: 0xFF, count: 32)
            e[0] = 0xFB
            e[31] = 0x1F
            return FieldElement(small: 2).power(e)
        }()

        init(l0: UInt64, l1: UInt64, l2: UInt64, l3: UInt64, l4: UInt64) {
            self.l0 = l0; self.l1 = l1; self.l2 = l2; self.l3 = l3; self.l4 = l4
        }

        init(small: UInt64) {
            self.init(l0: small, l1: 0, l2: 0, l3: 0, l4: 0)
        }

        /// Loads 32 little-endian bytes, ignoring bit 255. Values in [p, 2^255) are accepted
        /// unreduced; arithmetic on them is still correct mod p.
        init(bytes b: [UInt8]) {
            precondition(b.count == 32)
            func word(_ i: Int) -> UInt64 {
                var w: UInt64 = 0
                for j in 0..<8 { w |= UInt64(b[i + j]) << (8 * UInt64(j)) }
                return w
            }
            let w0 = word(0), w1 = word(8), w2 = word(16), w3 = word(24) & 0x7FFF_FFFF_FFFF_FFFF
            let m = FieldElement.mask51
            self.init(
                l0: w0 & m,
                l1: ((w0 >> 51) | (w1 << 13)) & m,
                l2: ((w1 >> 38) | (w2 << 26)) & m,
                l3: ((w2 >> 25) | (w3 << 39)) & m,
                l4: w3 >> 12)
        }

        /// Propagates carries so every limb is below 2^51 plus a small amount.
        func carried() -> FieldElement {
            let m = FieldElement.mask51
            var r = self
            var c = r.l0 >> 51; r.l0 &= m; r.l1 += c
            c = r.l1 >> 51; r.l1 &= m; r.l2 += c
            c = r.l2 >> 51; r.l2 &= m; r.l3 += c
            c = r.l3 >> 51; r.l3 &= m; r.l4 += c
            c = r.l4 >> 51; r.l4 &= m; r.l0 += c * 19
            c = r.l0 >> 51; r.l0 &= m; r.l1 += c
            return r
        }

        /// The canonical little-endian encoding, fully reduced mod p.
        func bytes() -> [UInt8] {
            let m = FieldElement.mask51
            var h = self
            while h.l0 > m || h.l1 > m || h.l2 > m || h.l3 > m || h.l4 > m {
                var c = h.l0 >> 51; h.l0 &= m; h.l1 += c
                c = h.l1 >> 51; h.l1 &= m; h.l2 += c
                c = h.l2 >> 51; h.l2 &= m; h.l3 += c
                c = h.l3 >> 51; h.l3 &= m; h.l4 += c
                c = h.l4 >> 51; h.l4 &= m; h.l0 += c * 19
            }
            // Add 19 and see whether the result reaches 2^255: if so, h >= p, subtract p.
            var q = (h.l0 + 19) >> 51
            q = (h.l1 + q) >> 51
            q = (h.l2 + q) >> 51
            q = (h.l3 + q) >> 51
            q = (h.l4 + q) >> 51
            h.l0 += 19 * q
            var c = h.l0 >> 51; h.l0 &= m; h.l1 += c
            c = h.l1 >> 51; h.l1 &= m; h.l2 += c
            c = h.l2 >> 51; h.l2 &= m; h.l3 += c
            c = h.l3 >> 51; h.l3 &= m; h.l4 += c
            h.l4 &= m
            let w0 = h.l0 | (h.l1 << 51)
            let w1 = (h.l1 >> 13) | (h.l2 << 38)
            let w2 = (h.l2 >> 26) | (h.l3 << 25)
            let w3 = (h.l3 >> 39) | (h.l4 << 12)
            var out = [UInt8](repeating: 0, count: 32)
            for (i, w) in [w0, w1, w2, w3].enumerated() {
                for j in 0..<8 { out[8 * i + j] = UInt8(truncatingIfNeeded: w >> (8 * UInt64(j))) }
            }
            return out
        }

        var isZero: Bool { bytes().allSatisfy { $0 == 0 } }
        /// The low bit of the canonical value; "negative" in RFC 8032 terms.
        var isNegative: Bool { bytes()[0] & 1 == 1 }

        static func == (a: FieldElement, b: FieldElement) -> Bool { a.bytes() == b.bytes() }

        static func + (a: FieldElement, b: FieldElement) -> FieldElement {
            FieldElement(l0: a.l0 + b.l0, l1: a.l1 + b.l1, l2: a.l2 + b.l2, l3: a.l3 + b.l3, l4: a.l4 + b.l4)
                .carried()
        }

        /// a - b computed as a + 4p - b, which stays non-negative while b's limbs are below 2^53.
        static func - (a: FieldElement, b: FieldElement) -> FieldElement {
            let b = b.carried()
            let p0: UInt64 = 0x1F_FFFF_FFFF_FFB4  // 4 * (2^51 - 19)
            let pi: UInt64 = 0x1F_FFFF_FFFF_FFFC  // 4 * (2^51 - 1)
            return FieldElement(
                l0: a.l0 + p0 - b.l0, l1: a.l1 + pi - b.l1, l2: a.l2 + pi - b.l2,
                l3: a.l3 + pi - b.l3, l4: a.l4 + pi - b.l4
            ).carried()
        }

        static prefix func - (a: FieldElement) -> FieldElement { .zero - a }

        static func * (a: FieldElement, b: FieldElement) -> FieldElement {
            let a = a.carried(), b = b.carried()
            let b1 = b.l1 * 19, b2 = b.l2 * 19, b3 = b.l3 * 19, b4 = b.l4 * 19
            func m(_ x: UInt64, _ y: UInt64) -> UInt128 { UInt128(x) * UInt128(y) }
            let r0 = m(a.l0, b.l0) + m(a.l1, b4) + m(a.l2, b3) + m(a.l3, b2) + m(a.l4, b1)
            let r1 = m(a.l0, b.l1) + m(a.l1, b.l0) + m(a.l2, b4) + m(a.l3, b3) + m(a.l4, b2)
            let r2 = m(a.l0, b.l2) + m(a.l1, b.l1) + m(a.l2, b.l0) + m(a.l3, b4) + m(a.l4, b3)
            let r3 = m(a.l0, b.l3) + m(a.l1, b.l2) + m(a.l2, b.l1) + m(a.l3, b.l0) + m(a.l4, b4)
            let r4 = m(a.l0, b.l4) + m(a.l1, b.l3) + m(a.l2, b.l2) + m(a.l3, b.l1) + m(a.l4, b.l0)
            return reduceWide(r0, r1, r2, r3, r4)
        }

        func squared() -> FieldElement { self * self }

        private static func reduceWide(
            _ r0: UInt128, _ r1: UInt128, _ r2: UInt128, _ r3: UInt128, _ r4: UInt128
        ) -> FieldElement {
            let m = UInt128(mask51)
            var c = r0 >> 51
            let t0 = r0 & m
            let s1 = r1 + c; c = s1 >> 51
            let t1 = s1 & m
            let s2 = r2 + c; c = s2 >> 51
            let t2 = s2 & m
            let s3 = r3 + c; c = s3 >> 51
            let t3 = s3 & m
            let s4 = r4 + c; c = s4 >> 51
            let t4 = s4 & m
            let u0 = t0 + c * 19
            return FieldElement(
                l0: UInt64(u0 & m), l1: UInt64(t1 + (u0 >> 51)), l2: UInt64(t2),
                l3: UInt64(t3), l4: UInt64(t4))
        }

        /// self raised to a little-endian 256-bit exponent.
        func power(_ exponent: [UInt8]) -> FieldElement {
            var result = FieldElement.one
            for i in stride(from: 255, through: 0, by: -1) {
                result = result.squared()
                if (exponent[i >> 3] >> UInt8(i & 7)) & 1 == 1 { result = result * self }
            }
            return result
        }

        /// The multiplicative inverse, self^(p - 2). Zero maps to zero.
        func inverted() -> FieldElement {
            var e = [UInt8](repeating: 0xFF, count: 32)
            e[0] = 0xEB
            e[31] = 0x7F
            return power(e)
        }

        /// self^((p - 5) / 8), used for the square root in decompression.
        func powPminus5over8() -> FieldElement {
            // (p - 5) / 8 = 2^252 - 3, little-endian.
            var e = [UInt8](repeating: 0xFF, count: 32)
            e[0] = 0xFD
            e[31] = 0x0F
            return power(e)
        }
    }
}

// MARK: - Points

extension Edwards25519 {
    /// A point on -x^2 + y^2 = 1 + d x^2 y^2 in extended coordinates: x = X/Z, y = Y/Z, xy = T/Z.
    struct Point {
        var x, y, z, t: FieldElement

        static let identity = Point(x: .zero, y: .one, z: .one, t: .zero)

        /// The standard base point B, y = 4/5 with x even.
        static let base: Point = {
            var b = [UInt8](repeating: 0x66, count: 32)
            b[0] = 0x58
            return Point(decoding: b)!
        }()

        init(x: FieldElement, y: FieldElement, z: FieldElement, t: FieldElement) {
            self.x = x; self.y = y; self.z = z; self.t = t
        }

        /// Decodes per RFC 8032 section 5.1.3. Returns nil when the length is wrong, y >= p,
        /// no x exists, or x == 0 with the sign bit set.
        init?(decoding bytes: [UInt8]) {
            guard bytes.count == 32 else { return nil }
            var yBytes = bytes
            yBytes[31] &= 0x7F
            let sign = bytes[31] >> 7 == 1
            let y = FieldElement(bytes: yBytes)
            guard y.bytes() == yBytes else { return nil }  // y >= p

            let y2 = y.squared()
            let u = y2 - .one
            let v = FieldElement.d * y2 + .one
            let v3 = v.squared() * v
            let v7 = v3.squared() * v
            var x = u * v3 * (u * v7).powPminus5over8()
            let vx2 = v * x.squared()
            if vx2 == u {
                // x is a root.
            } else if vx2 == -u {
                x = x * FieldElement.sqrtMinusOne
            } else {
                return nil
            }
            if x.isZero && sign { return nil }
            if x.isNegative != sign { x = -x }
            self.init(x: x, y: y, z: .one, t: x * y)
        }

        var isIdentity: Bool { x.isZero && y == z }

        func encoded() -> [UInt8] {
            let zInv = z.inverted()
            let ax = x * zInv
            var out = (y * zInv).bytes()
            if ax.isNegative { out[31] |= 0x80 }
            return out
        }

        func negated() -> Point { Point(x: -x, y: y, z: z, t: -t) }

        /// add-2008-hwcd-3, complete for a = -1.
        static func + (p: Point, q: Point) -> Point {
            let a = (p.y - p.x) * (q.y - q.x)
            let b = (p.y + p.x) * (q.y + q.x)
            let c = p.t * FieldElement.d2 * q.t
            let d = (p.z + p.z) * q.z
            let e = b - a, f = d - c, g = d + c, h = b + a
            return Point(x: e * f, y: g * h, z: f * g, t: e * h)
        }

        /// dbl-2008-hwcd with a = -1.
        func doubled() -> Point {
            let a = x.squared()
            let b = y.squared()
            let c = z.squared() + z.squared()
            let d = -a
            let e = (x + y).squared() - a - b
            let g = d + b
            let f = g - c
            let h = d - b
            return Point(x: e * f, y: g * h, z: f * g, t: e * h)
        }

        /// [scalar]self for a little-endian 32-byte scalar, double-and-add.
        func multiplied(by scalar: [UInt8]) -> Point {
            var r = Point.identity
            for i in stride(from: 255, through: 0, by: -1) {
                r = r.doubled()
                if (scalar[i >> 3] >> UInt8(i & 7)) & 1 == 1 { r = r + self }
            }
            return r
        }

        /// [s1]p1 + [s2]p2 by interleaved double-and-add.
        static func doubleScalarMultiply(_ s1: [UInt8], _ p1: Point, _ s2: [UInt8], _ p2: Point) -> Point {
            let both = p1 + p2
            var r = Point.identity
            for i in stride(from: 255, through: 0, by: -1) {
                r = r.doubled()
                let b1 = (s1[i >> 3] >> UInt8(i & 7)) & 1 == 1
                let b2 = (s2[i >> 3] >> UInt8(i & 7)) & 1 == 1
                if b1 && b2 {
                    r = r + both
                } else if b1 {
                    r = r + p1
                } else if b2 {
                    r = r + p2
                }
            }
            return r
        }
    }
}

// MARK: - Scalars mod L

extension Edwards25519 {
    /// Scalars modulo the group order L = 2^252 + 27742317777372353535851937790883648493.
    enum Scalar {
        /// L, little-endian.
        static let order: [UInt8] = [
            0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        ]

        /// True when the 32-byte little-endian value is below L.
        static func isCanonical(_ s: [UInt8]) -> Bool {
            guard s.count == 32 else { return false }
            for i in stride(from: 31, through: 0, by: -1) where s[i] != order[i] {
                return s[i] < order[i]
            }
            return false
        }

        /// Reduces a little-endian value of up to 64 bytes mod L, by shift-and-subtract.
        static func reduce(_ bytes: [UInt8]) -> [UInt8] {
            precondition(bytes.count <= 64)
            var x = words(bytes, count: 8)
            let l = words(order, count: 8)
            // L has 253 bits, so L << 259 is the largest shift that fits in 512 bits.
            for shift in stride(from: 259, through: 0, by: -1) {
                let ls = shiftLeft(l, by: shift)
                if !less(x, ls) { x = subtract(x, ls) }
            }
            var out = [UInt8](repeating: 0, count: 32)
            for i in 0..<32 { out[i] = UInt8(truncatingIfNeeded: x[i / 8] >> (8 * UInt64(i % 8))) }
            return out
        }

        private static func words(_ bytes: [UInt8], count: Int) -> [UInt64] {
            var w = [UInt64](repeating: 0, count: count)
            for (i, b) in bytes.enumerated() { w[i / 8] |= UInt64(b) << (8 * UInt64(i % 8)) }
            return w
        }

        private static func shiftLeft(_ a: [UInt64], by n: Int) -> [UInt64] {
            var r = [UInt64](repeating: 0, count: a.count)
            let wordShift = n / 64, bitShift = UInt64(n % 64)
            for i in stride(from: a.count - 1, through: wordShift, by: -1) {
                var v = a[i - wordShift] << bitShift
                if bitShift > 0 && i - wordShift - 1 >= 0 { v |= a[i - wordShift - 1] >> (64 - bitShift) }
                r[i] = v
            }
            return r
        }

        private static func less(_ a: [UInt64], _ b: [UInt64]) -> Bool {
            for i in stride(from: a.count - 1, through: 0, by: -1) where a[i] != b[i] {
                return a[i] < b[i]
            }
            return false
        }

        private static func subtract(_ a: [UInt64], _ b: [UInt64]) -> [UInt64] {
            var r = a
            var borrow: UInt64 = 0
            for i in 0..<a.count {
                let (d1, o1) = a[i].subtractingReportingOverflow(b[i])
                let (d2, o2) = d1.subtractingReportingOverflow(borrow)
                r[i] = d2
                borrow = (o1 || o2) ? 1 : 0
            }
            return r
        }
    }
}
