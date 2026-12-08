import CryptoKit
import Foundation
import Testing

@testable import FloppynetKit

private func hex(_ s: String) -> [UInt8] {
    var out: [UInt8] = []
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return out
}

private struct Vector {
    let publicKey: [UInt8]
    let message: [UInt8]
    let signature: [UInt8]
}

/// RFC 8032 section 7.1, TEST 1 to 3.
private let rfcVectors = [
    Vector(
        publicKey: hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        message: [],
        signature: hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )),
    Vector(
        publicKey: hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        message: hex("72"),
        signature: hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )),
    Vector(
        publicKey: hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        message: hex("af82"),
        signature: hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        )),
]

/// Produced by PyNaCl 1.6.2 (libsodium): public key, message, signature, and
/// crypto_sign_ed25519_pk_to_curve25519 of the public key.
private let naclVectors: [(Vector, [UInt8])] = [
    (
        Vector(
            publicKey: hex("66f5b4bcef425fd8af0004a77e6a35ea3e3fbda7723b79990c7142364e9901da"),
            message: [],
            signature: hex(
                "bb16a9fdc3b02d7a5b0b467860a48de952790a80d8afa58e9d1c083a53d8df856031d4f12842a8a679fd3c75e398118c02ac5e5d29d0c1f9db745e8c6b85200b"
            )),
        hex("bd301715451136f16e9a19ebf189789f863066660c6961eb9769057c0530f95e")
    ),
    (
        Vector(
            publicKey: hex("25d29fd9e77ae891dc137170d8f56ba7db69a73f8feaf22f00dfd36e98abc95d"),
            message: hex("3a0de37932e8b19746f20b224100010203040506"),
            signature: hex(
                "2fe6269cda443fd35165e6e4e90b4e65d68550fde5b503de2744663ae74b035e552fff6b63d25e4fc2fd9eec0efb5c48e14529c78e219e9a249635aab2c28903"
            )),
        hex("5e0d1cc2f97f88cb007136a55bccbc754c1e1ef0c040ae3a2a743d7a1595a709")
    ),
    (
        Vector(
            publicKey: hex("7f652cd469c343937dacb0218adaffed15ab183efb3c72f14b258622ba735cc7"),
            message: hex("95a0deee3cd5e09eb02e66df7e744cc31c262e97644e9a913b5a000102030405060708090a0b0c0d"),
            signature: hex(
                "1f0d7b9dbda1887d795dc4737ebad4e00d7bfc32eb39a77350481a39557694fc93804ff38fa901a76482c57521e3343322d19378a57d5227fcded693e7667709"
            )),
        hex("0c1e3a74f247cdec54069a699001faaafbe2301a7e1e578272dbd821347ef51a")
    ),
    (
        Vector(
            publicKey: hex("580e901dc161d11679d08fa65ee52092fd23e4137e1fedac6a8fabdbb05d3cd9"),
            message: hex("78787959928ca0000102030405060708090a0b0c0d0e0f1011121314"),
            signature: hex(
                "84a809edaa5d4031b070205246f7c899177bcb901c308dfb6cb64d708781d5796e342d4afd91523dda1d709c65855591d37c46bd34ab752a2d94ad3cd0fb6800"
            )),
        hex("36ad015c53387743f37b76c756fafdc95e85b3758815dc65c87a74bbde645318")
    ),
]

/// The eight canonical encodings of the 8-torsion points.
private let smallOrderCanonical = [
    "0100000000000000000000000000000000000000000000000000000000000000",  // identity
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  // order 2
    "0000000000000000000000000000000000000000000000000000000000000000",  // order 4
    "0000000000000000000000000000000000000000000000000000000000000080",  // order 4
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  // order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  // order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  // order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  // order 8
].map(hex)

/// Non-canonical encodings of small-order points: x == 0 with the sign bit set, or y >= p.
private let smallOrderNonCanonical = [
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
].map(hex)

private func flipping(_ bytes: [UInt8], bit: Int) -> [UInt8] {
    var b = bytes
    b[bit / 8] ^= 1 << UInt8(bit % 8)
    return b
}

/// Little-endian a + b over byte arrays, result one byte longer than the longer input.
private func addBytes(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
    let n = max(a.count, b.count)
    var out = [UInt8](repeating: 0, count: n + 1)
    var carry = 0
    for i in 0..<n {
        let s = Int(i < a.count ? a[i] : 0) + Int(i < b.count ? b[i] : 0) + carry
        out[i] = UInt8(s & 0xFF)
        carry = s >> 8
    }
    out[n] = UInt8(carry)
    return out
}

/// Little-endian a * b of two 32-byte values, 64 bytes.
private func multiplyBytes(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
    var acc = [Int](repeating: 0, count: 64)
    for i in 0..<32 { for j in 0..<32 { acc[i + j] += Int(a[i]) * Int(b[j]) } }
    var out = [UInt8](repeating: 0, count: 64)
    var carry = 0
    for i in 0..<64 {
        let s = acc[i] + carry
        out[i] = UInt8(s & 0xFF)
        carry = s >> 8
    }
    return out
}

private func challenge(_ r: [UInt8], _ a: [UInt8], _ m: [UInt8]) -> [UInt8] {
    Edwards25519.Scalar.reduce(Array(SHA512.hash(data: r + a + m)))
}

struct Edwards25519Tests {
    @Test func rfc8032VectorsVerify() {
        for v in rfcVectors {
            #expect(Edwards25519.isValidPublicKey(v.publicKey))
            #expect(Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: v.signature))
        }
    }

    @Test func rfc8032VectorsRejectTampering() {
        for v in rfcVectors {
            for bit in [0, 100, 255] {
                let badR = flipping(v.signature, bit: bit)
                #expect(!Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: badR))
                let badS = flipping(v.signature, bit: 256 + bit / 2)
                #expect(!Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: badS))
            }
            let badMessage = v.message.isEmpty ? [0] : flipping(v.message, bit: 3)
            #expect(!Edwards25519.verify(publicKey: v.publicKey, message: badMessage, signature: v.signature))
            #expect(!Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: Array(v.signature.prefix(63))))
        }
    }

    @Test func agreesWithCryptoKitOnFreshSignatures() throws {
        for i in 0..<20 {
            let key = Curve25519.Signing.PrivateKey()
            let message = (0..<(i * 7)).map { _ in UInt8.random(in: 0...255) }
            let signature = [UInt8](try key.signature(for: message))
            let pub = [UInt8](key.publicKey.rawRepresentation)
            #expect(Edwards25519.isValidPublicKey(pub))
            #expect(Edwards25519.verify(publicKey: pub, message: message, signature: signature))
            #expect(key.publicKey.isValidSignature(signature, for: message))

            let tampered = flipping(signature, bit: Int.random(in: 0..<512))
            let ours = Edwards25519.verify(publicKey: pub, message: message, signature: tampered)
            #expect(!ours)
            #expect(ours == key.publicKey.isValidSignature(tampered, for: message))
        }
    }

    @Test func pyNaClVectors() {
        for (v, x25519) in naclVectors {
            #expect(Edwards25519.isValidPublicKey(v.publicKey))
            #expect(Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: v.signature))
            #expect(Edwards25519.montgomeryU(fromEdwards: v.publicKey) == x25519)
        }
    }

    @Test func rejectsNonCanonicalS() {
        let v = rfcVectors[0]
        let r = Array(v.signature[0..<32])
        let s = Array(v.signature[32..<64])
        let sPlusL = Array(addBytes(s, Edwards25519.Scalar.order).prefix(32))
        #expect(addBytes(s, Edwards25519.Scalar.order)[32] == 0)

        // The group equation still holds for S + L.
        let a = Edwards25519.Point(decoding: v.publicKey)!
        let k = challenge(r, v.publicKey, v.message)
        let check = Edwards25519.Point.doubleScalarMultiply(sPlusL, .base, k, a.negated())
        #expect(check.encoded() == r)

        #expect(!Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: r + sPlusL))
        #expect(!Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: r + Edwards25519.Scalar.order))
    }

    @Test func smallOrderKeysAreInvalid() {
        for enc in smallOrderCanonical {
            let p = Edwards25519.Point(decoding: enc)
            #expect(p != nil)
            if let p {
                #expect(p.doubled().doubled().doubled().isIdentity)
                #expect(p.encoded() == enc)
            }
            #expect(!Edwards25519.isValidPublicKey(enc))
        }
        for enc in smallOrderNonCanonical {
            #expect(Edwards25519.Point(decoding: enc) == nil)
            #expect(!Edwards25519.isValidPublicKey(enc))
        }
    }

    @Test func rejectsNonCanonicalY() {
        // y = p + 1.
        let key = [0xEE] + [UInt8](repeating: 0xFF, count: 30) + [0x7F]
        #expect(Edwards25519.Point(decoding: key) == nil)
        #expect(!Edwards25519.isValidPublicKey(key))
        // y = p - 1 is the largest canonical y and decodes.
        let pMinusOne = [0xEC] + [UInt8](repeating: 0xFF, count: 30) + [0x7F]
        #expect(Edwards25519.Point(decoding: pMinusOne) != nil)
    }

    @Test func rejectsKeyWithTorsionComponent() {
        let a = Edwards25519.Point(decoding: rfcVectors[0].publicKey)!
        for t in smallOrderCanonical.dropFirst() {
            let mixed = (a + Edwards25519.Point(decoding: t)!).encoded()
            let p = Edwards25519.Point(decoding: mixed)
            #expect(p != nil)
            #expect(p.map { !$0.doubled().doubled().doubled().isIdentity } == true)
            #expect(!Edwards25519.isValidPublicKey(mixed))
        }
        #expect(!Edwards25519.isValidPublicKey([UInt8](repeating: 0, count: 31)))
        #expect(!Edwards25519.isValidPublicKey([]))
    }

    @Test func torsionInRMatchesOtherImplementations() {
        // Seed 0x07 * 32. Every signature below was checked against BouncyCastle 2.7.0
        // Ed25519.Verify and noble-curves 2.4.0 ed25519.verify(..., { zip215: false }).
        let seed = [UInt8](repeating: 7, count: 32)
        let pub = hex("ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c")
        #expect(pub == [UInt8](try! Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation))
        let message = Array("torsion".utf8)

        // R = [r]B + T for each non-identity 8-torsion point T, with S signed honestly over
        // that R. Both other implementations accept all seven.
        let mixedR: [String] = [
            "4982e3ac790e1f5292e0b1fa65a7251b7cbcf41c15031be17865c486e353d158"
                + "872d5b405611ffe3044092957c66f6e7a92f2ce8d06ff520416802d9f2883b0a",
            "957169b6338718841ef392a5a4ccefc2abfb6efa153da80dd5bffeb0c555054d"
                + "c994eb911917afe1f1b10d6c0288ed5589ac7d09a2354517794259b26d46f00e",
            "588e9649cc78e77be10c6d5a5b33103d54049105eac257f22a40014f3aaafab2"
                + "f78b3399683d3cd8be1d3dc71580d0af0c43b39eea527f6d8412a9ca901c070a",
            "800d37cffa8d4c57c727891e79792c77457a5eebc738189d8de39dfb31f76420"
                + "243a05b7ae0e26163c6473dcfcdca47af268f3bb55a7f702832d1cd6448fe00f",
            "e0ed7308e46a74e51bf23aa266b941f0c8af99bf93f27521af6915ef2a5f431e"
                + "d9839eece48a9a7f6959b1f71473f88149d09286050dc68bd77bbdff3a7f8f04",
            "0d128cf71b958b1ae40dc55d9946be0f375066406c0d8ade5096ea10d5a0bce1"
                + "2a81c29025b1758b6eaa6efee7ae9f8fc736f8d4289ab3cc2eaca7a472facd05",
            "6df2c8300572b3a838d876e18686d388ba85a11438c7e762721c6204ce089bdf"
                + "f370f0c2ffbb56acfbfb9a715bcb8fc945b9996587519d900188f39b38a7e102",
        ]
        for sig in mixedR {
            #expect(Edwards25519.verify(publicKey: pub, message: message, signature: hex(sig)))
        }

        // R is a small-order point itself and S = k * a. Both other implementations accept the
        // eight canonical encodings and reject the six non-canonical ones.
        let canonicalSmallR: [String] = [
            "0100000000000000000000000000000000000000000000000000000000000000"
                + "6e4f671f32f7d90ce524ced84d6b2ad1755fc7bea2cacb19413468837af2120a",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
                + "528deb963709a1217232a1ee3e59ea64d91ebf328fb09a6adc48e2acfcf2d604",
            "0000000000000000000000000000000000000000000000000000000000000000"
                + "51cef0baa2dbdc4a37ea994adfcb47144009023a61a9a78363b0cc24619e9e0f",
            "0000000000000000000000000000000000000000000000000000000000000080"
                + "63079587ed6ad44ae1ce08a4f3bc2f1c7f39974a6cf2318151204c0bc9261402",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
                + "864871f6cffb1bcd5a47cb5b8f857feaa1c5c7064a8d108feffec59ee6cfd00b",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
                + "556f710a0fc4c7603429eb838808fdf78317c286dc490132a4e8fc62b3b98e04",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
                + "e93986c740f3cc23afbb1f4cde687336fa543c38ccac6aa05a91b35783444502",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
                + "0cdd8a6c9112e2d50bd97c073b19f203ec161f990e1bec7aeb86f4bb6b504e02",
        ]
        for sig in canonicalSmallR {
            #expect(Edwards25519.verify(publicKey: pub, message: message, signature: hex(sig)))
        }
        let nonCanonicalSmallR: [String] = [
            "0100000000000000000000000000000000000000000000000000000000000080"
                + "8d27da964fec6523b7f27e80fa6d7c906be674e8f16fddc55795cd92cfa29c0c",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                + "fddbaa5cac5cac44097a6a7cce6d5b3878a3015305355f269309952c1e1efc05",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
                + "e3a5f0563a4b16b63517f5b153e543e714791fe84077e8f4110fe9d68fd49f04",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                + "6ff43f03875cf5579989fe0feca7d09cd56ccc89ceeb43ab62036bfd0d986f0a",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
                + "1ed067e3fbe03fcdb95f23edfb7b4f3cae76a16e3e24a136dd0dc713756f4c05",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                + "1f1ed4890850fd06e85d5b11b742b6caa522e95e031385d18ae77138c1b47706",
        ]
        for sig in nonCanonicalSmallR {
            #expect(!Edwards25519.verify(publicKey: pub, message: message, signature: hex(sig)))
        }
    }

    @Test func honestSignatureFromInternalArithmetic() {
        let seed = [UInt8](repeating: 7, count: 32)
        var h = Array(SHA512.hash(data: seed))
        h[0] &= 248
        h[31] &= 127
        h[31] |= 64
        let secret = Edwards25519.Scalar.reduce(Array(h[0..<32]))
        let pub = Edwards25519.Point.base.multiplied(by: Array(h[0..<32])).encoded()
        let message = Array("torsion".utf8)
        let nonce = Edwards25519.Scalar.reduce([UInt8](repeating: 3, count: 32))
        let r = Edwards25519.Point.base.multiplied(by: nonce).encoded()
        let k = challenge(r, pub, message)
        let s = Edwards25519.Scalar.reduce(addBytes(Edwards25519.Scalar.reduce(multiplyBytes(k, secret)), nonce))
        #expect(Edwards25519.verify(publicKey: pub, message: message, signature: r + s))
        let key = try! Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        #expect(key.publicKey.isValidSignature(r + s, for: message))
    }

    @Test func montgomeryUMatchesCryptoKit() throws {
        for _ in 0..<10 {
            let signing = Curve25519.Signing.PrivateKey()
            var h = Array(SHA512.hash(data: signing.rawRepresentation))
            h[0] &= 248
            h[31] &= 127
            h[31] |= 64
            let agreement = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: h[0..<32])
            let pub = [UInt8](signing.publicKey.rawRepresentation)
            #expect(Edwards25519.montgomeryU(fromEdwards: pub) == [UInt8](agreement.publicKey.rawRepresentation))
        }
    }

    @Test func verifyTiming() {
        let v = rfcVectors[2]
        let n = 200
        let start = ContinuousClock.now
        var ok = true
        for _ in 0..<n {
            ok = ok && Edwards25519.verify(publicKey: v.publicKey, message: v.message, signature: v.signature)
        }
        let elapsed = ContinuousClock.now - start
        #expect(ok)
        print("verify: \(elapsed / n) per call over \(n) calls")
    }
}
