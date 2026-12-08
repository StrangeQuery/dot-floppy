// Known-answer tests for BLAKE2b and Argon2id, plus a timing check at the stamp parameters.

import Foundation
import Testing
@testable import FloppynetKit

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

@Test func blake2b512OfABC() {
    #expect(hex(Blake2b.hash(Array("abc".utf8), outputLength: 64)) ==
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
        + "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
}

@Test func blake2b512OfEmpty() {
    #expect(hex(Blake2b.hash([], outputLength: 64)) ==
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
        + "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce")
}

/// RFC 9106 section 5.3.
@Test func argon2idRFC9106Vector() {
    let tag = Argon2.id(password: [UInt8](repeating: 0x01, count: 32),
                        salt: [UInt8](repeating: 0x02, count: 16),
                        memoryKiB: 32, passes: 3, lanes: 4, outputLength: 32,
                        secret: [UInt8](repeating: 0x03, count: 8),
                        associatedData: [UInt8](repeating: 0x04, count: 12))
    #expect(hex(tag) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
}

/// Several lanes and passes with no secret or associated data, checked against argon2-cffi.
@Test func argon2idMultiLaneVector() {
    let tag = Argon2.id(password: [UInt8](repeating: 0x01, count: 32),
                        salt: [UInt8](repeating: 0x02, count: 16),
                        memoryKiB: 32, passes: 3, lanes: 4, outputLength: 32)
    #expect(hex(tag) == "03aab965c12001c9d7d0d2de33192c0494b684bb148196d73c1df1acaf6d0c2e")
}

/// The stamp parameters: 32 MiB, one pass, one lane. Expected value from argon2-cffi.
@Test func argon2idStampParameters() {
    let password = (0..<176).map { UInt8($0) }
    let salt = Array("floppynet-stamp1".utf8)
    let clock = ContinuousClock()
    var tag: [UInt8] = []
    let elapsed = clock.measure {
        tag = Argon2.id(password: password, salt: salt, memoryKiB: 32 * 1024,
                        passes: 1, lanes: 1, outputLength: 32)
    }
    print("Argon2id 32 MiB, t=1, p=1: \(elapsed)")
    #expect(hex(tag) == "c38ddc483e2f4dc6abf43fce25c37d44e1109eee0fa5f0f0ee1fb2fd558a0a17")
}
