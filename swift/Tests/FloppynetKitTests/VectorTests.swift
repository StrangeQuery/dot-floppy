// The disk vectors in spec/vectors, read as Appendix A of the spec says: every listed value is compared, every file in
// transit is received as the named key, every file under "unsupported" is parsed and then refused as unsupported, and
// every file under "invalid" is refused for its reason.

import Foundation
import Testing
@testable import FloppynetKit

private struct Vectors: Decodable {
    struct Key: Decodable {
        let suite: UInt8, seed: String, secretText: String, `public`: String, encoded: String, publicText: String
        let x25519Secret: String, x25519Public: String
    }
    struct GenesisV: Decodable { let bytes: String; let maker: String; let time: Int64 }
    struct LabelV: Decodable { let setter: String; let setAt: String; let pixelsSha256: String; let recordSha256: String }
    struct AttachmentV: Decodable { let name: String; let modified: Int64; let data: String }
    struct VolumeV: Decodable { let bytes: String; let sha256: String; let readme: String; let plainText: String; let attachments: [AttachmentV] }
    struct StampV: Decodable { let bytes: String, kind: UInt8, memoryKiB: Int, passes: Int, bits: Int, nonce: String }
    struct HopV: Decodable {
        let bytes: String, from: String, to: String, commitment: String, time: Int64, stamp: StampV, hash: String
        let signedMessage: String, stampHash: String
    }
    struct DetailsV: Decodable { let bytes: String, salt: String, prev: String, volumeHash: String, labelHash: String }
    struct DiskV: Decodable {
        let file: String
        let state: String?
        let diskId: String?
        let genesis: GenesisV?
        let holder: String?
        let hops: [String]?
        let label: LabelV?
        let volume: VolumeV?
        let receiveAs: String?
        let header: String?
        let hop: HopV?
        let details: DetailsV?
        let stateBytesSha256: String?
        let from: String?
        let wraps: String?
    }
    struct Invalid: Decodable { let file: String; let receiveAs: String; let why: String }
    struct Unsupported: Decodable { let file: String; let why: String; let load: Bool; let receiveAs: String? }
    struct StampHash: Decodable { let password: String, salt: String, hash: String, leadingZeroBits: Int }

    let keys: [String: Key]
    let disks: [DiskV]
    let invalid: [Invalid]
    let unsupported: [Unsupported]
    let stamp: StampHash
}

private let folder = repoRoot.appending(path: "spec/vectors")
private let vectors = try! JSONDecoder().decode(Vectors.self, from: Data(contentsOf: folder.appending(path: "vectors.json")))
private func file(_ name: String) throws -> [UInt8] { Array(try Data(contentsOf: folder.appending(path: name))) }
private func key(_ name: String) throws -> KeyPair { try KeyPair(secretText: vectors.keys[name]!.secretText) }
private func hex(_ s: String) -> [UInt8] { [UInt8](hex: s)! }

@Test func theTestKeysComeFromTheirSeeds() throws {
    for (name, k) in vectors.keys {
        let pair = try KeyPair(seed: hex(k.seed))
        #expect(pair.suite == k.suite && pair.publicKey.suite == k.suite, "\(name)")
        #expect(pair.secretText == k.secretText, "\(name)")
        #expect(pair.publicKey.bytes == hex(k.public) && pair.publicKey.text == k.publicText, "\(name)")
        #expect(pair.publicKey.encoded == hex(k.encoded), "\(name)")
        #expect(try KeyPair(secretText: k.secretText).publicKey == pair.publicKey, "\(name)")
        #expect(try PublicKey(text: k.publicText) == pair.publicKey, "\(name)")
        #expect(Array(pair.sealingKey().rawRepresentation) == hex(k.x25519Secret), "\(name)")
        #expect(Array(pair.sealingKey().publicKey.rawRepresentation) == hex(k.x25519Public), "\(name)")
        #expect(Edwards25519.montgomeryU(fromEdwards: pair.publicKey.bytes) == hex(k.x25519Public), "\(name)")
    }
}

/// Compares a disk with the fields every disk entry lists.
private func expectDisk(_ disk: Disk, _ v: Vectors.DiskV) {
    let label = v.label!, volume = v.volume!, genesis = v.genesis!
    #expect(disk.idHex == v.diskId, "\(v.file)")
    #expect(disk.genesis.bytes == hex(genesis.bytes) && disk.maker.encoded == hex(genesis.maker) && disk.genesis.time == genesis.time, "\(v.file)")
    #expect(disk.holder.encoded == hex(v.holder!), "\(v.file)")
    #expect(disk.chain.map(\.hash.hex) == v.hops!, "\(v.file)")
    #expect(disk.chain.allSatisfy { $0.matchesDetails }, "\(v.file)")
    #expect(disk.label.setter.encoded == hex(label.setter) && disk.label.setAt == hex(label.setAt), "\(v.file)")
    #expect(sha256(disk.label.pixels).hex == label.pixelsSha256 && disk.label.hash.hex == label.recordSha256, "\(v.file)")
    #expect(disk.volume.serialize() == hex(volume.bytes) && disk.volume.hash.hex == volume.sha256, "\(v.file)")
    #expect(disk.volume.readme == hex(volume.readme) && disk.volume.readmeText == volume.plainText, "\(v.file)")
    #expect(disk.volume.attachments.map(\.name) == volume.attachments.map(\.name), "\(v.file)")
    #expect(disk.volume.attachments.map(\.modified) == volume.attachments.map(\.modified), "\(v.file)")
    #expect(disk.volume.attachments.map(\.data) == volume.attachments.map { hex($0.data) }, "\(v.file)")
}

@Test(arguments: vectors.disks.filter { $0.state == "at rest" }.map(\.file))
func aDiskAtRestReadsAsTheVectorSays(_ name: String) throws {
    let v = vectors.disks.first { $0.file == name }!
    let disk = try DiskFile.load(try file(name), options: .standard)
    expectDisk(disk, v)
}

@Test(arguments: vectors.disks.filter { $0.state?.hasPrefix("in transit") == true }.map(\.file))
func aDiskInTransitReadsAndIsReceivedAsTheVectorSays(_ name: String) throws {
    let v = vectors.disks.first { $0.file == name }!
    let bytes = try file(name)
    let envelope = try Envelope.parse(bytes)
    let hop = try #require(envelope.hop)
    let hv = v.hop!, dv = v.details!
    #expect(envelope.header == hex(v.header!))
    #expect(envelope.sealed == (v.state == "in transit, sealed"))
    #expect(hop.bytes == hex(hv.bytes) && hop.from.encoded == hex(hv.from) && hop.to.encoded == hex(hv.to))
    #expect(hop.commitment == hex(hv.commitment) && hop.time == hv.time)
    let sv = hv.stamp
    #expect([hop.stamp.kind] + [UInt8(hop.stamp.bytes.count), 0] + hop.stamp.bytes == hex(sv.bytes))
    #expect(hop.stamp.kind == sv.kind && hop.nonce == hex(sv.nonce))
    #expect(hop.stamp.params == StampParams(memoryKiB: sv.memoryKiB, passes: sv.passes, bits: sv.bits))
    #expect(hop.hash.hex == hv.hash)
    #expect(Format.hopTag + hop.signedBytes == hex(hv.signedMessage))
    #expect(Stamp.hash(Array(hop.signedBytes), params: hop.stamp.params!).hex == hv.stampHash)
    #expect(hop.details == nil && !hop.matchesDetails)
    #expect(try envelope.checkOutside() == (true, true))

    let me = try key(v.receiveAs!)
    let (carried, opened) = try envelope.openCarried(envelope.sealed ? me : nil, maxHops: 100)
    let details = try #require(opened)
    #expect(details.bytes == hex(dv.bytes) && Array(details.salt) == hex(dv.salt) && Array(details.prev) == hex(dv.prev))
    #expect(Array(details.volumeHash) == hex(dv.volumeHash) && Array(details.labelHash) == hex(dv.labelHash))
    #expect(details.commitment == hex(hv.commitment))
    expectDisk(carried, v)
    #expect(sha256(carried.serializeState(transitDetails: details)).hex == v.stateBytesSha256)

    let received = try Disk.receive(bytes, as: me)
    #expect(received.holder == me.publicKey)
    #expect(received.chain.map(\.hash.hex) == v.hops! + [hv.hash])
    #expect(received.chain.last?.details == details)
    if !envelope.sealed {
        let (open, full) = try Disk.readOpenTransit(bytes)
        #expect(open.chain == carried.chain && full.details == details)
    }
    // A file made from this one by receiving it is the same disk, hop for hop.
    if let made = vectors.disks.first(where: { $0.from?.hasPrefix(name + ",") == true }) {
        let expected = try DiskFile.load(try file(made.file), options: .standard)
        #expect(received.serializeState() == expected.serializeState(), "\(made.file)")
    }
}

@Test func everyWrapperUnwrapsToItsDisk() throws {
    for v in vectors.disks where v.wraps != nil {
        let unwrapped = try Wrappers.unwrap(try file(v.file)), disk = try file(v.wraps!)
        #expect(unwrapped == disk, "\(v.file)")
    }
}

@Test func theStampVectorHashesAsItSays() {
    let v = vectors.stamp
    let hash = Stamp.hash(hex(v.password), params: .standard)
    #expect(Format.stampSalt == hex(v.salt))
    #expect(hash.hex == v.hash && Stamp.leadingZeroBits(hash) == v.leadingZeroBits)
}

@Test(arguments: vectors.unsupported.map(\.file))
func anUnsupportedFileParsesAndIsRefusedAsUnsupported(_ name: String) throws {
    let v = vectors.unsupported.first { $0.file == name }!
    let bytes = try file(name)
    do {
        if v.load {
            // It parses: the refusal comes from verifying, not from reading.
            let envelope = try Envelope.parse(bytes)
            _ = try envelope.openCarried(nil, maxHops: 100)
            _ = try DiskFile.load(bytes, options: .standard)
        } else {
            _ = try Disk.receive(bytes, as: try key(v.receiveAs!))
        }
        Issue.record("\(name) was accepted: \(v.why)")
    } catch let error as FloppynetError {
        #expect(error.code == .unsupported, "\(name): \(error)")
    }
}

@Test(arguments: vectors.invalid.map(\.file).indices)
func anInvalidFileIsRefused(_ index: Int) throws {
    let bad = vectors.invalid[index]
    let me = try key(bad.receiveAs)
    let expected: DiskError? = switch bad.file {
    case "bad-commitment.floppy": .tampered
    case "bad-prev.floppy": .brokenChain
    case "bad-signature.floppy": .badSignature
    case "bad-stamp.floppy": .badStamp
    case "bad-old-label.floppy": .badLabel
    default: nil
    }
    do {
        _ = try Disk.receive(try file(bad.file), as: me)
        Issue.record("\(bad.file) was accepted: \(bad.why)")
    } catch let error as FloppynetError {
        if let expected { #expect(error.code == expected, "\(bad.file): \(error)") }
    }
}

@Test func aFileOfAnotherVersionIsUnsupported() throws {
    var v1 = try file("minted.floppy")
    for version: UInt8 in [0, 1, 2, 4] {
        v1[8] = version
        do {
            _ = try DiskFile.load(v1)
            Issue.record("version \(version) was read")
        } catch let error as FloppynetError {
            #expect(error.code == .unsupportedVersion)
        }
    }
}
