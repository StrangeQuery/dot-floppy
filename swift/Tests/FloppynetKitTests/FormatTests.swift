// Checks for the format rules in the spec (spec/dot-floppy.txt) that need no other implementation.

import Foundation
import Testing
@testable import FloppynetKit

/// Cheap stamps for tests that are not about stamping.
let quick = StampParams(memoryKiB: 64, bits: 2)
let quickVerify = VerifyOptions(stamp: quick)
let quickSend = SendOptions(stamp: quick)

let repoRoot = URL(fileURLWithPath: #filePath).resolvingSymlinksInPath().deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

/// Record sizes for suite 1 keys and a kind 1 stamp, from the spec's layouts. The format itself has no fixed sizes:
/// keys, signatures and stamps say their own lengths.
enum Size {
    static let key = 3 + 32
    static let signature = 2 + 64
    static let stamp = 3 + 14
    static let genesis = key + 16 + 8 + signature                       // 125
    static let hopTo = key                                              // 35
    static let hopCommitment = 2 * key                                  // 70
    static let hopTime = hopCommitment + 32                             // 102
    static let hopStamp = hopTime + 8                                   // 110
    static let hopNonce = hopStamp + stamp - 8                          // 119
    static let hopSigned = hopStamp + stamp                             // 127
    static let hop = hopSigned + signature                              // 193
    static let storedHop = hop + 128                                    // 321
    static let label = Format.labelPixelBytes + key + 32 + signature    // 307,333
}

func labelPattern(_ seed: UInt8) -> [UInt8] {
    (0..<Format.labelPixelBytes).map { UInt8(truncatingIfNeeded: $0 / 3 &+ Int(seed)) }
}

// ---- keys

@Test func keyTextRoundTripsAndHasTheRightShape() throws {
    let pair = KeyPair.generate()
    let text = pair.publicKey.text
    #expect(text.hasPrefix("floppy:") && text.count == 62)
    #expect(try PublicKey(text: "  \(text.uppercased())\n") == pair.publicKey)
    #expect(pair.secretText.count == 69)
    #expect(try KeyPair(secretText: pair.secretText).publicKey == pair.publicKey)
}

@Test func aTypoInKeyTextIsCaught() throws {
    let text = KeyPair.generate().publicKey.text
    var chars = Array(text)
    let i = 30
    chars[i] = chars[i] == "a" ? "b" : "a"
    #expect(throws: FloppynetError.self) { try PublicKey(text: String(chars)) }
    #expect(throws: FloppynetError.self) { try PublicKey(text: String(text.dropLast())) }
    #expect(throws: FloppynetError.self) { try PublicKey(text: "floppy-secret:" + text.dropFirst(7)) }
}

@Test func theBadKeysInTheTestVectorsAreRefused() throws {
    struct Bad: Decodable { let text: String; let why: String; let unsupported: Bool? }
    struct Shared: Decodable { let badKeys: [Bad] }
    let shared = try JSONDecoder().decode(
        Shared.self, from: Data(contentsOf: repoRoot.appending(path: "spec/vectors/vectors.json")))
    #expect(!shared.badKeys.isEmpty)
    for bad in shared.badKeys {
        do {
            _ = try PublicKey(text: bad.text)
            Issue.record("accepted: \(bad.why)")
        } catch let error as FloppynetError {
            #expect(error.code == (bad.unsupported == true ? .unsupported : .badKey), "\(bad.why): \(error)")
        }
    }
}

@Test func keyTextNamesItsSuiteAndAKeyInARecordSaysItsLength() throws {
    let pair = KeyPair.generate()
    #expect(pair.publicKey.suite == 1 && pair.publicKey.encoded == [1, 32, 0] + pair.publicKey.bytes)
    // Suite 1 key text is the short form, with no suite byte.
    #expect(Base32.decode(String(pair.publicKey.text.dropFirst(7)))!.prefix(32) == pair.publicKey.bytes[...])
    // A key of a suite this reader does not implement is read and compared, and its signatures cannot be checked.
    let stranger = try PublicKey(suite: 254, bytes: pair.publicKey.bytes)
    #expect(!stranger.isSupported && stranger != pair.publicKey)
    #expect(throws: FloppynetError.self) { _ = try stranger.verify([], signature: [UInt8](repeating: 0, count: 64)) }
    do {
        _ = try PublicKey(text: stranger.text)
        Issue.record("suite 254 key text was read")
    } catch let error as FloppynetError {
        #expect(error.code == .unsupported)
    }
    for reserved: UInt8 in [0, 255] {
        #expect(throws: FloppynetError.self) { try PublicKey(suite: reserved, bytes: pair.publicKey.bytes) }
    }
}

@Test func suite1KeyTextIsTheVersion2FormAndTheLongFormOfSuite1IsRefused() throws {
    let seed = [UInt8](repeating: 7, count: 32)
    let pair = try KeyPair(seed: seed)
    // prefix + base32(key(32) || SHA-256(prefix || key)[0..2]), as format version 2 wrote it.
    for (prefix, key) in [(Format.publicKeyPrefix, pair.publicKey.bytes), (Format.secretKeyPrefix, seed)] {
        let short = prefix + Base32.encode(key + sha256(Array(prefix.utf8), key).prefix(2))
        let long = prefix + Base32.encode([1] + key + sha256(Format.keyTextTag, Array(prefix.utf8), [1] + key).prefix(2))
        if prefix == Format.publicKeyPrefix {
            #expect(short == pair.publicKey.text)
            #expect(throws: FloppynetError.self) { try PublicKey(text: long) }
        } else {
            #expect(short == pair.secretText)
            #expect(try KeyPair(secretText: "  " + short + "\n").publicKey == pair.publicKey)
            #expect(throws: FloppynetError.self) { try KeyPair(secretText: long) }
        }
    }
}

@Test func theIdentityPointIsNotAKey() {
    #expect(throws: FloppynetError.self) { try PublicKey(bytes: [1] + [UInt8](repeating: 0, count: 31)) }
}

// ---- volume

@Test func namesFollowTheRules() throws {
    var v = Volume()
    for bad in ["", "docs/notes.txt", "/etc/passwd", "../up.txt", "a\\b", "folder/", ".", "..", "tab\there", "nul\0", "/", "del\u{7f}",
                String(repeating: "x", count: 256)] {
        #expect(throws: FloppynetError.self, "\(bad.debugDescription)") { try v.put(bad, data: [1], modified: 0) }
    }
    try v.put(String(repeating: "é", count: 127), data: [], modified: 0)
    try v.put("..hidden", data: [], modified: 0)
}

@Test func attachmentsAreKeptInByteOrderAndReplacedByName() throws {
    var v = Volume()
    try v.put("b", data: [1], modified: 1)
    try v.put("B", data: [2], modified: 2)
    try v.put("a", data: [3], modified: 3)
    try v.put("b", data: [4, 5], modified: 4)
    #expect(v.attachments.map(\.name) == ["B", "a", "b"])
    #expect(v.find("b")?.data == [4, 5])
    #expect(v.usedBytes == 4)
    let parsed = try Volume.parse(v.serialize())
    #expect(parsed == v)
}

@Test func namesAreComparedAsBytesNotNormalized() throws {
    var v = Volume()
    try v.put("caf\u{e9}", data: [1], modified: 0)
    try v.put("cafe\u{301}", data: [2], modified: 0)
    #expect(v.attachments.count == 2)
    #expect(v.find("cafe\u{301}")?.data == [2])
}

@Test func aDiskHoldsExactlyItsCapacity() throws {
    var v = Volume()
    try v.setReadmeText("hi")
    let room = Format.contentCapBytes - v.readme.count
    try v.put("full", data: [UInt8](repeating: 7, count: room), modified: 0)
    #expect(v.freeBytes == 0)
    #expect(throws: FloppynetError.self) { try v.put("one more", data: [1], modified: 0) }
    #expect(throws: FloppynetError.self) { try v.setReadmeText("hi!") }
}

@Test func atMost224Attachments() throws {
    var v = Volume()
    for i in 0..<Format.maxEntries { try v.put(String(format: "%03d", i), data: [], modified: 0) }
    #expect(throws: FloppynetError.self) { try v.put("225", data: [], modified: 0) }
    try v.put("000", data: [1], modified: 0)
}

@Test func aReadmeIsEmptyOrRtf() throws {
    var v = Volume()
    #expect(throws: FloppynetError.self) { try v.setReadme(Array("hello".utf8)) }
    try v.setReadme(Array("{\\rtf1 x}".utf8))
    try v.setReadme([])
    #expect(Volume().serialize() == [UInt8](repeating: 0, count: 6))
    #expect(Volume().hash == Volume.emptyHash)
}

@Test func outOfOrderOrDuplicateNamesInAFileAreRefused() throws {
    var w = ByteWriter()
    w.u32(0)
    w.u16(2)
    for name in ["b", "a"] {
        w.u8(1)
        w.append(Array(name.utf8))
        w.i64(0)
        w.u32(0)
    }
    #expect(throws: FloppynetError.self) { try Volume.parse(w.bytes) }
}

// ---- RTF, against the vectors every implementation shares

struct RtfVector: Decodable {
    let name: String
    let rtf: String
    let text: String
    var rtfBytes: [UInt8] { rtf.unicodeScalars.map { UInt8($0.value) } }
}

struct RtfVectors: Decodable {
    let plainText: [RtfVector]
    let fromText: [RtfVector]
}

let rtfVectors = try! JSONDecoder().decode(
    RtfVectors.self, from: Data(contentsOf: repoRoot.appending(path: "spec/rtf-vectors.json")))

@Test(arguments: rtfVectors.plainText)
func rtfReadsAsTheVectorSays(_ v: RtfVector) {
    #expect(Rtf.plainText(v.rtfBytes) == v.text, "\(v.name)")
}

@Test(arguments: rtfVectors.fromText)
func plainTextWritesAsTheVectorSays(_ v: RtfVector) {
    #expect(Rtf.fromPlainText(v.text) == v.rtfBytes, "\(v.name)")
}

@Test func styledRunsSurviveWritingAndReading() {
    let red = RtfColor(red: 200, green: 30, blue: 40)
    let doc = RtfDocument(paragraphs: [
        RtfParagraph(alignment: .center, runs: [RtfRun(text: "Title", bold: true, size: 36)]),
        RtfParagraph(runs: [
            RtfRun(text: "plain, "), RtfRun(text: "italic", italic: true), RtfRun(text: " and "),
            RtfRun(text: "red struck", strike: true, color: red), RtfRun(text: " na\u{ef}ve \u{1F4BE} "),
            RtfRun(text: "a link", underline: true, link: "https://floppynet.org"),
        ]),
        RtfParagraph(alignment: .right, runs: [RtfRun(text: "end")]),
    ])
    #expect(Rtf.parse(Rtf.write(doc)) == doc)
    #expect(Rtf.write(RtfDocument(paragraphs: [RtfParagraph()])) == [])
}

@Test func onlySafeLinksAreLive() {
    for (url, live) in [("https://a.example", true), ("http://a", true), ("MAILTO:x@y", true), ("javascript:alert(1)", false),
                        ("file:///etc/passwd", false), ("https://a b", false), ("ftp://x", false)] {
        let rtf = Array("{\\rtf1 {\\field{\\*\\fldinst HYPERLINK \"\(url)\"}{\\fldrslt go}}\\par}".utf8)
        let run = Rtf.parse(rtf).paragraphs[0].runs[0]
        #expect(run.text == "go")
        #expect((run.link != nil) == live, "\(url)")
    }
}

@Test func aLinkWithAnUnclosedQuoteIsNotLive() {
    let rtf = Array("{\\rtf1 {\\field{\\*\\fldinst HYPERLINK \"https://e.com}{\\fldrslt go}}\\par}".utf8)
    #expect(Rtf.parse(rtf).paragraphs[0].runs[0].link == nil)
}

@Test func aNestedFieldInstructionIsRead() {
    // The shape Apple's text system writes.
    let rtf = Array("{\\rtf1 {\\field{\\*\\fldinst{HYPERLINK \"https://floppynet.org/\"}}{\\fldrslt here}}\\par}".utf8)
    #expect(Rtf.parse(rtf).paragraphs[0].runs[0].link == "https://floppynet.org/")
}

// ---- disks

@Test func aDiskGoesThereAndBack() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    var disk = try Disk.mint(alice, labelPixels: labelPattern(1))
    try disk.volume.setReadmeText("Bob, the file is attached.")
    try disk.volume.put("hello.txt", data: Array("hello".utf8), modified: 1_700_000_000)
    try disk.verify(quickVerify)

    let file = try disk.send(alice, to: bob.publicKey, options: quickSend)
    let outside = try Envelope.parse(file)
    #expect(outside.sealed && outside.hop?.from == alice.publicKey && outside.hop?.to == bob.publicKey)
    #expect(try outside.checkOutside(stamp: quick) == (true, true))

    var bobs = try Disk.receive(file, as: bob, options: quickVerify)
    #expect(bobs.holder == bob.publicKey && bobs.chain.count == 1 && bobs.id == disk.id)
    #expect(bobs.volume.readmeText == "Bob, the file is attached.")
    #expect(bobs.labelSetByCustodyIndex == 0)

    try bobs.volume.remove("hello.txt")
    try bobs.setLabel(bob, pixels: labelPattern(2))
    let back = try bobs.send(bob, to: alice.publicKey, options: SendOptions(sealed: false, stamp: quick))
    let (carried, _) = try Disk.readOpenTransit(back, options: quickVerify)
    #expect(carried.holder == bob.publicKey)
    let home = try Disk.receive(back, as: alice, options: quickVerify)
    let custody = home.custody()
    #expect(custody.map(\.holder) == [alice.publicKey, bob.publicKey, alice.publicKey])
    #expect(custody[1].senderChangedContents == true && custody[2].senderChangedContents == true)
    #expect(custody[2].senderChangedLabel == true)
    #expect(home.labelSetByCustodyIndex == 1)

    let saved = DiskFile.save(home)
    let loaded = try DiskFile.load(saved, options: VerifyOptions(stamp: quick, stamps: .all))
    #expect(loaded.chain == home.chain && loaded.volume == home.volume)
}

@Test func theWrongKeysAreRefused() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate(), eve = KeyPair.generate()
    var disk = try Disk.mint(alice)
    #expect(throws: FloppynetError.self) { try disk.setLabel(eve, pixels: Label.blankPixels()) }
    #expect(throws: FloppynetError.self) { _ = try disk.send(eve, to: bob.publicKey, options: quickSend) }
    let file = try disk.send(alice, to: bob.publicKey, options: quickSend)
    #expect(throws: FloppynetError.self) { _ = try Disk.receive(file, as: eve, options: quickVerify) }
    #expect(throws: FloppynetError.self) { _ = try Disk.readOpenTransit(file, options: quickVerify) }
    #expect(throws: FloppynetError.self) { _ = try DiskFile.load(file) }
}

@Test func anyChangedByteIsCaught() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    var disk = try Disk.mint(alice)
    try disk.volume.setReadmeText("x")
    let file = try disk.send(alice, to: bob.publicKey, options: quickSend)
    for offset in [9, 13, 16, 16 + 1, 16 + 10, 16 + 40, 16 + 80, 16 + 105, 16 + Size.hopStamp + 5, 16 + Size.hopNonce + 2,
                   16 + Size.hopSigned, 16 + 160, 16 + Size.hop - 1, 16 + Size.hop + 5, file.count - 1] {
        var bad = file
        bad[offset] ^= 0x01
        #expect(throws: FloppynetError.self, "byte \(offset)") { _ = try Disk.receive(bad, as: bob, options: quickVerify) }
    }
}

@Test func theIncomingHopCountsAgainstTheHopCeiling() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate(), carol = KeyPair.generate()
    let atBob = try Disk.receive(try Disk.mint(alice).send(alice, to: bob.publicKey, options: quickSend), as: bob, options: quickVerify)
    let toCarol = try atBob.send(bob, to: carol.publicKey, options: quickSend)
    // One earlier hop is carried inside and the envelope adds a second.
    var one = quickVerify
    one.maxHops = 1
    #expect(throws: FloppynetError.self) { try Disk.receive(toCarol, as: carol, options: one) }
    var two = quickVerify
    two.maxHops = 2
    let atCarol = try Disk.receive(toCarol, as: carol, options: two)
    try Disk.parseState(atCarol.serializeState(), maxHops: 2).verify(two)
}

@Test func anOldLabelPutBackIsCaught() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice, labelPixels: labelPattern(3))
    let original = disk.label
    var bobs = try Disk.receive(try disk.send(alice, to: bob.publicKey, options: quickSend), as: bob, options: quickVerify)
    try bobs.setLabel(bob, pixels: labelPattern(4))
    let home = try Disk.receive(try bobs.send(bob, to: alice.publicKey, options: quickSend), as: alice, options: quickVerify)
    // Rebuild Alice's state with the maker's original label: the second hop carried Bob's.
    var state = home.serializeState()
    let labelStart = Size.genesis + 4 + home.chain.count * Size.storedHop
    state.replaceSubrange(labelStart..<labelStart + Size.label, with: original.serialized)
    let forged = try Disk.parseState(state, maxHops: 10)
    #expect(throws: FloppynetError.self) { try forged.verify(quickVerify) }
}

@Test func aForkIsProvenAndNamesWhoDidIt() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate(), carol = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let toBob = try Disk.receive(try disk.send(alice, to: bob.publicKey, options: quickSend), as: bob, options: quickVerify)
    let toCarol = try Disk.receive(try disk.send(alice, to: carol.publicKey, options: quickSend), as: carol, options: quickVerify)
    let fork = try #require(Forks.find(toBob, toCarol))
    #expect(fork.by == alice.publicKey && fork.hopNumber == 1)
    #expect(Forks.find(toBob, toBob) == nil)
    #expect(Forks.isForkPair(fork.first, fork.second))
}

@Test func aForkNeedsBothHopsWithMatchingDetails() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let one = try disk.send(alice, to: bob.publicKey, options: SendOptions(sealed: false, stamp: quick))
    let two = try disk.send(alice, to: bob.publicKey, options: SendOptions(sealed: false, stamp: quick))
    // The envelope alone shows no details, so it proves nothing.
    #expect(!Forks.isForkPair(try Envelope.parse(one).hop!, try Envelope.parse(two).hop!))
    let a = try Disk.readOpenTransit(one, options: quickVerify).hop
    let b = try Disk.readOpenTransit(two, options: quickVerify).hop
    #expect(Forks.isForkPair(a, b))
    // Details that do not match their hop's commitment prove nothing either.
    #expect(!Forks.isForkPair(a, b.with(a.details!)))
    #expect(!Forks.isForkPair(a, a))
}

// ---- hop details

@Test func everyHopHasAFreshSaltAndItsCommitmentHidesTheDetails() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let a = try Disk.readOpenTransit(try disk.send(alice, to: bob.publicKey, options: SendOptions(sealed: false, stamp: quick)),
                                     options: quickVerify).hop
    let b = try Disk.readOpenTransit(try disk.send(alice, to: bob.publicKey, options: SendOptions(sealed: false, stamp: quick)),
                                     options: quickVerify).hop
    #expect(a.details!.prev == b.details!.prev && a.details!.volumeHash == b.details!.volumeHash)
    #expect(a.details!.salt != b.details!.salt && a.commitment != b.commitment)
    #expect(Array(a.details!.prev) == disk.id)
    #expect(a.commitment == sha256(Array("floppynet/details/v3".utf8) + [0], a.details!.bytes))
}

@Test func aFileInTransitCarriesTheEnvelopesDetailsAfterTheHops() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    var disk = try Disk.mint(alice)
    try disk.volume.setReadmeText("x")
    let atBob = try Disk.receive(try disk.send(alice, to: bob.publicKey, options: quickSend), as: bob, options: quickVerify)
    let file = try atBob.send(bob, to: alice.publicKey, options: SendOptions(sealed: false, stamp: quick))
    #expect(file.count == 16 + Size.hop + Int(file.u32(at: 12)))
    let state = try Primitives.inflate(Array(file[(16 + Size.hop)...]), limit: Int.max)
    let volume = atBob.volume.serialize()
    #expect(state.count == Size.genesis + 4 + Size.storedHop + 128 + Size.label + volume.count)
    let hop = try Envelope.parse(file).hop!
    let hops = Size.genesis + 4
    let details = try HopDetails.parse(Array(state[(hops + Size.storedHop)..<(hops + Size.storedHop + 128)]))
    #expect(hop.with(details).matchesDetails)
    #expect(Array(state[hops..<hops + Size.hop]) == atBob.chain[0].bytes)
    #expect(Array(state[hops + Size.hop..<hops + Size.storedHop]) == atBob.chain[0].details!.bytes)
    // At rest there are no separate details.
    let rest = try Primitives.inflate(Array(DiskFile.save(atBob)[16...]), limit: Int.max)
    #expect(rest.count == state.count - 128)
}

@Test func storedDetailsThatDoNotMatchTheirHopAreCaught() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let atBob = try Disk.receive(try Disk.mint(alice).send(alice, to: bob.publicKey, options: quickSend), as: bob, options: quickVerify)
    for offset in [0, 40, 70, 100] {
        var state = atBob.serializeState()
        state[Size.genesis + 4 + Size.hop + offset] ^= 0x01
        let forged = try Disk.parseState(state, maxHops: 10)
        #expect(throws: FloppynetError.self, "details byte \(offset)") { try forged.verify(quickVerify) }
        do { try forged.verify(quickVerify) } catch let error as FloppynetError { #expect(error.code == .tampered) }
    }
}

@Test func anEnvelopeWhoseDetailsDoNotMatchIsRefusedAsTampered() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let file = try disk.send(alice, to: bob.publicKey, options: SendOptions(sealed: false, stamp: quick))
    let envelope = try Envelope.parse(file)
    let (carried, details) = try envelope.openCarried(nil, maxHops: 10)
    var salt = details!.bytes
    salt[3] ^= 0x01
    let changed = try HopDetails.parse(salt)
    let forged = try Envelope.build(hop: envelope.hop, state: carried.serializeState(transitDetails: changed), sealed: false)
    do {
        _ = try Disk.receive(forged, as: bob, options: quickVerify)
        Issue.record("accepted")
    } catch let error as FloppynetError {
        #expect(error.code == .tampered)
    }
}

// ---- stamps

@Test func aStampThatNeedsMoreThan256TriesIsFound() throws {
    let params = StampParams(memoryKiB: 8, bits: 11)
    let tries = Counter()
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice)
    // One worker, so the tries are a single counter running past 256.
    var total = 0
    var file: [UInt8] = []
    while total <= 256 {
        tries.reset()
        file = try disk.send(alice, to: bob.publicKey,
                             options: SendOptions(stamp: params, control: StampControl(tries: { tries.set($0) }, workers: 1)))
        total = tries.value
    }
    #expect(try Envelope.parse(file).checkOutside(stamp: params) == (true, true))
    #expect(try Envelope.parse(file).hop!.stamp.params == params)
}

@Test func stampingCanBeCancelled() throws {
    let alice = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let control = StampControl(isCancelled: { true })
    #expect(throws: FloppynetError.self) {
        _ = try disk.send(alice, to: KeyPair.generate().publicKey, options: SendOptions(stamp: StampParams(memoryKiB: 8, bits: 30), control: control))
    }
}

/// A hop that states `stated` but whose nonce does not meet its bits. Properly signed.
private func unpaidHop(_ from: KeyPair, to: PublicKey, details: HopDetails, stated: StampParams) throws -> Hop {
    var w = ByteWriter()
    w.append(from.publicKey.encoded)
    w.append(to.encoded)
    w.append(details.commitment)
    w.i64(1_700_000_000)
    w.append(try StampValue.kind1Template(stated))
    var signed = w.bytes
    var nonce: UInt8 = 0
    repeat {
        signed[signed.count - 8] = nonce
        nonce += 1
    } while Stamp.isValid(signed, params: stated)
    return try Hop.parse(signed + from.signEncoded(Format.hopTag + signed)).with(details)
}

/// Fresh details for the first hop of `disk`.
private func firstHop(_ disk: Disk) -> HopDetails {
    HopDetails.create(prev: disk.id, volumeHash: disk.volume.hash, labelHash: disk.label.hash)
}

private func expectRefused(_ code: DiskError, _ comment: Comment? = nil, _ body: () throws -> Void) {
    do {
        try body()
        Issue.record("accepted")
    } catch let error as FloppynetError {
        #expect(error.code == code, comment ?? "\(error)")
    } catch {
        Issue.record("\(error)")
    }
}

@Test func aHopIsSignedAndStampedOverEverythingBeforeItsSignature() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let file = try disk.send(alice, to: bob.publicKey, options: SendOptions(sealed: false, stamp: quick, now: 1_700_000_060))
    let (_, hop) = try Disk.readOpenTransit(file, options: quickVerify)
    let bytes = hop.bytes
    #expect(bytes.count == Size.hop && Array(file[16..<16 + Size.hop]) == bytes)
    #expect(Array(bytes[0..<Size.key]) == [1, 32, 0] + alice.publicKey.bytes)
    #expect(Array(bytes[Size.hopTo..<Size.hopTo + Size.key]) == bob.publicKey.encoded)
    #expect(Array(bytes[Size.hopCommitment..<Size.hopCommitment + 32]) == sha256(Array("floppynet/details/v3".utf8) + [0], hop.details!.bytes))
    #expect(bytes.i64(at: Size.hopTime) == 1_700_000_060)
    var stamp = ByteWriter()
    stamp.u8(1)
    stamp.u16(14)
    stamp.u32(UInt32(quick.memoryKiB))
    stamp.u8(UInt8(quick.passes))
    stamp.u8(UInt8(quick.bits))
    #expect(Array(bytes[Size.hopStamp..<Size.hopStamp + 9]) == stamp.bytes)
    #expect(Array(bytes[Size.hopSigned..<Size.hopSigned + 2]) == [64, 0])
    #expect(hop.hash == sha256(bytes))
    let signed = Array(bytes[0..<Size.hopSigned])
    #expect(try alice.publicKey.verify(Array("floppynet/hop/v3".utf8) + [0] + signed, signature: Array(bytes[(Size.hopSigned + 2)...])))
    #expect(Stamp.hash(signed, params: quick)
        == Argon2.id(password: signed, salt: Array("floppynet-stamp3".utf8), memoryKiB: quick.memoryKiB, passes: 1, lanes: 1, outputLength: 32))
    #expect(Stamp.isValid(signed, params: quick))
    #expect(disk.genesis.bytes.count == Size.genesis && disk.label.serialized.count == Size.label)
}

@Test func aStampBelowTheRecipientsMinimumIsRefusedBeforeItIsOpened() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let strict = StampParams(memoryKiB: 64, bits: 12)
    let file = try Disk.mint(alice).send(alice, to: bob.publicKey, options: SendOptions(stamp: StampParams(memoryKiB: 64, bits: 0)))
    #expect(try Envelope.parse(file).hop!.verifyStamp(), "valid at the 0 bits it states")
    expectRefused(.badStamp) { _ = try Disk.receive(file, as: bob, options: VerifyOptions(stamp: strict)) }
    #expect(try Envelope.parse(file).checkOutside(stamp: strict).stampValid == false, "a carrier sees it too")
    _ = try Disk.receive(file, as: bob, options: VerifyOptions(stamp: strict, stamps: .none))
}

@Test func aStampThatClaimsMoreWorkThanItDidIsRefused() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let details = firstHop(disk)
    let hop = try unpaidHop(alice, to: bob.publicKey, details: details, stated: StampParams(memoryKiB: 64, bits: 12))
    let file = try Envelope.build(hop: hop, state: disk.serializeState(transitDetails: details), sealed: true)
    expectRefused(.badStamp) { _ = try Disk.receive(file, as: bob, options: quickVerify) }
}

@Test func aStampAboveTheCeilingIsRefused() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let file = try Disk.mint(alice).send(alice, to: bob.publicKey, options: SendOptions(stamp: StampParams(memoryKiB: 64, passes: 2, bits: 2)))
    var low = quickVerify
    low.stampCeiling = StampParams(memoryKiB: 64, passes: 1, bits: 255)
    expectRefused(.badStamp) { _ = try Disk.receive(file, as: bob, options: low) }
    _ = try Disk.receive(file, as: bob, options: quickVerify)
}

@Test func theStampsParametersAreSigned() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    var file = try Disk.mint(alice).send(alice, to: bob.publicKey, options: quickSend)
    file[16 + Size.hopStamp + 8] ^= 1 // bits
    expectRefused(.badSignature) { _ = try Disk.receive(file, as: bob, options: quickVerify) }
}

@Test func aStampOfAKindThisReaderDoesNotKnowIsUnsupportedNotMalformed() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let details = firstHop(disk)
    var w = ByteWriter()
    w.append(alice.publicKey.encoded)
    w.append(bob.publicKey.encoded)
    w.append(details.commitment)
    w.i64(1_700_000_000)
    let front = w.bytes
    let signed = front + [7, 4, 0, 1, 2, 3, 4]
    let hop = try Hop.parse(signed + alice.signEncoded(Format.hopTag + signed))
    #expect(hop.stamp.kind == 7 && hop.stamp.params == nil && hop.stamp.bytes == [1, 2, 3, 4])
    let file = try Envelope.build(hop: hop, state: disk.serializeState(transitDetails: details), sealed: true)
    expectRefused(.unsupported) { _ = try Disk.receive(file, as: bob, options: quickVerify) }
    // Kinds 0 and 255 are reserved; a kind 1 stamp is 14 bytes with at least 8 KiB and one pass.
    for stamp: [UInt8] in [[0, 4, 0, 1, 2, 3, 4], [255, 0, 0], [1, 13, 0] + [UInt8](repeating: 9, count: 13),
                           [1, 14, 0, 7, 0, 0, 0, 1, 0] + [UInt8](repeating: 0, count: 8),
                           [1, 14, 0, 8, 0, 0, 0, 0, 0] + [UInt8](repeating: 0, count: 8)] {
        let bad = front + stamp
        expectRefused(.malformed, "\(stamp.prefix(9))") { _ = try Hop.parse(bad + alice.signEncoded(Format.hopTag + bad)) }
    }
}

@Test func keysAndSignaturesInARecordAreCheckedAsTheyAreRead() throws {
    let alice = KeyPair.generate()
    let genesis = try Disk.mint(alice).genesis.bytes
    #expect(try Genesis.parse(genesis).maker == alice.publicKey)
    var suite0 = genesis
    suite0[0] = 0
    expectRefused(.malformed) { _ = try Genesis.parse(suite0) }
    var shortKey = genesis
    shortKey[1] = 31
    expectRefused(.malformed) { _ = try Genesis.parse(shortKey) }
    var neutral = genesis
    neutral.replaceSubrange(3..<35, with: [1] + [UInt8](repeating: 0, count: 31))
    expectRefused(.malformed) { _ = try Genesis.parse(neutral) }
    var longSignature = genesis
    longSignature[Size.key + 24] = 65
    expectRefused(.malformed) { _ = try Genesis.parse(longSignature + [0]) }
    expectRefused(.malformed) { _ = try Genesis.parse(genesis + [0]) }
    // A key of a suite this reader does not implement is taken as it is, and its signature is not checked for length.
    var w = ByteWriter()
    w.u8(254)
    w.u16(5)
    w.append([1, 2, 3, 4, 5])
    w.append([UInt8](repeating: 7, count: 24))
    w.u16(3)
    w.append([9, 9, 9])
    let strange = try Genesis.parse(w.bytes)
    #expect(strange.maker.suite == 254 && strange.maker.bytes == [1, 2, 3, 4, 5])
    expectRefused(.unsupported) { _ = try strange.verifySignature() }
    // A field longer than this reader's ceiling is refused before it is read.
    var huge = ByteWriter()
    huge.u8(254)
    huge.u16(UInt16(Format.maxFieldBytes + 1))
    expectRefused(.malformed) { _ = try Genesis.parse(huge.bytes + [UInt8](repeating: 0, count: Format.maxFieldBytes + 100)) }
}

@Test func historyStampsAreCheckedWhenAskedAndSkippedWhenNot() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate(), carol = KeyPair.generate()
    let strict = StampParams(memoryKiB: 64, bits: 12)
    let disk = try Disk.mint(alice)
    let details = firstHop(disk)
    let unpaid = try Envelope.build(hop: try unpaidHop(alice, to: bob.publicKey, details: details, stated: strict),
                                    state: disk.serializeState(transitDetails: details), sealed: true)
    let atBob = try Disk.receive(unpaid, as: bob, options: VerifyOptions(stamps: .none))
    // Bob pays properly for the second hop; the first hop in the history is still unpaid.
    let toCarol = try atBob.send(bob, to: carol.publicKey, options: SendOptions(stamp: strict))
    _ = try Disk.receive(toCarol, as: carol, options: VerifyOptions(stamp: strict, stamps: .latest))
    expectRefused(.badStamp) { _ = try Disk.receive(toCarol, as: carol, options: VerifyOptions(stamp: strict, stamps: .all)) }
    // A history stamp above the ceiling is skipped, not refused.
    var low = VerifyOptions(stamp: strict, stamps: .all)
    low.stampCeiling = StampParams(memoryKiB: 64, passes: 1, bits: 255)
    // The unpaid hop states 64 KiB and 1 pass: within this ceiling, so it is still checked.
    expectRefused(.badStamp) { _ = try Disk.receive(toCarol, as: carol, options: low) }
    low.stampCeiling = StampParams(memoryKiB: 32, passes: 1, bits: 255)
    // Now both stamps are above the ceiling: the envelope's is refused, the history's would be skipped.
    expectRefused(.badStamp) { _ = try Disk.receive(toCarol, as: carol, options: low) }
    let atCarol = try Disk.receive(toCarol, as: carol, options: VerifyOptions(stamp: strict, stamps: .latest))
    try atCarol.verify(low)
}

@Test func leadingZeroBitsCountFromTheTopOfByteZero() {
    #expect(Stamp.leadingZeroBits([0x08, 0xFF]) == 4)
    #expect(Stamp.leadingZeroBits([0x00, 0x40]) == 9)
    #expect(Stamp.leadingZeroBits([0x80]) == 0)
}

final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    var value: Int { lock.withLock { n } }
    func set(_ v: Int) { lock.withLock { n = max(n, v) } }
    func reset() { lock.withLock { n = 0 } }
}

// ---- wrappers

@Test func armoredTextSurvivesWhatAMailClientDoes() throws {
    let file = randomBytes(5000)
    let text = Wrappers.armor(file)
    #expect(text.split(separator: "\n").allSatisfy { $0.count <= 64 || $0.hasPrefix("-----") })
    let quoted = "Here it is:\r\n" + text.split(separator: "\n").map { "> " + $0 }.joined(separator: "\r\n") + "\r\nbye"
    #expect(try Wrappers.unwrap(Array(quoted.utf8)) == file)
}

@Test func aZipHoldingOneDiskUnwrapsToIt() throws {
    let alice = KeyPair.generate()
    let file = DiskFile.save(try Disk.mint(alice))
    let zip = Wrappers.zip(file, name: "x.floppy")
    #expect(try Wrappers.unwrap(zip) == file)
    #expect(try Wrappers.unwrap(file) == file)
    #expect(throws: FloppynetError.self) { _ = try Wrappers.unwrap(Wrappers.zip(file, name: "x.txt")) }
    // macOS Finder adds __MACOSX/._ entries, which also end in .floppy and are not disks.
    let vectors = repoRoot.appending(path: "spec/vectors")
    let finder = try Data(contentsOf: vectors.appending(path: "sealed-to-bob-finder.zip"))
    let sealed = try Data(contentsOf: vectors.appending(path: "sealed-to-bob.floppy"))
    #expect(try Wrappers.unwrap(Array(finder)) == Array(sealed))
}
