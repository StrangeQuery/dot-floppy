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
    struct Bad: Decodable { let text: String; let why: String }
    struct Shared: Decodable { let badKeys: [Bad] }
    let shared = try JSONDecoder().decode(
        Shared.self, from: Data(contentsOf: repoRoot.appending(path: "spec/vectors/vectors.json")))
    #expect(!shared.badKeys.isEmpty)
    for bad in shared.badKeys {
        #expect(throws: FloppynetError.self, "\(bad.why)") { try PublicKey(text: bad.text) }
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
    #expect(outside.checkOutside(stamp: quick) == (true, true))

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
    for offset in [9, 13, 16 + 10, 16 + 40, 16 + 70, 16 + 100, 16 + 108, 16 + 140, 16 + 170, 16 + 176 + 5, file.count - 1] {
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
    let labelStart = Format.genesisSize + 4 + home.chain.count * Format.storedHopSize
    state.replaceSubrange(labelStart..<labelStart + Format.labelRecordSize, with: original.serialized)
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
    #expect(Array(a.commitment) == sha256(Array("floppynet/details/v2".utf8) + [0], a.details!.bytes))
}

@Test func aFileInTransitCarriesTheEnvelopesDetailsAfterTheHops() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    var disk = try Disk.mint(alice)
    try disk.volume.setReadmeText("x")
    let atBob = try Disk.receive(try disk.send(alice, to: bob.publicKey, options: quickSend), as: bob, options: quickVerify)
    let file = try atBob.send(bob, to: alice.publicKey, options: SendOptions(sealed: false, stamp: quick))
    #expect(file.count == 16 + 176 + Int(file.u32(at: 12)))
    let state = try Primitives.inflate(Array(file[(16 + 176)...]), limit: Int.max)
    let volume = atBob.volume.serialize()
    #expect(state.count == 120 + 4 + 304 + 128 + Format.labelRecordSize + volume.count)
    let hop = try Envelope.parse(file).hop!
    let details = try HopDetails.parse(Array(state[(124 + 304)..<(124 + 304 + 128)]))
    #expect(hop.with(details).matchesDetails)
    #expect(Array(state[124..<124 + 176]) == atBob.chain[0].bytes && Array(state[124 + 176..<124 + 304]) == atBob.chain[0].details!.bytes)
    // At rest there are no separate details.
    let rest = try Primitives.inflate(Array(DiskFile.save(atBob)[16...]), limit: Int.max)
    #expect(rest.count == state.count - 128)
}

@Test func storedDetailsThatDoNotMatchTheirHopAreCaught() throws {
    let alice = KeyPair.generate(), bob = KeyPair.generate()
    let atBob = try Disk.receive(try Disk.mint(alice).send(alice, to: bob.publicKey, options: quickSend), as: bob, options: quickVerify)
    for offset in [0, 40, 70, 100] {
        var state = atBob.serializeState()
        state[124 + 176 + offset] ^= 0x01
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
}

@Test func stampingCanBeCancelled() throws {
    let alice = KeyPair.generate()
    let disk = try Disk.mint(alice)
    let control = StampControl(isCancelled: { true })
    #expect(throws: FloppynetError.self) {
        _ = try disk.send(alice, to: KeyPair.generate().publicKey, options: SendOptions(stamp: StampParams(memoryKiB: 8, bits: 30), control: control))
    }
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
