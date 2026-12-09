// Swift against the C# command line and the Python reader, both ways, at the real stamp cost.
// Needs the built CLI (dotnet build -c Release, in csharp/) and a python3 with pynacl, argon2-cffi and
// cryptography. FLOPPY_DLL and FLOPPYNET_PYTHON override where they are found.

import Foundation
import Testing
@testable import FloppynetKit

private let dll = ProcessInfo.processInfo.environment["FLOPPY_DLL"]
    ?? repoRoot.appending(path: "csharp/src/Floppynet.Cli/bin/Release/net11.0/floppy.dll").path
private let python = ProcessInfo.processInfo.environment["FLOPPYNET_PYTHON"] ?? "python3"

private struct Shell {
    let work: URL
    let home: URL

    @discardableResult
    func run(_ executable: String, _ args: [String], expectFailure: Bool = false) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = [executable] + args
        process.currentDirectoryURL = work
        process.environment = ProcessInfo.processInfo.environment.merging(["FLOPPYNET_HOME": home.path]) { $1 }
        let out = Pipe()
        process.standardOutput = out
        process.standardError = out
        try process.run()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let text = String(decoding: data, as: UTF8.self)
        if (process.terminationStatus == 0) == expectFailure {
            throw ShellError(command: ([executable] + args).joined(separator: " "), status: process.terminationStatus, output: text)
        }
        return text
    }

    @discardableResult
    func floppy(_ args: String..., expectFailure: Bool = false) throws -> String {
        try run("dotnet", [dll] + args, expectFailure: expectFailure)
    }

    func read(_ name: String) throws -> [UInt8] { Array(try Data(contentsOf: work.appending(path: name))) }
    func write(_ name: String, _ bytes: [UInt8]) throws { try Data(bytes).write(to: work.appending(path: name)) }
}

private struct ShellError: Error, CustomStringConvertible {
    let command: String
    let status: Int32
    let output: String
    var description: String { "\(command) exited \(status):\n\(output)" }
}

@Test(.timeLimit(.minutes(10)))
func swiftAndTheCommandLineReadEachOthersDisks() throws {
    guard FileManager.default.fileExists(atPath: dll) else {
        Issue.record("Build the CLI first: dotnet build -c Release, in csharp/ (looked for \(dll))")
        return
    }
    let work = FileManager.default.temporaryDirectory.appending(path: "floppynet-interop-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: work) }
    let sh = Shell(work: work, home: work.appending(path: "home"))

    // Two people: "mac" is this library, "cli" is the C# tool. They trade keys as text.
    let mac = KeyPair.generate()
    try sh.floppy("keygen")
    let cliKey = try PublicKey(text: try sh.floppy("whoami"))
    try sh.floppy("contact", "add", "mac", mac.publicKey.text)

    // Swift makes a disk with a label, a styled README and two files, and sends it sealed.
    var disk = try Disk.mint(mac, labelPixels: labelPattern(9))
    let doc = RtfDocument(paragraphs: [
        RtfParagraph(alignment: .center, runs: [RtfRun(text: "From the Mac", bold: true, size: 32)]),
        RtfParagraph(runs: [RtfRun(text: "na\u{ef}ve \u{1F4BE} "), RtfRun(text: "link", link: "https://floppynet.org")]),
    ])
    try disk.volume.setReadme(Rtf.write(doc))
    try disk.volume.put("hello.txt", data: Array("hello from Swift\n".utf8), modified: 1_700_000_000)
    try disk.volume.put("caf\u{e9}.bin", data: randomBytes(100_000), modified: 1_700_000_001)
    let sealed = try disk.send(mac, to: cliKey)
    try sh.write("mac.to-cli.floppy", sealed)

    let received = try sh.floppy("receive", "mac.to-cli.floppy", "--out", "got.floppy", "--keep")
    #expect(received.lowercased().contains("mac"), "\(received)")
    let read = try sh.floppy("read", "got.floppy")
    #expect(read.contains("From the Mac") && read.contains("na\u{ef}ve \u{1F4BE} link"), "\(read)")
    #expect(read.contains("hello.txt") && read.contains("caf\u{e9}.bin"), "\(read)")
    try sh.floppy("save", "got.floppy", "hello.txt")
    #expect(try sh.read("hello.txt") == Array("hello from Swift\n".utf8))
    try sh.floppy("label", "get", "got.floppy", "label.png")
    try sh.floppy("verify", "got.floppy")

    // The Python reader opens the Swift-sealed file with the CLI's key.
    let reader = repoRoot.appending(path: "python/read_disk.py").path
    let json = try sh.run(python, [reader, work.appending(path: "mac.to-cli.floppy").path, "--key", sh.home.appending(path: "key").path])
    let report = try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
    #expect(report["disk_id"] as? String == disk.idHex)
    #expect(report["opened"] as? Bool == true)
    #expect((report["attachments"] as? [[String: Any]])?.compactMap { $0["name"] as? String } == ["caf\u{e9}.bin", "hello.txt"])
    #expect((report["readme"] as? [String: Any])?["text"] as? String == "From the Mac\nna\u{ef}ve \u{1F4BE} link")

    // The CLI changes it and sends it back as armored text; Swift receives it.
    try sh.floppy("write", "got.floppy", "--text", "Reply from C#")
    // Process passes arguments in decomposed form, so detach the ASCII name and check the other survives byte for byte.
    try sh.floppy("detach", "got.floppy", "hello.txt")
    try sh.floppy("send", "got.floppy", mac.publicKey.text, "--text", "--out", "back.txt")
    let back = try Disk.receive(try Wrappers.unwrap(try sh.read("back.txt")), as: mac)
    #expect(back.volume.readmeText == "Reply from C#")
    #expect(back.volume.attachments.map { Array($0.name.utf8) } == [Array("caf\u{e9}.bin".utf8)])
    #expect(back.custody().map(\.holder) == [mac.publicKey, cliKey, mac.publicKey])
    #expect(back.labelSetByCustodyIndex == 0 && back.label.pixels == labelPattern(9))

    // Swift sends it on open, in a zip. The CLI reads it.
    var again = back
    try again.setLabel(mac, pixels: labelPattern(10))
    let open = try again.send(mac, to: cliKey, options: SendOptions(sealed: false))
    try sh.write("open.zip", Wrappers.zip(open, name: "again.floppy"))
    try sh.floppy("receive", "open.zip", "--out", "again.floppy")
    let chain = try sh.floppy("chain", "again.floppy")
    #expect(chain.contains("mac"), "\(chain)")

    // Swift signs the same point over twice; Swift and the CLI both see the fork and who made it.
    let twice = try again.send(mac, to: cliKey)
    let twiceOpen = try again.send(mac, to: cliKey, options: SendOptions(sealed: false))
    #expect(Forks.isForkPair(try Disk.readOpenTransit(open).hop, try Disk.readOpenTransit(twiceOpen).hop))
    try sh.write("second.to-cli.floppy", twice)
    try sh.floppy("receive", "second.to-cli.floppy", "--out", "second.floppy")
    let forkReport = try sh.floppy("fork", "again.floppy", "second.floppy", expectFailure: true)
    #expect(forkReport.lowercased().contains("mac"), "\(forkReport)")
}
