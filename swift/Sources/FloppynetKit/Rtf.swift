import Foundation

/// A message body as a reader shows it: paragraphs of styled runs. Everything else in the RTF is skipped.
public struct RtfDocument: Sendable, Equatable {
    public var paragraphs: [RtfParagraph]
    public init(paragraphs: [RtfParagraph] = []) { self.paragraphs = paragraphs }

    /// Runs joined, paragraphs joined by line feeds.
    public var plainText: String { paragraphs.map { $0.runs.map(\.text).joined() }.joined(separator: "\n") }
}

public enum RtfAlignment: Sendable { case left, center, right }

public struct RtfParagraph: Sendable, Equatable {
    public var alignment: RtfAlignment
    public var runs: [RtfRun]
    public init(alignment: RtfAlignment = .left, runs: [RtfRun] = []) {
        self.alignment = alignment
        self.runs = runs
    }
}

public struct RtfRun: Sendable, Equatable {
    public var text: String
    public var bold = false
    public var italic = false
    public var underline = false
    public var strike = false
    /// Half points.
    public var size = Rtf.defaultSize
    /// Red, green, blue; nil is the reader's own ink.
    public var color: RtfColor?
    /// A live link: only http, https and mailto addresses are ever set here.
    public var link: String?

    public init(text: String, bold: Bool = false, italic: Bool = false, underline: Bool = false, strike: Bool = false,
                size: Int = Rtf.defaultSize, color: RtfColor? = nil, link: String? = nil) {
        self.text = text
        self.bold = bold
        self.italic = italic
        self.underline = underline
        self.strike = strike
        self.size = size
        self.color = color
        self.link = link
    }
}

public struct RtfColor: Sendable, Hashable {
    public var red: UInt8, green: UInt8, blue: UInt8
    public init(red: UInt8, green: UInt8, blue: UInt8) {
        self.red = red
        self.green = green
        self.blue = blue
    }
}

/// Reading and writing message bodies by the rules in the spec (section 7, "The Body", and 7.3, "Reading, Exactly").
public enum Rtf {
    public static let defaultSize = 24

    /// Windows-1252 for bytes 0x80 to 0x9F. The five unassigned bytes map to themselves.
    private static let cp1252High: [UInt16] = [
        0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F,
        0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178,
    ]
    /// Groups whose text is never shown. Any other group that starts with \* is skipped as well.
    private static let skipped: Set<String> = [
        "fonttbl", "stylesheet", "info", "pict", "object", "header", "headerl", "headerr", "headerf", "footer", "footerl",
        "footerr", "footerf", "footnote", "annotation", "filetbl", "revtbl", "listtable", "listoverridetable", "themedata",
        "datastore", "generator",
    ]
    private static let characters: [String: UInt16] = [
        "line": 0x0A, "tab": 0x09, "emdash": 0x2014, "endash": 0x2013, "bullet": 0x2022,
        "lquote": 0x2018, "rquote": 0x2019, "ldblquote": 0x201C, "rdblquote": 0x201D,
    ]

    public static func isRtf(_ bytes: [UInt8]) -> Bool { bytes.starts(with: Format.rtfSignature) }

    /// A link is live only for http, https and mailto, and only without characters that could break out of it.
    public static func isSafeLink(_ url: String?) -> Bool {
        guard let url else { return false }
        let lower = url.lowercased()
        guard lower.hasPrefix("http://") || lower.hasPrefix("https://") || lower.hasPrefix("mailto:") else { return false }
        return !url.unicodeScalars.contains { $0.value <= 0x20 || "\"<>\\{}".unicodeScalars.contains($0) }
    }

    public static func plainText(_ rtf: [UInt8]) -> String { parse(rtf).plainText }

    // ---- reading

    private final class Field {
        var instruction: [UInt16] = []
        var url: String?
    }

    private enum Destination { case shown, skip, colorTable, fieldInstruction }

    private struct Group {
        var destination = Destination.shown
        var uc = 1
        var bold = false, italic = false, underline = false, strike = false
        var size = Rtf.defaultSize
        var cf = 0
        var field: Field?
        var link: Field?
        var instructionRoot = false
    }

    private struct Style: Equatable {
        var bold: Bool, italic: Bool, underline: Bool, strike: Bool, size: Int, color: RtfColor?, link: String?
    }

    private struct Run { var units: [UInt16]; var style: Style }

    /// Reads a body into paragraphs of styled runs. Never throws: a body that is cut off or malformed is read as far as it goes.
    public static func parse(_ rtf: [UInt8]) -> RtfDocument {
        var paragraphs: [(RtfAlignment, [Run])] = []
        var runs: [Run] = []
        var alignment = RtfAlignment.left
        var colors: [RtfColor?] = []
        var colorPart: (r: Int, g: Int, b: Int)?
        var stack: [Group] = []
        var g = Group()
        var pending = 0
        var star = false

        func endParagraph() {
            paragraphs.append((alignment, runs))
            runs = []
        }

        func emit(_ code: UInt16) {
            if pending > 0 { pending -= 1; return }
            switch g.destination {
            case .skip: return
            case .colorTable:
                if code == 0x3B {
                    colors.append(colorPart.map { RtfColor(red: UInt8($0.r), green: UInt8($0.g), blue: UInt8($0.b)) })
                    colorPart = nil
                }
                return
            case .fieldInstruction:
                if let field = g.field, field.instruction.count < 4096 { field.instruction.append(code) }
                return
            case .shown:
                let style = Style(bold: g.bold, italic: g.italic, underline: g.underline, strike: g.strike, size: g.size,
                                  color: g.cf < colors.count ? colors[g.cf] : nil, link: g.link?.url)
                if let last = runs.indices.last, runs[last].style == style { runs[last].units.append(code) }
                else { runs.append(Run(units: [code], style: style)) }
            }
        }

        func closeGroup() {
            if g.instructionRoot, let field = g.field {
                let instruction = String(decoding: field.instruction, as: UTF16.self)
                let url = hyperlinkTarget(instruction)
                field.url = isSafeLink(url) ? url : nil
            }
            if let parent = stack.popLast() { g = parent }
        }

        let n = rtf.count
        var i = 0
        while i < n {
            let b = rtf[i]
            i += 1
            if b == 0x7B {
                stack.append(g)
                g.instructionRoot = false
                pending = 0
                star = false
            } else if b == 0x7D {
                closeGroup()
                pending = 0
                star = false
            } else if b == 0x5C {
                if i >= n { break }
                let c = rtf[i]
                if isLetter(c) {
                    let start = i
                    while i < n && i - start < 32 && isLetter(rtf[i]) { i += 1 }
                    let word = String(decoding: rtf[start..<i], as: UTF8.self)
                    var negative = false
                    var number: Int?
                    var digits = 0
                    if i + 1 < n && rtf[i] == 0x2D && isDigit(rtf[i + 1]) { negative = true; i += 1 }
                    while i < n && digits < 10 && isDigit(rtf[i]) {
                        number = (number ?? 0) * 10 + Int(rtf[i] - 0x30)
                        i += 1
                        digits += 1
                    }
                    if negative, let value = number { number = -value }
                    if i < n && rtf[i] == 0x20 { i += 1 }
                    let on = number != 0

                    if word == "bin" {
                        // raw bytes follow; step over them so they are not read as RTF
                        if let count = number, count > 0 { i = min(n, i + count) }
                        star = false
                        continue
                    }
                    if star {
                        star = false
                        if word == "fldinst" && g.destination != .skip {
                            g.destination = .fieldInstruction
                            g.instructionRoot = true
                        } else {
                            g.destination = .skip
                        }
                        continue
                    }
                    if pending > 0 { pending -= 1; continue }

                    if word == "uc" { g.uc = number.map { max(0, min(1000, $0)) } ?? 1 }
                    else if word == "u" {
                        if let value = number {
                            emit(UInt16(((value % 65536) + 65536) % 65536))
                            pending = g.uc
                        }
                    }
                    else if word == "par" { if g.destination == .shown { endParagraph() } }
                    else if let code = characters[word] { emit(code) }
                    else if skipped.contains(word) { g.destination = .skip }
                    else if word == "colortbl" {
                        if g.destination != .skip {
                            g.destination = .colorTable
                            colors = []
                            colorPart = nil
                        }
                    }
                    else if word == "fldinst" {
                        if g.destination != .skip {
                            g.destination = .fieldInstruction
                            g.instructionRoot = true
                        }
                    }
                    else if g.destination == .colorTable {
                        let value = max(0, min(255, number ?? 0))
                        switch word {
                        case "red": colorPart = (value, colorPart?.g ?? 0, colorPart?.b ?? 0)
                        case "green": colorPart = (colorPart?.r ?? 0, value, colorPart?.b ?? 0)
                        case "blue": colorPart = (colorPart?.r ?? 0, colorPart?.g ?? 0, value)
                        default: break
                        }
                    }
                    else if g.destination == .shown {
                        switch word {
                        case "field": g.field = Field()
                        case "fldrslt": g.link = g.field
                        case "b": g.bold = on
                        case "i": g.italic = on
                        case "ul": g.underline = on
                        case "ulnone": g.underline = false
                        case "strike": g.strike = on
                        case "fs": g.size = max(2, min(400, number ?? defaultSize))
                        case "cf": g.cf = max(0, number ?? 0)
                        case "plain":
                            g.bold = false; g.italic = false; g.underline = false; g.strike = false
                            g.size = defaultSize
                            g.cf = 0
                        case "pard", "ql", "qj": alignment = .left
                        case "qc": alignment = .center
                        case "qr": alignment = .right
                        default: break
                        }
                    }
                } else {
                    i += 1
                    if c == 0x2A { star = true; continue }
                    star = false
                    if c == 0x27 {
                        if i + 1 < n, let hi = hexValue(rtf[i]), let lo = hexValue(rtf[i + 1]) {
                            i += 2
                            emit(fromCp1252(UInt8(hi * 16 + lo)))
                        }
                    } else if c == 0x5C || c == 0x7B || c == 0x7D { emit(UInt16(c)) }
                    else if c == 0x7E { emit(0xA0) }
                    else if c == 0x5F { emit(0x2011) }
                    else if c == 0x0D || c == 0x0A {
                        // a backslash at the end of a line is \par
                        if pending > 0 { pending -= 1 } else if g.destination == .shown { endParagraph() }
                    }
                }
            } else if b == 0x0D || b == 0x0A {
                // line breaks in the file mean nothing
            } else if b >= 0x20 {
                star = false
                emit(fromCp1252(b))
            }
        }
        if !runs.isEmpty { endParagraph() }

        return RtfDocument(paragraphs: paragraphs.map { alignment, runs in
            RtfParagraph(alignment: alignment, runs: repairSurrogates(runs).map { run in
                RtfRun(text: run.text, bold: run.style.bold, italic: run.style.italic, underline: run.style.underline,
                       strike: run.style.strike, size: run.style.size, color: run.style.color, link: run.style.link)
            })
        })
    }

    /// \u writes UTF-16 one unit at a time; half of a pair on its own becomes U+FFFD. Pairs may span runs.
    private static func repairSurrogates(_ runs: [Run]) -> [(text: String, style: Style)] {
        let all = runs.flatMap(\.units)
        var fixed = all
        for k in all.indices {
            let u = all[k]
            if UTF16.isLeadSurrogate(u) {
                if !(k + 1 < all.count && UTF16.isTrailSurrogate(all[k + 1])) { fixed[k] = 0xFFFD }
            } else if UTF16.isTrailSurrogate(u) {
                if !(k > 0 && UTF16.isLeadSurrogate(all[k - 1])) { fixed[k] = 0xFFFD }
            }
        }
        // Split back into runs, keeping a pair that spans two runs whole in the first.
        var out: [(String, Style)] = []
        var start = 0
        var offset = 0
        for run in runs {
            offset += run.units.count
            var end = offset
            if end > start, end < fixed.count, UTF16.isLeadSurrogate(fixed[end - 1]), UTF16.isTrailSurrogate(fixed[end]) { end += 1 }
            end = max(start, end)
            out.append((String(decoding: fixed[start..<end], as: UTF16.self), run.style))
            start = end
        }
        return out.filter { !$0.0.isEmpty }
    }

    private static func hyperlinkTarget(_ instruction: String) -> String? {
        guard let match = instruction.range(of: #"HYPERLINK\s+(?:"[^"]*"|\S+)"#, options: [.regularExpression, .caseInsensitive]) else {
            return nil
        }
        var target = instruction[match].drop { !$0.isWhitespace }.drop { $0.isWhitespace }
        // Quotes come off only when there are two of them; an unclosed quote stays, so the link is not live.
        if target.count >= 2, target.first == "\"", target.last == "\"" { target = target.dropFirst().dropLast() }
        return String(target)
    }

    private static func fromCp1252(_ b: UInt8) -> UInt16 { b >= 0x80 && b <= 0x9F ? cp1252High[Int(b - 0x80)] : UInt16(b) }
    private static func isLetter(_ b: UInt8) -> Bool { (b >= 0x61 && b <= 0x7A) || (b >= 0x41 && b <= 0x5A) }
    private static func isDigit(_ b: UInt8) -> Bool { b >= 0x30 && b <= 0x39 }
    private static func hexValue(_ b: UInt8) -> Int? {
        switch b {
        case 0x30...0x39: Int(b - 0x30)
        case 0x61...0x66: Int(b - 0x57)
        case 0x41...0x46: Int(b - 0x37)
        default: nil
        }
    }

    // ---- writing

    private static let head = "{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fswiss Helvetica;}}"

    /// Plain text as a body. Empty text gives an empty body.
    public static func fromPlainText(_ text: String) -> [UInt8] {
        if text.isEmpty { return [] }
        var out = head + "\\pard\\f0\\fs24 "
        let lines = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
            .split(separator: "\n", omittingEmptySubsequences: false)
        for line in lines { out += escape(String(line)) + "\\par\n" }
        return Array((out + "}").utf8)
    }

    /// Paragraphs of styled runs as a body, using only the styling readers show. Nothing to say gives an empty body.
    public static func write(_ document: RtfDocument) -> [UInt8] {
        guard document.paragraphs.contains(where: { $0.runs.contains { !$0.text.isEmpty } }) else { return [] }
        var colors: [RtfColor] = []
        for p in document.paragraphs {
            for r in p.runs { if let c = r.color, !colors.contains(c) { colors.append(c) } }
        }
        var out = head
        if !colors.isEmpty {
            out += "{\\colortbl ;" + colors.map { "\\red\($0.red)\\green\($0.green)\\blue\($0.blue);" }.joined() + "}"
        }
        for p in document.paragraphs {
            out += "\\pard" + (p.alignment == .center ? "\\qc" : p.alignment == .right ? "\\qr" : "") + "\\f0\\fs24 "
            for r in p.runs where !r.text.isEmpty {
                var words = ""
                if r.bold { words += "\\b" }
                if r.italic { words += "\\i" }
                if r.underline { words += "\\ul" }
                if r.strike { words += "\\strike" }
                if r.size != defaultSize && (2...400).contains(r.size) { words += "\\fs\(r.size)" }
                if let c = r.color, let index = colors.firstIndex(of: c) { words += "\\cf\(index + 1)" }
                let body = words.isEmpty ? escape(r.text) : "{\(words) \(escape(r.text))}"
                if let link = r.link, isSafeLink(link) {
                    out += "{\\field{\\*\\fldinst HYPERLINK \"\(link)\"}{\\fldrslt \(body)}}"
                } else {
                    out += body
                }
            }
            out += "\\par\n"
        }
        return Array((out + "}").utf8)
    }

    /// One run of text: the three special characters escaped, tab and line feed as control words, everything
    /// outside printable ASCII as \uN?, and other control characters dropped.
    static func escape(_ text: String) -> String {
        var out = ""
        for c in text.utf16 {
            switch c {
            case 0x5C, 0x7B, 0x7D: out += "\\" + String(UnicodeScalar(UInt8(c)))
            case 0x09: out += "\\tab "
            case 0x0A: out += "\\line "
            case 0x20..<0x7F: out.unicodeScalars.append(UnicodeScalar(UInt8(c)))
            case 0x7F...: out += "\\u\(Int16(bitPattern: c))?"
            default: break
            }
        }
        return out
    }
}
