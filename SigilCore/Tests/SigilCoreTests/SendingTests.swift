import Foundation
import XCTest
@testable import SigilCore

/// Sending path as the Mail extension uses it: `GPGService.encode` with Mail's LF-only input.
final class SendingTests: XCTestCase {
    nonisolated(unsafe) static var keyring: TestKeyring?
    nonisolated(unsafe) static var setupError: String?

    override class func setUp() {
        super.setUp()
        do { keyring = try TestKeyring() } catch { setupError = "\(error)" }
    }

    override class func tearDown() {
        keyring?.cleanup()
        keyring = nil
        super.tearDown()
    }

    func ring() throws -> TestKeyring {
        guard let k = SendingTests.keyring else {
            throw XCTSkip("no test keyring: \(SendingTests.setupError ?? "unknown")")
        }
        return k
    }

    /// A message as Mail hands it to `encode`: LF line endings, 8-bit text, trailing whitespace, a "From " line.
    static let lfPlainMessage = LineEndings.toLF(sampleMessage(
        body: "Hello Bob,\r\n\r\nUmlauts: \u{00e4}\u{00f6}\u{00fc}.\r\nFrom here on, trailing blanks:   \r\n"
            + String(repeating: "long line ", count: 12) + "\r\n"))

    static let lfAlternativeMessage = Data("""
        From: Alice <alice@example.org>
        To: Bob <bob@example.org>
        Subject: Alternative
        Message-Id: <alt-1@example.org>
        Mime-Version: 1.0 (Mac OS X Mail 27.0)
        Content-Type: multipart/alternative; boundary="Apple-Mail=_ABC"

        --Apple-Mail=_ABC
        Content-Transfer-Encoding: quoted-printable
        Content-Type: text/plain; charset=utf-8

        Gr=C3=BC=C3=9Fe
        From Alice

        --Apple-Mail=_ABC
        Content-Transfer-Encoding: 7bit
        Content-Type: text/html; charset=us-ascii

        <html><body>Hi</body></html>
        --Apple-Mail=_ABC--

        """.utf8)

    /// Cuts a multipart/signed message into the signed part and the armored signature without SigilCore parsing.
    static func split(signed message: String) throws -> (part: String, signature: String) {
        let boundary = try XCTUnwrap(message.range(of: "boundary=\"([^\"]+)\"", options: .regularExpression)
            .map { String(message[$0].dropFirst("boundary=\"".count).dropLast()) })
        let firstDelimiter = try XCTUnwrap(message.range(of: "--\(boundary)\r\n"))
        let afterFirst = message[firstDelimiter.upperBound...]
        let secondDelimiter = try XCTUnwrap(afterFirst.range(of: "\r\n--\(boundary)"))
        let signaturePart = afterFirst[secondDelimiter.upperBound...]
        let begin = try XCTUnwrap(signaturePart.range(of: "-----BEGIN PGP SIGNATURE-----"))
        let end = try XCTUnwrap(signaturePart.range(of: "-----END PGP SIGNATURE-----"))
        return (String(afterFirst[..<secondDelimiter.lowerBound]), String(signaturePart[begin.lowerBound..<end.upperBound]) + "\r\n")
    }

    func verifyWithGPGCLI(_ message: Data, _ k: TestKeyring) throws {
        let (part, signature) = try SendingTests.split(signed: message.string)
        let dir = k.home.appendingPathComponent("send-\(UUID().uuidString.prefix(6))")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let partURL = dir.appendingPathComponent("part.eml"), signatureURL = dir.appendingPathComponent("part.asc")
        try Data(part.utf8).write(to: partURL)
        try Data(signature.utf8).write(to: signatureURL)
        let r = try k.gpg(["--status-fd", "2", "--verify", signatureURL.path, partURL.path])
        XCTAssertEqual(r.exitCode, 0, r.stderr)
        XCTAssertTrue(r.stderr.contains("[GNUPG:] GOODSIG"), r.stderr)
        XCTAssertTrue(r.stderr.contains(k.alice), r.stderr)
    }

    /// Key IDs of the public-key encrypted session key packets, from `gpg --list-packets` in a keyring that
    /// cannot decrypt (so gpg only lists).
    func sessionKeyRecipients(_ encrypted: Data, _ k: TestKeyring) throws -> [String] {
        let armored = MIMEEntity(data: RFC822Message(data: encrypted).bodyEntity).children[1].decodedBody
        let r = try k.gpg(["--list-packets"], home: k.otherHome, stdin: armored)
        return r.stdout.string.split(separator: "\n").filter { $0.hasPrefix(":pubkey enc packet:") }.compactMap { line in
            line.range(of: "keyid ").map { String(line[$0.upperBound...].prefix(16)) }
        }
    }

    func encryptionSubkeyID(_ fingerprint: String, _ k: TestKeyring) throws -> String {
        let r = try k.gpg(["--with-colons", "--list-keys", fingerprint])
        let subkeys = r.stdout.string.split(separator: "\n").filter { $0.hasPrefix("sub:") }
            .map { $0.split(separator: ":", omittingEmptySubsequences: false) }
        let encryptionSubkey = try XCTUnwrap(subkeys.first { $0[11].contains("e") })
        return String(encryptionSubkey[4])
    }

    // MARK: Tests

    func testLFInputSignedOutputVerifiesAfterTransportLineEndingChanges() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        for input in [SendingTests.lfPlainMessage, SendingTests.lfAlternativeMessage] {
            XCTAssertTrue(LineEndings.usesBareLF(input))
            let signed = try service.encode(message: input, sign: true, encrypt: false, from: "Alice <alice@example.org>",
                                            recipients: ["Bob <bob@example.org>"], hiddenRecipients: [])
            XCTAssertEqual(PGPDetector.classify(messageData: signed), .pgpMimeSigned)
            XCTAssertTrue(Bytes.isSevenBitClean([UInt8](RFC822Message(data: signed).bodyEntity)), "body must be 7-bit")
            try verifyWithGPGCLI(signed, k)
            // What Mail stores (LF) and what SMTP carries (CRLF) again.
            let transported = LineEndings.toCRLF(LineEndings.toLF(signed))
            XCTAssertEqual(transported, signed, "the output is entirely CRLF, so the round trip is lossless")
            try verifyWithGPGCLI(transported, k)
            // Sigil's own decoder accepts both forms.
            for form in [signed, LineEndings.toLF(signed)] {
                let outcome = try XCTUnwrap(PGPMIMEDecoder.decode(message: form, gpg: k.runner))
                XCTAssertEqual(outcome.signers.map(\.status), [.good])
            }
        }
    }

    func testLFInputEncryptedRoundTrip() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        let encrypted = try service.encode(message: SendingTests.lfAlternativeMessage, sign: true, encrypt: true,
                                           from: "alice@example.org", recipients: ["bob@example.org"], hiddenRecipients: [])
        let outcome = try XCTUnwrap(PGPMIMEDecoder.decode(message: LineEndings.toLF(encrypted), gpg: k.runner))
        XCTAssertTrue(outcome.encrypted)
        XCTAssertEqual(outcome.signers.map(\.status), [.good])
        let body = MIMEEntity(data: RFC822Message(data: try XCTUnwrap(outcome.message)).bodyEntity)
        XCTAssertEqual(body.contentType.mimeType, "multipart/alternative")
        XCTAssertTrue(body.children[0].text?.contains("Grüße") ?? false)
    }

    func testBccIsHiddenRecipient() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        let encrypted = try service.encode(message: SendingTests.lfPlainMessage, sign: false, encrypt: true,
                                           from: "alice@example.org", recipients: [],
                                           hiddenRecipients: ["Bob <bob@example.org>"])
        let keyIDs = try sessionKeyRecipients(encrypted, k)
        XCTAssertEqual(keyIDs.sorted(), ["0000000000000000", try encryptionSubkeyID(k.alice, k)].sorted())
        XCTAssertFalse(keyIDs.contains(try encryptionSubkeyID(k.bob, k)))
        XCTAssertNotNil(PGPMIMEDecoder.decode(message: encrypted, gpg: k.runner)?.message)
    }

    func testAlwaysEncryptedToSelf() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        for sign in [false, true] {
            let encrypted = try service.encode(message: SendingTests.lfPlainMessage, sign: sign, encrypt: true,
                                               from: "Alice <alice@example.org>", recipients: ["bob@example.org"],
                                               hiddenRecipients: [])
            XCTAssertEqual(try sessionKeyRecipients(encrypted, k).sorted(),
                           [try encryptionSubkeyID(k.alice, k), try encryptionSubkeyID(k.bob, k)].sorted())
        }
    }

    func testMissingKeyGivesErrorAndNoOutput() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        for (to, bcc) in [(["nobody@example.org"], [String]()), (["bob@example.org"], ["nobody@example.org"])] {
            for sign in [false, true] {
                var output: Data?
                var error: String?
                service.encode(message: SendingTests.lfPlainMessage, sign: sign, encrypt: true, from: "alice@example.org",
                               recipients: to, hiddenRecipients: bcc) { output = $0; error = $1 }
                XCTAssertNil(output)
                XCTAssertTrue(error?.contains("nobody@example.org") ?? false, error ?? "no error")
            }
        }
        // Signing without a secret key for the sender fails the same way.
        var output: Data?
        var error: String?
        service.encode(message: SendingTests.lfPlainMessage, sign: true, encrypt: false, from: "nobody@example.org",
                       recipients: ["alice@example.org"], hiddenRecipients: []) { output = $0; error = $1 }
        XCTAssertNil(output)
        XCTAssertNotNil(error)
    }

    func testNeitherSignNorEncryptReturnsInputUnchanged() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        XCTAssertEqual(try service.encode(message: SendingTests.lfPlainMessage, sign: false, encrypt: false,
                                          from: "alice@example.org", recipients: ["nobody@example.org"],
                                          hiddenRecipients: []), SendingTests.lfPlainMessage)
    }

    func testToLFKeepsBareCR() {
        XCTAssertEqual(LineEndings.toLF(Data("a\r\nb\rc\r".utf8)), Data("a\nb\rc\r".utf8))
        XCTAssertFalse(LineEndings.usesBareLF(Data("a\r\n".utf8)))
    }

    // MARK: Attachments

    /// An attachment part as Mail writes it, with the bytes it must decode to.
    struct SampleAttachment {
        let name: String
        let part: String
        let content: Data
        /// Text parts come back with CRLF line endings, so they are compared after converting to LF.
        let isText: Bool
    }

    static func base64Lines(_ data: Data) -> String {
        data.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
    }

    /// Bytes that are not UTF-8 and contain NUL, CR, LF and 0xFF.
    static let binaryBytes: Data = {
        var bytes: [UInt8] = [0x00, 0x0D, 0x0A, 0xFF, 0x0D, 0x0D, 0x0A, 0x0A, 0xFE, 0x80]
        for i in 0..<4000 { bytes.append(UInt8((i * 31 + 7) % 256)) }
        return Data(bytes)
    }()

    static let binaryAttachment = SampleAttachment(
        name: "data.bin",
        part: """
            Content-Disposition: attachment; filename=data.bin
            Content-Type: application/octet-stream; name="data.bin"
            Content-Transfer-Encoding: base64

            \(base64Lines(binaryBytes))
            """,
        content: binaryBytes, isText: false)

    static let pdfBytes = Data("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nstream\r\n".utf8)
        + Data((0..<3000).map { UInt8(($0 * 13 + 5) % 256) }) + Data("\r\nendstream\n%%EOF\n".utf8)

    static let pdfAttachment = SampleAttachment(
        name: "report.pdf",
        part: """
            Content-Disposition: attachment; filename=report.pdf
            Content-Type: application/pdf; name="report.pdf"
            Content-Transfer-Encoding: base64

            \(base64Lines(pdfBytes))
            """,
        content: pdfBytes, isText: false)

    static let trickyText = "From the top\nline with trailing blanks   \n- dash line\n-- \nFrom \n\ttab at end\t\n\nlast line"
    static let trickyTextAttachment = SampleAttachment(
        name: "notes.txt",
        part: """
            Content-Disposition: attachment; filename=notes.txt
            Content-Type: text/plain; name="notes.txt"; charset=utf-8
            Content-Transfer-Encoding: 8bit

            \(trickyText)
            """,
        content: Data(trickyText.utf8), isText: true)

    /// Quoted-printable with soft line breaks and an encoded trailing space.
    static let quotedPrintableAttachment = SampleAttachment(
        name: "qp.txt",
        part: """
            Content-Disposition: attachment; filename=qp.txt
            Content-Type: text/plain; name="qp.txt"; charset=utf-8
            Content-Transfer-Encoding: quoted-printable

            Gr=C3=BC=C3=9Fe=20=20
            From you =
            joined
            - dash=20
            end
            """,
        content: Data("Grüße  \nFrom you joined\n- dash \nend".utf8), isText: true)

    static let umlautFilename = "Bericht \u{00dc}bersicht \u{20ac}.pdf"
    static let umlautFilenameAttachment = SampleAttachment(
        name: umlautFilename,
        part: """
            Content-Disposition: attachment;
            \tfilename*=utf-8''Bericht%20%C3%9Cbersicht%20%E2%82%AC.pdf
            Content-Type: application/pdf;
            \tname*=utf-8''Bericht%20%C3%9Cbersicht%20%E2%82%AC.pdf
            Content-Transfer-Encoding: base64

            \(base64Lines(pdfBytes))
            """,
        content: pdfBytes, isText: false)

    static let inlineImageBytes = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF, 0x0A])
        + Data((0..<500).map { UInt8(($0 * 7) % 256) })

    static let bodyText = "Please find the files attached.\nFrom Alice\n"

    /// multipart/mixed (Apple Mail style) with a text body followed by the given attachment parts.
    static func mixedMessage(_ attachments: [SampleAttachment]) -> Data {
        var text = """
            From: Alice <alice@example.org>
            To: Bob <bob@example.org>
            Subject: With attachments
            Message-Id: <att-1@example.org>
            Mime-Version: 1.0 (Mac OS X Mail 27.0)
            Content-Type: multipart/mixed; boundary="Apple-Mail=_MIXED"

            --Apple-Mail=_MIXED
            Content-Transfer-Encoding: 7bit
            Content-Type: text/plain; charset=us-ascii

            \(bodyText)
            """
        for a in attachments { text += "\n--Apple-Mail=_MIXED\n" + a.part + "\n" }
        text += "--Apple-Mail=_MIXED--\n"
        return Data(text.utf8)
    }

    /// multipart/mixed containing multipart/alternative (text + multipart/related html with an inline image) and a PDF.
    static func relatedImageMessage() -> Data {
        Data("""
            From: Alice <alice@example.org>
            To: Bob <bob@example.org>
            Subject: Inline image
            Message-Id: <att-2@example.org>
            Mime-Version: 1.0 (Mac OS X Mail 27.0)
            Content-Type: multipart/mixed; boundary="Apple-Mail=_MIXED"

            --Apple-Mail=_MIXED
            Content-Type: multipart/alternative; boundary="Apple-Mail=_ALT"

            --Apple-Mail=_ALT
            Content-Type: text/plain; charset=us-ascii

            See the picture.

            --Apple-Mail=_ALT
            Content-Type: multipart/related; type="text/html"; boundary="Apple-Mail=_REL"

            --Apple-Mail=_REL
            Content-Type: text/html; charset=us-ascii

            <html><body><img src="cid:img-1@example.org"></body></html>
            --Apple-Mail=_REL
            Content-Disposition: inline; filename=pic.png
            Content-Type: image/png; name="pic.png"
            Content-Id: <img-1@example.org>
            Content-Transfer-Encoding: base64

            \(base64Lines(inlineImageBytes))
            --Apple-Mail=_REL--

            --Apple-Mail=_ALT--

            --Apple-Mail=_MIXED
            \(pdfAttachment.part)
            --Apple-Mail=_MIXED--

            """.utf8)
    }

    func attachmentCases() -> [(String, Data, [SampleAttachment])] {
        let a = SendingTests.self
        return [
            ("binary and pdf", a.mixedMessage([a.binaryAttachment, a.pdfAttachment]), [a.binaryAttachment, a.pdfAttachment]),
            ("tricky text", a.mixedMessage([a.trickyTextAttachment, a.quotedPrintableAttachment]),
             [a.trickyTextAttachment, a.quotedPrintableAttachment]),
            ("non-ASCII filename", a.mixedMessage([a.umlautFilenameAttachment]), [a.umlautFilenameAttachment]),
            ("inline image", a.relatedImageMessage(), [a.pdfAttachment]),
        ]
    }

    /// Asserts every expected attachment is present with its filename, disposition and exact decoded content.
    func assertAttachments(_ expected: [SampleAttachment], in message: Data, label: String,
                           file: StaticString = #filePath, line: UInt = #line) {
        let root = MIMEEntity(data: RFC822Message(data: message).bodyEntity)
        let leaves = root.leaves
        for a in expected {
            guard let leaf = leaves.first(where: { $0.filename == a.name }) else {
                XCTFail("\(label): attachment \(a.name) is missing", file: file, line: line); continue
            }
            XCTAssertEqual(leaf.contentDisposition?.value, "attachment", "\(label): \(a.name)", file: file, line: line)
            let decoded = leaf.decodedBody
            if a.isText {
                // Compare line by line: a final line break is not significant for the part.
                XCTAssertEqual(LineEndings.toLF(decoded).string.trimmingCharacters(in: .newlines),
                               a.content.string.trimmingCharacters(in: .newlines), "\(label): \(a.name)", file: file, line: line)
            } else {
                XCTAssertEqual(decoded.count, a.content.count, "\(label): \(a.name) length", file: file, line: line)
                XCTAssertEqual(decoded, a.content, "\(label): \(a.name) bytes", file: file, line: line)
            }
        }
    }

    func testSignedMessageWithAttachmentsVerifiesAfterTransportLineEndingChanges() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        for (label, input, attachments) in attachmentCases() {
            XCTAssertTrue(LineEndings.usesBareLF(input), label)
            let signed = try service.encode(message: input, sign: true, encrypt: false, from: "Alice <alice@example.org>",
                                            recipients: ["Bob <bob@example.org>"], hiddenRecipients: [])
            XCTAssertEqual(PGPDetector.classify(messageData: signed), .pgpMimeSigned, label)
            try verifyWithGPGCLI(signed, k)
            try verifyWithGPGCLI(LineEndings.toCRLF(LineEndings.toLF(signed)), k)
            for form in [signed, LineEndings.toLF(signed)] {
                let outcome = try XCTUnwrap(PGPMIMEDecoder.decode(message: form, gpg: k.runner), label)
                XCTAssertEqual(outcome.signers.map(\.status), [.good], label)
                assertAttachments(attachments, in: try XCTUnwrap(outcome.message), label: label)
            }
        }
    }

    func testEncryptedMessageWithAttachmentsDecryptsToIdenticalAttachments() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        for (label, input, attachments) in attachmentCases() {
            let encrypted = try service.encode(message: input, sign: false, encrypt: true, from: "alice@example.org",
                                               recipients: ["bob@example.org"], hiddenRecipients: [])
            XCTAssertEqual(PGPDetector.classify(messageData: encrypted), .pgpMimeEncrypted, label)
            let outcome = try XCTUnwrap(PGPMIMEDecoder.decode(message: LineEndings.toLF(encrypted), gpg: k.runner), label)
            XCTAssertTrue(outcome.encrypted, label)
            XCTAssertNil(outcome.error, label)
            let decrypted = try XCTUnwrap(outcome.message, label)
            assertAttachments(attachments, in: decrypted, label: label)
            let presentation = DecodePresentation.make(outcome: outcome, original: encrypted)
            XCTAssertTrue(presentation.isEncrypted, label)
            assertAttachments(attachments, in: presentation.rawData, label: label + " (presentation)")
        }
    }

    func testSignedAndEncryptedMessageWithAttachmentsDecryptsVerifiesAndKeepsAttachments() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        for (label, input, attachments) in attachmentCases() {
            let encrypted = try service.encode(message: input, sign: true, encrypt: true, from: "alice@example.org",
                                               recipients: ["bob@example.org"], hiddenRecipients: [])
            let outcome = try XCTUnwrap(PGPMIMEDecoder.decode(message: LineEndings.toLF(encrypted), gpg: k.runner), label)
            XCTAssertTrue(outcome.encrypted, label)
            XCTAssertEqual(outcome.signers.map(\.status), [.good], label)
            assertAttachments(attachments, in: try XCTUnwrap(outcome.message, label), label: label)
            let presentation = DecodePresentation.make(outcome: outcome, original: encrypted)
            XCTAssertEqual(presentation.signers.count, 1, label)
            assertAttachments(attachments, in: presentation.rawData, label: label + " (presentation)")
            let recipients = try sessionKeyRecipients(encrypted, k)
            XCTAssertTrue(recipients.contains(try encryptionSubkeyID(k.bob, k)), label)
        }
    }

    func testInlineImageStaysInRelatedPartWithContentID() throws {
        let k = try ring()
        let service = GPGService(runner: k.runner)
        let encrypted = try service.encode(message: SendingTests.relatedImageMessage(), sign: true, encrypt: true,
                                           from: "alice@example.org", recipients: ["bob@example.org"], hiddenRecipients: [])
        let outcome = try XCTUnwrap(PGPMIMEDecoder.decode(message: encrypted, gpg: k.runner))
        let root = MIMEEntity(data: RFC822Message(data: try XCTUnwrap(outcome.message)).bodyEntity)
        let image = try XCTUnwrap(root.first { $0.contentType.mimeType == "image/png" })
        XCTAssertEqual(image.headers["Content-Id"], "<img-1@example.org>")
        XCTAssertEqual(image.decodedBody, SendingTests.inlineImageBytes)
        XCTAssertNotNil(root.first { $0.contentType.mimeType == "multipart/related" })
    }
}
