import XCTest
@testable import xdrip

/// KAT-тесты, портированные из JugglucoNG `SibionicsGs3ProtocolTest.kt`.
/// Вендор фиксирует эти байты: если secret/IV не match'ит, весь ключевой
/// обмен и шифрование не заработают. Векторы AES-OFB/RC4 сгенерированы
/// независимо (OpenSSL AES-128-OFB и эталонная реализация RC4).
final class SibionicsGS3ProtocolTests: XCTestCase {
    private let mac: [UInt8] = [0xC1, 0x02, 0x03, 0xA4, 0xB5, 0xF6]

    private func bytes(_ hex: String) -> [UInt8] {
        hex.split(separator: " ").map { UInt8($0, radix: 16)! }
    }

    /// Plaintext glucose page as the sensor would frame it.
    private func page(cmd: UInt8, start: Int, trailer: Int, glucoseX10: [Int], trendFlags: Int = 0x20, v3FlagsA: Int = 0x05) -> [UInt8] {
        let count = glucoseX10.count
        var payload = [UInt8](repeating: 0, count: 3 + count * GS3Protocol.recordSize + 2)
        payload[0] = UInt8(count)
        payload[1] = UInt8(start & 0xFF)
        payload[2] = UInt8((start >> 8) & 0xFF)
        for (i, value) in glucoseX10.enumerated() {
            let base = 3 + i * GS3Protocol.recordSize
            let enc = GS3Protocol.aesOfb(key: GS3Protocol.glucoseKey, iv: GS3Protocol.zeroIv, input: [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF)])!
            payload[base + 4] = enc[0]
            payload[base + 5] = enc[1]
            payload[base + 10] = UInt8(v3FlagsA & 0xFF)
            payload[base + 14] = UInt8(trendFlags & 0xFF)
        }
        payload[3 + count * GS3Protocol.recordSize] = UInt8(trailer & 0xFF)
        payload[3 + count * GS3Protocol.recordSize + 1] = UInt8((trailer >> 8) & 0xFF)
        return GS3Protocol.frame(cmd: cmd, payload: payload)!
    }

    // MARK: - Vendor-pinned frame layouts

    func testSysInfoFramesMatchTheVendorHardcodedBytes() {
        // The vendor hardcodes these; they pin the CRC rule (-sum & 0xFF) and the framing.
        XCTAssertEqual(bytes("03 F0 0F FE"), GS3Protocol.buildSysInfo(subtype: 15))
        XCTAssertEqual(bytes("03 F0 01 0C"), GS3Protocol.buildSysInfo(subtype: 1))
        XCTAssertEqual(bytes("03 F0 07 06"), GS3Protocol.buildSysInfo(subtype: 7))
    }

    func testAuthV3CarriesMacSessionKeyAndFixedNonce() {
        let p = GS3Protocol.buildAuthV3(mac: mac)!
        XCTAssertEqual(38, p.count)
        XCTAssertEqual(0x25, p[0])
        XCTAssertEqual(0xE2, p[1])
        XCTAssertEqual(0x00, p[2])
        XCTAssertEqual(mac, Array(p[3..<9]))
        XCTAssertEqual(Array("GKSHGDU0TYA456G4".utf8), Array(p[9..<25]))
        XCTAssertEqual(bytes("1C 7C 8B DB 4E 02 00 00 00 00 00 00"), Array(p[25..<37]))
        XCTAssertTrue(GS3Protocol.isValidFrame(p))
    }

    func testAuthV2IsThe26ByteForm() {
        let p = GS3Protocol.buildAuthV2(mac: mac)!
        XCTAssertEqual(26, p.count)
        XCTAssertEqual(bytes("19 01 00"), Array(p[0..<3]))
        XCTAssertEqual(mac, Array(p[3..<9]))
        XCTAssertEqual(Array("GKSHGDU0TYA456G4".utf8), Array(p[9..<25]))
        XCTAssertTrue(GS3Protocol.isValidFrame(p))
    }

    func testSessionKeyIsTheCNRegistrationKeyDerivation() {
        XCTAssertEqual(Array("GKSHGDU0TYA456G4".utf8), GS3Protocol.sessionKey)
    }

    func testBindInIdBindActivateTimeAndGetDataLayouts() {
        let time: Int64 = 0x6543_2101
        let bindIn = GS3Protocol.buildBindIn(unixSeconds: time)
        XCTAssertEqual(19, bindIn.count)
        XCTAssertEqual(bytes("12 35 01 21 43 65"), Array(bindIn[0..<6]))
        XCTAssertEqual(GS3Protocol.fixedNonce, Array(bindIn[6..<18]))

        let idBind = GS3Protocol.buildIdBind(seq: 1)
        XCTAssertEqual(16, idBind.count)
        XCTAssertEqual(bytes("0F 13 01"), Array(idBind[0..<3]))
        XCTAssertEqual(GS3Protocol.fixedNonce, Array(idBind[3..<15]))
        XCTAssertEqual(2, GS3Protocol.buildIdBind(seq: 2)[2])

        XCTAssertEqual(bytes("06 0F 01 21 43 65"), Array(GS3Protocol.buildActivate(unixSeconds: time)[0..<6]))
        XCTAssertEqual(bytes("06 03 01 21 43 65"), Array(GS3Protocol.buildTime(unixSeconds: time)[0..<6]))
        XCTAssertEqual(bytes("06 39 34 12 00 00"), Array(GS3Protocol.buildGetDataV3(startIndex: 0x1234)[0..<6]))
        XCTAssertEqual(bytes("06 14 34 12 00 00"), Array(GS3Protocol.buildGetDataV2(startIndex: 0x1234)[0..<6]))
        for frame in [bindIn, idBind, GS3Protocol.buildGetDataV3(startIndex: 7)] {
            XCTAssertTrue(GS3Protocol.isValidFrame(frame))
        }
    }

    func testReplyTypesMapWireCmdToVendorInternalReplyType() {
        let expected: [(UInt8, Int)] = [
            (0x00, 0xC001), (0x01, 0xC002), (0xE2, 0xC0E3), (0x03, 0xC004),
            (0x0F, 0xC010), (0x13, 0xC014), (0x14, 0xC015), (0x35, 0xC039),
            (0x38, 0xC045), (0x39, 0xC03A),
        ]
        for (cmd, reply) in expected {
            XCTAssertEqual(reply, GS3Protocol.replyType(requestCmd: cmd))
        }
    }

    // MARK: - Crypto KATs

    func testAesKeystreamIsStandardOfb() {
        // Vector: OpenSSL `enc -aes-128-ofb` (the JCE equivalent of AES/OFB/NoPadding),
        // key = AUTH_KEY, iv = registeredIv(mac), input = 53 bytes of (i*7+3).
        let data = (0..<53).map { UInt8(($0 * 7 + 3) & 0xFF) }
        let iv = GS3Protocol.registeredIv(mac: mac)!
        let expected = bytes(
            "d7 d9 8c 8d 73 c8 d7 99 22 5e 88 8a 46 d4 7e e0 "
                + "3a 3b d5 1d 89 bf 7e 91 6d 53 0e 6d 46 09 04 c0 "
                + "ea c9 f9 c4 2d 91 30 1c 35 d5 7f 82 aa 8d 48 2f "
                + "18 72 90 40 47"
        )
        XCTAssertEqual(expected, GS3Protocol.aesOfb(key: GS3Protocol.authKey, iv: iv, input: data))
    }

    func testRegisteredIvIsTheMacFollowedByTenZeroBytes() {
        XCTAssertEqual(mac + [UInt8](repeating: 0, count: 10), GS3Protocol.registeredIv(mac: mac)!)
    }

    func testRc4FallbackUsesTheSharedMasterKey() {
        // Vector: reference RC4 (KSA+PRGA) over AUTH_KEY and the AuthV2 plaintext.
        let plain = GS3Protocol.buildAuthV2(mac: mac)!
        let expected = bytes("3e f6 6f 18 0a 70 fc 69 4b c6 cd 50 47 f0 42 d9 b2 e7 bd 0d 16 b1 57 f1 4a 86")
        XCTAssertEqual(expected, GS3Protocol.rc4(key: GS3Protocol.authKey, data: plain))
        XCTAssertEqual(expected, GS3Protocol.applyCipher(.rc4, mac: mac, input: plain))
    }

    func testEveryCipherRoundTripsAndIsRecognisedOnTheWayIn() {
        let plain = GS3Protocol.frame(cmd: 0xE3, payload: bytes("00 00"))!
        for cipher in [GS3Protocol.FrameCipher.plain, .registeredV3, .aesOfbZero, .rc4] {
            let wire = GS3Protocol.applyCipher(cipher, mac: mac, input: plain)!
            XCTAssertEqual(GS3Protocol.applyCipher(cipher, mac: mac, input: wire), plain)
            let decoded = GS3Protocol.decodeIncoming(raw: wire, current: .registeredV3, mac: mac)
            XCTAssertEqual(decoded?.plain, plain)
        }
    }

    func testRegisteredCipherNeedsAnIdentity() {
        XCTAssertNil(GS3Protocol.applyCipher(.registeredV3, mac: nil, input: bytes("01 02")))
    }

    func testIncomingOrderTriesPlainThenTheCurrentCipher() {
        XCTAssertEqual([.plain, .rc4, .registeredV3, .aesOfbZero], GS3Protocol.incomingOrder(current: .rc4))
        XCTAssertEqual([.plain, .registeredV3, .aesOfbZero, .rc4], GS3Protocol.incomingOrder(current: .registeredV3))
    }

    func testFrameValidationNeedsExactLengthAndCrc() {
        let good = GS3Protocol.frame(cmd: 0xE3, payload: bytes("00 00"))!
        XCTAssertTrue(GS3Protocol.isValidFrame(good))
        XCTAssertFalse(GS3Protocol.isValidFrame(good + [0]))
        XCTAssertFalse(GS3Protocol.isValidFrame(Array(good.dropLast())))
        var badCrc = good
        badCrc[2] = 1
        XCTAssertFalse(GS3Protocol.isValidFrame(badCrc))
    }

    // MARK: - Parsing

    func testAcksEchoTheRequestCmdOnTheWireInShortAndBindInForms() {
        // Real hardware trace (SIBI:AAA263101PZ6): 04 E2 01 00 19 -> Ack(cmd=226, result=1, arg=0).
        let ackMessage = GS3Protocol.parse(plain: GS3Protocol.frame(cmd: 0xE2, payload: bytes("01 00"))!)
        guard case let .ack(cmd, result, arg) = ackMessage else { return XCTFail("expected ack") }
        XCTAssertEqual(0xE2, cmd)
        XCTAssertEqual(0xC0E3, ackMessage.replyType)
        XCTAssertEqual(1, result)
        XCTAssertEqual(0, arg)

        let bindIn = GS3Protocol.frame(cmd: 0x35, payload: bytes("01 00 44 33 22 11 3C"))!
        XCTAssertEqual(10, bindIn.count)
        let parsed = GS3Protocol.parse(plain: bindIn)
        guard case let .ack(bindCmd, bindResult, bindArg) = parsed else { return XCTFail("expected bind-in ack") }
        XCTAssertEqual(0x35, bindCmd)
        XCTAssertEqual(0xC039, parsed.replyType)
        XCTAssertEqual(1, bindResult)
        XCTAssertEqual(0, bindArg)
    }

    func testSysInfoRepliesParseTheirSubtype() {
        let reply = GS3Protocol.parse(plain: GS3Protocol.frame(cmd: 0xF0, payload: bytes("0F AA BB"))!)
        guard case let .sysInfo(subtype, payload) = reply else { return XCTFail("expected sysInfo") }
        XCTAssertEqual(15, subtype)
        XCTAssertEqual(bytes("AA BB"), payload)

        let f1Reply = GS3Protocol.parse(plain: GS3Protocol.frame(cmd: 0xF1, payload: bytes("0F 01"))!)
        guard case let .sysInfo(f1Subtype, f1Payload) = f1Reply else { return XCTFail("expected sysInfo for 0xF1") }
        XCTAssertEqual(15, f1Subtype)
        XCTAssertEqual(bytes("01"), f1Payload)
    }

    func testParseClockHandlesStandard16Byte0x03Prefixed17ByteAndTruncatedPayloads() {
        let standard = bytes("02 00 10 20 30 65 20 20 30 65 18 20 30 65 34 01")
        let clock = GS3Protocol.parseClock(payload: standard)
        XCTAssertNotNil(clock)
        XCTAssertEqual(2, clock?.startover)
        XCTAssertEqual(0x6530_2010, clock?.activationTimeSec)
        XCTAssertEqual(0x6530_2020, clock?.currentTimeSec)
        XCTAssertEqual(0x6530_2018, clock?.lastTimeSec)
        XCTAssertEqual(0x0134, clock?.lastIndex)

        let prefixed = [UInt8](repeating: 0x03, count: 1) + standard
        XCTAssertEqual(clock, GS3Protocol.parseClock(payload: prefixed))

        XCTAssertNil(GS3Protocol.parseClock(payload: Array(standard.prefix(15))))
    }

    func testHistoryPageDecodesGlucoseIndicesAgesAndV3Byte10Trend() {
        // Real hardware captures carry 0x61 at byte 14 (re_voltage 0x2B61) and V3 trend in byte 10 & 7.
        let pageBytes = page(cmd: 0x39, start: 100, trailer: 3, glucoseX10: [56, 61, 123], trendFlags: 0x61, v3FlagsA: 0x05)
        XCTAssertEqual(3 * 16 + 8, pageBytes.count)
        let message = GS3Protocol.parse(plain: pageBytes)
        guard case let .glucosePage(_, startIndex, trailer, records) = message else { return XCTFail("expected glucosePage") }
        XCTAssertTrue(message.isHistoryPage)
        XCTAssertEqual(100, startIndex)
        XCTAssertEqual(3, trailer)
        XCTAssertEqual([100, 101, 102], records.map { $0.index })
        XCTAssertEqual([56, 61, 123], records.map { $0.glucoseX10 })
        // (last + count - 1) - i
        XCTAssertEqual([5, 4, 3], records.map { $0.ageRecords })
        XCTAssertEqual(GS3Trend.notDetermined, records.first?.trend)
        guard let last = records.last else { return XCTFail("expected records") }
        XCTAssertEqual(12.3 * GS3Constants.mgdlPerMmol, last.mgdl, accuracy: 0.001)
    }

    func testV3Byte10TrendCodesAndCapturedGs3RecordsFeedStoragePolicy() {
        XCTAssertEqual(GS3Trend.fallingRapidly, GS3Protocol.v3Trend(code: 0))
        XCTAssertEqual(GS3Trend.falling, GS3Protocol.v3Trend(code: 1))
        XCTAssertEqual(GS3Trend.stable, GS3Protocol.v3Trend(code: 2))
        XCTAssertEqual(GS3Trend.rising, GS3Protocol.v3Trend(code: 3))
        XCTAssertEqual(GS3Trend.risingRapidly, GS3Protocol.v3Trend(code: 4))
        XCTAssertEqual(GS3Trend.notDetermined, GS3Protocol.v3Trend(code: 5))

        // Captured records from SIBI:AAA263101PZ6 post-warm-up trace (idx=705 anchor, 707, 708).
        let rec705Raw = bytes("B0 2D 77 27 C5 2C 37 00 CB 2C 01 04 CD 2A 61 2B")
        let rec707Raw = bytes("B2 2D 70 27 BD 2C 01 FF CB 2C 01 04 D6 2A 61 2B")
        let rec708Raw = bytes("B3 2D 75 27 BC 2C 01 FF CB 2C 01 04 D6 2A 61 2B")
        let rec600Raw = bytes("CA 2D 75 27 D1 2C 36 00 CA 2C 02 04 BD 2A 61 2B")
        let rec696Raw = bytes("B6 2D 77 27 BC 2C 01 FF C6 2C 00 04 C4 2A 61 2B")

        func parseSingle(cmd: UInt8, index: Int, raw: [UInt8]) -> GS3Record? {
            var payload = [UInt8](repeating: 0, count: 3 + 16 + 2)
            payload[0] = 1
            payload[1] = UInt8(index & 0xFF)
            payload[2] = UInt8((index >> 8) & 0xFF)
            for (i, b) in raw.enumerated() { payload[3 + i] = b }
            let message = GS3Protocol.parse(plain: GS3Protocol.frame(cmd: cmd, payload: payload)!)
            guard case let .glucosePage(_, _, _, records) = message else { return nil }
            return records.first
        }

        let r600 = parseSingle(cmd: 0x39, index: 600, raw: rec600Raw)!
        let r696 = parseSingle(cmd: 0x39, index: 696, raw: rec696Raw)!
        let r705 = parseSingle(cmd: 0x39, index: 705, raw: rec705Raw)!
        let r707 = parseSingle(cmd: 0x39, index: 707, raw: rec707Raw)!
        let r708 = parseSingle(cmd: 0x32, index: 708, raw: rec708Raw)!

        XCTAssertEqual(GS3Trend.stable, r600.trend)
        XCTAssertEqual(GS3Trend.fallingRapidly, r696.trend)
        XCTAssertEqual(GS3Trend.falling, r705.trend)
        XCTAssertEqual(GS3Trend.falling, r708.trend)

        let policy = GS3StoragePolicy()
        let eval = policy.evaluate([r705.toV3GsRecord()!, r707.toV3GsRecord()!, r708.toV3GsRecord()!])
        XCTAssertEqual(3, eval.decisions.count)
        // idx=705: anchor display=55 (5.5 mmol/L), current=57 (5.7 mmol/L) -> delta = -2
        XCTAssertEqual(5.5 * GS3Constants.mgdlPerMmol, eval.decisions[0].autoMgdl ?? 0, accuracy: 0.01)
        XCTAssertEqual(5.7 * GS3Constants.mgdlPerMmol, eval.decisions[0].rawMgdl ?? 0, accuracy: 0.01)
        XCTAssertEqual(0, eval.decisions[0].tempC, accuracy: 0.001)
        // idx=707: display=65281 sentinel, current=65 -> Auto=63 (6.3 mmol/L), Raw=65 (6.5 mmol/L)
        XCTAssertEqual(6.3 * GS3Constants.mgdlPerMmol, eval.decisions[1].autoMgdl ?? 0, accuracy: 0.01)
        XCTAssertEqual(6.5 * GS3Constants.mgdlPerMmol, eval.decisions[1].rawMgdl ?? 0, accuracy: 0.01)
        // idx=708: live push, current=64 -> Auto=62 (6.2 mmol/L), Raw=64 (6.4 mmol/L)
        XCTAssertEqual(6.2 * GS3Constants.mgdlPerMmol, eval.decisions[2].autoMgdl ?? 0, accuracy: 0.01)
        XCTAssertEqual(6.4 * GS3Constants.mgdlPerMmol, eval.decisions[2].rawMgdl ?? 0, accuracy: 0.01)
    }

    func testLivePageIsCurrent() {
        let message = GS3Protocol.parse(plain: page(cmd: 0x32, start: 9, trailer: 0, glucoseX10: [70]))
        guard case let .glucosePage(_, _, _, records) = message else { return XCTFail("expected glucosePage") }
        XCTAssertFalse(message.isHistoryPage)
        XCTAssertEqual(1, records.count)
        XCTAssertEqual(0, records[0].ageRecords)
        // A multi-record live page counts back from its newest record.
        XCTAssertEqual([2, 1, 0], (0..<3).map { GS3Protocol.ageRecords(cmd: 0x32, trailer: 0, count: 3, i: $0) })
    }

    func testEmptyPageAndWrongSizes() {
        let empty = GS3Protocol.parse(plain: page(cmd: 0x39, start: 1, trailer: 0, glucoseX10: []))
        guard case let .glucosePage(_, _, _, records) = empty else { return XCTFail("expected glucosePage") }
        XCTAssertTrue(records.isEmpty)
        // A 0x39 frame of ACK size is the GetData V3 ACK, not data.
        let ack = GS3Protocol.parse(plain: GS3Protocol.frame(cmd: 0x39, payload: bytes("01 00"))!)
        guard case let .ack(cmd, _, _) = ack else { return XCTFail("expected ack") }
        XCTAssertEqual(0x39, cmd)
        XCTAssertEqual(0xC03A, ack.replyType)
    }

    func testRecordDiagnosticIncludesDecodedCandidateFieldsAndRawHex() {
        let message = GS3Protocol.parse(plain: page(cmd: 0x39, start: 5, trailer: 0, glucoseX10: [54]))
        guard case let .glucosePage(_, _, _, records) = message, let record = records.first else { return XCTFail("expected a record") }
        let diag = GS3Protocol.formatRecordDiagnostic(record: record)
        XCTAssertTrue(diag.contains("idx=5"))
        XCTAssertTrue(diag.contains("off4Dec=54"))
        XCTAssertTrue(diag.contains("raw="))
    }

    func testGlucoseBytesCarryTheirOwnEncryptionLayer() {
        // The record bytes on the wire are not the plain value.
        let wire = page(cmd: 0x32, start: 1, trailer: 0, glucoseX10: [0x0102])
        let stored = Int(wire[9]) | (Int(wire[10]) << 8)
        XCTAssertNotEqual(0x0102, stored)
        let message = GS3Protocol.parse(plain: wire)
        guard case let .glucosePage(_, _, _, records) = message, let record = records.first else { return XCTFail("expected a record") }
        XCTAssertEqual(0x0102, record.glucoseX10)
    }

    func testImplausibleValuesAreFlagged() {
        let message = GS3Protocol.parse(plain: page(cmd: 0x32, start: 1, trailer: 0, glucoseX10: [0, 501, 500]))
        guard case let .glucosePage(_, _, _, records) = message else { return XCTFail("expected glucosePage") }
        XCTAssertEqual([false, false, true], records.map { $0.isPlausible })
    }

    func testDataRequestStartIndex() {
        XCTAssertEqual(1, GS3Protocol.requestStartIndex(cursor: 0))
        XCTAssertEqual(43, GS3Protocol.requestStartIndex(cursor: 42))
        XCTAssertEqual(0xFFFF, GS3Protocol.requestStartIndex(cursor: 0xFFFF))
    }

    func testASplitFrameIsRecognisedAsAPrefix() {
        let frame = GS3Protocol.applyCipher(.registeredV3, mac: mac, input: page(cmd: 0x39, start: 1, trailer: 0, glucoseX10: [50, 51]))!
        XCTAssertNil(GS3Protocol.decodeIncoming(raw: Array(frame.prefix(20)), current: .registeredV3, mac: mac))
        XCTAssertTrue(GS3Protocol.couldBeFramePrefix(raw: Array(frame.prefix(20)), current: .registeredV3, mac: mac))
    }
}