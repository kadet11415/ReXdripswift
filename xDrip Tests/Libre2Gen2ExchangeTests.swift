import XCTest

@testable import xdrip

/// Gen2 exchange, BLE login, and NFC session tests. Port of JugglucoNG
/// `Libre2ManagedDriverTest.kt`; vectors are synthetic (reverse-engineering
/// notes) and the fake sensor is a round-trip model of the same protocol.
final class Libre2Gen2ExchangeTests: XCTestCase {
    // MARK: - Vectors

    private static let uid: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    private static let provisioningRecord: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x01, 0x00]

    // MARK: - Helpers

    private func hex(_ text: String) -> [UInt8] {
        precondition(text.count % 2 == 0)
        let chars = Array(text)
        var out: [UInt8] = []
        for i in stride(from: 0, to: chars.count, by: 2) {
            out.append(UInt8(String(chars[i ..< i + 2]), radix: 16)!)
        }
        return out
    }

    private func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func nfcDriver(_ transceiver: @escaping ([UInt8]) async -> [UInt8]?) -> Libre2Gen2Nfc {
        Libre2Gen2Nfc(nfc: transceiver, random: { [UInt8](repeating: 0x33, count: 7) })
    }

    // MARK: - Security generation

    /// The generation is derived from the type byte at info[2]: family (high
    /// nibble) selects the family, the low nibble the generation.
    func testSecurityGenerationFromTypeByte() {
        func gen(_ type: UInt8) -> Int {
            var info = [UInt8](repeating: 0, count: 6)
            info[2] = type
            return LibreSensorType.securityGeneration(info: Data(info))
        }
        XCTAssertEqual(gen(0x30), 1) // family 3, low 0 < 9
        XCTAssertEqual(gen(0x38), 1) // family 3, low 8 < 9
        XCTAssertEqual(gen(0x39), 2) // family 3, low 9 >= 9
        XCTAssertEqual(gen(0x3F), 2) // family 3, low 15
        XCTAssertEqual(gen(0x70), 1) // family 7, low 0 < 4
        XCTAssertEqual(gen(0x73), 1) // family 7, low 3 < 4
        XCTAssertEqual(gen(0x74), 2) // family 7, low 4 >= 4
        XCTAssertEqual(gen(0x7F), 2) // family 7, low 15
        XCTAssertEqual(gen(0x00), 0) // unknown family
        XCTAssertEqual(gen(0x20), 0) // unknown family
        XCTAssertEqual(gen(0x9D), 0) // unknown family (0x9)
        // too-short info -> 0
        XCTAssertEqual(LibreSensorType.securityGeneration(info: Data([0x39])), 0)
    }

    /// Scripted tag: answers the attribute and challenge reads, then hands the
    /// command to `onCommand`. CoreNFC semantics: reply Data carries only the
    /// protocol bytes (the ISO15693 status byte goes to responseFlags).
    private func tag(_ sensor: FakeSensor, reportedSlot: Int? = nil,
                     onCommand: @escaping ([UInt8]) -> [UInt8]?) -> ([UInt8]) async -> [UInt8]? {
        let slot = reportedSlot ?? sensor.rootSlot
        return { command in
            switch command[3] {
            case 0x22:
                // 6-byte readAttribute payload; byte 0 is the sensor state.
                return [0x03, 0x00, UInt8(slot & 0xFF), UInt8((slot >> 8) & 0xFF), 0xA6, 0x17]
            case 0x20:
                return sensor.nfcChallenge()
            default:
                return onCommand(command)
            }
        }
    }

    private func login(_ sensor: FakeSensor) -> (Libre2Gen2BleLogin, [UInt8]) {
        let bleLogin = Libre2Gen2BleLogin(random: { [UInt8](repeating: 0x42, count: 7) })
        let request = bleLogin.answerChallenge(uid: Self.uid, record: sensor.record, challenge: sensor.bleChallenge)!
        return (bleLogin, sensor.bleLoginReply(request: request))
    }

    // MARK: - Synthetic request vectors

    func testBleLoginRequestMatchesSyntheticVector() {
        let exchange = Libre2Gen2Exchange.open(rootSlot: 1, uid: Self.uid, ble: true)!
        let request = exchange.buildBleRequest(
            provisioning: Libre2Gen2Provisioning.parse(Self.provisioningRecord)!,
            challenge: hex("101112131415161718191a1b1c1d"),
            random: hex("00010203040506"))!
        XCTAssertEqual(hex(request), "1f9721b451ec4de33dfdfdf3e2b4d8c669ead6")
    }

    func testProvisioningAcceptsBothRecordSizesOnly() {
        XCTAssertEqual(Libre2Gen2Provisioning.parse(Array(Self.provisioningRecord[0..<10]))?.rootSlot, 1)
        XCTAssertNil(Libre2Gen2Provisioning.parse(Array(Self.provisioningRecord[0..<10]))?.storedRootSlot)
        XCTAssertEqual(Libre2Gen2Provisioning.parse(hex("0102030405060708090a0200"))?.rootSlot, 2)
        XCTAssertEqual(Libre2Gen2Provisioning.parse(hex("0102030405060708090a0000"))?.rootSlot, 1)
        XCTAssertNil(Libre2Gen2Provisioning.parse(hex("0102030405060708090a0300"))?.rootSlot)
        XCTAssertNil(Libre2Gen2Provisioning.parse(Array(Self.provisioningRecord[0..<11])))
        XCTAssertNil(Libre2Gen2Provisioning.parse(nil))
        XCTAssertEqual(Libre2Gen2Provisioning.parse(Self.provisioningRecord)!.toBytes(), Self.provisioningRecord)
        XCTAssertEqual(Libre2Gen2Provisioning.parse(Array(Self.provisioningRecord[0..<10]))!.toBytes().count, 10)
    }

    func testNfcEnableRequestMatchesSyntheticVector() {
        let exchange = Libre2Gen2Exchange.open(rootSlot: 1, uid: Self.uid, ble: false)!
        var challenge = hex("000102030405060708090a0b0c0d0e0f10111213141516d187")
        let request = exchange.buildNfcRequest(command: 0x1E, challenge: challenge, random: hex("a0a1a2a3a4a5a6"))!
        // All 15 encrypted bytes are sent; the earlier wrapper zeroed the last one.
        XCTAssertEqual(hex(request), "02a1071efd04f2f1af56c912988f5a67981022")
        challenge[0] = 1
        XCTAssertNil(exchange.buildNfcRequest(command: 0x1E, challenge: challenge, random: hex("a0a1a2a3a4a5a6")))
    }

    func testNfcAuthenticationUsesHostRandomEchoAndDerivesSessionKey() async {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        let framPlain = (0..<8).map { UInt8($0 * 7 + 3) }
        let driver = nfcDriver(tag(sensor, onCommand: { request in
            switch request[3] {
            case Libre2Gen2Protocol.cmdAuthenticate:
                return sensor.nfcAuthenticationReply(request: request)
            case Libre2Gen2Protocol.cmdReadBlocks:
                let first = Int(request[4])
                let count = Int(request[5]) + 1
                return [UInt8](repeating: 0xA5, count: 8) +
                    sensor.framBlock(block: first, plain: Array(framPlain[first * 8 ..< (first + count) * 8]))
            default:
                return nil
            }
        }))
        let fram = await driver.readFram(uid: Self.uid, offset: 0, length: 8)
        XCTAssertEqual(fram, Optional(framPlain))
        XCTAssertNil(driver.lastFailure)
    }

    func testNfcReplyKeystreamMatchesSyntheticVector() {
        let key = Libre2Gen2Crypto.deriveSensorKey(1, Self.uid)!
        let nonce = Libre2Gen2Protocol.authNonce(hex("0e0f10"), counter: 0x0a090807, ble: false, step: 1)
        let plain = Libre2Gen2Crypto.cryptCtr(key, nonce, hex("303132333435363738393a3b3c3d3e3f40414243444546"))
        XCTAssertEqual(hex(plain), "bb4689f6809212f95d4ee9ad4d87d9187bb3a227f6649c")
    }

    // MARK: - BLE login round trips

    func testBleLoginDerivesSessionKeyAndDecryptsFramesForBothRootSlots() {
        for slot in 1...2 {
            let sensor = FakeSensor(rootSlot: slot, uid: Self.uid)
            let pair = login(sensor)
            let bleLogin = pair.0
            let reply = pair.1
            XCTAssertNil(bleLogin.decryptFrame([UInt8](repeating: 0, count: 46)))
            XCTAssertEqual(bleLogin.onReplyPart(Array(reply[0..<7])), .needMore)
            XCTAssertEqual(bleLogin.onReplyPart(Array(reply[7..<25])), .accepted)
            XCTAssertTrue(bleLogin.authenticated)
            let plain = (0..<46).map { UInt8($0 * 3) }
            let decrypted = bleLogin.decryptFrame(sensor.bleFrame(plain: plain))
            XCTAssertEqual(decrypted, Optional(plain))
            XCTAssertNil(bleLogin.decryptFrame([UInt8](repeating: 0, count: 47)))
            XCTAssertNil(bleLogin.decryptFrame([UInt8](repeating: 0, count: 45)))
            bleLogin.close()
            XCTAssertNil(bleLogin.decryptFrame(sensor.bleFrame(plain: plain)))
        }
    }

    func testBleLoginRejectsWrongEchoOrderAndLength() {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        let pair = login(sensor)
        let wrongEcho = pair.0
        var reply = pair.1
        reply[0] ^= 1
        wrongEcho.onReplyPart(Array(reply[0..<7]))
        XCTAssertEqual(wrongEcho.onReplyPart(Array(reply[7..<25])), .rejected)
        XCTAssertFalse(wrongEcho.authenticated)

        let pair2 = login(sensor)
        XCTAssertEqual(pair2.0.onReplyPart(Array(pair2.1[7..<25])), .rejected)

        let pair3 = login(sensor)
        XCTAssertEqual(pair3.0.onReplyPart([UInt8](repeating: 0, count: 20)), .rejected)

        // A sensor provisioned under the other root slot must not log in.
        let other = FakeSensor(rootSlot: 2, uid: Self.uid)
        let mismatched = Libre2Gen2BleLogin(random: { [UInt8](repeating: 0x42, count: 7) })
        let request = mismatched.answerChallenge(uid: Self.uid, record: sensor.record, challenge: other.bleChallenge)!
        let otherReply = other.bleLoginReply(request: request)
        mismatched.onReplyPart(Array(otherReply[0..<7]))
        XCTAssertEqual(mismatched.onReplyPart(Array(otherReply[7..<25])), .rejected)
    }

    func testBleLoginRefusesMissingInputsAndUnknownRootSlot() {
        let bleLogin = Libre2Gen2BleLogin(random: { [UInt8](repeating: 1, count: 7) })
        XCTAssertNil(bleLogin.answerChallenge(uid: nil, record: Self.provisioningRecord, challenge: [UInt8](repeating: 0, count: 14)))
        XCTAssertNil(bleLogin.answerChallenge(uid: Self.uid, record: Array(Self.provisioningRecord[0..<9]), challenge: [UInt8](repeating: 0, count: 14)))
        XCTAssertNil(bleLogin.answerChallenge(uid: Self.uid, record: hex("0102030405060708090a0300"), challenge: [UInt8](repeating: 0, count: 14)))
        XCTAssertNotNil(bleLogin.failure)
        XCTAssertNil(bleLogin.answerChallenge(uid: Self.uid, record: Self.provisioningRecord, challenge: [UInt8](repeating: 0, count: 13)))
        XCTAssertEqual(bleLogin.onReplyPart([UInt8](repeating: 0, count: 7)), .rejected)
    }

    func testNewChallengeDiscardsThePreviousSession() {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        let pair = login(sensor)
        let bleLogin = pair.0
        let reply = pair.1
        bleLogin.onReplyPart(Array(reply[0..<7]))
        // The link dropped before the second half; a new challenge arrives.
        bleLogin.answerChallenge(uid: Self.uid, record: sensor.record, challenge: sensor.bleChallenge)
        XCTAssertEqual(bleLogin.onReplyPart(Array(reply[7..<25])), .rejected)
    }

    // MARK: - NFC round trips

    func testNfcEnableStreamingReturnsAddressAndProvisioning() async {
        // The host uses the documented default root slot 1, so the fake sensor
        // must derive its key from slot 1 for the round trip to verify.
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        let payload = hex("c1c2c3c4c5c6" + "0a0b0c")
        let driver = nfcDriver(tag(sensor, onCommand: { request in
            XCTAssertEqual(request.count, 19)
            XCTAssertEqual(request[3], 0x1E)
            return sensor.nfcReply(plain: sensor.sensorRandom + payload + sensor.hostRandom(request: request, ble: false))
        }))
        let grant = await driver.enableStreaming(uid: Self.uid)
        XCTAssertTrue(grant != nil, "enable streaming failed: \(driver.lastFailure ?? "?")")
        XCTAssertEqual(hex(grant!.bleAddress), "c1c2c3c4c5c6")
        // storedRootSlot stays nil (the attribute reply is not decoded), so the
        // record is the 10-byte legacy form.
        XCTAssertEqual(Array(grant!.provisioning.toBytes()), Array(sensor.record[0..<10]))
    }

    func testNfcRepliesWithWrongEchoCrcOrSizeAreRejected() async {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        let payload = [UInt8](repeating: 0, count: 9)

        let wrongHostEcho = nfcDriver(tag(sensor, onCommand: { _ in
            sensor.nfcReply(plain: sensor.sensorRandom + payload + [UInt8](repeating: 0, count: 7))
        }))
        let wrongHostGrant = await wrongHostEcho.enableStreaming(uid: Self.uid)
        XCTAssertNil(wrongHostGrant)
        XCTAssertNotNil(wrongHostEcho.lastFailure)

        let wrongSensorEcho = await nfcDriver(tag(sensor, onCommand: { request in
            sensor.nfcReply(plain: [UInt8](repeating: 0, count: 7) + payload + sensor.hostRandom(request: request, ble: false))
        })).enableStreaming(uid: Self.uid)
        XCTAssertNil(wrongSensorEcho)

        let badCRC = await nfcDriver(tag(sensor, onCommand: { request in
            var reply = sensor.nfcReply(plain: sensor.sensorRandom + payload + sensor.hostRandom(request: request, ble: false))
            reply[reply.count - 1] ^= 1
            return reply
        })).enableStreaming(uid: Self.uid)
        XCTAssertNil(badCRC)

        let extraByte = await nfcDriver(tag(sensor, onCommand: { request in
            sensor.nfcReply(plain: sensor.sensorRandom + payload + sensor.hostRandom(request: request, ble: false)) + [0]
        })).enableStreaming(uid: Self.uid)
        XCTAssertNil(extraByte)

        let shortReply = await nfcDriver(tag(sensor, onCommand: { _ in [1] })).enableStreaming(uid: Self.uid)
        XCTAssertNil(shortReply)
        let noReply = await nfcDriver(tag(sensor, onCommand: { _ in nil })).enableStreaming(uid: Self.uid)
        XCTAssertNil(noReply)
    }

    func testNfcActivationNeedsAValidFiveByteReply() async {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        let ok = nfcDriver(tag(sensor, onCommand: { request in
            XCTAssertEqual(request[3], 0x1B)
            return sensor.nfcReply(plain: sensor.sensorRandom + [UInt8](repeating: 0, count: 5) + sensor.hostRandom(request: request, ble: false))
        }))
        let activationSucceeded = await ok.activate(uid: Self.uid)
        XCTAssertTrue(activationSucceeded)
        let bad = nfcDriver(tag(sensor, onCommand: { request in
            sensor.nfcReply(plain: sensor.sensorRandom + [UInt8](repeating: 0, count: 9) + sensor.hostRandom(request: request, ble: false))
        }))
        let invalidActivationSucceeded = await bad.activate(uid: Self.uid)
        XCTAssertFalse(invalidActivationSucceeded)
    }

    /// Production always uses the documented default root slot 1 and does not
    /// decode the attribute reply, so any reported slot behaves the same: the
    /// 0x1E command is sent and the grant falls back to slot 1.
    func testNfcUsesDefaultRootSlotRegardlessOfReportedSlot() async {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        var commandSent = false
        let refused = nfcDriver(tag(sensor, reportedSlot: 3, onCommand: { _ in
            commandSent = true
            return nil
        }))
        let refusedGrant = await refused.enableStreaming(uid: Self.uid)
        XCTAssertNil(refusedGrant)
        XCTAssertTrue(commandSent, "the reported slot is not rejected before the command is sent")
        XCTAssertEqual(refused.lastFailure, "command 0x1e got no reply")

        let ok = nfcDriver(tag(sensor, reportedSlot: 0, onCommand: { request in
            sensor.nfcReply(plain: sensor.sensorRandom + [UInt8](repeating: 0, count: 9) + sensor.hostRandom(request: request, ble: false))
        }))
        let grant = await ok.enableStreaming(uid: Self.uid)
        XCTAssertNotNil(grant, ok.lastFailure ?? "?")
        XCTAssertNil(grant?.provisioning.storedRootSlot)
        XCTAssertEqual(grant?.provisioning.rootSlot, 1)
    }

    func testNfcFramReadDecryptsBlocksAcrossRequests() async {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        let fram = (0..<344).map { UInt8(($0 * 7 + 1) % 256) }
        var requestedBlocks: [(first: Int, count: Int)] = []
        let driver = nfcDriver(tag(sensor, onCommand: { request in
            switch request[3] {
            case 0x1F:
                return sensor.nfcReply(plain: sensor.hostRandom(request: request, ble: false) + sensor.sessionContext)
            case 0x21:
                let first = Int(request[4])
                let count = Int(request[5]) + 1
                requestedBlocks.append((first, count))
                return [UInt8](repeating: 0, count: 8) + sensor.framBlock(block: first, plain: Array(fram[first * 8 ..< (first + count) * 8]))
            default:
                return nil
            }
        }))
        let full = await driver.readFram(uid: Self.uid, offset: 0, length: 344)
        XCTAssertEqual(full, Optional(fram))
        XCTAssertEqual(requestedBlocks.count, 15)
        XCTAssertEqual(requestedBlocks.first?.first, 0)
        XCTAssertEqual(requestedBlocks.first?.count, 3)
        XCTAssertEqual(requestedBlocks.last?.first, 42)
        XCTAssertEqual(requestedBlocks.last?.count, 1)
        let partial = await driver.readFram(uid: Self.uid, offset: 13, length: 17)
        XCTAssertEqual(partial, Optional(Array(fram[13..<30])))
        let invalidRange = await driver.readFram(uid: Self.uid, offset: -1, length: 8)
        XCTAssertNil(invalidRange)
    }

    func testNfcFramReadStopsWhenAuthenticationOrABlockFails() async {
        let sensor = FakeSensor(rootSlot: 1, uid: Self.uid)
        var blockReads = 0
        let first = nfcDriver(tag(sensor, onCommand: { request in
            switch request[3] {
            case 0x1F:
                return sensor.nfcReply(plain: [UInt8](repeating: 0, count: 7) + sensor.sessionContext)
            default:
                blockReads += 1
                return nil
            }
        }))
        let unauthenticatedFram = await first.readFram(uid: Self.uid, offset: 0, length: 344)
        XCTAssertNil(unauthenticatedFram)
        XCTAssertEqual(blockReads, 0)

        let badBlockFram = await nfcDriver(tag(sensor, onCommand: { request in
            switch request[3] {
            case 0x1F:
                return sensor.nfcReply(plain: sensor.hostRandom(request: request, ble: false) + sensor.sessionContext)
            default:
                return [UInt8](repeating: 0, count: 10)
            }
        })).readFram(uid: Self.uid, offset: 0, length: 344)
        XCTAssertNil(badBlockFram)
    }
}

/// A sensor that follows the same protocol description, for round trips only.
private struct FakeSensor {
    let rootSlot: Int
    let uid: [UInt8]
    let sensorKey: [UInt8]
    let sensorRandom: [UInt8] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7]
    let counter: UInt32 = 0x01020304
    let salt: [UInt8] = [0x51, 0x52, 0xd3]
    let prefix: [UInt8] = [0x61, 0x62, 0x63, 0x64]
    let epoch: [UInt8] = [0x71, 0x72]
    let sessionContext: [UInt8]
    let sessionKey: [UInt8]
    let bleChallenge: [UInt8]
    let record: [UInt8]

    init(rootSlot: Int, uid: [UInt8]) {
        self.rootSlot = rootSlot
        self.uid = uid
        self.sensorKey = Libre2Gen2Crypto.deriveSensorKey(rootSlot, uid)!
        self.sessionContext = (0..<16).map { 0x80 + UInt8($0) }
        self.sessionKey = Libre2Gen2Crypto.deriveSessionKey(rootSlot, self.sessionContext)!
        self.bleChallenge = sensorRandom + [0x04, 0x03, 0x02, 0x01, 0x00, 0x00, 0x00]
        self.record = prefix + salt + [0x0a, 0x0b, 0x0c] + [UInt8(rootSlot & 0xFF), 0x00]
    }

    func nfcChallenge() -> [UInt8] {
        let body = sensorRandom + [0x04, 0x03, 0x02, 0x01, 0x00, 0x00, 0x00] + salt + prefix + epoch
        let crc = Libre2Gen2Crypto.crc16(body)
        return body + [UInt8(crc & 0xFF), UInt8(crc >> 8)]
    }

    func hostRandom(request: [UInt8], ble: Bool) -> [UInt8] {
        let header = ble ? 1 : 4
        let nonce = Libre2Gen2Protocol.authNonce(salt, counter: counter, ble: ble, step: 0)
        let stream = Libre2Gen2Crypto.cryptCtr(sensorKey, nonce, request, offset: header, length: request.count - header)
        return Array(stream[0..<7])
    }

    func bleLoginReply(request: [UInt8]) -> [UInt8] {
        let nonce = Libre2Gen2Protocol.authNonce(salt, counter: counter, ble: true, step: 1)
        return Libre2Gen2Crypto.cryptCtr(sensorKey, nonce, hostRandom(request: request, ble: true) + sessionContext) + [0x00, 0x00]
    }

    func bleFrame(plain: [UInt8]) -> [UInt8] {
        let nonce: [UInt8] = [0x00, 0x00, prefix[0], prefix[1], prefix[2], prefix[3] | 0x80, plain[0], plain[1]]
        return Array(plain[0..<2]) + Libre2Gen2Crypto.cryptCtr(sessionKey, nonce, plain, offset: 2, length: 44)
    }

    func nfcAuthenticationReply(request: [UInt8]) -> [UInt8] {
        let nonce = Libre2Gen2Protocol.authNonce(salt, counter: counter, ble: false, step: 1)
        return nfcReply(plain: hostRandom(request: request, ble: false) + sessionContext)
    }

    /// CoreNFC reply Data: 8 framing bytes, ciphertext, CRC (no status byte).
    func nfcReply(plain: [UInt8]) -> [UInt8] {
        let nonce = Libre2Gen2Protocol.authNonce(salt, counter: counter, ble: false, step: 1)
        let encrypted = Libre2Gen2Crypto.cryptCtr(sensorKey, nonce, plain)
        let crc = Libre2Gen2Crypto.crc16(encrypted)
        return [UInt8](repeating: 0xa5, count: 8) + encrypted + [UInt8(crc & 0xFF), UInt8(crc >> 8)]
    }

    func framBlock(block: Int, plain: [UInt8]) -> [UInt8] {
        let nonce: [UInt8] = [0x00, 0x00, prefix[0], prefix[1], prefix[2], prefix[3] & 0x7F] + epoch
        return Libre2Gen2Crypto.cryptBlocks(sessionKey, nonce, firstBlock: block, plain)
    }
}
