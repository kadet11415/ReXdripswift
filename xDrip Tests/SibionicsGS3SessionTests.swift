import XCTest
@testable import xdrip

/// KAT-тесты, портированные из JugglucoNG `SibionicsGs3SessionTest.kt`:
/// хендшейк V3/V2, фallback авторизации, курсор/хранение страниц и
/// переасsembly фрагментов MTU.
final class SibionicsGS3SessionTests: XCTestCase {
    private let mac: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
    private var now: Int64 = 1_700_000_000_000
    private var nowSeconds: Int64 { now / 1000 }

    override func setUp() {
        super.setUp()
        now = 1_700_000_000_000
    }

    private func session(cursor: Int = 0) -> GS3Session {
        GS3Session(mac: mac, initialCursor: cursor, nowMs: { [weak self] in self?.now ?? 0 })
    }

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

    /// The sensor's reply, encrypted the way the session currently talks.
    private func reply(_ session: GS3Session, _ plain: [UInt8]) -> [UInt8] {
        GS3Protocol.applyCipher(session.cipher, mac: mac, input: plain)!
    }

    private func ack(_ cmd: UInt8, result: Int = 0, arg: Int = 0) -> [UInt8] {
        GS3Protocol.frame(cmd: cmd, payload: [UInt8(result), UInt8(arg)])!
    }

    private func sysInfo(_ subtype: Int, payload: [UInt8] = [0]) -> [UInt8] {
        GS3Protocol.frame(cmd: 0xF0, payload: [UInt8(subtype)] + payload)!
    }

    private func clockPayload(activationSec: Int64, lastIndex: Int = 0) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        out[2] = UInt8(activationSec & 0xFF)
        out[3] = UInt8((activationSec >> 8) & 0xFF)
        out[4] = UInt8((activationSec >> 16) & 0xFF)
        out[5] = UInt8((activationSec >> 24) & 0xFF)
        out[14] = UInt8(lastIndex & 0xFF)
        out[15] = UInt8((lastIndex >> 8) & 0xFF)
        return out
    }

    private func sends(_ actions: [GS3Session.Action]) -> [(plain: [UInt8], wire: [UInt8], sensitive: Bool)] {
        actions.compactMap { action in
            if case let .send(_, plain, wire, sensitive) = action { return (plain, wire, sensitive) }
            return nil
        }
    }

    private func onlySend(_ actions: [GS3Session.Action]) -> (plain: [UInt8], wire: [UInt8], sensitive: Bool) {
        let all = sends(actions)
        XCTAssertEqual(1, all.count, "expected exactly one send action")
        return all.first ?? ([], [], false)
    }

    private func pageActions(_ actions: [GS3Session.Action]) -> [GS3Protocol.Message] {
        actions.compactMap { action in
            if case let .page(message) = action { return message }
            return nil
        }
    }

    private func receivedPage(_ actions: [GS3Session.Action]) -> GS3Protocol.Message {
        guard let page = pageActions(actions).first else {
            XCTFail("expected a page action")
            return .unknown(plain: [])
        }
        return page
    }

    private func noteText(_ actions: [GS3Session.Action]) -> String? {
        for action in actions {
            if case let .note(text) = action { return text }
        }
        return nil
    }

    private func failedReason(_ actions: [GS3Session.Action]) -> String? {
        for action in actions {
            if case let .failed(reason) = action { return reason }
        }
        return nil
    }

    private func toIdBind(_ s: GS3Session) {
        _ = s.start()
        _ = s.onStepTimeout()
        _ = s.onStepTimeout()
        _ = s.onNotification(raw: reply(s, ack(0x01)))
    }

    private func streamingV3(cursor: Int = 0) -> GS3Session {
        let s = session(cursor: cursor)
        _ = s.start()
        _ = s.onNotification(raw: reply(s, ack(0xE2, result: 1)))
        _ = s.onNotification(raw: reply(s, sysInfo(3, payload: clockPayload(activationSec: 1_700_000_000))))
        _ = s.onNotification(raw: reply(s, sysInfo(15)))
        XCTAssertEqual(GS3Session.State.streaming, s.state)
        return s
    }

    // MARK: - V3 handshake

    func testV3HandshakeSkipsBindInForAlreadyActivatedSensorAndAsksFromTheCursor() {
        let s = session(cursor: 41)
        let auth = onlySend(s.start())
        XCTAssertEqual(GS3Session.State.waitingAuth, s.state)
        XCTAssertEqual(GS3Protocol.FrameCipher.registeredV3, s.cipher)
        XCTAssertEqual(GS3Protocol.buildAuthV3(mac: mac), auth.plain)
        XCTAssertEqual(
            GS3Protocol.aesOfb(key: GS3Protocol.authKey, iv: mac + [UInt8](repeating: 0, count: 10), input: auth.plain),
            auth.wire
        )

        // Real hardware reply: Ack(cmd=0xE2, result=1, arg=0)
        let sysInfo3 = onlySend(s.onNotification(raw: reply(s, ack(0xE2, result: 1))))
        XCTAssertEqual(GS3Session.State.waitingSysinfo3, s.state)
        XCTAssertEqual(bytes("03 F0 03 0A"), sysInfo3.plain)

        // Already activated: skip BindIn and go straight to SysInfo(15).
        let sysInfo15 = onlySend(s.onNotification(raw: reply(s, sysInfo(3, payload: clockPayload(activationSec: 1_700_000_000, lastIndex: 41)))))
        XCTAssertEqual(GS3Session.State.waitingSysinfo15, s.state)
        XCTAssertEqual(bytes("03 F0 0F FE"), sysInfo15.plain)

        let getData = onlySend(s.onNotification(raw: reply(s, sysInfo(15))))
        XCTAssertEqual(GS3Session.State.streaming, s.state)
        XCTAssertEqual(GS3Protocol.buildGetDataV3(startIndex: 42), getData.plain)
        XCTAssertTrue(s.isV3)
    }

    func testV3HandshakeSendsBindInOnlyWhenSysinfo3ProvesFactoryNewSensor() {
        let s = session(cursor: 0)
        _ = s.start()
        _ = s.onNotification(raw: reply(s, ack(0xE2, result: 1)))

        let bindIn = onlySend(s.onNotification(raw: reply(s, sysInfo(3, payload: clockPayload(activationSec: 0)))))
        XCTAssertEqual(GS3Session.State.waitingBindIn, s.state)
        XCTAssertEqual(GS3Protocol.buildBindIn(unixSeconds: nowSeconds), bindIn.plain)

        // The BindIn ACK echoes cmd 0x35 in its 10-byte form with result = 1.
        let bindAck = GS3Protocol.frame(cmd: 0x35, payload: bytes("01 00 44 33 22 11 3C"))!
        let sysInfo15 = onlySend(s.onNotification(raw: reply(s, bindAck)))
        XCTAssertEqual(GS3Session.State.waitingSysinfo15, s.state)
        XCTAssertEqual(bytes("03 F0 0F FE"), sysInfo15.plain)
    }

    func testBindInAltAckCmd0x38IsAcceptedAndResult0Fails() {
        let s = session()
        _ = s.start()
        _ = s.onNotification(raw: reply(s, ack(0xE2, result: 1)))
        _ = s.onNotification(raw: reply(s, sysInfo(3, payload: clockPayload(activationSec: 0))))
        _ = s.onNotification(raw: reply(s, ack(0x38, result: 1)))
        XCTAssertEqual(GS3Session.State.waitingSysinfo15, s.state)

        let rejected = session()
        _ = rejected.start()
        _ = rejected.onNotification(raw: reply(rejected, ack(0xE2, result: 1)))
        _ = rejected.onNotification(raw: reply(rejected, sysInfo(3, payload: clockPayload(activationSec: 0))))
        let actions = rejected.onNotification(raw: reply(rejected, ack(0x35, result: 0, arg: 2)))
        XCTAssertEqual(GS3Session.State.failed, rejected.state)
        XCTAssertNotNil(failedReason(actions))
    }

    func testMissingOrRejectedSysinfo3AttachesReadOnlyWithoutSendingBindIn() {
        let timedOut = session()
        _ = timedOut.start()
        _ = timedOut.onNotification(raw: reply(timedOut, ack(0xE2, result: 1)))
        XCTAssertEqual(GS3Session.State.waitingSysinfo3, timedOut.state)
        let afterTimeout = onlySend(timedOut.onStepTimeout())
        XCTAssertEqual(GS3Session.State.waitingSysinfo15, timedOut.state)
        XCTAssertEqual(bytes("03 F0 0F FE"), afterTimeout.plain)

        let rejected = session()
        _ = rejected.start()
        _ = rejected.onNotification(raw: reply(rejected, ack(0xE2, result: 1)))
        let afterErr = onlySend(rejected.onNotification(raw: reply(rejected, ack(0x00, result: 0))))
        XCTAssertEqual(GS3Session.State.waitingSysinfo15, rejected.state)
        XCTAssertEqual(bytes("03 F0 0F FE"), afterErr.plain)

        let shortPayload = session()
        _ = shortPayload.start()
        _ = shortPayload.onNotification(raw: reply(shortPayload, ack(0xE2, result: 1)))
        let afterShort = onlySend(shortPayload.onNotification(raw: reply(shortPayload, sysInfo(3, payload: bytes("00 00")))))
        XCTAssertEqual(GS3Session.State.waitingSysinfo15, shortPayload.state)
        XCTAssertEqual(bytes("03 F0 0F FE"), afterShort.plain)
    }

    // MARK: - Auth fallback

    func testAuthFallsBackPlainThenV2Rc4ThenFails() {
        let s = session()
        _ = s.start()
        XCTAssertEqual(GS3Session.AuthAttempt.v3Registered, s.authAttempt)

        let plain = onlySend(s.onStepTimeout())
        XCTAssertEqual(GS3Session.AuthAttempt.v3Plain, s.authAttempt)
        XCTAssertEqual(GS3Protocol.FrameCipher.plain, s.cipher)
        XCTAssertEqual(GS3Protocol.buildAuthV3(mac: mac), plain.wire)

        let v2 = onlySend(s.onStepTimeout())
        XCTAssertEqual(GS3Session.AuthAttempt.v2Rc4, s.authAttempt)
        XCTAssertFalse(s.isV3)
        XCTAssertEqual(GS3Protocol.FrameCipher.rc4, s.cipher)
        XCTAssertEqual(GS3Protocol.rc4(key: GS3Protocol.authKey, data: GS3Protocol.buildAuthV2(mac: mac)!), v2.wire)

        let failed = s.onStepTimeout()
        XCTAssertEqual(GS3Session.State.failed, s.state)
        XCTAssertNotNil(failedReason(failed))
    }

    func testAnUnexpectedOrRefusedAuthReplyCountsAsNotAccepted() {
        let s = session()
        _ = s.start()
        // V3 auth explicitly refused (result = 0).
        _ = s.onNotification(raw: reply(s, ack(0xE2, result: 0, arg: 2)))
        XCTAssertEqual(GS3Session.AuthAttempt.v3Plain, s.authAttempt)
        // Generic error ACK (cmd = 0, result = 0) observed on hardware.
        _ = s.onNotification(raw: ack(0x00, result: 0, arg: 0))
        XCTAssertEqual(GS3Session.AuthAttempt.v2Rc4, s.authAttempt)
        // Generic error ACK on V2_RC4 fails the session.
        let failed = s.onNotification(raw: reply(s, ack(0x00, result: 0, arg: 0)))
        XCTAssertEqual(GS3Session.State.failed, s.state)
        XCTAssertNotNil(failedReason(failed))
    }

    func testV3AcceptedInPlainKeepsTalkingPlainAndDelayedRegisteredReplyAdoptsRegistered() {
        let s = session()
        _ = s.start()
        _ = s.onStepTimeout()
        let sysInfo3 = onlySend(s.onNotification(raw: ack(0xE2, result: 1)))
        XCTAssertEqual(GS3Session.State.waitingSysinfo3, s.state)
        XCTAssertEqual(GS3Protocol.FrameCipher.plain, s.cipher)
        XCTAssertEqual(sysInfo3.plain, sysInfo3.wire)

        // A delayed REGISTERED_V3 ack arriving during V3_PLAIN switches the session back.
        let delayed = session()
        _ = delayed.start()
        _ = delayed.onStepTimeout()
        XCTAssertEqual(GS3Protocol.FrameCipher.plain, delayed.cipher)
        let encryptedAck = GS3Protocol.applyCipher(.registeredV3, mac: mac, input: ack(0xE2, result: 1))!
        let next = onlySend(delayed.onNotification(raw: encryptedAck))
        XCTAssertEqual(GS3Protocol.FrameCipher.registeredV3, delayed.cipher)
        XCTAssertEqual(
            GS3Protocol.applyCipher(.registeredV3, mac: mac, input: next.plain),
            next.wire
        )
    }

    // MARK: - V2 handshake

    func testV2HandshakeRunsIdBindSysinfo1And7ActivateAndTime() {
        let s = session(cursor: 0)
        _ = s.start()
        _ = s.onStepTimeout()
        _ = s.onStepTimeout()
        XCTAssertEqual(GS3Session.AuthAttempt.v2Rc4, s.authAttempt)

        let idBind = onlySend(s.onNotification(raw: reply(s, ack(0x01))))
        XCTAssertEqual(GS3Session.State.waitingIdBind, s.state)
        XCTAssertEqual(GS3Protocol.buildIdBind(seq: 1), idBind.plain)

        // Any result other than 0 or 2 retries once with seq 2.
        let retry = onlySend(s.onNotification(raw: reply(s, ack(0x13, result: 1))))
        XCTAssertEqual(GS3Protocol.buildIdBind(seq: 2), retry.plain)
        XCTAssertEqual(GS3Session.State.waitingIdBind, s.state)

        XCTAssertEqual(bytes("03 F0 01 0C"), onlySend(s.onNotification(raw: reply(s, ack(0x13)))).plain)
        XCTAssertEqual(GS3Session.State.waitingSysinfo1, s.state)
        XCTAssertEqual(bytes("03 F0 07 06"), onlySend(s.onNotification(raw: reply(s, sysInfo(1)))).plain)
        XCTAssertEqual(GS3Session.State.waitingSysinfo7, s.state)
        XCTAssertEqual(
            GS3Protocol.buildActivate(unixSeconds: nowSeconds),
            onlySend(s.onNotification(raw: reply(s, sysInfo(7)))).plain
        )
        XCTAssertEqual(GS3Session.State.waitingActivate, s.state)
        XCTAssertEqual(
            GS3Protocol.buildTime(unixSeconds: nowSeconds),
            onlySend(s.onNotification(raw: reply(s, ack(0x0F)))).plain
        )
        XCTAssertEqual(GS3Session.State.waitingTime, s.state)
        let getData = onlySend(s.onNotification(raw: reply(s, ack(0x03))))
        XCTAssertEqual(GS3Session.State.streaming, s.state)
        XCTAssertEqual(GS3Protocol.buildGetDataV2(startIndex: 1), getData.plain)
        XCTAssertEqual(GS3Protocol.rc4(key: GS3Protocol.authKey, data: getData.plain), getData.wire)

        // A non-contiguous live push at start=5 while cursor=0 stores the live reading without
        // skipping history indices 1..4.
        let pageActionsList = s.onNotification(raw: reply(s, page(cmd: 0x32, start: 5, trailer: 0, glucoseX10: [64])))
        let received = receivedPage(pageActionsList)
        guard case let .glucosePage(_, _, _, records) = received, let record = records.first else {
            return XCTFail("expected a record")
        }
        XCTAssertEqual(64, record.glucoseX10)
        XCTAssertEqual(0, s.cursor)
        XCTAssertTrue(s.storePage(page: received, store: { _ in true }))
        XCTAssertEqual(0, s.cursor)

        // A contiguous live push at start=1 (matching requestStartIndex(0)) advances the cursor.
        let contiguous = receivedPage(s.onNotification(raw: reply(s, page(cmd: 0x32, start: 1, trailer: 0, glucoseX10: [62]))))
        XCTAssertTrue(s.storePage(page: contiguous, store: { _ in true }))
        XCTAssertEqual(1, s.cursor)
    }

    func testIdBindResult2IsAWrongAccount() {
        let s = session()
        toIdBind(s)
        let actions = s.onNotification(raw: reply(s, ack(0x13, result: 2)))
        XCTAssertEqual(GS3Session.State.failed, s.state)
        let reason = failedReason(actions)
        XCTAssertNotNil(reason)
        XCTAssertTrue(reason?.contains("another account") == true)
    }

    func testIdBindRejectedTwiceFails() {
        let s = session()
        toIdBind(s)
        _ = s.onNotification(raw: reply(s, ack(0x13, result: 3)))
        _ = s.onNotification(raw: reply(s, ack(0x13, result: 3)))
        XCTAssertEqual(GS3Session.State.failed, s.state)
    }

    // MARK: - Streaming, cursor and storage

    func testStoredPagesMoveTheCursorToTheirLastIndexAndNeverBack() {
        let s = streamingV3(cursor: 10)
        func receive(start: Int, trailer: Int, values: [Int]) -> GS3Protocol.Message {
            receivedPage(s.onNotification(raw: reply(s, page(cmd: 0x39, start: start, trailer: trailer, glucoseX10: values))))
        }
        XCTAssertTrue(s.storePage(page: receive(start: 20, trailer: 0, values: [50, 51]), store: { _ in true }))
        XCTAssertEqual(21, s.cursor)
        XCTAssertTrue(s.storePage(page: receive(start: 12, trailer: 9, values: [50]), store: { _ in true }))
        XCTAssertEqual(21, s.cursor)
        // An empty page carries no index to resume from.
        XCTAssertTrue(s.storePage(page: receive(start: 90, trailer: 0, values: []), store: { _ in
            XCTFail("empty page must not write")
            return true
        }))
        XCTAssertEqual(21, s.cursor)
        guard let request = s.requestNextPage() else { return XCTFail("expected a request") }
        XCTAssertEqual(GS3Protocol.buildGetDataV3(startIndex: 22), onlySend([request]).plain)
    }

    func testMultiRecordFinalHistoryPageAdvancesCursorToLastRecordSoLivePushesStayContiguous() {
        // Reproduces hardware trace (SIBI:AAA263101PZ6): 0x39 start=705 count=3 (705..707)
        // followed by live 0x32 start=708 and start=709.
        let s = streamingV3(cursor: 697)
        let finalHistory = receivedPage(s.onNotification(raw: reply(s, page(cmd: 0x39, start: 705, trailer: 0, glucoseX10: [57, 61, 65]))))
        XCTAssertTrue(s.storePage(page: finalHistory, store: { nextCursor in
            XCTAssertEqual(707, nextCursor)
            return true
        }))
        XCTAssertEqual(707, s.cursor)

        let live708 = receivedPage(s.onNotification(raw: reply(s, page(cmd: 0x32, start: 708, trailer: 0, glucoseX10: [64]))))
        XCTAssertTrue(s.storePage(page: live708, store: { nextCursor in
            XCTAssertEqual(708, nextCursor)
            return true
        }))
        XCTAssertEqual(708, s.cursor)

        let live709 = receivedPage(s.onNotification(raw: reply(s, page(cmd: 0x32, start: 709, trailer: 0, glucoseX10: [63]))))
        XCTAssertTrue(s.storePage(page: live709, store: { nextCursor in
            XCTAssertEqual(709, nextCursor)
            return true
        }))
        XCTAssertEqual(709, s.cursor)
        guard let request = s.requestNextPage() else { return XCTFail("expected a request") }
        XCTAssertEqual(GS3Protocol.buildGetDataV3(startIndex: 710), onlySend([request]).plain)
    }

    func testUnsolicitedLivePushDuringBackfillPreservesHistoryCursorWhileContiguousLivePushAdvancesIt() {
        let s = streamingV3(cursor: 10)
        func receiveLive(start: Int, values: [Int]) -> GS3Protocol.Message {
            receivedPage(s.onNotification(raw: reply(s, page(cmd: 0x32, start: start, trailer: 0, glucoseX10: values))))
        }
        func receiveHistory(start: Int, trailer: Int, values: [Int]) -> GS3Protocol.Message {
            receivedPage(s.onNotification(raw: reply(s, page(cmd: 0x39, start: start, trailer: trailer, glucoseX10: values))))
        }

        // Live push at index 50 arrives while history is still at cursor=10: must NOT jump cursor.
        XCTAssertTrue(s.storePage(page: receiveLive(start: 50, values: [65]), store: { nextCursor in
            XCTAssertEqual(10, nextCursor)
            return true
        }))
        XCTAssertEqual(10, s.cursor)
        guard let request11 = s.requestNextPage() else { return XCTFail("expected a request") }
        XCTAssertEqual(GS3Protocol.buildGetDataV3(startIndex: 11), onlySend([request11]).plain)

        // Backfill catches up to 50.
        XCTAssertTrue(s.storePage(page: receiveHistory(start: 50, trailer: 0, values: [65]), store: { nextCursor in
            XCTAssertEqual(50, nextCursor)
            return true
        }))
        XCTAssertEqual(50, s.cursor)

        // Next contiguous live push (51 == requestStartIndex(50)) advances cursor to 51.
        XCTAssertTrue(s.storePage(page: receiveLive(start: 51, values: [66]), store: { nextCursor in
            XCTAssertEqual(51, nextCursor)
            return true
        }))
        XCTAssertEqual(51, s.cursor)
        guard let request52 = s.requestNextPage() else { return XCTFail("expected a request") }
        XCTAssertEqual(GS3Protocol.buildGetDataV3(startIndex: 52), onlySend([request52]).plain)
    }

    func testFailedStorageLeavesTheRequestOnThePreviousCursorUntilRetrySucceeds() {
        let s = streamingV3(cursor: 10)
        let wire = reply(s, page(cmd: 0x39, start: 20, trailer: 0, glucoseX10: [50, 51]))
        let received = receivedPage(s.onNotification(raw: wire))
        XCTAssertFalse(s.storePage(page: received, store: { nextCursor in
            XCTAssertEqual(21, nextCursor)
            XCTAssertEqual(10, s.cursor)
            return false
        }))
        guard let request11 = s.requestNextPage() else { return XCTFail("expected a request") }
        XCTAssertEqual(GS3Protocol.buildGetDataV3(startIndex: 11), onlySend([request11]).plain)
        XCTAssertTrue(s.storePage(page: received, store: { _ in true }))
        guard let request22 = s.requestNextPage() else { return XCTFail("expected a request") }
        XCTAssertEqual(GS3Protocol.buildGetDataV3(startIndex: 22), onlySend([request22]).plain)
    }

    func testNextPageIsOnlyRequestedWhileStreaming() {
        let s = session()
        XCTAssertNil(s.requestNextPage())
        _ = s.start()
        XCTAssertNil(s.requestNextPage())
    }

    func testGetDataAckAndStrayFramesDoNotDisturbStreaming() {
        let s = streamingV3()
        let actions = s.onNotification(raw: reply(s, ack(0x39, result: 1)))
        XCTAssertEqual(GS3Session.State.streaming, s.state)
        XCTAssertTrue(sends(actions).isEmpty)
        let note = noteText(actions)
        XCTAssertNotNil(note)
        XCTAssertTrue(note?.contains("get-data accepted") == true)
        let refused = s.onNotification(raw: reply(s, ack(0x39, result: 0, arg: 5)))
        XCTAssertEqual(GS3Session.State.streaming, s.state)
        let refusedNote = noteText(refused)
        XCTAssertTrue(refusedNote?.contains("get-data refused") == true)
        XCTAssertTrue(s.onStepTimeout().isEmpty)
    }

    // MARK: - Fragments

    func testAPageSplitOverDefaultMtuNotificationsIsReassembled() {
        let s = streamingV3()
        let wire = reply(s, page(cmd: 0x39, start: 3, trailer: 0, glucoseX10: [55, 56, 57]))
        XCTAssertEqual(56, wire.count)
        let chunks = stride(from: 0, to: wire.count, by: 20).map { Array(wire[$0..<min($0 + 20, wire.count)]) }
        XCTAssertEqual(3, chunks.count)
        XCTAssertTrue(pageActions(s.onNotification(raw: chunks[0])).isEmpty)
        XCTAssertTrue(pageActions(s.onNotification(raw: chunks[1])).isEmpty)
        let pages = pageActions(s.onNotification(raw: chunks[2]))
        XCTAssertEqual(1, pages.count)
        guard case let .glucosePage(_, _, _, records) = pages[0] else { return XCTFail("expected glucosePage") }
        XCTAssertEqual([55, 56, 57], records.map { $0.glucoseX10 })
    }

    func testAStaleFragmentIsDropped() {
        let s = streamingV3()
        let first = Array(reply(s, page(cmd: 0x39, start: 3, trailer: 0, glucoseX10: [55, 56])).prefix(20))
        _ = s.onNotification(raw: first)
        now += 5_000
        let whole = reply(s, page(cmd: 0x39, start: 4, trailer: 0, glucoseX10: [60]))
        let partial = pageActions(s.onNotification(raw: Array(whole.prefix(20))))
        XCTAssertTrue(partial.isEmpty)
        let done = pageActions(s.onNotification(raw: Array(whole.dropFirst(20))))
        XCTAssertEqual(1, done.count)
        guard case let .glucosePage(_, startIndex, _, _) = done[0] else { return XCTFail("expected glucosePage") }
        XCTAssertEqual(4, startIndex)
    }

    // MARK: - Auth-frame classification and counters

    func testPagesBeforeAuthAreNotTakenAsAnAuthAnswer() {
        let s = session()
        _ = s.start()
        _ = s.onNotification(raw: reply(s, page(cmd: 0x32, start: 1, trailer: 0, glucoseX10: [50])))
        XCTAssertEqual(GS3Session.AuthAttempt.v3Registered, s.authAttempt)
        XCTAssertEqual(GS3Session.State.waitingAuth, s.state)
    }

    func testOnlyAuthFramesAreMarkedAsCarryingTheSessionKey() {
        let s = session()
        XCTAssertTrue(onlySend(s.start()).sensitive)
        XCTAssertTrue(onlySend(s.onStepTimeout()).sensitive)
        XCTAssertTrue(onlySend(s.onStepTimeout()).sensitive)
        let idBind = onlySend(s.onNotification(raw: reply(s, ack(0x01))))
        XCTAssertFalse(idBind.sensitive)
        let v3 = session()
        _ = v3.start()
        XCTAssertFalse(onlySend(v3.onNotification(raw: reply(v3, ack(0xE2, result: 1)))).sensitive)
    }

    func testEachRealRequestBumpsTheSendCountAndIgnoredFramesDoNot() {
        let s = session()
        toIdBind(s)
        let afterFirst = s.sendCount
        // An ignored frame in the same state sends nothing.
        _ = s.onNotification(raw: reply(s, sysInfo(9)))
        XCTAssertEqual(afterFirst, s.sendCount)
        XCTAssertEqual(GS3Session.State.waitingIdBind, s.state)
        // The seq 2 retry stays in WAITING_ID_BIND but is a new attempt.
        _ = s.onNotification(raw: reply(s, ack(0x13, result: 1)))
        XCTAssertEqual(GS3Session.State.waitingIdBind, s.state)
        XCTAssertEqual(afterFirst + 1, s.sendCount)
    }

    func testHandshakeSilenceAfterAuthFailsTheConnection() {
        let s = session()
        _ = s.start()
        _ = s.onNotification(raw: reply(s, ack(0xE2, result: 1)))
        // SysInfo(3) timeout attaches read-only; silence on SysInfo(15) fails the connection.
        _ = s.onStepTimeout()
        XCTAssertEqual(GS3Session.State.waitingSysinfo15, s.state)
        let actions = s.onStepTimeout()
        XCTAssertEqual(1, actions.count)
        XCTAssertNotNil(failedReason(actions))
        XCTAssertEqual(GS3Session.State.failed, s.state)
    }
}