import XCTest
@testable import xdrip

/// Port of JugglucoNG OttaiLiveSessionKeyMonitorTests (HEAD 89507b22b): the monitor must
/// hold garbage frames from a rotated AES-ECB session key and trigger re-auth after three
/// uncorroborated frames — without false positives on genuine jumps, replays or clock steps.
final class OttaiLiveSessionKeyMonitorTests: XCTestCase {

    private let minute: Int64 = 60_000
    private let t0: Int64 = 1_797_860_000_000

    func testFieldTraceWrongSessionKeySequenceIsHeldAndTriggersRecovery() {
        let monitor = OttaiLiveSessionKeyMonitor()
        // Normal streaming before the co-resident vendor app rotated the sensor's BLE session key.
        XCTAssertEqual(monitor.observe(latestDataNo: 300, nowMs: t0), .coherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 301, nowMs: t0 + minute), .coherent)

        // Exact dataNo values from the 2026-12-21 field trace (18:22:40..18:35:39).
        let traceDataNos = [51842, 9483, 39054, 17466, 2376, 63118]
        XCTAssertEqual(monitor.observe(latestDataNo: traceDataNos[0], nowMs: t0 + 2 * minute), .incoherent)
        XCTAssertEqual(monitor.observe(latestDataNo: traceDataNos[1], nowMs: t0 + 3 * minute), .incoherent)
        XCTAssertEqual(monitor.observe(latestDataNo: traceDataNos[2], nowMs: t0 + 4 * minute), .staleSessionKey)

        // The same random jumps must never count as coherent ceiling drops.
        XCTAssertFalse(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 51841, currentDataNo: 9482, live: true))
        XCTAssertFalse(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 9482, currentDataNo: 39053, live: true))
        XCTAssertFalse(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 39053, currentDataNo: 17465, live: true))
    }

    func testAesEcbDecryptionUnderRotatedSessionKeyIsCaughtBeforeEmitting() {
        let oldKey = "0123456789abcdef0123456789abcdef"
        let rotatedKey = "fedcba9876543210fedcba9876543210"
        let monitor = OttaiLiveSessionKeyMonitor()

        func nineByteNotify(_ dataNo: Int) -> [UInt8] {
            var payload = [UInt8](repeating: 0, count: 32)
            payload[4] = UInt8(dataNo & 0xFF)
            payload[5] = UInt8((dataNo >> 8) & 0xFF)
            payload[6] = 0xFF
            payload[7] = 0xFF
            // 9-byte record: current=15391 (0x3C1F), voltage=0x47, temp=33.50 C (0x0D16)
            payload[8] = 0x1F; payload[9] = 0x3C
            payload[14] = 0x47; payload[15] = 0x16; payload[16] = 0x0D
            return payload
        }

        // First two minutes decrypt under oldKey cleanly: trimmed to 24 bytes, 1 record each.
        for i in 0 ... 1 {
            let cipher = OttaiCrypto.encryptPayload(nineByteNotify(300 + i), sessionKeyHex: oldKey)!
            let plain = OttaiCrypto.decryptPayload(cipher, sessionKeyHex: oldKey)!
            XCTAssertEqual(plain.count, 24)
            let recs = OttaiParser.frameRecords(plain, deviceVersion: "E1.2.3(V1.7.SH2542.1)", learned: 9)
            XCTAssertEqual(recs.count, 1)
            let dataNo = OttaiParser.parseRecord(recs.last!).dataNo
            XCTAssertEqual(dataNo, 300 + i)
            XCTAssertEqual(monitor.observe(latestDataNo: dataNo, nowMs: t0 + Int64(i) * minute), .coherent)
        }

        // Sensor rotates to rotatedKey while ReXdripswift still decrypts with oldKey.
        var verdicts: [OttaiLiveSessionKeyMonitor.Verdict] = []
        for step in 0 ..< 3 {
            let cipher = OttaiCrypto.encryptPayload(nineByteNotify(302 + step), sessionKeyHex: rotatedKey)!
            let bogus = OttaiCrypto.decryptPayload(cipher, sessionKeyHex: oldKey)!
            // Wrong-key block 1 no longer ends in 8 zero bytes -> untrimmed 32 bytes, 2 records.
            XCTAssertEqual(bogus.count, 32)
            let recs = OttaiParser.frameRecords(bogus, deviceVersion: "E1.2.3(V1.7.SH2542.1)", learned: 9)
            XCTAssertEqual(recs.count, 2)
            let bogusDataNo = OttaiParser.parseRecord(recs.last!).dataNo
            verdicts.append(monitor.observe(latestDataNo: bogusDataNo, nowMs: t0 + Int64(2 + step) * minute))
        }
        XCTAssertEqual(verdicts, [.incoherent, .incoherent, .staleSessionKey])
    }

    func testSingleCorruptFrameDoesNotTriggerReconnectAndNextGoodFrameRecovers() {
        let monitor = OttaiLiveSessionKeyMonitor()
        XCTAssertEqual(monitor.observe(latestDataNo: 1600, nowMs: t0), .coherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 34044, nowMs: t0 + minute), .incoherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 1602, nowMs: t0 + 2 * minute), .coherent)
    }

    func testIdenticalPollReplayNeitherCorroboratesCorruptFrameNorTriggersStaleKey() {
        let monitor = OttaiLiveSessionKeyMonitor()
        XCTAssertEqual(monitor.observe(latestDataNo: 1600, nowMs: t0), .coherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 34044, nowMs: t0 + minute), .incoherent)
        // Repeated live polls of the same corrupt buffer must stay held and not escalate.
        XCTAssertEqual(monitor.observe(latestDataNo: 34044, nowMs: t0 + minute + 10_000), .incoherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 34044, nowMs: t0 + minute + 20_000), .incoherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 34044, nowMs: t0 + minute + 30_000), .incoherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 1602, nowMs: t0 + 2 * minute), .coherent)
    }

    func testGenuineCounterResetIsCorroboratedOnNextMinute() {
        let monitor = OttaiLiveSessionKeyMonitor()
        XCTAssertEqual(monitor.observe(latestDataNo: 1600, nowMs: t0), .coherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 0, nowMs: t0 + minute), .incoherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 1, nowMs: t0 + 2 * minute), .coherent)
        XCTAssertEqual(monitor.observe(latestDataNo: 2, nowMs: t0 + 3 * minute), .coherent)
    }

    func testMultiDayOfflineGapAndClockStepsRemainCoherent() {
        let monitor = OttaiLiveSessionKeyMonitor()
        let fiveDaysMs = 5 * 24 * 60 * minute
        XCTAssertEqual(monitor.observe(latestDataNo: 300 + 5 * 24 * 60, nowMs: t0 + fiveDaysMs,
                                        knownAcceptedDataNo: 300, knownAcceptedAtMs: t0), .coherent)
        // Backward 2-hour phone clock step while streaming: delta=+1 still coherent.
        XCTAssertEqual(monitor.observe(latestDataNo: 300 + 5 * 24 * 60 + 1, nowMs: t0 + fiveDaysMs - 120 * minute), .coherent)
        // Live poll re-read (delta=0) and small out-of-order jitter (delta=-6) stay coherent.
        let current = 300 + 5 * 24 * 60 + 1
        XCTAssertEqual(monitor.observe(latestDataNo: current, nowMs: t0 + fiveDaysMs), .coherent)
        XCTAssertEqual(monitor.observe(latestDataNo: current - 6, nowMs: t0 + fiveDaysMs + 1_000), .coherent)
    }

    func testOldAnchorRejectsArbitraryCounterInsideElapsedGap() {
        let monitor = OttaiLiveSessionKeyMonitor()
        let fiveDaysMs = 5 * 24 * 60 * minute
        // After 5 days (~7200 minutes), a wrong-key counter of 4000 is far from both the
        // old anchor (300) and the elapsed-time expectation (~7500) and must be held.
        XCTAssertEqual(monitor.observe(latestDataNo: 4000, nowMs: t0 + fiveDaysMs,
                                        knownAcceptedDataNo: 300, knownAcceptedAtMs: t0), .incoherent)
        // A huge elapsed gap (> 65535 minutes) must not widen the window to accept arbitrary values.
        let sixtyDaysMs = 60 * 24 * 60 * minute
        XCTAssertEqual(monitor.observe(latestDataNo: 50000, nowMs: t0 + sixtyDaysMs,
                                        knownAcceptedDataNo: 300, knownAcceptedAtMs: t0), .incoherent)
    }

    func testCoherentCeilingDropsStillAllowDistrustingStaleActiveTimeBound() {
        XCTAssertTrue(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: -1, currentDataNo: 15000, live: true))
        XCTAssertTrue(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 15000, currentDataNo: 15001, live: true))
        XCTAssertTrue(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 15001, currentDataNo: 15002, live: true))
        XCTAssertTrue(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 15000, currentDataNo: 15018, live: false))
        XCTAssertTrue(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 15018, currentDataNo: 15000, live: false))
        XCTAssertFalse(OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: 15000, currentDataNo: 51841, live: false))
    }

    func testStaleKeyReconnectBackoffIsBoundedAndResetClearsSessionState() {
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.staleKeyReconnectDelayMs(attempt: 1), 2_000)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.staleKeyReconnectDelayMs(attempt: 2), 30_000)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.staleKeyReconnectDelayMs(attempt: 3), 120_000)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.staleKeyReconnectDelayMs(attempt: 4), 300_000)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.staleKeyReconnectDelayMs(attempt: 10), 300_000)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.remainingBackoffMs(notBeforeElapsedMs: 0, nowElapsedMs: 1_000), 0)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.remainingBackoffMs(notBeforeElapsedMs: 125_000, nowElapsedMs: 10_000), 115_000)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.remainingBackoffMs(notBeforeElapsedMs: 125_000, nowElapsedMs: 125_000), 0)
        XCTAssertEqual(OttaiLiveSessionKeyMonitor.remainingBackoffMs(notBeforeElapsedMs: 125_000, nowElapsedMs: 130_000), 0)

        let monitor = OttaiLiveSessionKeyMonitor()
        monitor.observe(latestDataNo: 300, nowMs: t0)
        monitor.observe(latestDataNo: 51842, nowMs: t0 + minute)
        monitor.observe(latestDataNo: 9483, nowMs: t0 + 2 * minute)
        monitor.resetForNewSession()
        // Fresh session after re-auth accepts the real stream immediately.
        XCTAssertEqual(monitor.observe(latestDataNo: 304, nowMs: t0 + 3 * minute), .coherent)
    }
}
