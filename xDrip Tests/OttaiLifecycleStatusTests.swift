import XCTest
@testable import xdrip

/// WS-6 (б): Ottai device state / guard attention -> donor lifecycle -> xDrip
/// status titles. The lifecycle math itself is pinned by the vendored donor
/// tests (SyaiSensorLifecycleTests); these pin the Ottai-side mapping.
final class OttaiLifecycleStatusTests: XCTestCase {
    private let wear: TimeInterval = 14 * 24 * 3600
    private let warmup: TimeInterval = 30 * 60
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func lcOf(_ i: OttaiLifecycleStatus.Input) -> SyaiSensorLifecycle {
        OttaiLifecycleStatus.lifecycle(i, now: now)
    }

    private func input(
        paired: Bool = true, activatedAt: Date? = nil, latestReadingAt: Date? = nil,
        hasLiveMonitor: Bool = true, commandStatus: Int? = nil, guardAttention: Bool = false
    ) -> OttaiLifecycleStatus.Input {
        OttaiLifecycleStatus.Input(
            paired: paired, activatedAt: activatedAt, latestReadingAt: latestReadingAt,
            hasLiveMonitor: hasLiveMonitor, activeDuration: wear, preheatDuration: warmup,
            commandStatus: commandStatus, guardAttention: guardAttention
        )
    }

    func testUnpairedReportsNoSensor() {
        XCTAssertEqual(lcOf(input(paired: false, commandStatus: 0)), .noSensor)
    }

    func testLowCommandStatusWhilePairedReportsUnactivated() {
        for cs in [0, 1, 2] {
            let lc = lcOf(input(commandStatus: cs))
            XCTAssertEqual(lc, .unactivated, "commandStatus \(cs)")
            XCTAssertEqual(OttaiLifecycleStatus.statusTitle(for: lc), Texts_HomeView.sensorManagementStatusUnactivated)
        }
    }

    func testActivatedCommandStatusIsNotAFault() {
        let lc = lcOf(
            input(activatedAt: now.addingTimeInterval(-2 * 24 * 3600), latestReadingAt: now, commandStatus: 3)
        )
        XCTAssertEqual(lc, .active(remaining: wear - 2 * 24 * 3600, total: wear))
    }

    func testObsoleteCommandStatusYoungReportsFailed() {
        let lc = lcOf(
            input(activatedAt: now.addingTimeInterval(-2 * 24 * 3600), latestReadingAt: now, commandStatus: 4)
        )
        XCTAssertEqual(lc, .failed)
        XCTAssertEqual(OttaiLifecycleStatus.statusTitle(for: lc), Texts_HomeView.sensorManagementStatusSensorFailed)
    }

    func testObsoleteCommandStatusPastWearReportsExpired() {
        let lc = lcOf(
            input(activatedAt: now.addingTimeInterval(-(wear + 3600)), latestReadingAt: now, commandStatus: 4)
        )
        XCTAssertEqual(lc, .expired)
        // Expired is handled by the generic xDrip chain (remaining < 0).
        XCTAssertNil(OttaiLifecycleStatus.statusTitle(for: lc))
    }

    func testGuardAttentionReportsFailed() {
        let lc = lcOf(
            input(activatedAt: now.addingTimeInterval(-2 * 24 * 3600), latestReadingAt: now, guardAttention: true)
        )
        XCTAssertEqual(lc, .failed)
    }

    func testSensorReportedFaultWinsOverGuardAttention() {
        let lc = lcOf(input(commandStatus: 1, guardAttention: true))
        XCTAssertEqual(lc, .unactivated)
    }

    func testStaleReadingReportsSignalLost() {
        let since = now.addingTimeInterval(-10 * 60)
        let lc = lcOf(
            input(activatedAt: now.addingTimeInterval(-2 * 24 * 3600), latestReadingAt: since)
        )
        XCTAssertEqual(lc, .signalLost(since: since))
        XCTAssertEqual(
            OttaiLifecycleStatus.statusTitle(for: .signalLost(since: now)),
            Texts_HomeView.sensorManagementStatusSignalLost
        )
    }

    func testFreshReadingStaysActive() {
        let lc = lcOf(
            input(activatedAt: now.addingTimeInterval(-2 * 24 * 3600), latestReadingAt: now)
        )
        guard case .active = lc else { return XCTFail("expected .active, got \(lc)") }
    }

    func testGenericStatesMapToNilTitle() {
        let states: [SyaiSensorLifecycle] = [
            .noSensor,
            .warmup(progress: 0.5, remaining: 900),
            .active(remaining: 3600, total: wear),
            .expired,
        ]
        for lc in states {
            XCTAssertNil(OttaiLifecycleStatus.statusTitle(for: lc), "\(lc)")
        }
    }
}
