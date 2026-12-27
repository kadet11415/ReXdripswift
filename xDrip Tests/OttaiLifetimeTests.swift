//
//  OttaiLifetimeTests.swift
//  xdripTests
//
//  Lifetime-model gate, ported from JugglucoNG
//  "Common/src/test/java/tk/glucodata/drivers/ottai/OttaiLifetimeTests.kt".
//  Covers epoch normalization, the 10–45-day sanitize bounds, the activation
//  candidate ladder (NG semantics: a cloud lifetime longer than the 30-day
//  ladder is requested FIRST, up to the 45-day cap), expected-lifetime
//  precedence (accepted > cloud > default), and the activation command-status
//  guards. Covers ended-sensor recovery and the activation ad-probe gates too
//  (ported with their functions). Still donor-only: acceptedMaxActiveToCommit
//  (the kit carries the richer adoptActivatedMaxActive + LifetimeEvidence) and
//  requiresNfcActivationWake (the kit carries OttaiNFCWake.requiresWake).
//

import XCTest
@testable import xdrip

final class OttaiLifetimeTests: XCTestCase {
    private static let dayMs: Int64 = 24 * 60 * 60 * 1000

    func testV3EpochSecondsAreNormalizedToPersistenceMilliseconds() {
        XCTAssertEqual(1_787_489_036_000, normalizeOttaiActiveTimeMs(1_787_489_036))
        XCTAssertEqual(1_787_489_036_000, normalizeOttaiActiveTimeMs(1_787_489_036_000))
        XCTAssertEqual(0, normalizeOttaiActiveTimeMs(0))
    }

    func testImpossibleLifetimeValuesCannotProduceFarFutureEndDates() {
        XCTAssertEqual(28 * Self.dayMs, OttaiConstants.sanitizeActiveExpireMs(28 * Self.dayMs))
        XCTAssertEqual(0, OttaiConstants.sanitizeActiveExpireMs(4_204_901_547_000))
        XCTAssertEqual(
            OttaiConstants.defaultActiveExpireMs,
            OttaiConstants.expectedLifetimeMs(cloudActiveExpireMs: 4_204_901_547_000, acceptedMaxActiveMs: 0)
        )
    }

    func testActivationNegotiatesDownToCloudRatedLifetime() {
        let cloudFourteenDays: Int64 = 14 * Self.dayMs

        XCTAssertEqual(
            ((15...30).reversed() + [14]).map { $0 * Self.dayMs },
            OttaiConstants.activationMaxActiveCandidatesMs(cloudActiveExpireMs: cloudFourteenDays)
        )
    }

    func testActivationTriesLongerCloudLifetimeFirst() {
        let cloudFortyDays: Int64 = 40 * Self.dayMs

        XCTAssertEqual(
            ([40] + Array((15...30).reversed())).map { $0 * Self.dayMs },
            OttaiConstants.activationMaxActiveCandidatesMs(cloudActiveExpireMs: cloudFortyDays)
        )
    }

    func testActivationDoesNotDuplicateCloudDurationInsideLadder() {
        let cloudTwentyFiveDays: Int64 = 25 * Self.dayMs

        XCTAssertEqual(
            Array((15...30).reversed()).map { $0 * Self.dayMs },
            OttaiConstants.activationMaxActiveCandidatesMs(cloudActiveExpireMs: cloudTwentyFiveDays)
        )
    }

    func testExpectedLifetimeUsesAcceptedMaxActive() {
        XCTAssertEqual(
            25 * Self.dayMs,
            OttaiConstants.expectedLifetimeMs(
                cloudActiveExpireMs: 14 * Self.dayMs,
                acceptedMaxActiveMs: 25 * Self.dayMs
            )
        )
        XCTAssertEqual(
            14 * Self.dayMs,
            OttaiConstants.expectedLifetimeMs(
                cloudActiveExpireMs: 14 * Self.dayMs,
                acceptedMaxActiveMs: 0
            )
        )
    }

    func testCommandStatusBelowThreeRequiresActivation() {
        XCTAssertFalse(OttaiConstants.commandNeedsActivation(-1))
        XCTAssertTrue(OttaiConstants.commandNeedsActivation(0))
        XCTAssertTrue(OttaiConstants.commandNeedsActivation(1))
        XCTAssertTrue(OttaiConstants.commandNeedsActivation(2))
        XCTAssertFalse(OttaiConstants.commandNeedsActivation(3))
        XCTAssertFalse(OttaiConstants.commandNeedsActivation(4))
    }

    func testActivationRequiresExplicitUserRequest() {
        XCTAssertFalse(OttaiConstants.shouldStartActivation(commandStatus: 2, explicitlyRequested: false))
        XCTAssertTrue(OttaiConstants.shouldStartActivation(commandStatus: 2, explicitlyRequested: true))
        XCTAssertFalse(OttaiConstants.shouldStartActivation(commandStatus: 3, explicitlyRequested: true))
        XCTAssertFalse(OttaiConstants.shouldStartActivation(commandStatus: 4, explicitlyRequested: true))
    }

    // MARK: - Ended-sensor recovery & activation ad probing (NG OttaiLifetimeTests)

    func testEndedSensorRecoveryIsLimitedToStatusFourInsideManagedLifetime() {
        let start: Int64 = 1_000_000

        XCTAssertTrue(
            OttaiConstants.shouldAttemptEndedSensorRecovery(
                commandStatus: 4,
                activeTimeMs: start,
                nowMs: start + 14 * Self.dayMs
            )
        )
        XCTAssertFalse(
            OttaiConstants.shouldAttemptEndedSensorRecovery(
                commandStatus: 3,
                activeTimeMs: start,
                nowMs: start + 14 * Self.dayMs
            )
        )
        XCTAssertFalse(
            OttaiConstants.shouldAttemptEndedSensorRecovery(
                commandStatus: 4,
                activeTimeMs: start,
                nowMs: start + OttaiConstants.extendedLifetimeMs
            )
        )
        XCTAssertFalse(
            OttaiConstants.shouldAttemptEndedSensorRecovery(
                commandStatus: 4,
                activeTimeMs: 0,
                nowMs: start + 14 * Self.dayMs
            )
        )
    }

    func testSetupActivationRescansOnlyBeforeCommandStatusIsKnown() {
        XCTAssertTrue(OttaiConstants.shouldRescanPendingSetupActivation(commandStatus: -1, explicitlyRequested: true))
        XCTAssertFalse(OttaiConstants.shouldRescanPendingSetupActivation(commandStatus: -1, explicitlyRequested: false))
        XCTAssertFalse(OttaiConstants.shouldRescanPendingSetupActivation(commandStatus: 2, explicitlyRequested: true))
    }

    func testActivationAdvertisementProbeAcceptsExpectedOrNamedOttaiOnlyWhileArmed() {
        let expected = "B4:89:31:21:4A:D5"
        let rotated = "20:A7:16:EE:FA:B0"

        XCTAssertTrue(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: expected,
                expectedAddress: expected,
                advertisedName: nil
            )
        )
        XCTAssertTrue(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: rotated,
                expectedAddress: expected,
                advertisedName: "Ottai"
            )
        )
        XCTAssertFalse(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: false,
                scannedAddress: rotated,
                expectedAddress: expected,
                advertisedName: "Ottai"
            )
        )
        XCTAssertFalse(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: rotated,
                expectedAddress: expected,
                advertisedName: "Sinocare CGM"
            )
        )
        XCTAssertFalse(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: rotated,
                expectedAddress: expected,
                advertisedName: "Ottai",
                rejectedAddresses: [rotated.lowercased()]
            )
        )
    }

    func testActivationProbeIgnoresStrangersByNameWhenNameMatchDisabled() {
        let ours = "B4:89:31:21:4A:D5"
        let neighbour = "C0:9B:9E:60:07:37"

        // An already-activated sensor keeps its address, so a neighbouring Ottai must not
        // be probed just because its advertisement is called "Ottai" — that retargets the
        // transport away from our own sensor for a device that can never authenticate.
        XCTAssertFalse(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: neighbour,
                expectedAddress: ours,
                advertisedName: "Ottai CGM",
                allowNameMatch: false
            )
        )
        // Our own address still matches with the name fallback disabled.
        XCTAssertTrue(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: ours,
                expectedAddress: ours,
                advertisedName: nil,
                allowNameMatch: false
            )
        )
        // With the fallback enabled the same neighbour is admitted (fresh-activation case,
        // where the sensor's address may legitimately have changed).
        XCTAssertTrue(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: neighbour,
                expectedAddress: ours,
                advertisedName: "Ottai CGM",
                allowNameMatch: true
            )
        )
    }

    func testActivationProbeHoldsOutForTheExactAddressWhileTheScanIsYoung() {
        let ours = "60:83:DA:F7:D9:15"
        let neighbour = "C0:9B:9E:60:07:37"
        let armedAt: Int64 = 1_785_334_591_000

        // The three units probed on 2026-07-29 were all admitted by the name-only fallback
        // within 15 s of arming, each costing a connect/discover/auth cycle and a scan restart
        // before our own sensor could be seen.
        XCTAssertTrue(OttaiConstants.isActivationExactOnlyWindowOpen(discoveryStartedAtMs: armedAt, nowMs: armedAt + 12_000))
        XCTAssertFalse(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: neighbour,
                expectedAddress: ours,
                advertisedName: "Ottai CGM",
                exactOnlyWindowOpen: true
            )
        )
        // Our own address is always admitted, window or not — that is the whole point of it.
        XCTAssertTrue(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: ours,
                expectedAddress: ours,
                advertisedName: nil,
                exactOnlyWindowOpen: true
            )
        )
        // Once the window closes the fallback returns, so a genuinely rotated address is still
        // reachable — just not before the sensor has had a chance to advertise itself.
        XCTAssertFalse(OttaiConstants.isActivationExactOnlyWindowOpen(discoveryStartedAtMs: armedAt, nowMs: armedAt + 15_000))
        XCTAssertTrue(
            OttaiConstants.shouldProbeActivationAdvertisement(
                discoveryPending: true,
                scannedAddress: neighbour,
                expectedAddress: ours,
                advertisedName: "Ottai CGM",
                exactOnlyWindowOpen: false
            )
        )
        // No armed timestamp means no window; never hold out on a scan we cannot age.
        XCTAssertFalse(OttaiConstants.isActivationExactOnlyWindowOpen(discoveryStartedAtMs: 0, nowMs: armedAt))
    }
}