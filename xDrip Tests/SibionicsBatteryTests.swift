import XCTest
@testable import xdrip

/// Port of JugglucoNG SibionicsBatteryTest (feature/sibionics-battery-info):
/// the one-byte Battery Service parse rules and the stabilization decision
/// (three close samples settle, five attempts cap an unstable startup).
final class SibionicsBatteryTests: XCTestCase {

    func testParsesStandardUnsignedBatteryLevel() {
        XCTAssertEqual(SibionicsBattery.parsePercent(Data([0])), 0)
        XCTAssertEqual(SibionicsBattery.parsePercent(Data([73])), 73)
        XCTAssertEqual(SibionicsBattery.parsePercent(Data([100])), 100)
    }

    func testRejectsMalformedOrOutOfRangeBatteryLevel() {
        XCTAssertNil(SibionicsBattery.parsePercent(Data()))
        XCTAssertNil(SibionicsBattery.parsePercent(Data([101])))
        XCTAssertNil(SibionicsBattery.parsePercent(Data([0xFF])))
        XCTAssertNil(SibionicsBattery.parsePercent(Data([50, 0])))
    }

    func testStabilizesAfterThreeCloseSuccessfulSamples() {
        XCTAssertEqual(
            SibionicsBattery.stabilizationDecision(attemptCount: 2, successfulSamples: [36, 35]),
            .cont
        )
        XCTAssertEqual(
            SibionicsBattery.stabilizationDecision(attemptCount: 3, successfulSamples: [36, 35, 35]),
            .stable
        )
        XCTAssertEqual(
            SibionicsBattery.stabilizationDecision(attemptCount: 5, successfulSamples: [39, 25, 25, 25]),
            .stable
        )
    }

    func testCapsAnUnstableOrFailingStartupSequence() {
        XCTAssertEqual(
            SibionicsBattery.stabilizationDecision(attemptCount: 4, successfulSamples: [40, 39, 25]),
            .cont
        )
        XCTAssertEqual(
            SibionicsBattery.stabilizationDecision(attemptCount: 5, successfulSamples: [40, 39, 25]),
            .exhausted
        )
        XCTAssertEqual(
            SibionicsBattery.stabilizationDecision(attemptCount: 5, successfulSamples: []),
            .exhausted
        )
    }
}