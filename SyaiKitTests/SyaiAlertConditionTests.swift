//
//  SyaiAlertConditionTests.swift
//  SyaiKitTests
//
//  Copyright (c) 2026 Nightscout Foundation.
//  Licensed under the MIT License. See LICENSE in the project root.
//
//  Port note (ReXdripswift WS-6): the three LoopKit-bound tests
//  (identifier/alert/interruptionLevel) are dropped together with the trimmed
//  SyaiAlertCondition; the two pure currentlyFiring mapping tests are kept
//  verbatim. @testable import adapted to the xdrip app module.

@testable import xdrip
import XCTest

final class SyaiAlertConditionTests: XCTestCase {
    func testAlertableLifecycleStatesMapToTheirCondition() {
        XCTAssertEqual(SyaiAlertCondition.currentlyFiring(for: .signalLost(since: Date())), [.signalLost])
        XCTAssertEqual(SyaiAlertCondition.currentlyFiring(for: .expired), [.expired])
        XCTAssertEqual(SyaiAlertCondition.currentlyFiring(for: .failed), [.failed])
        XCTAssertEqual(SyaiAlertCondition.currentlyFiring(for: .unactivated), [.unactivated])
    }

    func testBenignLifecycleStatesNeverAlert() {
        XCTAssertEqual(SyaiAlertCondition.currentlyFiring(for: .noSensor), [])
        XCTAssertEqual(SyaiAlertCondition.currentlyFiring(for: .warmup(progress: 0.5, remaining: 900)), [])
        XCTAssertEqual(SyaiAlertCondition.currentlyFiring(for: .active(remaining: 3600, total: 7200)), [])
    }

}
