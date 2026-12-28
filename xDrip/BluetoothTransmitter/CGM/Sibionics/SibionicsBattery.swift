// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from JugglucoNG SibionicsBattery.kt (feature/sibionics-battery-info):
// the standard Bluetooth SIG Battery Service (0x180F / 0x2A19) is optional on
// Sibionics sensors, so a single reading can be noisy. The stabilization rule
// collects up to three close samples (spread <= 2%) and gives up after five
// attempts, after which only the long periodic refresh remains.
import CoreBluetooth
import Foundation

/// Why a standard Battery Service read is in flight. Mirrors the Kotlin
/// BatteryReadPurpose in SibionicsBleManager: SETUP runs once before the
/// protocol handshake, STABILIZATION until the level settles, PERIODIC every
/// six hours, MANUAL on an explicit UI request.
enum SibionicsBatteryReadPurpose {
    case setup
    case stabilization
    case periodic
    case manual
}

/// Outcome of one stabilization evaluation, mirroring the Kotlin
/// StabilizationDecision enum.
enum SibionicsBatteryStabilizationDecision: Equatable {
    case cont
    case stable
    case exhausted
}

/// Pure, testable helpers for the optional standard Battery Service telemetry.
enum SibionicsBattery {
    static let requiredStableSamples = 3
    static let maxStabilizationAttempts = 5
    static let stableRangePercent = 2

    /// Seconds; mirrors BATTERY_READ_TIMEOUT_MS / BATTERY_STABILIZATION_INTERVAL_MS
    /// / BATTERY_PERIODIC_INTERVAL_MS in the Kotlin driver.
    static let readTimeout: TimeInterval = 3
    static let stabilizationInterval: TimeInterval = 60
    static let periodicInterval: TimeInterval = 6 * 60 * 60

    static let serviceCBUUID = CBUUID(string: "0000180F-0000-1000-8000-00805F9B34FB")
    static let levelCharacteristicCBUUID = CBUUID(string: "00002A19-0000-1000-8000-00805F9B34FB")

    /// Bluetooth SIG Battery Level is an unsigned, one-byte percentage.
    static func parsePercent(_ value: Data?) -> Int? {
        guard let value, value.count == 1, let byte = value.first else { return nil }
        let percent = Int(byte)
        return (0...100).contains(percent) ? percent : nil
    }

    static func stabilizationDecision(attemptCount: Int, successfulSamples: [Int]) -> SibionicsBatteryStabilizationDecision {
        let recent = Array(successfulSamples.suffix(requiredStableSamples))
        if recent.count == requiredStableSamples,
           let newest = recent.max(), let oldest = recent.min(),
           newest - oldest <= stableRangePercent {
            return .stable
        }
        return attemptCount >= maxStabilizationAttempts ? .exhausted : .cont
    }
}