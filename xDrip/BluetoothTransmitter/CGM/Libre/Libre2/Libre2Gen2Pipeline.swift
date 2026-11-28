// Libre2Gen2Pipeline.swift
//
// Gen2 (RU) numeric-pipeline coordinator. Sits between the app's decrypted
// frame / FRAM and the pure Juggluco port in the Libre2*.swift files. It
// persists the 13664-byte MESS state and drives the two entry points:
//   - buildState: from the 344-byte FRAM (at activation).
//   - processFrame: one 46-byte plaintext frame -> glucose (mg/dL).
//
// Time base: the native algorithm stores "seconds since 2010-01-01" (l2ru.md
// §8). The config's elapsed minutes are (now - start) / 60, both in that epoch.

import Foundation

enum Libre2Gen2Pipeline {

    /// 2010-01-01 00:00:00 UTC in Unix seconds (the "processing epoch").
    private static let epoch: TimeInterval = 1_262_304_000

    /// Current time as seconds since the 2010-01-01 processing epoch.
    static func now() -> UInt32 {
        return UInt32(max(0, Date().timeIntervalSince1970 - epoch))
    }

    /// Build the initial MESS state from the 344-byte FRAM and persist it.
    /// Returns true when the state was built and stored.
    @discardableResult
    static func buildState(fram: [UInt8], info: [UInt8]) -> Bool {
        guard fram.count == 344, info.count >= 3 else { return false }
        let ts = now()
        let initial = make_initial_state_eu(fram,
                                            options: ActivationOptions(wear_minutes: nominal_wear_minutes(info[2])))
        guard initial.accepted else { return false }
        let complete = activation_complete_eu(initial: initial.state,
                                               day: activation_day_from_start(ts),
                                               start: ts)
        guard complete.accepted else { return false }
        UserDefaults.standard.libre2Gen2State = Data(complete.state)
        return true
    }

    /// Process one decrypted 46-byte Gen2 frame against the persisted state.
    /// Returns (glucose in mg/dL, sensor minute) or nil when rejected.
    static func processFrame(frame: [UInt8], info: [UInt8]) -> (glucose: UInt16, minute: UInt16)? {
        guard let persisted = UserDefaults.standard.libre2Gen2State, info.count >= 3 else { return nil }
        let state = Array(persisted)
        guard compatible_state(state: state, nominal_wear: nominal_wear_minutes(info[2])) else { return nil }
        let res = process_active_ble_plain(packet: frame, previous: state, algorithm_timestamp: now())
        guard res.accepted else { return nil }
        UserDefaults.standard.libre2Gen2State = Data(res.state)
        return (res.numeric.glucose, res.numeric.state.minute)
    }

    /// Reset the persisted state (e.g. on a new sensor / deactivation).
    static func resetState() {
        UserDefaults.standard.libre2Gen2State = nil
    }
}
