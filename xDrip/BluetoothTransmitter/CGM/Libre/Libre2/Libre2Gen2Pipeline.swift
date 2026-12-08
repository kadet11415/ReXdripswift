// Libre2Gen2Pipeline.swift
// Swift orchestration for JugglucoNG's native Libre 2 Gen2 processing engine.

import Foundation

enum Libre2Gen2Pipeline {
    static let framSize = Int(L2RU_FRAM_SIZE)
    static let frameSize = Int(L2RU_FRAME_SIZE)
    static let stateSize = Int(L2RU_STATE_SIZE)

    /// Build and persist the initial native MESS state from decrypted FRAM.
    @discardableResult
    static func buildState(fram: [UInt8], info: [UInt8]) -> Bool {
        guard fram.count == framSize, info.count >= 6 else { return false }
        var state = [UInt8](repeating: 0, count: stateSize)
        let day = activationDay()
        let ok = fram.withUnsafeBufferPointer { framBuffer in
            info.withUnsafeBufferPointer { infoBuffer in
                state.withUnsafeMutableBufferPointer { stateBuffer in
                    l2ru_build_state(framBuffer.baseAddress!, infoBuffer.baseAddress!, stateBuffer.baseAddress!, day)
                }
            }
        }
        guard ok != 0, validState(state) else { return false }
        UserDefaults.standard.libre2Gen2State = Data(state)
        return true
    }

    /// Restores a missing native state from the last validated NFC FRAM snapshot.
    /// FRAM is sensor-specific; reject missing or malformed inputs and never derive
    /// an initial state by activating or rewriting the sensor.
    @discardableResult
    static func restoreStateIfNeeded(fram: [UInt8]?, info: [UInt8]?) -> Bool {
        if let saved = UserDefaults.standard.libre2Gen2State, saved.count == stateSize {
            return validState(Array(saved))
        }
        guard let fram, let info else { return false }
        return buildState(fram: fram, info: info)
    }

    /// Run one decrypted 46-byte BLE frame through the Juggluco C++ engine.
    static func processFrame(frame: [UInt8], info: [UInt8]) -> (glucose: UInt16, minute: UInt16)? {
        guard frame.count == frameSize, info.count >= 3,
              restoreStateIfNeeded(
                fram: UserDefaults.standard.libre2Gen2FRAM.map { Array($0) },
                info: info
              ),
              let saved = UserDefaults.standard.libre2Gen2State,
              saved.count == stateSize else { return nil }

        let inputState = Array(saved)
        guard validState(inputState),
              compatible_state(state: inputState, nominal_wear: nominal_wear_minutes(info[2])) else { return nil }

        var outputState = [UInt8](repeating: 0, count: stateSize)
        var glucose: UInt16 = 0
        var minute: UInt16 = 0
        var pastWear: Int32 = 0
        let ok = frame.withUnsafeBufferPointer { frameBuffer in
            inputState.withUnsafeBufferPointer { inputBuffer in
                outputState.withUnsafeMutableBufferPointer { outputBuffer in
                    l2ru_process_ble_frame(frameBuffer.baseAddress!, inputBuffer.baseAddress!, outputBuffer.baseAddress!, &glucose, &minute, &pastWear)
                }
            }
        }
        guard ok != 0, validState(outputState) else { return nil }
        UserDefaults.standard.libre2Gen2State = Data(outputState)
        return (glucose, minute)
    }

    /// Reset persisted state when the active sensor changes or is removed.
    static func resetState() {
        UserDefaults.standard.libre2Gen2State = nil
    }

    private static func validState(_ state: [UInt8]) -> Bool {
        guard state.count == stateSize else { return false }
        return state.withUnsafeBufferPointer { buffer in
            l2ru_valid_state(buffer.baseAddress!) != 0
        }
    }

    private static func activationDay() -> Int32 {
        let secondsSince2010 = max(0, Date().timeIntervalSince1970 - 1_262_304_000)
        return Int32(max(0, floor((secondsSince2010 - 94_694_400) / 86_400)))
    }
}
