// Libre2InputWindow.swift
//
// Port of Juggluco libre2_imp/processing/input_window.hpp — the eligible-input
// window (calibration starts at elapsed minute 45; historical alignment
// includes the two-minute delivery delay and the sensor quarter-hour phase),
// plus the trend-window invalidation. Faithful 1:1 port.

import Foundation

/// The eligible [first, last] index window for the current evaluation.
struct InputWindow {
    var first: UInt32 = 0
    var last: UInt32 = 0
    func contains(_ i: UInt32) -> Bool { return first <= last && i >= first && i <= last }
}

let wear_grace_minutes = 12 * 60

func processing_wear_minutes(nominal: UInt16, grace: UInt32 = UInt32(wear_grace_minutes)) -> UInt16 {
    return UInt16(min(UInt32(nominal) + grace, 0xffff))
}

/// Native 0x252500.
func eligible_input_window(history: Bool, latest_index: UInt32, sensor_minute: UInt16, elapsed_minute: UInt32, wear_minutes: UInt16) -> InputWindow {
    typealias I = Int64
    let index = I(latest_index)
    var first: I
    var last: I
    if history {
        let aligned = I(elapsed_minute) - I((UInt32(sensor_minute) + 13) % 15)
        func floor15(_ n: I) -> I { return n >= 0 ? n / 15 : -((-n + 14) / 15) }
        first = max(I(0), index - floor15(aligned - 45))
        let excess = aligned - I(wear_minutes)
        last = index - max(I(0), excess > 0 ? (excess + 14) / 15 : I(0))
    } else {
        first = max(I(0), index + 45 - I(elapsed_minute))
        last = min(index, index + I(wear_minutes) - I(elapsed_minute))
    }
    if first > index || last < 0 || first > last { return InputWindow(first: latest_index + 1, last: 0) }
    return InputWindow(first: UInt32(first), last: UInt32(last))
}

/// Native 0x259174. Trend status bits 0,2,6 anywhere in the window invalidate
/// the whole trend window; outside the interval status is set to 8000.
func qualify_input_window(history: Bool, latest_index: UInt32, maximum_index: UInt32, records: inout [UInt16], sensor_minute: UInt16, elapsed_minute: UInt32, wear_minutes: UInt16) {
    let window = eligible_input_window(history: history, latest_index: latest_index, sensor_minute: sensor_minute, elapsed_minute: elapsed_minute, wear_minutes: wear_minutes)
    var invalidate = false
    if !history {
        for i in 0...Int(latest_index) { invalidate = invalidate || ((records[i * 5 + 4] & 0x45) != 0) }
    }
    for i in 0...Int(maximum_index) {
        if UInt32(i) > latest_index || !window.contains(UInt32(i)) { records[i * 5 + 4] = 0x8000 }
        else if invalidate { records[i * 5 + 4] |= 0x8000 }
    }
}

func completed_history_index(minute: UInt16) -> UInt16 {
    return minute < 2 ? 0 : (minute - 2) / 15
}

func configuration_elapsed_minutes(_ c: [UInt8]) -> UInt32 {
    return (read_state_u32(c, 4) - read_state_u32(c, 0)) / 60
}
