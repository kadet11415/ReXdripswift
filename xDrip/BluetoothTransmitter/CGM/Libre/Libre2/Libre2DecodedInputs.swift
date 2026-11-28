// Libre2DecodedInputs.swift
//
// Port of Juggluco libre2_imp/processing/decoded_inputs.hpp — the native
// 0x22fb58 stage that unpacks an initialized EU configuration into the
// numeric-core inputs (parameters, previous state, trend[80], history[160]).
// Faithful 1:1 port.

import Foundation

/// The numeric-core inputs: parameters, the carried previous state, and the
/// raw trend/history tables as read from the serialized cache.
struct DecodedNumericInputs {
    var parameters = NumericParameters()
    var previous = NumericState()
    var trend = [UInt16](repeating: 0, count: 80)
    var history = [UInt16](repeating: 0, count: 160)
    var previous_history_index: UInt16 = 0
    var new_history_count: UInt16 = 0
}

/// Unpack the configuration (0x4e0) into the numeric-core inputs and qualify
/// the input windows (native 0x22fb58).
func prepare_decoded_inputs(_ c: [UInt8], is_scan: Bool, wear_grace: UInt32 = UInt32(wear_grace_minutes)) -> DecodedNumericInputs {
    var out = DecodedNumericInputs()
    var p = out.parameters
    func word(_ o: Int) -> UInt16 { return read_state_u16(c, o) }
    p.age = word(0x10)
    p.elapsed_minutes = configuration_elapsed_minutes(c)
    p.warmup_minutes = word(0x12)
    p.wear_minutes = processing_wear_minutes(nominal: word(0x14), grace: wear_grace)
    p.calibration.adc_upper = Int16(bitPattern: word(0x180))
    p.calibration.adc_lower = Int16(bitPattern: word(0x182))
    p.calibration.temperature_coefficient_milli = word(0x1a)
    p.calibration.glucose = FactoryCoefficients(divisor: read_state_float(c, 0x18c), offset: read_state_float(c, 0x188))
    p.calibration.signal_average_delta = c[0x191]
    p.calibration.signal_peak_delta = c[0x192]
    p.is_scan = is_scan
    p.feature_bits = c[0x30]
    p.low = word(0x16)
    p.high = word(0x18)
    p.maximum = word(0x1c)
    p.minimum = word(0x1e)
    p.blend_previous_current = (c[processing_flags_offset] & skip_current_blend) == 0
    p.history_output_delay_minutes = (c[processing_flags_offset] & delayed_history) != 0 ? 2 : 0
    for i in 0..<3 { p.reference[i] = read_state_float(c, 0x34 + 4 * i) }
    out.previous.minute = word(0x374)
    out.previous.filtered_glucose = read_state_float(c, 0x384)
    out.previous.filtered_rate = read_state_float(c, 0x388)
    out.previous.rate_quality = word(0x382)
    for i in 0..<31 {
        let h = 0x3a4 + 10 * i
        out.previous.history[i] = PersistedHistory(glucose: word(h), quality: word(h + 2), minute: word(h + 4), filtered_glucose: read_state_float(c, h + 6))
    }
    p.history_last_valid_index = completed_history_index(minute: p.age)
    p.history_first_index = UInt16(max(1, Int(p.age) / 15 - 31))
    out.previous_history_index = completed_history_index(minute: out.previous.minute)
    p.new_history_first_index = max(p.history_first_index, out.previous_history_index + 1)
    p.history_source_offset = UInt16(Int(p.new_history_first_index) - Int(p.history_first_index))
    out.new_history_count = UInt16((Int(p.history_last_valid_index) - Int(p.new_history_first_index) + 1) & 0xffff)
    p.current_trend_index = UInt8(min(15, p.age != 0 ? Int(p.age) - 1 : 0))
    p.current_history_index = UInt8(min(31, max(0, Int(p.age) / 15 - Int(p.history_first_index))))
    for i in 0..<80 { out.trend[i] = word(0x194 + 2 * i) }
    let source_first = max(1, Int(p.history_last_valid_index) - 31)
    let shift = Int(p.history_first_index) - source_first
    for i in 0..<32 {
        for j in 0..<5 { out.history[5 * i + j] = (i + shift < 32) ? word(0x234 + 10 * (i + shift) + 2 * j) : 0 }
        if i + shift >= 32 { out.history[5 * i + 4] = 0x8000 }
    }
    let latest = max(0, Int(p.history_last_valid_index) - Int(p.history_first_index))
    if Int(p.current_history_index) > latest {
        let offset = 5 * Int(p.current_history_index)
        for j in 0..<5 { out.history[offset + j] = 0 }
        out.history[offset + 4] = 0x8000
    }
    qualify_input_window(history: false, latest_index: UInt32(p.current_trend_index), maximum_index: 15, records: &out.trend, sensor_minute: p.age, elapsed_minute: p.elapsed_minutes, wear_minutes: p.wear_minutes)
    qualify_input_window(history: true, latest_index: UInt32(latest), maximum_index: 31, records: &out.history, sensor_minute: p.age, elapsed_minute: p.elapsed_minutes, wear_minutes: p.wear_minutes)
    out.parameters = p
    return out
}
