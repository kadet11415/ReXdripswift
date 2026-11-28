// Libre2BleProcessing.swift
//
// Port of Juggluco libre2_imp/processing/ble_processing.hpp — the BLE (Gen2)
// payload path: unpack the sparse records, merge them into the cache, validate
// + run the numeric core, and persist. `calibrate_plain_ble_frame` /
// `process_active_ble_plain` are the Gen2 entry points (the app supplies the
// 46-byte plaintext). Faithful 1:1 port of the Gen2-relevant functions.

import Foundation

/// Unpack one 28-bit BLE record: adc (14), temperature (12), and a signed
/// thermistor delta (5, sign bit at 31).
func unpack_ble_record(bits: UInt32, thermistor: UInt16) -> [UInt16] {
    let adc = UInt16(bits & 0x3fff)
    let temperature = UInt16((bits >> 14) & 0xfff)
    if adc == 0 { return [0, 0, 0, 0, temperature != 0 ? temperature : 0x8000] }
    let delta = Int((bits >> 26) & 31)
    let t = Int(thermistor) + ((bits >> 31) != 0 ? -delta : delta)
    return [adc, temperature, 0, UInt16(t & 0xffff), 0]
}

/// Merge the seven sparse trend and three historical BLE records by sensor
/// minute into the configuration cache (0x194 trend, 0x234 history).
func apply_ble_payload(_ c: [UInt8], plain: [UInt8], algorithm_timestamp: UInt32) -> [UInt8] {
    var configuration = c
    let minute = read_state_u16(plain, 40)
    let old_minute = read_state_u16(configuration, 0x10)
    let nt = min(Int(minute), 16)
    let tf: Int = Int(minute) < 16 ? 1 : Int(minute) - 15
    let old_tf: Int = Int(old_minute) < 16 ? 1 : Int(old_minute) - 15
    let last = Int(completed_history_index(minute: minute))
    let old_last = Int(completed_history_index(minute: old_minute))
    let nh = min(last, 32)
    let hf = max(1, last - 31)
    let old_hf = max(1, old_last - 31)
    var trend = [UInt16](repeating: 0, count: 80)
    var history = [UInt16](repeating: 0, count: 160)
    let reuse_cache = (configuration[processing_flags_offset] & packet_samples_only) == 0
    func merge(_ out: inout [UInt16], n: Int, old_n: Int, first: Int, old_first: Int, offset: Int) {
        for i in 0..<n {
            let source = first + i - old_first
            if reuse_cache && source >= 0 && source < old_n {
                for j in 0..<5 { out[5 * i + j] = read_state_u16(configuration, offset + 10 * source + 2 * j) }
            } else {
                out[5 * i + 4] = 0x8000
            }
        }
    }
    merge(&trend, n: 16, old_n: 16, first: tf, old_first: old_tf, offset: 0x194)
    merge(&history, n: 32, old_n: 32, first: hf, old_first: old_hf, offset: 0x234)
    let lags = [0, 2, 4, 6, 7, 12, 15]
    let thermistor = read_state_u16(configuration, 0x186)
    for i in 0..<10 {
        let record = unpack_ble_record(bits: read_state_u32(plain, 4 * i), thermistor: thermistor)
        let index = i < 7 ? Int(minute) - lags[i] - tf : last - (i - 7) - hf
        if index >= 0 && (i < 7 ? index < nt : index < nh) {
            if i < 7 {
                for j in 0..<5 { trend[5 * index + j] = record[j] }
            } else {
                for j in 0..<5 { history[5 * index + j] = record[j] }
            }
        }
    }
    write_processing_u32(&configuration, 4, algorithm_timestamp)
    write_state_u16(&configuration, 0xe, minute)
    write_state_u16(&configuration, 0x10, minute)
    for i in 0..<80 { write_state_u16(&configuration, 0x194 + 2 * i, trend[i]) }
    for i in 0..<160 { write_state_u16(&configuration, 0x234 + 2 * i, history[i]) }
    return configuration
}

/// Advance the portable calibration block for one BLE payload (validate, apply,
/// run the numeric core, persist). Invalid input leaves it unchanged.
func calibrate_ble_payload(_ configuration: inout [UInt8], plain: [UInt8], algorithm_timestamp: UInt32, numeric: inout NumericResult) -> Bool {
    if !valid_configuration(configuration: configuration) || state_crc(Array(plain[0..<42])) != read_state_u16(plain, 42) {
        return false
    }
    var next = apply_ble_payload(configuration, plain: plain, algorithm_timestamp: algorithm_timestamp)
    next[processing_flags_offset] |= delayed_history
    let inputs = prepare_decoded_inputs(next, is_scan: false)
    if Int(inputs.parameters.age) < Int(inputs.previous.minute) || inputs.parameters.elapsed_minutes > UInt32(inputs.parameters.wear_minutes) {
        return false
    }
    numeric = evaluate_numeric(trend: inputs.trend, history: inputs.history, p: inputs.parameters, previous: inputs.previous)
    write_numeric_configuration(&next, parameters: inputs.parameters, numeric: numeric)
    configuration = next
    return true
}

/// Gen2 entry: a 46-byte plaintext BLE packet (the app decrypted it).
func calibrate_plain_ble_frame(_ configuration: inout [UInt8], packet: [UInt8], algorithm_timestamp: UInt32, numeric: inout NumericResult) -> Bool {
    return calibrate_ble_payload(&configuration, plain: Array(packet[2..<46]), algorithm_timestamp: algorithm_timestamp, numeric: &numeric)
}

/// Active BLE payload: validate the prior state, calibrate, and return the
/// numeric result + the updated MESS state.
func process_active_ble_payload(plain: [UInt8], previous: [UInt8], algorithm_timestamp: UInt32) -> NfcProcessingResult {
    var out = NfcProcessingResult()
    if !has_state_header(state: previous) { return out }
    var configuration = configuration_from_state(previous)
    if !calibrate_ble_payload(&configuration, plain: plain, algorithm_timestamp: algorithm_timestamp, numeric: &out.numeric) { return out }
    out.state = replace_configuration(previous: previous, configuration: configuration)
    out.accepted = true
    return out
}

/// Gen2 entry: a 46-byte plaintext BLE packet + the prior MESS state.
func process_active_ble_plain(packet: [UInt8], previous: [UInt8], algorithm_timestamp: UInt32) -> NfcProcessingResult {
    return process_active_ble_payload(plain: Array(packet[2..<46]), previous: previous, algorithm_timestamp: algorithm_timestamp)
}
