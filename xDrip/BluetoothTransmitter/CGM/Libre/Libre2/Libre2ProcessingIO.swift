// Libre2ProcessingIO.swift
//
// Port of the configuration-level I/O in Juggluco libre2_imp/processing
// (nfc_processing.hpp + ble_processing.hpp glue) used by the Gen2 numeric
// pipeline: little-endian u32/float writes, configuration extraction from the
// MESS state, and persisting a NumericResult into the configuration. Faithful
// 1:1 port. `Configuration`/`PersistentState` are `[UInt8]` of 0x4e0 / 13664.

import Foundation

/// Write a little-endian u32 at `offset` (two u16 words).
func write_processing_u32(_ p: inout [UInt8], _ offset: Int, _ value: UInt32) {
    write_state_u16(&p, offset, UInt16(value))
    write_state_u16(&p, offset + 2, UInt16(value >> 16))
}

/// Write a float at `offset` (bit-cast to u32, little-endian).
func write_processing_float(_ p: inout [UInt8], _ offset: Int, _ value: Float) {
    write_processing_u32(&p, offset, value.bitPattern)
}

/// Extract the configuration region (0x4e0) from a MESS state envelope.
func configuration_from_state(_ state: [UInt8]) -> [UInt8] {
    return Array(state[state_header_size..<(state_header_size + configuration_size)])
}

/// The result of an active BLE/NFC payload: accepted?, the numeric result, and
/// the updated MESS state.
struct NfcProcessingResult {
    var accepted: Bool = false
    var numeric: NumericResult = NumericResult()
    var state: [UInt8] = []
}

/// Persist a NumericResult into the configuration (reference anchors, factory
/// history, the 0x168 result block) and refresh the configuration checksum.
func write_numeric_configuration(_ configuration: inout [UInt8], parameters: NumericParameters, numeric: NumericResult) {
    for i in 0..<3 {
        write_processing_float(&configuration, 0x34 + 4 * i, numeric.reference[i])
    }
    if !numeric.input_rejected {
        cache_new_factory_history(&configuration, glucose: numeric.history_glucose, flags: numeric.history_source_status, first: UInt32(parameters.history_first_index), last: UInt32(parameters.history_last_valid_index))
    }
    let result = configuration_result_offset
    for j in result..<(result + persisted_result_size) { configuration[j] = 0 }
    func word(_ offset: Int, _ value: UInt16) {
        write_state_u16(&configuration, result + offset, value)
    }
    word(0, parameters.age)
    word(2, numeric.glucose)
    word(4, numeric.quality)
    word(6, numeric.secondary_glucose)
    word(8, UInt16(bitPattern: numeric.rate_hundredths))
    word(10, numeric.history_count)
    if parameters.is_scan {
        let footer_age = read_state_u16(configuration, 0x184)
        let fram_age = read_state_u16(configuration, 0xe)
        if footer_age != 0 && fram_age > footer_age { word(12, fram_age - footer_age) }
    }
    word(14, numeric.rate_quality)
    write_processing_float(&configuration, result + 16, numeric.current.filtered_glucose)
    write_processing_float(&configuration, result + 20, numeric.current.filtered_rate)
    write_processing_u32(&configuration, result + 24, numeric.input_rejected ? 1 : 0)
    write_processing_u32(&configuration, result + 32, numeric.arrow)
    write_processing_u32(&configuration, result + 36, numeric.range_category)
    write_processing_u32(&configuration, result + 40, 1)
    word(46, numeric.temperature_tenths)
    for i in 0..<31 {
        let entry = numeric.state.history[i]
        let offset = 48 + 10 * i
        word(offset, entry.glucose)
        word(offset + 2, entry.quality)
        word(offset + 4, entry.minute)
        write_processing_float(&configuration, result + offset + 6, entry.filtered_glucose)
    }
    update_configuration_checksum(&configuration)
}
