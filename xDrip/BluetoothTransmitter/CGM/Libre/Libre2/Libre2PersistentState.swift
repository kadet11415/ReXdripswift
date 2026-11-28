// Libre2PersistentState.swift
//
// Port of Juggluco libre2_imp/processing/persistent_state.hpp — the MESS 13664
// state envelope I/O: the 12-byte header, the 0x4e0 configuration, the
// 0x8408 CRC, and the persisted result block. Faithful 1:1 port.
//
//   state_size       = 13664 (the full MESS envelope)
//   state_header    = 12 bytes (fixed)
//   configuration   = 0x4e0 bytes (the "configuration" region, ends with a u16 CRC)
//   persisted result block lives at configuration_result_offset inside it.

import Foundation

let state_size = 13664
let state_header_size = 12
let configuration_size = 0x4e0
let state_checksum_offset = 0x4ea
let persisted_result_offset = 0x380
let persisted_result_size = 0x168
let configuration_result_offset = persisted_result_offset - state_header_size   // 0x36e
let processing_flags_offset = 0x193
let skip_current_blend: UInt8 = 1
let packet_samples_only: UInt8 = 2
let delayed_history: UInt8 = 4

/// The fixed 12-byte state header (must match the native envelope).
let state_header: [UInt8] = [0x38, 0x78, 0x22, 0x14, 1, 0, 12, 0, 1, 0, 0x20, 5]

// --- little-endian scalar I/O over the envelope ---------------------------

func read_state_u16(_ p: [UInt8], _ offset: Int) -> UInt16 {
    return UInt16(p[offset]) | (UInt16(p[offset + 1]) << 8)
}

func read_state_u32(_ p: [UInt8], _ offset: Int) -> UInt32 {
    return UInt32(read_state_u16(p, offset)) | (UInt32(read_state_u16(p, offset + 2)) << 16)
}

func read_state_float(_ p: [UInt8], _ offset: Int) -> Float {
    return Float(bitPattern: read_state_u32(p, offset))
}

func write_state_u16(_ p: inout [UInt8], _ offset: Int, _ v: UInt16) {
    p[offset] = UInt8(v)
    p[offset + 1] = UInt8(v >> 8)
}

/// Reflected 0x8408 CRC, initial 0xffff, then bit-reversed (no final XOR).
func state_crc(_ bytes: [UInt8]) -> UInt16 {
    var crc: UInt16 = 0xffff
    for b in bytes {
        crc ^= UInt16(b)
        for _ in 0..<8 { crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0x8408 : 0) }
    }
    var r: UInt16 = 0
    for _ in 0..<16 { r = (r << 1) | (crc & 1); crc >>= 1 }
    return r
}

// --- envelope validation ---------------------------------------------------

func valid_configuration(configuration: [UInt8]) -> Bool {
    return state_crc(Array(configuration[0..<(configuration_size - 2)])) == read_state_u16(configuration, configuration_size - 2)
}

func has_state_header(state: [UInt8]) -> Bool {
    return state.count == state_size && Array(state[0..<state_header_size]) == state_header
}

func valid_state(state: [UInt8]) -> Bool {
    return has_state_header(state: state) && valid_configuration(configuration: Array(state[state_header_size..<(state_header_size + configuration_size)]))
}

/// A persisted state is usable for a sensor when its header/CRC is valid, it
/// has been started (the 2010-epoch timestamp at config offset 0 is non-zero)
/// and its stored wear matches the sensor's nominal wear.
func compatible_state(state: [UInt8], nominal_wear: UInt16) -> Bool {
    if !valid_state(state: state) { return false }
    let config = state_header_size
    return read_state_u32(state, config) != 0 && read_state_u16(state, config + 0x14) == nominal_wear
}

func update_configuration_checksum(_ configuration: inout [UInt8]) {
    let crc = state_crc(Array(configuration[0..<(configuration_size - 2)]))
    write_state_u16(&configuration, configuration_size - 2, crc)
}

// --- persisted result block ------------------------------------------------

func read_persisted_result(configuration: [UInt8]) -> PersistedResult {
    var r = PersistedResult()
    let p = configuration_result_offset
    r.minute = read_state_u16(configuration, p)
    r.glucose = read_state_u16(configuration, p + 2)
    r.quality = read_state_u16(configuration, p + 4)
    r.secondary_glucose = read_state_u16(configuration, p + 6)
    r.rate_hundredths = Int16(bitPattern: read_state_u16(configuration, p + 8))
    r.history_count = read_state_u16(configuration, p + 10)
    r.rate_quality = read_state_u16(configuration, p + 14)
    r.filtered_glucose = read_state_float(configuration, p + 16)
    r.filtered_slope = read_state_float(configuration, p + 20)
    r.trend = read_state_u32(configuration, p + 32)
    r.range_category = read_state_u32(configuration, p + 36)
    r.temperature_tenths = read_state_u16(configuration, p + 46)
    for i in 0..<31 {
        let h = p + 48 + 10 * i
        r.history[i] = PersistedHistory(glucose: read_state_u16(configuration, h),
                                        quality: read_state_u16(configuration, h + 2),
                                        minute: read_state_u16(configuration, h + 4),
                                        filtered_glucose: read_state_float(configuration, h + 6))
    }
    return r
}

/// Insert the finalized configuration into the existing MESS envelope.
func replace_configuration(previous: [UInt8], configuration: [UInt8]) -> [UInt8] {
    var out = previous
    for i in 0..<configuration_size { out[state_header_size + i] = configuration[i] }
    return out
}
