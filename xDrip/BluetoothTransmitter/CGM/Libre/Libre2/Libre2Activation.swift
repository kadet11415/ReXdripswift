// Libre2Activation.swift
//
// Port of Juggluco libre2_imp/processing/activation.hpp — activation
// timestamp helpers and the initial/complete state builders. Faithful 1:1
// port. (prepare_activation_eu / initialize_sensor_eu are the encrypted
// entry points and need eu_crypto; the Gen2 app Speck-decrypts the FRAM
// itself and calls make_initial_state_eu on the plaintext.)

import Foundation

struct ActivationOptions {
    var warmup_minutes: UInt16 = 60
    var low: UInt16 = 70
    var high: UInt16 = 240
    var feature_bits: UInt8 = 14
    var wear_minutes: UInt16 = UInt16(libre_wear_minutes)
}

struct InitialStateResult {
    var accepted: Bool = false
    var state: [UInt8] = []
}

/// Convert a sensor minute and clock word into elapsed seconds (the native
/// 0x10062866 timestamp scale).
func sensor_elapsed_seconds_eu(minute: UInt16,
                                clock_word: UInt16,
                                wear_minutes: UInt16 = UInt16(libre_wear_minutes)) -> UInt32 {
    if clock_word == 0 { return 0 }
    var clock_days: Double = 14.5
    switch Int(wear_minutes) {
    case 10 * minutes_per_day: clock_days = 10.36
    case libre_plus_wear_minutes: clock_days = 15.54
    case 21 * minutes_per_day: clock_days = 21.75
    case 30 * minutes_per_day: clock_days = 31.07
    default: break
    }
    var scale = Double(clock_days) * 24.0
    scale = scale * 60.0
    scale = scale / Double(clock_word)
    var elapsed = Double(minute) * scale
    elapsed = elapsed * 1.0075
    elapsed = elapsed * 60.0
    return UInt32(UInt64((elapsed + 0.5).rounded(.down)))
}

/// Estimate the activation start (Unix seconds) from the FRAM clock word.
func estimate_activation_start_eu(_ fram: [UInt8], now: UInt32) -> UInt32 {
    let wear = nominal_wear_minutes(fram[0x142])
    return now - sensor_elapsed_seconds_eu(minute: read_state_u16(fram, 0x13c),
                                           clock_word: read_state_u16(fram, 0x146),
                                           wear_minutes: wear)
}

/// Build the initial MESS state (13664 bytes) from the plain 344-byte FRAM.
func make_initial_state_eu(_ fram: [UInt8], options: ActivationOptions = ActivationOptions()) -> InitialStateResult {
    var out = InitialStateResult()
    let p = decode_nfc_payload(fram)
    if !p.checksums_valid || !p.pointers_valid { return out }
    var s = [UInt8](repeating: 0, count: state_size)
    for i in 0..<state_header_size { s[i] = state_header[i] }
    let c = state_header_size
    func word(_ offset: Int, _ v: UInt16) { write_state_u16(&s, c + offset, v) }
    write_processing_u32(&s, c + 8, 10368)
    word(12, p.factory.factory_day)
    word(0x12, options.warmup_minutes)
    word(0x14, options.wear_minutes)
    word(0x16, options.low)
    word(0x18, options.high)
    word(0x1a, 1045)
    word(0x1c, 500)
    word(0x1e, 40)
    word(0x26, 500)
    word(0x28, 70)
    word(0x2a, 20)
    word(0x2c, UInt16(bitPattern: Int16(-20)))
    s[c + 0x30] = options.feature_bits
    for i in 0..<3 { write_processing_float(&s, c + 0x34 + 4 * i, libre2_sentinel) }
    for i in 0..<320 { s[c + 0x40 + i] = 0xff }
    word(0x180, UInt16(bitPattern: p.factory.references.upper))
    word(0x182, UInt16(bitPattern: p.factory.references.lower))
    word(0x184, read_state_u16(fram, 0x146))
    word(0x186, p.factory.references.temperature_reference)
    word(0x188, p.factory.index)
    s[c + 0x190] = p.factory.correction_code
    s[c + 0x191] = p.factory.average_delta
    s[c + 0x192] = p.factory.peak_delta
    s[c + processing_flags_offset] = delayed_history
    for i in 0..<48 { word(0x194 + 10 * i + 8, 0x8000) }
    for i in 0..<31 {
        word(0x3a4 + 10 * i + 2, 0xffff)
        word(0x3a4 + 10 * i + 4, UInt16(15 * (i + 1)))
    }
    write_state_u16(&s, state_checksum_offset, state_crc(Array(s[state_header_size..<(state_header_size + configuration_size - 2)])))
    out.state = s
    out.accepted = true
    return out
}

struct ActivationCompletion {
    var accepted: Bool = false
    var state: [UInt8] = []
}

/// Transition the initial state into a running state, applying the derived
/// factory coefficients if an activation day/start is known.
func activation_complete_eu(initial: [UInt8], day: Int32, start: UInt32) -> ActivationCompletion {
    var out = ActivationCompletion()
    if !valid_state(state: initial) { return out }
    out.state = Array(initial[0..<(state_header_size + 0x520)])
    let c = state_header_size
    if day != 0 && start != 0 {
        var m = FactoryMetadata()
        m.index = read_state_u16(out.state, c + 0x188)
        m.factory_day = read_state_u16(out.state, c + 12)
        m.correction_code = out.state[c + 0x190]
        let unix_day_seconds = UInt32(bitPattern: day) &* 86400 &+ 1356998400
        let factory = derive_factory_activation(metadata: m, unix_seconds: unix_day_seconds)
        write_processing_u32(&out.state, c, start)
        write_state_u16(&out.state, c + 12, factory.storage_days)
        write_processing_float(&out.state, c + 0x188, factory.coefficients.offset)
        write_processing_float(&out.state, c + 0x18c, factory.coefficients.divisor)
    }
    for i in 0..<state_header_size { out.state[i] = state_header[i] }
    write_state_u16(&out.state, state_checksum_offset, state_crc(Array(out.state[state_header_size..<(state_header_size + configuration_size - 2)])))
    out.accepted = true
    return out
}

func activation_day_from_start(_ start: UInt32) -> Int32 {
    return start > 94694400 ? Int32((start - 94694400) / 86400) : 0
}
