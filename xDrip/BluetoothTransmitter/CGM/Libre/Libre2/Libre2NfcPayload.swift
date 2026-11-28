// Libre2NfcPayload.swift
//
// Port of Juggluco libre2_imp/processing/nfc_payload.hpp — decode the
// 344-byte FRAM payload (factory block, trend/history rings, ages, pointers,
// CRC). Faithful 1:1 port.

import Foundation

enum NfcRecordFormat {
    case libre2
    case libre1
}

/// The decoded 344-byte FRAM: factory metadata plus the two vendor ring
/// buffers (16 x 5 trend, 32 x 5 history) and the age/pointer/checksum state.
struct NfcPayload {
    var trend = [UInt16](repeating: 0, count: 80)
    var history = [UInt16](repeating: 0, count: 160)
    var factory = FactoryMetadata()
    var fram_age: UInt16 = 0
    var footer_age: UInt16 = 0
    var phase: UInt8 = 0
    var trend_pointer: UInt8 = 0
    var history_pointer: UInt8 = 0
    var checksums_valid = false
    var pointers_valid = false

    var readable: Bool { return phase >= 2 && phase <= 4 }
    var final_readings: Bool { return footer_age != 0 && fram_age >= footer_age }
    var reading_age: UInt16 { return final_readings ? footer_age : fram_age }

    func reading_time(now: UInt32) -> UInt32 {
        return now - min(now, 60 * (UInt32(fram_age) - UInt32(reading_age)))
    }
}

func nfc_processing_minute(fram_age: UInt16, trend_pointer: UInt8) -> UInt16 {
    let a = Int(fram_age)
    return UInt16(a - (a - Int(trend_pointer)) & 15)
}

struct NfcRawCache {
    var trend = [UInt16](repeating: 0, count: 80)
    var history = [UInt16](repeating: 0, count: 160)
}

func nfc_raw_cache(_ payload: NfcPayload) -> NfcRawCache {
    var out = NfcRawCache()
    let minute = Int(nfc_processing_minute(fram_age: payload.reading_age,
                                           trend_pointer: payload.trend_pointer))
    let nt = min(minute, 16)
    let nh = min(minute < 2 ? 0 : (minute - 2) / 15, 32)
    let tstart = minute < 16 ? (16 - Int(payload.trend_pointer)) % 16 : 0
    let hstart = minute < 482 ? (32 - Int(payload.history_pointer)) % 32 : 0
    for i in 0..<nt {
        for j in 0..<5 { out.trend[5 * i + j] = payload.trend[5 * ((tstart + i) % 16) + j] }
    }
    for i in 0..<nh {
        for j in 0..<5 { out.history[5 * i + j] = payload.history[5 * ((hstart + i) % 32) + j] }
    }
    return out
}

/// Decode one 6-byte vendor record (the 39/46-bit packed thermistor+ADC).
func unpack_nfc_record(bytes: [UInt8], thermistor_reference: UInt16, format: NfcRecordFormat = .libre2) -> [UInt16] {
    var bits: UInt64 = 0
    for i in 0..<6 { bits |= UInt64(bytes[i]) << (8 * i) }
    let delta = Int((bits >> 38) & 0x1ff)
    let denominator = Int(thermistor_reference) + ((bits >> 47) != 0 ? -delta : delta)
    let high = UInt16((bits >> 14) & 0xc00)
    let low = UInt16((bits >> 14) & 0x3ff)
    let legacy = (format == .libre1)
    let e0 = UInt16(bits & 0x3fff)
    let e1 = UInt16((bits >> 26) & 0xfff)
    let e2: UInt16 = legacy ? (high != 0 ? high : low) : high
    let e4: UInt16 = legacy ? (high != 0 ? (low & 0x1ff) : 0) : low
    return [e0, e1, e2, UInt16(denominator & 0xffff), e4]
}

/// Decode the 344-byte FRAM: factory block + trend/history rings + the three
/// CRCs and pointer sanity.
func decode_nfc_payload(_ fram: [UInt8], format: NfcRecordFormat = .libre2) -> NfcPayload {
    var out = NfcPayload()
    out.factory = decode_factory_metadata(fram: fram)
    out.fram_age = read_state_u16(fram, 316)
    out.footer_age = read_state_u16(fram, 0x146)
    out.phase = fram[4]
    out.trend_pointer = fram[26]
    out.history_pointer = fram[27]
    let age = Int(out.reading_age)
    let lag = (age - Int(out.trend_pointer)) & 15
    out.pointers_valid = Int(out.trend_pointer) < 16 && Int(out.history_pointer) < 32 && lag <= min(age, 5)
    out.checksums_valid = true
    let starts = [0, 24, 320]
    let ends = [24, 320, 344]
    for i in 0..<3 {
        out.checksums_valid = out.checksums_valid && (state_crc(Array(fram[(starts[i] + 2)..<ends[i]])) == read_state_u16(fram, starts[i]))
    }
    if !out.pointers_valid { return out }
    func unpack(start: Int, count: Int, pointer: Int, records: inout [UInt16]) {
        for i in 0..<count {
            let offset = start + 6 * ((pointer + i) % count)
            let record = unpack_nfc_record(bytes: Array(fram[offset..<(offset + 6)]),
                                           thermistor_reference: out.factory.references.temperature_reference,
                                           format: format)
            for j in 0..<5 { records[5 * i + j] = record[j] }
        }
    }
    unpack(start: 28, count: 16, pointer: Int(out.trend_pointer), records: &out.trend)
    unpack(start: 124, count: 32, pointer: Int(out.history_pointer), records: &out.history)
    return out
}
