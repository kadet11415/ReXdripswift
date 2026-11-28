// Libre2ReferenceCache.swift
//
// Port of Juggluco libre2_imp/processing/reference_cache.hpp — the reference
// anchor refresh (native 0x23428c) and the compact factory-history cache
// (320 samples) written into the configuration. Faithful 1:1 port.

import Foundation

/// Refresh the three reference anchors (history indices 3,4,5 -> 45/60/75 min),
/// retaining them after they leave the window.
func refresh_reference_anchors(glucose: [Float], flags: [UInt16], prepared_first: UInt32, source_offset: UInt32, saved: [Float]) -> [Float] {
    var out = saved
    for i in Int(prepared_first)..<6 {
        if i < 3 { continue }
        let slot = Int(source_offset) + i - Int(prepared_first)
        if slot < 32 { out[i - 3] = flags[slot] != 0 ? libre2_sentinel : glucose[slot] }
    }
    return out
}

/// Native 0x225390: 320 compact factory-glucose samples, indexed in 15-min
/// slots. ff denotes a gap; the signed-word addition precedes byte clipping.
func cache_factory_history(_ c: inout [UInt8], glucose: Int16, index: UInt16, quality: UInt16 = 0) {
    if index == 0 { return }
    let previous = read_state_u16(c, 0x32)
    if index > previous {
        for i in (Int(previous) + 1)..<Int(index) { c[0x40 + (i - 1) % 320] = 0xff }
        write_state_u16(&c, 0x32, index)
    }
    let shifted = Int16(bitPattern: UInt16(bitPattern: glucose) &+ 128)
    c[0x40 + (Int(index) - 1) % 320] = quality != 0 ? 0xff : UInt8(max(0, min(Int(shifted), 254)))
}

/// Core updates cover new indices only (source flags immediately after
/// calibration, before historical fitting changes their working status).
func cache_new_factory_history(_ c: inout [UInt8], glucose: [Float], flags: [UInt16], first: UInt32, last: UInt32) {
    let previous = read_state_u16(c, 0x32)
    for i in 0..<32 where first + UInt32(i) <= last {
        if first + UInt32(i) > previous {
            let rounded = UInt16(Int64((Double(glucose[i])).rounded()))
            cache_factory_history(&c, glucose: Int16(bitPattern: rounded), index: UInt16((first + UInt32(i)) & 0xffff), quality: flags[i])
        }
    }
}
