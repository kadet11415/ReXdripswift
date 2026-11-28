// Libre2PatchProfile.swift
//
// Port of Juggluco libre2_imp/processing/patch_profile.hpp — wear-minute
// constants and the generation/type helpers. Faithful 1:1 port.

import Foundation

let minutes_per_day = 24 * 60
let libre_wear_minutes = 14 * minutes_per_day
let libre_plus_wear_minutes = 15 * minutes_per_day

func libre_security_generation(_ type: UInt8) -> Int32 {
    switch type >> 4 {
    case 3: return (type & 15) < 9 ? 1 : 2
    case 7: return (type & 15) < 4 ? 1 : 2
    default: return 0
    }
}

func encrypted_scan_only(_ type: UInt8) -> Bool {
    return type >= 3 && type <= 15
}

func classic_payload_cipher(_ type: UInt8) -> Bool {
    return (type >= 0x30 && type <= 0x38) || (type >= 0x70 && type <= 0x78)
}

func nominal_wear_minutes(_ type: UInt8) -> UInt16 {
    switch type {
    case 4, 0x31, 0x36, 0x3a, 0x71, 0x7a: return UInt16(libre_plus_wear_minutes)
    case 6, 0x32, 0x37, 0x3b, 0x72, 0x7b: return UInt16(21 * minutes_per_day)
    case 0x33: return UInt16(30 * minutes_per_day)
    case 5, 0x34, 0x38, 0x3c, 0x74, 0x7c: return UInt16(10 * minutes_per_day)
    default: return UInt16(libre_wear_minutes)
    }
}

struct PatchMetadata {
    var family: UInt32 = 0
    var activation_command: UInt8 = 0
    var warmup_minutes: UInt32 = 0
    var wear_minutes: UInt32 = 0
}

func patch_metadata(_ info: [UInt8]) -> PatchMetadata {
    let type = info[2]
    let family = Int(type >> 4)
    let signed_activation = encrypted_scan_only(type) || classic_payload_cipher(type)
    var m = PatchMetadata()
    m.family = (family == 3 || family == 7) ? UInt32(family) : 0
    m.activation_command = signed_activation ? 0xa1 : 0xa0
    m.warmup_minutes = 60
    m.wear_minutes = UInt32(nominal_wear_minutes(type))
    return m
}
