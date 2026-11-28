// Libre2FactoryActivation.swift
//
// Port of Juggluco libre2_imp/processing/factory_activation.hpp —
// derive_factory_activation (0x221ecc native). Faithful 1:1 port.

import Foundation

struct FactoryActivation {
    var activation_day: Int16 = 0
    var storage_days: UInt16 = 0
    var coefficients = FactoryCoefficients()
}

/// Native 0x221ecc: derive the storage days and factory coefficients for a
/// sensor activated on a given Unix day.
func derive_factory_activation(metadata: FactoryMetadata,
                               unix_seconds: UInt32,
                               profile: [Int32] = native_factory_parameters) -> FactoryActivation {
    let day = Int(unix_seconds / 86400) - 15706
    var out = FactoryActivation()
    out.activation_day = Int16(bitPattern: UInt16(day & 0xffff))
    if Int(out.activation_day) > Int(metadata.factory_day) {
        out.storage_days = UInt16(Int(out.activation_day) - Int(metadata.factory_day))
    }
    out.coefficients = calculate_factory_coefficients(index: metadata.index,
                                                      adjustment_word: out.storage_days,
                                                      correction_code: metadata.correction_code,
                                                      parameters: profile)
    return out
}
