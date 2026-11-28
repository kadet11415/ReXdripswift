// Libre2RecoveredComponents.swift
//
// Port of Juggluco libre2_imp/processing/recovered_components.hpp — the
// signal-calibration math that turns raw ADC/temperature records into
// calibrated glucose. Faithful 1:1 port:
//   C++ `float` -> `Float`, C++ `double` -> `Double`
//   `std::pow`/`std::log` (double overloads) -> `pow`/`log` on `Double`
//   `std::bit_cast<float>(bits & 0x7fffffff)` -> `Float(bitPattern:)`
// Float ops preserve the C++ statement ordering (native built with
// -ffp-contract=off, no fast-math). Array-based (records are 5-float +
// 5-uint16 layouts), matching the C++ pointer/index math.

import Foundation

/// The four signed factory parameters (entry 0x25e770), native order.
let native_factory_parameters: [Int32] = [-965071, 10500544, -1469174, 13193833]

/// Age-based correction. 0 unless 60 <= age <= 5760.
func age_correction(age: UInt16, enabled: Bool) -> Float {
    if !enabled || age < 60 || age > 5760 { return 0 }
    let exponent = -Int(age)
    let value = Float(80.0 * (pow(0x1.005b06p+0, Double(exponent)) - pow(0x1.00a80ap+0, Double(exponent))))
    return min(value, 8)
}

/// Entry 0x24fcd0. `history_index` in 15-minute units.
func early_signal_correction(history_index: UInt16, current: Float, history: Float, enabled: Bool) -> Float {
    if !enabled || !(current > 0) || !(current > history) { return 0 }
    var factor: Float = 0
    if history_index >= 4 && history_index <= 96 {
        factor = Float(Int(history_index)) / -96
        factor = (factor + 1) * 0.3
    }
    let correction = (current - history) * factor
    return correction < 36 ? correction : 36
}

/// Entry 0x2511c0; controlled by configuration byte 0x30, bit 3.
func late_age_correction(age: UInt16, enabled: Bool) -> Float {
    if !enabled || age < 11520 { return 0 }
    let capped = min(UInt(age), 24480)
    let scaled = Float(Int(capped) - 11520) * 15
    return 0 + scaled / 12960
}

func compensate_temperature(signal: Float, temperature: Float, coefficient_milli: UInt16, valid: Bool) -> Float {
    if !valid { return 0 }
    let base = pow(Double(UInt16(coefficient_milli)) / 1000.0, 32.5 - Double(temperature))
    return Float(Double(signal) * base)
}

func scan_curve(input: Float) -> Float {
    let x = input / 37.5
    let sixth = Float(pow(Double(x), 6.0))
    let fraction = (1 - sixth) / (sixth + 1)
    let shifted = fraction + 1
    let scaled = shifted * 0.49
    let slope = scaled + 1.02
    let product = slope * input
    return product - 4
}

/// Decode the 8-byte factory footer (physical meaning not established).
func decode_factory_footer(bytes: [UInt8]) -> FactoryFooter {
    var lower = Int(bytes[0])
    if bytes[4] & 2 != 0 { lower = -lower }
    return FactoryFooter(upper: Int16(bytes[1] | ((bytes[2] & 0x3f) << 8)),
                          lower: Int16(lower),
                          temperature_reference: UInt16((bytes[6] >> 4) | (bytes[7] << 4)))
}

/// Decode the 344-byte FRAM factory block.
func decode_factory_metadata(fram: [UInt8]) -> FactoryMetadata {
    func word(_ offset: Int) -> UInt16 {
        return UInt16(fram[offset]) | (UInt16(fram[offset + 1]) << 8)
    }
    let footer = Array(fram[0x150..<(0x150 + 8)])
    return FactoryMetadata(references: decode_factory_footer(bytes: footer),
                           index: (word(2) >> 3) & 1023,
                           factory_day: word(0x144),
                           correction_code: fram[2] & 7,
                           average_delta: fram[0x14e] & 31,
                           peak_delta: fram[0x14f] & 63)
}

/// Entry 0x25e770. Per-sensor divisor/offset from the 1023 table.
/// `parameters` are four signed integers (default: the native set).
func calculate_factory_coefficients(index: UInt16, adjustment_word: UInt16, correction_code: UInt8, parameters: [Int32] = native_factory_parameters) -> FactoryCoefficients {
    if index == 0 || index > 1023 { return FactoryCoefficients(divisor: 0, offset: 0) }
    let table = factory_lookup[Int(index) - 1]
    let p3 = Float(parameters[3]) / 10000000
    let p2 = Float(parameters[2]) / 1000
    let p1 = Float(parameters[1]) / 10000000
    let p0 = Float(parameters[0]) / 1000000
    var base = 1000 * table.sensitivity
    base = base * p1 + p0
    var intercept = Float(table.bias) * 250
    intercept = intercept * p3 + p2
    var adjustment: Float = 0
    if adjustment_word > 180 {
        adjustment = Float(Int(correction_code) * 2 * Int(adjustment_word - 180)) / 30000
        adjustment = min(adjustment, 0.1)
    }
    return FactoryCoefficients(divisor: (1 - adjustment) * base, offset: -intercept / base)
}

/// Entry 0x24b88d. The two configuration words are signed ADC reference values.
func normalize_raw_signal(sample: Float, upper: Int16, lower: Int16, status: UInt16) -> CalibratedSignal {
    if status != 0 { return CalibratedSignal(signal: 0, status: status) }
    if upper == lower { return CalibratedSignal(signal: 0, status: 0x8000) }
    let baseline = Float(lower)
    var st = status
    if !(sample > baseline) { st = 0x8000 }
    var value = (sample - baseline) * 65
    value *= 1000
    if !(sample > baseline) { value = 0 }
    return CalibratedSignal(signal: value / Float(Int(upper) - Int(lower)), status: st)
}

/// Entry 0x24f280. A zero divisor invalidates the record (including -0.f).
func apply_factory_calibration(signal: Float, offset: Float, divisor: Float, status: UInt16) -> CalibratedSignal {
    var st = status
    if divisor == 0 { st |= 0x8000 }
    if st != 0 { return CalibratedSignal(signal: 0, status: st) }
    let scaled = signal / divisor
    return CalibratedSignal(signal: scaled + offset, status: st)
}

/// Entry 0x24d73c. Existing errors suppress temperature; accepted interval [20,40].
func classify_temperature(temperature: Float, status: UInt16) -> RawTemperature {
    var st = status
    if st != 0 { return RawTemperature(temperature: 0, status: st) }
    if temperature > 40 { st |= 0x2000 }
    else if temperature < 20 { st |= 0x4000 }
    return RawTemperature(temperature: temperature, status: st)
}

/// Entry 0x24e465. Words 1 & 3 are signed ADC operands; word 4 is status.
func convert_raw_temperature(numerator_bits: UInt16, denominator_bits: UInt16, status: UInt16) -> RawTemperature {
    if status != 0 { return RawTemperature(temperature: 0, status: status) }
    let numerator = Int16(bitPattern: numerator_bits)
    let denominator = Int16(bitPattern: denominator_bits)
    if numerator <= 0 { return RawTemperature(temperature: 0, status: status | 0x1000) }
    if denominator == 0 { return RawTemperature(temperature: 0, status: status | 0x0800) }
    let scaled = 72500 * Float(numerator)
    let ratio = scaled / Float(denominator)
    let resistance = Double(ratio) - 1000.0
    if !(resistance > 0) { return RawTemperature(temperature: 0, status: status | 0x0800) }
    let x = log(resistance)
    let linear = 0.0001964561 * x + 0.0009180023
    let quadratic = 7.061775e-7 * x * x + linear
    let cubic = 5.283566e-8 * x * x * x + quadratic
    let temperature = Float(1.0 / cubic - 273.15)
    var st = status
    if temperature < 0 || temperature > 50 { st |= 0x0800 }
    return RawTemperature(temperature: temperature, status: st)
}

/// Entry 0x24e465: record words carry five floats / five uint16 each.
/// count + 2*radius must be <= 34 (observed shapes 16/3 and 32/1).
func smooth_temperature_records(count: Int, radius: Int, output: inout [Float], input: inout [UInt16]) {
    var temperatures = [Float](repeating: 0, count: 34)
    var flags = [UInt16](repeating: 0x8000, count: 34)
    for i in 0..<count {
        temperatures[radius + i] = output[i * 5 + 3]
        flags[radius + i] = input[i * 5 + 4]
    }
    for i in 0..<count {
        var sum: Float = 0
        var valid = 0
        for j in i...(i + 2 * radius) {
            if flags[j] == 0 { sum += temperatures[j]; valid += 1 }
        }
        output[i * 5 + 3] = valid > 0 ? sum / Float(valid) : 0
    }
    for i in 0..<count {
        let status = input[i * 5 + 4]
        input[i * 5 + 4] = output[i * 5 + 3] > 0 ? (status & 0x87ff) : ((status & 0x6fff) | 0x8000)
    }
}

/// The trend preprocessor at 0x23428c, before its normalization calls.
func prepare_trend_signals(output: inout [Float], raw: inout [UInt16], average_delta: UInt8, peak_delta: UInt8) {
    var samples = [Int16](repeating: 0, count: 20)
    var flags = [UInt16](repeating: 0x8000, count: 20)
    for i in 0..<16 {
        samples[i + 2] = Int16(bitPattern: raw[i * 5])
        flags[i + 2] = raw[i * 5 + 4]
    }
    for i in 0..<16 {
        var count = 0
        var last = 0
        var pairs = 0
        var sum: Float = 0
        var delta_sum: Float = 0
        var status: UInt16 = 0
        for j in i..<(i + 5) {
            status |= flags[j]
            if flags[j] != 0 { continue }
            sum += Float(Int32(samples[j]))
            if count > 0 && last + 1 == j {
                let delta = abs(Float(Int32(samples[j]) - Int32(samples[last])))
                if delta > Float(Int(peak_delta) * 16) { status |= 8 }
                delta_sum += delta
                pairs += 1
            }
            last = j
            count += 1
        }
        let mean = count > 0 ? sum / Float(count) : 0
        if pairs > 0 && delta_sum / Float(pairs) > Float(Int(average_delta) * 16) { status |= 16 }
        if (status & 24) == 0 && mean != 0 { status = 0 }
        output[i * 5] = status != 0 ? 0 : mean
        raw[i * 5 + 4] = status
    }
}

func prepare_history_signals(count: Int, output: inout [Float], raw: [UInt16]) {
    for i in 0..<count {
        output[i * 5] = Float(Int16(bitPattern: raw[i * 5]))
    }
}

/// Six identified native stages, before later scan/stream filtering/rounding.
func calibrate_prepared_records(count: Int, radius: Int, output: inout [Float], raw: inout [UInt16], glucose: inout [Float], parameters: CalibrationParameters) {
    for i in 0..<count {
        let o = i * 5
        let signal = normalize_raw_signal(sample: output[o], upper: parameters.adc_upper, lower: parameters.adc_lower, status: raw[o + 4])
        output[o] = signal.signal
        raw[o + 4] = signal.status
        let temp = convert_raw_temperature(numerator_bits: raw[o + 1], denominator_bits: raw[o + 3], status: raw[o + 4])
        output[o + 1] = temp.temperature
        raw[o + 4] = temp.status
        let temp2 = classify_temperature(temperature: output[o + 1], status: raw[o + 4])
        output[o + 3] = temp2.temperature
        output[o + 4] = temp2.temperature
        raw[o + 4] = temp2.status
    }
    smooth_temperature_records(count: count, radius: radius, output: &output, input: &raw)
    for i in 0..<count {
        let o = i * 5
        output[o] = compensate_temperature(signal: output[o], temperature: output[o + 3], coefficient_milli: parameters.temperature_coefficient_milli, valid: raw[o + 4] == 0)
        let result = apply_factory_calibration(signal: output[o], offset: parameters.glucose.offset, divisor: parameters.glucose.divisor, status: raw[o + 4])
        glucose[i] = result.signal
        raw[o + 4] = result.status
    }
}

/// Entry: prepare (16/3 trend, else 32/1 history) then calibrate.
func calibrate_raw_records(count: Int, radius: Int, output: inout [Float], raw: inout [UInt16], glucose: inout [Float], parameters: CalibrationParameters) {
    if count == 16 {
        prepare_trend_signals(output: &output, raw: &raw, average_delta: parameters.signal_average_delta, peak_delta: parameters.signal_peak_delta)
    } else {
        prepare_history_signals(count: count, output: &output, raw: raw)
    }
    calibrate_prepared_records(count: count, radius: radius, output: &output, raw: &raw, glucose: &glucose, parameters: parameters)
}
