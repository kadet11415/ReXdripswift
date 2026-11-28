// Libre2NumericPipeline.swift
//
// Port of Juggluco libre2_imp/processing/numeric_pipeline.hpp — the core
// `evaluate_numeric(trend, history, p, previous)`. Faithful 1:1 port of the
// C++; assembles the Ш3 (calibrate_raw_records / corrections / scan_curve) and
// Ш4 (filter_calibrated_history / combine_current_projections /
// current_quality / merge_reported_history) building blocks.

import Foundation

/// The native numeric evaluation (0x…): unpacks the raw records, calibrates
/// them, projects trend/history, applies the current-quality gate, the
/// warmup/wear gate, and produces the reported glucose + history.
func evaluate_numeric(trend: [UInt16], history: [UInt16], p: NumericParameters, previous: NumericState) -> NumericResult {
    var r = NumericResult()
    r.reference = p.reference
    r.trend_raw = trend
    r.history_count = UInt16(min(31, p.history_last_valid_index > 1 ? Int(p.history_last_valid_index) - 1 : 0))
    r.history_raw = history
    calibrate_raw_records(count: 16, radius: 3, output: &r.trend_temperature, raw: &r.trend_raw, glucose: &r.trend_glucose, parameters: p.calibration)
    calibrate_raw_records(count: 32, radius: 1, output: &r.history_temperature, raw: &r.history_raw, glucose: &r.history_glucose, parameters: p.calibration)
    var tq = [UInt16](repeating: 0, count: 16)
    var hq = [UInt16](repeating: 0, count: 32)
    for i in 0..<16 { tq[i] = r.trend_raw[5 * i + 4] }
    for i in 0..<32 { let sv = r.history_raw[5 * i + 4]; r.history_source_status[i] = sv; hq[i] = sv }
    let latest: UInt32 = p.history_last_valid_index >= p.history_first_index ? UInt32(p.history_last_valid_index) - UInt32(p.history_first_index) : 0
    if reject_history_changes(r.history_glucose, hq, last: latest) {
        r.input_rejected = true
        r.quality = 0x400
        r.rate_quality = 0x8000
        r.history_count = 0
        r.state.minute = p.age
        r.state.rate_quality = r.rate_quality
        return r
    }
    let new_first: UInt32 = p.new_history_first_index != 0 ? UInt32(p.new_history_first_index) : UInt32(p.history_first_index)
    r.reference = refresh_reference_anchors(glucose: r.history_glucose, flags: hq, prepared_first: new_first, source_offset: UInt32(p.history_source_offset), saved: p.reference)
    let reference = reference_glucose(saved: r.reference)
    let early = (p.feature_bits & 4) != 0
    let late = (p.feature_bits & 8) != 0
    for i in 0..<32 {
        if Int(p.history_first_index) + i > Int(p.history_last_valid_index) { break }
        let index = UInt16((Int(p.history_first_index) + i) & 0xffff)
        let age = UInt16(15 * Int(index) & 0xffff)
        var correction = hq[i] != 0 ? 0 : early_signal_correction(history_index: index, current: reference, history: r.history_glucose[i], enabled: early)
        correction = age_correction(age: age, enabled: early) + correction
        r.history_correction[i] = late_age_correction(age: age, enabled: late) + correction
    }
    var correction: Float = 0
    if latest < 32 && hq[Int(latest)] == 0 {
        correction = early_signal_correction(history_index: p.history_last_valid_index, current: reference, history: r.history_glucose[Int(latest)], enabled: early)
    }
    correction = age_correction(age: p.age, enabled: early) + correction
    r.current_correction = late_age_correction(age: p.age, enabled: late) + correction
    r.filtered_history = filter_calibrated_history(r.history_glucose, hq)
    for i in (Int(p.current_history_index) + 1)..<32 { r.filtered_history[i] = TemporalSample(glucose: 0, status: 0x8000, reserved: 0) }
    for i in 0...Int(p.current_history_index) where i < 32 {
        if r.filtered_history[i].status == 0 { r.history_raw[5 * i + 4] = 0 }
        else { r.history_raw[5 * i + 4] |= r.filtered_history[i].status }
    }
    let gap: UInt16 = previous.minute != 0 ? UInt16((Int(p.age) - Int(previous.minute)) & 0xffff) : 0xffff
    let clock: UInt32 = p.elapsed_minutes == 0xFFFFFFFF ? UInt32(p.age) : p.elapsed_minutes
    r.current = combine_current_projections(trend: r.trend_glucose, tflags: tq, history: r.filtered_history, age: UInt32(p.age), trend_index: Int(p.current_trend_index), history_index: Int(p.current_history_index), previous_glucose: p.blend_previous_current ? previous.filtered_glucose : 0, previous_rate: previous.filtered_rate, gap: gap, correction: r.current_correction, previous_rate_quality: previous.rate_quality)
    let eligible = eligible_input_window(history: true, latest_index: UInt32(p.current_history_index), sensor_minute: p.age, elapsed_minute: clock, wear_minutes: p.wear_minutes)
    let quality = current_quality(trend: r.trend_glucose, tflags: tq, history: r.filtered_history, age: UInt32(p.age), ti: Int(p.current_trend_index), hi: Int(p.current_history_index), require_history_quality: eligible.last > eligible.first)
    r.quality = quality.glucose_status
    if !(r.current.filtered_glucose > 0) { r.quality |= 0x8000 }
    r.quality |= tq[Int(p.current_trend_index)]
    r.rate_quality = quality.rate_disagreement
    for i in 0..<3 { if quality.rate_status[i] != 0x8000 { r.rate_quality |= quality.rate_status[i] } }
    if eligible.last > eligible.first { r.rate_quality |= quality.rate_status[3] }
    if r.quality != 0 { r.rate_quality = 0x8000 }
    if r.rate_quality != 0 { r.current.filtered_rate = 0; r.current.reported_rate = 0 }
    if r.quality != 0 { r.current.filtered_glucose = 0 }
    r.reported_glucose = r.quality != 0 ? 0 : scan_curve(input: r.current.filtered_glucose)
    r.trend_raw[5 * Int(p.current_trend_index) + 4] |= r.quality
    r.glucose = r.quality != 0 ? 0 : round_reported_glucose(r.reported_glucose, maximum: p.maximum, minimum: p.minimum)
    r.secondary_glucose = r.quality != 0 ? 0 : round_unclipped_glucose(r.reported_glucose)
    r.reported_rate = r.current.reported_rate
    r.display_range_valid = r.glucose >= p.minimum && r.glucose <= p.maximum
    if !r.display_range_valid { r.reported_rate = 0; r.current.reported_rate = 0; r.current.filtered_rate = 0; r.rate_quality |= 0x8000 }
    r.arrow = r.display_range_valid ? trend_arrow(r.reported_rate) : 0
    r.range_category = r.quality != 0 ? 0 : projected_range_category(glucose: r.reported_glucose, rate: r.reported_rate, displayed: r.glucose, quality: quality.rate_disagreement, low: p.low, high: p.high)
    let temperature = r.trend_temperature[Int(p.current_trend_index) * 5 + 1]
    if r.quality == 0 && temperature > 0 && temperature < 50 { r.temperature_tenths = UInt16(Int64((Double(temperature * 10)).rounded())) }
    r.rate_hundredths = Int16(Int64((Double(r.reported_rate * 100)).rounded()))
    if clock < UInt32(p.warmup_minutes) {
        r.quality |= 0x8000
        r.rate_quality = 0x8000
        r.glucose = 0
        r.secondary_glucose = 0
        r.rate_hundredths = 0
        r.arrow = 0
        r.range_category = 0
        r.temperature_tenths = 999
        r.display_range_valid = false
        r.current.filtered_glucose = 0
        r.current.filtered_rate = 0
    }
    r.state.minute = p.age
    r.state.filtered_glucose = r.current.filtered_glucose
    r.state.filtered_rate = r.current.filtered_rate
    r.state.rate_quality = r.rate_quality
    let reported_index: UInt32 = p.history_output_delay_minutes == 2 ? UInt32(p.history_last_valid_index) : (UInt32(p.age) < UInt32(p.history_output_delay_minutes) ? 0 : (UInt32(p.age) - UInt32(p.history_output_delay_minutes)) / 15)
    let first: UInt32 = reported_index > 31 ? reported_index - 31 : 1
    let limits = HistoryReportLimits(enabled: true, first_elapsed: Int64(clock) - Int64(p.age) + 15 * Int64(first), warmup: p.warmup_minutes, wear: p.wear_minutes)
    if r.history_count != 0 {
        r.state.history = merge_reported_history(previous: previous.history, history: r.filtered_history, correction: r.history_correction, raw_first_index: UInt32(p.history_first_index), output_first_index: first, maximum: p.maximum, minimum: p.minimum, is_scan: p.is_scan, output_count: UInt32(r.history_count), limits: limits)
    }
    return r
}
