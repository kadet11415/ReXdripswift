// Libre2TemporalComponents.swift
//
// Port of Juggluco libre2_imp/processing/temporal_components.hpp — the
// least-squares history fit, reference-glucose, projection, filtering and
// rounding used by the numeric pipeline. Faithful 1:1 port; C++ `float` ->
// `Float`. `std::bit_cast<float>(bits & 0x7fffffff)` -> `abs`, `bits ^ 0x80000000`
// -> unary `-` (exact for finite values).

import Foundation

/// A least-squares fit over a history window (native 0x21c1f4).
func fit_history_window(_ v: [Float], _ q: [UInt16], index: Int, mode: Int) -> TemporalFit {
    var r = TemporalFit()
    if mode < 0 || mode > 2 { return r }
    let first = max(0, index + mode - 2)
    let last = min(index + mode, 36)
    var j = first
    var coordinate = mode == 0 ? -30 : (mode == 1 ? -15 : 0)
    while j <= last {
        if q[j] == 0 {
            let x = Float(coordinate)
            r.sum_x += x
            r.sum_xx += Float(Int32(coordinate) * Int32(coordinate))
            r.sum_y += v[j]
            r.sum_xy += x * v[j]
            r.count += 1
            r.status |= q[j]
        }
        j += 1
        coordinate += 15
    }
    r.inverse_determinant = Float(r.count) * r.sum_xx - r.sum_x * r.sum_x
    if r.inverse_determinant != 0 { r.inverse_determinant = 1 / r.inverse_determinant }
    r.slope = (Float(r.count) * r.sum_xy - r.sum_x * r.sum_y) * r.inverse_determinant
    r.intercept = (r.sum_y * r.sum_xx - r.sum_xy * r.sum_x) * r.inverse_determinant
    if r.count < 2 { r.status |= 0x8000 }
    else { r.weight = mode == 1 ? (r.count == 2 ? 3 : 4) : (r.count == 2 ? 0.5 : 1) }
    if r.slope > 5.5 || r.slope < -5 { r.weight = 0 }
    return r
}

/// Weighted reference glucose from the three saved anchors (clamped [97,125]).
func reference_glucose(saved: [Float]) -> Float {
    let weights = [11, 6, 1]
    var sum: Float = 0
    var denominator = 0
    for i in 0..<3 {
        if saved[i] != libre2_sentinel {
            sum += Float(weights[i]) * saved[i]
            denominator += weights[i]
        }
    }
    if denominator == 0 { return 0 }
    var value = sum / Float(denominator)
    if value < 97 { value = 97 }
    if value > 125 { value = 125 }
    return value
}

/// Blending weights between previous and current estimate (gap-based table).
func temporal_filter_weights(gap: UInt32) -> FilterWeights {
    let p: [Int16] = [120, 105, 91, 78, 66, 55, 45, 36, 28, 21, 15, 10, 6, 3, 1, 0]
    if gap == 0 { return FilterWeights(current: 0, previous: 1) }
    if gap >= 16 { return FilterWeights(current: 1, previous: 0) }
    let n = Float(p[Int(gap)])
    let d = n + 120
    return FilterWeights(current: 120 / d, previous: n / d)
}

/// Project one sample from three neighbours (lags/spacing in 15-min units).
func project_three_samples(r: inout ProjectionResult, q: [UInt16], v: [Float], i: Int, lag1: Int8, lag2: Int8, spacing: Int8, c1: Float, c2: Float) {
    let a = i - Int(lag1 / spacing)
    let b = i - Int(lag2 / spacing)
    r.status = q[i] | q[a] | q[b]
    if r.status != 0 { r.glucose = 0; return }
    let current = v[i]
    var correction: Float = 0
    if current >= 18 && current < 500 {
        let delta = (current - v[b]) * (c2 / Float(lag2)) + (current - v[a]) * (c1 / Float(lag1))
        let limit = current < 55 ? ((current - 18) * 40) / 37 : (current < 160 ? 40 : ((500 - current) * 40) / 340)
        let magnitude = abs(delta)
        correction = magnitude < limit ? magnitude : limit
        if delta < 0 { correction = -correction }
    }
    r.glucose = correction + current
}

func project_trend(_ v: [Float], _ q: [UInt16], i: Int, mode: Int) -> ProjectionResult {
    var r = ProjectionResult()
    if mode == 0 { project_three_samples(r: &r, q: q, v: v, i: i, lag1: 15, lag2: 6, spacing: 1, c1: 14, c2: 6) }
    else if mode == 1 { project_three_samples(r: &r, q: q, v: v, i: i, lag1: 7, lag2: 2, spacing: 1, c1: 12, c2: 4) }
    else if mode == 2 { project_three_samples(r: &r, q: q, v: v, i: i, lag1: 12, lag2: 4, spacing: 1, c1: 13, c2: 7) }
    return r
}

func project_history(_ v: [Float], _ q: [UInt16], i: Int, mode: Int) -> ProjectionResult {
    var r = ProjectionResult()
    if mode == 0 { project_three_samples(r: &r, q: q, v: v, i: i, lag1: -15, lag2: 15, spacing: 15, c1: 0.53, c2: 14.33) }
    else if mode == 1 { project_three_samples(r: &r, q: q, v: v, i: i, lag1: -15, lag2: -30, spacing: 15, c1: 15.89, c2: -1.21) }
    else if mode == 2 { project_three_samples(r: &r, q: q, v: v, i: i, lag1: 15, lag2: 30, spacing: 15, c1: 14.77, c2: -3.24) }
    return r
}

/// Filter the calibrated history into TemporalSamples (32) with status.
func filter_calibrated_history(_ v: [Float], _ q: [UInt16]) -> [TemporalSample] {
    var padded = [Float](repeating: 0, count: 40)
    var quality = [UInt16](repeating: 0x8000, count: 40)
    for i in 0..<32 {
        padded[i + 2] = v[i]
        quality[i + 2] = q[i] | (v[i] > 0 ? 0 : 0x8000)
    }
    var result = [TemporalSample](repeating: TemporalSample(), count: 32)
    for i in 0..<32 {
        let a = fit_history_window(padded, quality, index: i + 2, mode: 0)
        let b = fit_history_window(padded, quality, index: i + 2, mode: 1)
        let c = fit_history_window(padded, quality, index: i + 2, mode: 2)
        let bridge_weight: Float = (a.status == 0 && c.status == 0 && (a.weight > 0 || c.weight > 0)) ? 4 : 0
        let bridge = (a.intercept + c.intercept) * 0.5
        let denominator = (a.weight + b.weight + c.weight) + bridge_weight
        let numerator = (a.intercept * a.weight + b.intercept * b.weight + c.intercept * c.weight) + bridge * bridge_weight
        let slopes = [a.slope, b.slope, c.slope, (a.slope + c.slope) * 0.5]
        let weights = [a.weight, b.weight, c.weight, bridge_weight]
        var any = false
        var lo: Float = 0
        var hi: Float = 0
        for j in 0..<4 {
            if weights[j] > 0 {
                if !any { lo = slopes[j]; hi = slopes[j]; any = true }
                else { if slopes[j] < lo { lo = slopes[j] }; if slopes[j] > hi { hi = slopes[j] } }
            }
        }
        let glucose = denominator > 0 ? numerator / denominator : 0
        let valid = glucose > 0 && !(any && hi - lo > 5)
        result[i].status = valid ? 0 : (q[i] | 0x8000)
        result[i].glucose = valid ? glucose : 0
    }
    return result
}

/// Early historical signal-change check (0x23428c). Reject if the running
/// mean absolute change above a four-slot ring exceeds 10.
func reject_history_changes(_ v: [Float], _ q: [UInt16], last: UInt32) -> Bool {
    var ring = [Float](repeating: libre2_sentinel, count: 4)
    var first = -1
    var previous = -1
    var n = 0
    let end = min(32, Int(last) + 1)
    for i in 0..<end {
        if q[i] != 0 { continue }
        if first < 0 { first = i }
        if previous >= 0 && i - previous <= 4 {
            let delta = v[i] - v[previous]
            let magnitude = abs(delta)
            ring[n % 4] = magnitude / Float(15 * (i - previous))
            n += 1
        }
        previous = i
        if i < first + 7 { continue }
        var sum: Float = 0
        var count = 0
        for r in ring { if r != libre2_sentinel { sum += r; count += 1 } }
        if count > 0 && sum / Float(count) > 10 { return true }
    }
    return false
}

/// Round to a (possibly out-of-range) reported uint16.
func round_unclipped_glucose(_ v: Float) -> UInt16 {
    let rounded = Int64((Double(v)).rounded())
    if rounded < 0 { return 0 }
    return UInt16(Int(rounded) & 0xffff)
}

/// Round + clamp the reported glucose (below/above the valid range).
func round_reported_glucose(_ v: Float, maximum: UInt16, minimum: UInt16) -> UInt16 {
    let n = round_unclipped_glucose(v)
    if n < minimum { return minimum - 1 }
    return n > maximum ? maximum + 1 : n
}
