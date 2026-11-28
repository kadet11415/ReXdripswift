// Libre2TemporalCurrent.swift
//
// Port of Juggluco libre2_imp/processing/temporal_current.hpp — the current
// glucose/rate projection mixture and quality gating. Faithful 1:1 port.
// The 15-entry coefficient/weight tables are verbatim from the C++.

import Foundation

// --- 15-entry tables (verbatim from temporal_current.hpp) -------------------
let current_projection_far: [Float] = [-3.24, -3.37, -4.01, -5.83, -6.44, -6.08, -7.38, -7.47, -7.64, -6.9, -6.52, -5.67, -3.82, -4.63, -5.73]
let current_projection_near: [Float] = [16.77, 17.46, 18.67, 20.93, 22.33, 22.74, 24.39, 25.08, 25.57, 25.34, 25.99, 25.34, 24.11, 25.51, 27.06]
let history_rate_far: [Float] = [-0.324, -0.337, -0.401, -0.583, -0.644, -0.608, -0.738, -0.747, -0.764, -0.69, -0.652, -0.567, -0.382, -0.463, -0.573]
let history_rate_near: [Float] = [1.477, 1.546, 1.667, 1.893, 2.033, 2.074, 2.239, 2.308, 2.357, 2.334, 2.399, 2.334, 2.211, 2.351, 2.506]
let history_glucose_weight: [Int16] = [92, 91, 91, 90, 89, 88, 88, 87, 86, 85, 85, 84, 83, 82, 82]
let history_rate_weight: [Int16] = [92, 91, 91, 90, 89, 88, 88, 87, 86, 86, 85, 83, 83, 82, 82]

/// Final rate compression (double arithmetic in the middle branch).
func compress_rate(_ rate: Float) -> Float {
    let magnitude = abs(rate)
    if magnitude <= 1.25 { return 0.8 * rate }
    if magnitude >= 2 { return rate }
    let result = Float((Double(magnitude) - 1.25) * 1.3333333730697632 + 1.0)
    return rate < 0 ? -result : result
}

func trend_arrow(_ rate: Float) -> UInt32 {
    return rate < -2 ? 1 : (rate < -1 ? 2 : (rate <= 1 ? 3 : (rate <= 2 ? 4 : 5)))
}

func glucose_range_category(glucose: UInt16, quality: UInt16, low: UInt16, high: UInt16, initial: UInt32 = 3) -> UInt32 {
    if quality != 0 { return 0 }
    if glucose < low { return 1 }
    if glucose > high { return 5 }
    return initial
}

func projected_range_category(glucose: Float, rate: Float, displayed: UInt16, quality: UInt16, low: UInt16, high: UInt16) -> UInt32 {
    let rounded = Int64((Double(rate * 15 + glucose)).rounded())
    let future = Int16(bitPattern: UInt16(Int(rounded) & 0xffff))
    let initial: UInt32 = Int(future) < Int(low) ? 2 : (Int(future) > Int(high) ? 4 : 3)
    return glucose_range_category(glucose: displayed, quality: 0, low: low, high: high, initial: quality != 0 ? 0 : initial)
}

/// Rate / quality qualification of the current projection.
func current_quality(trend: [Float], tflags: [UInt16], history: [TemporalSample], age: UInt32, ti: Int, hi: Int, require_history_quality: Bool = true) -> CurrentQuality {
    var q = CurrentQuality()
    let lag1 = [15, 7, 12]
    let lag2 = [6, 2, 4]
    let c1: [Float] = [0.217, 1.054, 0.634]
    let c2: [Float] = [1.02, 0.169, 0.585]
    for m in 0..<3 {
        if ti < lag1[m] || ti < lag2[m] { q.rate_status[m] = 0x8000 }
        else {
            q.rate_status[m] = tflags[ti] | tflags[ti - lag1[m]] | tflags[ti - lag2[m]]
            if q.rate_status[m] == 0 {
                q.rate[m] = (trend[ti] - trend[ti - lag2[m]]) * (c2[m] / Float(lag2[m])) + (trend[ti] - trend[ti - lag1[m]]) * (c1[m] / Float(lag1[m]))
            }
        }
        if q.rate_status[m] == 0 && (q.rate[m] < -5 || q.rate[m] > 5.5) { q.rate_status[m] = 0x8000 }
    }
    if hi < 2 { q.rate_status[3] = 0x8000 }
    else {
        q.rate_status[3] = history[hi].status | history[hi - 1].status | history[hi - 2].status
        if q.rate_status[3] != 0 { q.rate_status[3] = 0x8000 }
        if q.rate_status[3] == 0 {
            q.rate[3] = (history[hi].glucose - history[hi - 1].glucose) * (history_rate_near[Int(age % 15)] / 15) + (history[hi].glucose - history[hi - 2].glucose) * (history_rate_far[Int(age % 15)] / 30)
        }
        if q.rate_status[3] == 0 && (q.rate[3] < -5 || q.rate[3] > 5.5) { q.rate_status[3] = 0x8000 }
    }
    var any = false
    var lo: Float = 0
    var hi_rate: Float = 0
    for i in 0..<4 {
        if q.rate_status[i] == 0 {
            if !any { lo = q.rate[i]; hi_rate = q.rate[i]; any = true }
            else { if q.rate[i] < lo { lo = q.rate[i] }; if q.rate[i] > hi_rate { hi_rate = q.rate[i] } }
        }
    }
    let spread = hi_rate - lo
    q.rate_disagreement = (any && spread > 3) ? 0x8000 : 0
    q.glucose_status = ((!any || spread > 6) ? 0x8000 : 0) | (require_history_quality ? q.rate_status[3] : 0)
    return q
}

/// Combine trend + history projections into the current estimates.
func combine_current_projections(trend: [Float], tflags: [UInt16], history: [TemporalSample], age: UInt32, trend_index: Int, history_index: Int, previous_glucose: Float, previous_rate: Float, gap: UInt16, correction: Float, previous_rate_quality: UInt16 = 0) -> CurrentEstimates {
    var tv = [Float](repeating: 0, count: 48)
    var hv = [Float](repeating: 0, count: 48)
    var tq = [UInt16](repeating: 0x8000, count: 48)
    var hq = [UInt16](repeating: 0x8000, count: 48)
    for i in 0..<16 { tv[i + 15] = trend[i]; tq[i + 15] = tflags[i] }
    for i in 0..<32 { hv[i + 2] = history[i].glucose; hq[i + 2] = history[i].status }
    let ti = trend_index + 15
    let hi = history_index + 2
    let phase = Int(age % 15)
    let quality = current_quality(trend: trend, tflags: tflags, history: history, age: age, ti: trend_index, hi: history_index)
    var hp = ProjectionResult()
    project_three_samples(r: &hp, q: hq, v: hv, i: hi, lag1: 30, lag2: 15, spacing: 15, c1: current_projection_far[phase], c2: current_projection_near[phase])
    var sum: Float = 0
    var weight: Float = 0
    var rsum: Float = 0
    var rweight: Float = 0
    let hw = Float(history_glucose_weight[phase])
    if hp.status == 0 { sum = hp.glucose * hw; weight = hw }
    if (hq[hi] | hq[hi - 1] | hq[hi - 2]) == 0 {
        let r = (hv[hi] - hv[hi - 1]) * (history_rate_near[phase] / 15) + (hv[hi] - hv[hi - 2]) * (history_rate_far[phase] / 30)
        if r >= -5 && r <= 5.5 { let w = Float(history_rate_weight[phase]); rsum = r * w; rweight = w }
    }
    let lag1 = [15, 7, 12]
    let lag2 = [6, 2, 4]
    let c1: [Float] = [0.217, 1.054, 0.634]
    let c2: [Float] = [1.02, 0.169, 0.585]
    let rw: [Float] = [91, 90, 91]
    for m in 0..<3 {
        let projected = project_trend(tv, tq, i: ti, mode: m)
        if projected.status == 0 && quality.rate_status[m] == 0 { sum += projected.glucose * 91; weight += 91 }
        if (tq[ti] | tq[ti - lag1[m]] | tq[ti - lag2[m]]) == 0 {
            let r = (tv[ti] - tv[ti - lag2[m]]) * (c2[m] / Float(lag2[m])) + (tv[ti] - tv[ti - lag1[m]]) * (c1[m] / Float(lag1[m]))
            if r >= -5 && r <= 5.5 { rsum += r * rw[m]; rweight += rw[m] }
        }
    }
    if tq[ti] == 0 { sum += tv[ti] * 10; weight += 10 }
    var r = CurrentEstimates()
    if weight > 0 { r.projected_glucose = sum / weight + correction }
    if rweight > 0 { r.projected_rate = rsum / rweight }
    let w = temporal_filter_weights(gap: UInt32(gap))
    r.filtered_glucose = previous_glucose > 0 ? w.previous * previous_glucose + w.current * r.projected_glucose : r.projected_glucose
    r.filtered_rate = previous_glucose > 0 && previous_rate_quality == 0 ? w.previous * previous_rate + w.current * r.projected_rate : r.projected_rate
    r.reported_rate = compress_rate(r.filtered_rate)
    return r
}
