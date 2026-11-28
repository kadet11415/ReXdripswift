// Libre2TemporalHistory.swift
//
// Port of Juggluco libre2_imp/processing/temporal_history.hpp — the historical
// projection mixture and the merge into the 31-slot persisted history.
// Faithful 1:1 port.

import Foundation

/// Native historical projection mixture: three projections + the filtered
/// measurement, then the additive correction and the scan curve.
func project_reported_history(history: [TemporalSample], correction: [Float]) -> [TemporalSample] {
    var values = [Float](repeating: 0, count: 40)
    var flags = [UInt16](repeating: 0x8000, count: 40)
    for i in 0..<32 { values[i + 2] = history[i].glucose; flags[i + 2] = history[i].status }
    let weights: [Float] = [94, 94, 92]
    var out = [TemporalSample](repeating: TemporalSample(), count: 31)
    for i in 0..<31 {
        var sum: Float = 0
        var weight: Float = 0
        for m in 0..<3 {
            let p = project_history(values, flags, i: i + 2, mode: m)
            if p.status == 0 { sum += p.glucose * weights[m]; weight += weights[m] }
        }
        if history[i].status == 0 { sum += history[i].glucose * 75; weight += 75 }
        if weight > 0 {
            out[i].glucose = scan_curve(input: sum / weight + correction[i])
            if out[i].glucose < 0 { out[i].glucose = 0 }
            out[i].status = 0
        } else {
            out[i].status = history[i].status | 0x8000
        }
    }
    return out
}

/// Merge the projected history into the 31-slot persisted block. Cached entries
/// are reused by timestamp (including nonzero quality); ffff is missing.
func merge_reported_history(previous: [PersistedHistory], history: [TemporalSample], correction: [Float], raw_first_index: UInt32, output_first_index: UInt32, maximum: UInt16 = 500, minimum: UInt16 = 40, is_scan: Bool = true, output_count: UInt32 = 31, limits: HistoryReportLimits = HistoryReportLimits()) -> [PersistedHistory] {
    _ = raw_first_index
    let projected = project_reported_history(history: history, correction: correction)
    var out = [PersistedHistory](repeating: PersistedHistory(), count: 31)
    for i in 0..<31 {
        let index = output_first_index + UInt32(i)
        let minute = UInt16(15 * index)
        out[i] = PersistedHistory(glucose: 0, quality: 0xffff, minute: minute, filtered_glucose: 0)
        if UInt32(i) >= output_count { continue }
        var reused = false
        for p in previous {
            if p.minute == minute && (p.quality != 0xffff || (!is_scan && UInt32(i) + 1 < output_count)) { out[i] = p; reused = true; break }
        }
        if reused { continue }
        out[i] = PersistedHistory(glucose: 0, quality: 0xffff, minute: minute, filtered_glucose: 0)
        if !is_scan && UInt32(i) + 1 < output_count { continue }
        let elapsed = limits.first_elapsed + 15 * Int64(i)
        if limits.enabled && (elapsed < Int64(limits.warmup) || elapsed > Int64(limits.wear)) { out[i].quality = projected[i].status | 0x8000; continue }
        let r = projected[i]
        out[i].quality = r.status
        out[i].filtered_glucose = r.glucose
        if r.status == 0 { out[i].glucose = round_reported_glucose(r.glucose, maximum: maximum, minimum: minimum) }
    }
    return out
}
