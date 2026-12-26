// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from JugglucoNG SibionicsGs3ReadingTime.kt.
//
// GS3 reading timestamps and the clock-step (anchor) handling: the sensor counts
// records in ages, so a reading's wall-clock time is derived from a stored anchor
// (anchorMs + index * RECORD_INTERVAL_MS). When the sensor's clock steps forward or
// backward on a new live record, the anchor is re-based and a clock boundary is
// recorded so backfilled/revised records keep their original timeline.
import Foundation

/// One GS3 reading with its resolved timestamp.
struct GS3Reading: Equatable, Sendable {
    let index: Int
    let sampleMs: Int64
    let autoMgdl: Float
    var rawMgdl: Float = .nan
    var tempC: Float = 0
    var trend: GS3Trend = .notDetermined

    var hasAuto: Bool { autoMgdl.isFinite && autoMgdl > 0 }
    var hasRaw: Bool { rawMgdl.isFinite && rawMgdl > 0 }
    var storedAutoMgdl: Float { hasAuto ? autoMgdl : 0 }
    var storedRawMgdl: Float { hasRaw ? rawMgdl : 0 }
}

/// A clock boundary: from `minIndex` onward, `anchorMs` applies.
struct GS3ClockBoundary: Equatable, Sendable, Codable {
    let minIndex: Int
    let anchorMs: Int64
}

/// The resolved anchor state for a sensor.
struct GS3Anchor: Equatable, Sendable {
    let anchorMs: Int64
    let minIndex: Int
    let previousAnchorMs: Int64
    let boundaries: [GS3ClockBoundary]

    init(anchorMs: Int64, minIndex: Int, previousAnchorMs: Int64 = 0, boundaries: [GS3ClockBoundary] = []) {
        self.anchorMs = anchorMs
        self.minIndex = minIndex
        self.previousAnchorMs = previousAnchorMs
        self.boundaries = boundaries
    }
}

enum GS3ReadingTime {
    private static let anchorToleranceMs: Int64 = 3 * GS3Protocol.recordIntervalMs

    static func restoreLastLiveIndex(savedIndex: Int, startTimeMs: Int64, lastReadingTimeMs: Int64) -> Int {
        if savedIndex >= 0 { return savedIndex }
        if startTimeMs <= 0 || lastReadingTimeMs < startTimeMs { return -1 }
        // Early GS3 builds persisted the live reading's timestamp and the index-zero time.
        return Int((lastReadingTimeMs - startTimeMs) / GS3Protocol.recordIntervalMs)
    }

    static func isNewLiveRecord(record: GS3Record, lastLiveIndex: Int) -> Bool {
        record.ageRecords == 0 && record.index > lastLiveIndex
    }

    /// Re-bases the anchor on a new live record, honouring the forward/backward clock
    /// drift tolerances and recording clock boundaries for backfill/revisions.
    static func resolveAnchor(
        previousAnchorMs: Int64,
        previousMinIndex: Int,
        reference: GS3Record,
        lastLiveIndex: Int,
        maxStoredIndex: Int,
        latestReadingTimeMs: Int64,
        now: Int64,
        priorAnchorMs: Int64 = 0,
        boundaries: [GS3ClockBoundary] = []
    ) -> GS3Anchor {
        let floor = max(previousMinIndex, 0)
        let retainedPrior = max(priorAnchorMs, 0)
        let candidate = now - (Int64(reference.ageRecords) + Int64(reference.index)) * GS3Protocol.recordIntervalMs
        if previousAnchorMs <= 0 {
            return GS3Anchor(anchorMs: candidate, minIndex: floor, previousAnchorMs: retainedPrior, boundaries: boundaries)
        }
        if !isNewLiveRecord(record: reference, lastLiveIndex: lastLiveIndex) {
            return GS3Anchor(anchorMs: previousAnchorMs, minIndex: floor, previousAnchorMs: retainedPrior, boundaries: boundaries)
        }

        let drift = candidate - previousAnchorMs
        let canShiftForward = drift > anchorToleranceMs
        let canShiftBackwardSafely = drift < -anchorToleranceMs &&
            (latestReadingTimeMs <= 0 || now >= latestReadingTimeMs + GS3Protocol.recordIntervalMs)
        if !canShiftForward && !canShiftBackwardSafely {
            return GS3Anchor(anchorMs: previousAnchorMs, minIndex: floor, previousAnchorMs: retainedPrior, boundaries: boundaries)
        }
        let afterStoredTimeIndex: Int
        if latestReadingTimeMs > 0 && latestReadingTimeMs + GS3Protocol.recordIntervalMs > candidate {
            afterStoredTimeIndex = Int((latestReadingTimeMs + 2 * GS3Protocol.recordIntervalMs - 1 - candidate) / GS3Protocol.recordIntervalMs)
        } else {
            afterStoredTimeIndex = 0
        }
        let nextMinIndex = max(floor, max(max(lastLiveIndex, maxStoredIndex) + 1, afterStoredTimeIndex))
        let history: [GS3ClockBoundary]
        if floor > 0 && nextMinIndex > floor {
            history = boundaries + [GS3ClockBoundary(minIndex: floor, anchorMs: previousAnchorMs)]
        } else {
            history = boundaries
        }
        let original = floor > 0 ? retainedPrior : previousAnchorMs
        return GS3Anchor(anchorMs: candidate, minIndex: nextMinIndex, previousAnchorMs: original, boundaries: history)
    }

    /// Resolves a record's sample timestamp from the anchor state. Returns nil when
    /// the record should be skipped (stale live index, or a gap in the boundary set).
    static func sampleTimeMs(
        index: Int,
        cursor: Int,
        anchorMs: Int64,
        previousAnchorMs: Int64,
        minIndex: Int,
        isRevision: Bool = false,
        boundaries: [GS3ClockBoundary] = []
    ) -> Int64? {
        if index >= minIndex {
            if anchorMs <= 0 { return nil }
            let sampleMs = anchorMs + Int64(index) * GS3Protocol.recordIntervalMs
            return sampleMs > 0 ? sampleMs : nil
        }
        if !isRevision && index <= cursor { return nil }
        let nextIdx = boundaries.firstIndex { $0.minIndex > index } ?? boundaries.count
        let start = nextIdx - 1 >= 0 ? boundaries[nextIdx - 1].anchorMs : previousAnchorMs
        if start <= 0 { return nil }
        let sampleMs = start + Int64(index) * GS3Protocol.recordIntervalMs
        if sampleMs <= 0 { return nil }
        let end = nextIdx < boundaries.count ? boundaries[nextIdx] : nil
        let nextAnchor = end?.anchorMs ?? anchorMs
        if nextAnchor > 0 && sampleMs >= nextAnchor + Int64(end?.minIndex ?? minIndex) * GS3Protocol.recordIntervalMs {
            return nil
        }
        return sampleMs
    }

    static func backwardClockDriftMs(anchor: Int64, reference: GS3Record, lastLiveIndex: Int, now: Int64) -> Int64? {
        if anchor <= 0 || !isNewLiveRecord(record: reference, lastLiveIndex: lastLiveIndex) { return nil }
        let candidate = now - (Int64(reference.ageRecords) + Int64(reference.index)) * GS3Protocol.recordIntervalMs
        let drift = candidate - anchor
        return drift < -anchorToleranceMs ? drift : nil
    }
}