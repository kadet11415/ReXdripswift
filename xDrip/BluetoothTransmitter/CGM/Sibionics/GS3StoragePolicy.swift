// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from JugglucoNG SibionicsGs1ProStoragePolicy.kt + SibionicsV3Protocol.Message.GsRecord.
//
// Pure storage/lane policy for Sibionics GS1 Pro / GS3 CN V3 records: per-record lane
// validity, delta-carried one-minute Auto, decided-record progress (watermark), and
// pending reconstruction revisions. The transmitter owns IO (history storage, live
// publication); this class owns the decisions so they are unit-testable without BLE.
//
// Glucose processing (vendor evidence):
// - `displayGlucose` (record offset 6, plaintext mmol/L x10) is the firmware's calibrated
//   output emitted every fifth record. `current` (offset 4, AES-layered) is the per-minute
//   intermediate. Auto reuses the GS1-classic live mechanism: Auto = decrypted current +
//   delta, delta = (display - current) at the most recent valid display anchor at or before
//   the record. Raw = decrypted current unmodified.
// - Anchors are (index, delta) pairs; a delta applies only at or after its anchor index and
//   only within MAX_CORRECTION_AGE_INDEXES. Evaluation is a pure function of the record set
//   plus the anchor set, so chronological / backfill-first / live-first delivery of the same
//   records converge to identical stored values. A late anchor re-emits affected records as
//   revisions until the manager confirms storage (commitStored).
import Foundation

/// One 16-byte V3 record decoded for the storage policy. Mirrors
/// JugglucoNG `SibionicsV3Protocol.Message.GsRecord` (confirmed on GS3 CN hardware).
/// `current` and `algorithmGlucose` stay AES-layered; the policy decrypts `current`.
struct GS3V3Record: Equatable, Sendable {
    let index: Int
    let reindex: Int
    let temp: Int
    let dump: Int
    let current: Int
    let displayGlucose: Int
    let algorithmGlucose: Int
    let trend: Int
    let presentCstate: Int
    let algorithmCstate: Int
    let tstate: Int
    let dstate: Int
    let algorithmReserved: Int
    let ceVoltage: Int
    let reVoltage: Int
}

extension GS3Record {
    /// Decodes the 16-byte V3 record payload for the storage policy. nil when the raw
    /// payload is shorter than a full record.
    func toV3GsRecord() -> GS3V3Record? {
        guard raw.count >= GS3Protocol.recordSize else { return nil }
        let b10 = Int(raw[10])
        let b11 = Int(raw[11])
        return GS3V3Record(
            index: index,
            reindex: ageRecords,
            temp: GS3Protocol.u16Le(raw, 0),
            dump: GS3Protocol.u16Le(raw, 2),
            current: GS3Protocol.u16Le(raw, 4),
            displayGlucose: GS3Protocol.u16Le(raw, 6),
            algorithmGlucose: GS3Protocol.u16Le(raw, 8),
            trend: b10 & 0x07,
            presentCstate: (b10 >> 3) & 0x01,
            algorithmCstate: (b10 >> 4) & 0x0F,
            tstate: b11 & 0x03,
            dstate: (b11 >> 2) & 0x07,
            algorithmReserved: (b11 >> 5) & 0x07,
            ceVoltage: GS3Protocol.u16Le(raw, 12),
            reVoltage: GS3Protocol.u16Le(raw, 14)
        )
    }
}

/// One storable record's lane values in mg/dL; nil = lane absent here.
struct GS3StorageDecision: Equatable, Sendable, Codable {
    let index: Int
    /// Auto lane: firmware display at anchor records, delta-carried decrypted current
    /// between anchors; nil when no anchor at-or-before (within age bound) is known yet or
    /// the carried value is implausible.
    let autoMgdl: Float?
    /// Raw lane: decrypted current, unmodified.
    let rawMgdl: Float?
    let tempC: Float

    /// Row-model fallbacks: a missing lane stores 0 (absent), never the other lane's value.
    var storedAutoMgdl: Float { autoMgdl ?? 0 }
    var storedRawMgdl: Float { rawMgdl ?? 0 }
}

/// Outcome of one evaluate call: newly storable records plus revisions for previously
/// evaluated records whose Auto changed because a late anchor landed at-or-before them.
struct GS3EvaluationResult {
    let decisions: [GS3StorageDecision]
    let revisions: [GS3StorageDecision]
}

/// Ordered integer-keyed map with floor/higher/subMap semantics, standing in for the Java
/// TreeMap used by the Kotlin policy. Backed by a sorted key array + dictionary; binary
/// search keeps lookups logarithmic. Not thread-safe (the transmitter serialises access).
final class GS3SortedIntMap<V> {
    private var keys: [Int] = []
    private var store: [Int: V] = [:]

    var isEmpty: Bool { keys.isEmpty }
    var count: Int { keys.count }
    var firstKey: Int? { keys.first }
    var lastKey: Int? { keys.last }
    var valuesInOrder: [V] { keys.compactMap { store[$0] } }
    func snapshot() -> [Int: V] { store }
    func contains(_ key: Int) -> Bool { store[key] != nil }
    func value(_ key: Int) -> V? { store[key] }

    func set(_ key: Int, _ value: V) {
        store[key] = value
        var lo = 0, hi = keys.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if keys[mid] < key { lo = mid + 1 } else { hi = mid }
        }
        if lo == keys.count || keys[lo] != key { keys.insert(key, at: lo) }
    }

    @discardableResult
    func remove(_ key: Int) -> Bool {
        store.removeValue(forKey: key)
        if let pos = keys.firstIndex(of: key) {
            keys.remove(at: pos)
            return true
        }
        return false
    }

    /// Largest key <= target (Java floorKey).
    func floorKey(_ target: Int) -> Int? {
        var lo = 0, hi = keys.count
        var result: Int?
        while lo < hi {
            let mid = (lo + hi) / 2
            if keys[mid] <= target { result = keys[mid]; lo = mid + 1 } else { hi = mid }
        }
        return result
    }

    func floorEntry(_ target: Int) -> (key: Int, value: V)? {
        guard let k = floorKey(target), let v = store[k] else { return nil }
        return (k, v)
    }

    /// Smallest key > target (Java higherKey).
    func higherKey(_ target: Int) -> Int? {
        var lo = 0, hi = keys.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if keys[mid] <= target { lo = mid + 1 } else { hi = mid }
        }
        return lo < keys.count ? keys[lo] : nil
    }

    /// Keys in [lower, upper) (Java subMap(lower, upper).keySet()).
    func subMapKeys(_ lower: Int, _ upper: Int) -> [Int] {
        var lo = 0, hi = keys.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if keys[mid] < lower { lo = mid + 1 } else { hi = mid }
        }
        let start = lo
        hi = keys.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if keys[mid] < upper { lo = mid + 1 } else { hi = mid }
        }
        return Array(keys[start..<lo])
    }

    /// Removes + returns the smallest key (Java pollFirstEntry).
    func removeFirst() -> Int? {
        guard let k = keys.first else { return nil }
        keys.removeFirst()
        store.removeValue(forKey: k)
        return k
    }
}

/// Pure storage/lane policy for GS1 Pro / GS3 CN V3 records. Port of JugglucoNG
/// SibionicsGs1ProStoragePolicy. Unit-testable without BLE.
final class GS3StoragePolicy {
    /// Plausible glucose range in mmol/L x10: 1.0-30.0 mmol/L (~18-540 mg/dL). A
    /// plausibility check, not merely sentinel exclusion.
    static let range: ClosedRange<Int> = 10...300
    /// Maximum anchor age (records = minutes at 1/min cadence) for delta carry.
    static let maxCorrectionAgeIndexes = 15
    /// Records retained behind the watermark for revision on late anchor arrival.
    static let reconstructionWindow = 10_000
    /// Maximum sample age for live publication.
    static let livePublishMaxAgeMs: Int64 = 120_000

    static func isFreshForLivePublish(sampleMs: Int64, arrivalMs: Int64) -> Bool {
        let age = arrivalMs - sampleMs
        return age >= 0 && age <= livePublishMaxAgeMs
    }

    /// AES-OFB glucose layer (spec 10.1) on a little-endian u16 field.
    static func decryptGlucoseField(_ value: Int) -> Int {
        let bytes: [UInt8] = [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF)]
        guard let decoded = GS3Protocol.aesOfb(key: GS3Protocol.glucoseKey, iv: GS3Protocol.zeroIv, input: bytes) else {
            return value
        }
        return Int(decoded[0]) | (Int(decoded[1]) << 8)
    }

    /// Contiguous decided watermark: every index <= watermark is decided (stored or
    /// intentionally invalid) and has no pending revision.
    private(set) var watermark: Int

    /// Anchors by record index: delta (display - current, mmol/L x10) at each valid display
    /// record. Seeded with the persisted floor anchor.
    private let anchors = GS3SortedIntMap<Int>()
    /// Revisions emitted but not yet confirmed stored, by record index.
    private let pendingByIndex = GS3SortedIntMap<GS3StorageDecision>()
    /// Evaluated record inputs retained for revision, pruned to a window behind the watermark.
    private let recordsByIndex = GS3SortedIntMap<GS3V3Record>()

    private var decidedAboveWatermark = Set<Int>()
    /// Last emitted Auto per index (decisions and revisions).
    private var emittedAutoByIndex = [Int: Float?]()
    /// Auto values confirmed stored (or decided-invalid). Revision diffing compares
    /// recomputation against this, never against mere emission.
    private var committedAutoByIndex = [Int: Float?]()

    /// Newest anchor index known, -1 when none.
    var newestAnchorIndex: Int { anchors.lastKey ?? -1 }
    /// True when the most recent evaluate registered any new anchor.
    private(set) var anchorsChanged = false
    /// Revisions emitted but not yet confirmed stored, by record index.
    var pendingRevisions: [Int: GS3StorageDecision] { pendingByIndex.snapshot() }

    init(initialWatermark: Int = 0,
         seededAnchors: [Int: Int] = [:],
         seededPendingRevisions: [Int: GS3StorageDecision] = [:]) {
        watermark = max(0, initialWatermark)
        for (k, v) in seededAnchors { anchors.set(k, v) }
        for (k, v) in seededPendingRevisions { pendingByIndex.set(k, v) }
    }

    /// Delta of the newest anchor, if any.
    func deltaAtNewestAnchor() -> Int? {
        guard let k = anchors.lastKey else { return nil }
        return anchors.value(k)
    }

    /// The (index, delta) pair worth persisting: the floor anchor at the watermark. Null when
    /// no anchor is at-or-before the watermark.
    func persistableAnchor() -> (index: Int, delta: Int)? {
        guard let (k, v) = anchors.floorEntry(watermark) else { return nil }
        return (k, v)
    }

    /// Full anchor map snapshot (persistence/tests).
    func anchorsSnapshot() -> [Int: Int] { anchors.snapshot() }

    /// Pending revision decisions in index order (manager retry set).
    func pendingRevisionDecisions() -> [GS3StorageDecision] { pendingByIndex.valuesInOrder }

    func evaluate(_ records: [GS3V3Record]) -> GS3EvaluationResult {
        anchorsChanged = false
        var decisions = [GS3StorageDecision]()
        var batchIndexes = Set<Int>()
        var newAnchorIndexes = [Int]()
        for rec in records.sorted(by: { $0.index < $1.index }) {
            if rec.index <= watermark { continue }
            batchIndexes.insert(rec.index)
            recordsByIndex.set(rec.index, rec)
            let displayValid = Self.range.contains(rec.displayGlucose) && rec.presentCstate == 0
            let currentDecoded = Self.decryptGlucoseField(rec.current)
            let rawValid = Self.range.contains(currentDecoded) && rec.presentCstate == 0 && rec.dstate == 1
            if displayValid && rawValid {
                let delta = rec.displayGlucose - currentDecoded
                if anchors.value(rec.index) != delta {
                    anchors.set(rec.index, delta)
                    anchorsChanged = true
                    newAnchorIndexes.append(rec.index)
                }
            }
            let autoMgdl = computeAuto(rec, displayValid: displayValid, rawValid: rawValid, currentDecoded: currentDecoded)
            let rawMgdl = rawValid ? toMgdl(currentDecoded) : nil
            if autoMgdl != nil || rawMgdl != nil {
                let decision = GS3StorageDecision(index: rec.index, autoMgdl: autoMgdl, rawMgdl: rawMgdl, tempC: tempOf(rec))
                decisions.append(decision)
                emittedAutoByIndex[rec.index] = autoMgdl
            } else {
                // Invalid in both lanes: no firmware anchor/value to store. Decided now
                // (committed-invalid), no storage IO involved.
                decidedAboveWatermark.insert(rec.index)
                committedAutoByIndex[rec.index] = nil
                emittedAutoByIndex[rec.index] = nil
            }
        }
        advanceWatermark()

        // Revision pass: anchors registered by this batch may be the floor anchor for records
        // evaluated in earlier batches (live-first delivery). Recompute those against committed
        // state and emit any change as a pending revision (including nil -> value).
        var revisions = [GS3StorageDecision]()
        if !newAnchorIndexes.isEmpty {
            var affected = Set<Int>()
            for anchorIndex in newAnchorIndexes {
                let nextAnchor = anchors.higherKey(anchorIndex) ?? Int.max
                affected.formUnion(recordsByIndex.subMapKeys(anchorIndex, nextAnchor))
            }
            for index in affected.sorted() {
                if batchIndexes.contains(index) { continue }
                guard let rec = recordsByIndex.value(index) else { continue }
                let recomputed = computeAutoFromRecord(rec)
                let committed = committedAuto(index)
                let pending = pendingByIndex.value(index)
                if recomputed != committed && recomputed != pending?.autoMgdl {
                    let revision = GS3StorageDecision(
                        index: index,
                        autoMgdl: recomputed,
                        rawMgdl: isRawValid(rec) ? toMgdl(Self.decryptGlucoseField(rec.current)) : nil,
                        tempC: tempOf(rec)
                    )
                    pendingByIndex.set(index, revision)
                    emittedAutoByIndex[index] = recomputed
                    revisions.append(revision)
                }
            }
        }
        pruneRecordCache()
        return GS3EvaluationResult(decisions: decisions, revisions: revisions)
    }

    /// Storage succeeded for exactly these decisions: mark their exact values committed, clear
    /// any matching pending revision, and advance the watermark over contiguous decided indexes
    /// with no unresolved revision.
    func commitStored(_ decisions: [GS3StorageDecision]) {
        for decision in decisions {
            let index = decision.index
            if let pending = pendingByIndex.value(index), pending.autoMgdl == decision.autoMgdl {
                pendingByIndex.remove(index)
            }
            committedAutoByIndex[index] = decision.autoMgdl
            emittedAutoByIndex[index] = decision.autoMgdl
            decidedAboveWatermark.insert(index)
        }
        advanceWatermark()
    }

    private func computeAuto(_ rec: GS3V3Record, displayValid: Bool, rawValid: Bool, currentDecoded: Int) -> Float? {
        if displayValid {
            return toMgdl(rec.displayGlucose)
        } else if rawValid {
            guard let delta = deltaFor(rec.index) else { return nil }
            let carried = currentDecoded + delta
            return Self.range.contains(carried) ? toMgdl(carried) : nil
        } else {
            return nil
        }
    }

    private func computeAutoFromRecord(_ rec: GS3V3Record) -> Float? {
        let displayValid = Self.range.contains(rec.displayGlucose) && rec.presentCstate == 0
        let currentDecoded = Self.decryptGlucoseField(rec.current)
        return computeAuto(rec, displayValid: displayValid, rawValid: isRawValid(rec, currentDecoded), currentDecoded: currentDecoded)
    }

    private func isRawValid(_ rec: GS3V3Record) -> Bool {
        isRawValid(rec, Self.decryptGlucoseField(rec.current))
    }

    private func isRawValid(_ rec: GS3V3Record, _ currentDecoded: Int) -> Bool {
        Self.range.contains(currentDecoded) && rec.presentCstate == 0 && rec.dstate == 1
    }

    private func tempOf(_ rec: GS3V3Record) -> Float {
        let t = Float(rec.temp) / 10.0
        return (-20.0...80.0).contains(t) ? t : 0
    }

    /// Delta applicable to index: the nearest anchor at or before it, within
    /// maxCorrectionAgeIndexes. A future anchor is never applied to an earlier record.
    private func deltaFor(_ index: Int) -> Int? {
        guard let (k, v) = anchors.floorEntry(index) else { return nil }
        return index - k <= Self.maxCorrectionAgeIndexes ? v : nil
    }

    private func advanceWatermark() {
        while true {
            let next = watermark + 1
            if !decidedAboveWatermark.contains(next) || pendingByIndex.contains(next) { break }
            decidedAboveWatermark.remove(next)
            watermark = next
        }
    }

    private func pruneRecordCache() {
        // Revision only matters for records not yet superseded by a nearer anchor; retaining a
        // bounded window behind the watermark keeps memory proportional to delivery disorder.
        let cutoff = watermark - Self.reconstructionWindow
        while let first = recordsByIndex.firstKey, first < cutoff {
            guard let evicted = recordsByIndex.removeFirst() else { break }
            emittedAutoByIndex.removeValue(forKey: evicted)
            committedAutoByIndex.removeValue(forKey: evicted)
        }
    }

    /// Reads an optional Auto value, flattening "absent" and "stored nil" to nil.
    private func committedAuto(_ index: Int) -> Float? {
        guard let stored = committedAutoByIndex[index] else { return nil }
        return stored
    }

    private func toMgdl(_ value: Int) -> Float {
        Float(value) / 10.0 * GS3Constants.mgdlPerMmol
    }
}