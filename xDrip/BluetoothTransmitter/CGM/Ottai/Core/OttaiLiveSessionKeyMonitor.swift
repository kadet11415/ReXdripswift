import Foundation

/// Detects stale or rotated Ottai BLE AES-ECB session keys from live payloads
/// (JugglucoNG OttaiLiveSessionKeyMonitor).
///
/// Two apps can share one physical BLE link. When another app re-authenticates, the
/// sensor can rotate its active AES-128-ECB session key without disconnecting us.
/// Subsequent live notifications then decrypt into random `dataNo` values: they must
/// neither disable `dataNoCeiling` nor be emitted as glucose readings.
final class OttaiLiveSessionKeyMonitor {
    enum Verdict: Equatable {
        case coherent
        case incoherent
        case staleSessionKey
    }

    init(maxForwardJitter: Int = 120, maxBackwardJitter: Int = 15, staleKeyThreshold: Int = 3) {
        self.maxForwardJitter = maxForwardJitter
        self.maxBackwardJitter = maxBackwardJitter
        self.staleKeyThreshold = staleKeyThreshold
    }

    private let maxForwardJitter: Int
    private let maxBackwardJitter: Int
    private let staleKeyThreshold: Int

    private var anchorDataNo = -1
    private var anchorAtMs: Int64 = 0
    private var pendingDataNo = -1
    private var pendingAtMs: Int64 = 0
    private var incoherentStreak = 0

    private let lock = NSLock()

    static let recordIntervalMs: Int64 = 60_000
    static let maxOfflineElapsedMinutes: Int64 = 65_535
    static let defaultMaxForwardJitter = 120
    static let maxBackwardJitterValue = 15
    static let staleKeyIncoherentFrames = 3

    func resetForNewSession() {
        lock.lock()
        anchorDataNo = -1; anchorAtMs = 0; pendingDataNo = -1; pendingAtMs = 0; incoherentStreak = 0
        lock.unlock()
    }

    /// Observe one decrypted live frame's `dataNo` against the last accepted (or anchored)
    /// `dataNo`. Returns COHERENT when a plausible step happened; INCOHERENT while a
    /// candidate jump awaits corroboration; STALE_SESSION_KEY after `staleKeyThreshold`
    /// consecutive uncorroborated frames — that last verdict is the re-auth signal.
    func observe(latestDataNo: Int, nowMs: Int64, knownAcceptedDataNo: Int = -1, knownAcceptedAtMs: Int64 = 0) -> Verdict {
        lock.lock()
        defer { lock.unlock() }
        // With no live anchor yet, the last accepted reading from storage is the only
        // counter anchor available. Do not treat a large post-reconnect catch-up as a
        // rotated session key.
        let refDataNo = anchorDataNo >= 0 ? anchorDataNo : knownAcceptedDataNo
        let refAtMs = anchorDataNo >= 0 ? anchorAtMs : knownAcceptedAtMs
        if refDataNo < 0 {
            anchorDataNo = latestDataNo
            anchorAtMs = nowMs
            pendingDataNo = -1
            pendingAtMs = 0
            incoherentStreak = 0
            return .coherent
        }
        if isStepPlausible(prevDataNo: refDataNo, prevAtMs: refAtMs, curDataNo: latestDataNo, nowMs: nowMs, minDelta: -maxBackwardJitter) {
            anchorDataNo = latestDataNo
            anchorAtMs = nowMs
            pendingDataNo = -1
            pendingAtMs = 0
            incoherentStreak = 0
            return .coherent
        }
        // An identical replay from the sensor is a repeat of the same corrupt/unknown
        // frame, not independent evidence of a stale session key.
        if pendingDataNo >= 0, latestDataNo == pendingDataNo {
            return .incoherent
        }
        // A different value after a failed step is a plausible jump candidate; only
        // corroboration from the next frame can promote it to the anchor.
        if pendingDataNo >= 0, isStepPlausible(prevDataNo: pendingDataNo, prevAtMs: pendingAtMs, curDataNo: latestDataNo, nowMs: nowMs, minDelta: 1) {
            anchorDataNo = latestDataNo
            anchorAtMs = nowMs
            pendingDataNo = -1
            pendingAtMs = 0
            incoherentStreak = 0
            return .coherent
        }
        pendingDataNo = latestDataNo
        pendingAtMs = nowMs
        incoherentStreak += 1
        return incoherentStreak >= staleKeyThreshold ? .staleSessionKey : .incoherent
    }

    private func isStepPlausible(prevDataNo: Int, prevAtMs: Int64, curDataNo: Int, nowMs: Int64, minDelta: Int) -> Bool {
        let delta = curDataNo - prevDataNo
        if delta < minDelta { return false }
        if delta <= maxForwardJitter { return true }
        if prevAtMs <= 0 || nowMs <= prevAtMs { return false }
        let elapsedMinutes = (nowMs - prevAtMs) / Self.recordIntervalMs
        guard (1 ... Self.maxOfflineElapsedMinutes).contains(elapsedMinutes) else { return false }
        let expected = Int(elapsedMinutes)
        return (expected - maxForwardJitter) ... (expected + maxForwardJitter) ~= delta
    }

    /// Whether two consecutive ceiling-dropped frames agree on a plausible counter region
    /// (random wrong-key AES-ECB garbage jumping across 0..65535 does not).
    static func isCoherentCeilingDrop(previousDataNo: Int, currentDataNo: Int, live: Bool, maxAhead: Int = 120) -> Bool {
        if previousDataNo < 0 { return true }
        let delta = currentDataNo - previousDataNo
        return live ? (0 ... maxAhead).contains(delta) : (-maxAhead ... maxAhead).contains(delta)
    }

    /// Bounded backoff before re-authenticating after repeated stale-key detections.
    static func staleKeyReconnectDelayMs(attempt: Int) -> Int {
        if attempt <= 1 { return 2_000 }
        if attempt == 2 { return 30_000 }
        if attempt == 3 { return 120_000 }
        return 300_000
    }

    /// Remaining monotonic backoff wait before an automatic reconnect can run, or 0 when elapsed.
    static func remainingBackoffMs(notBeforeElapsedMs: Int64, nowElapsedMs: Int64) -> Int64 {
        if notBeforeElapsedMs > 0, nowElapsedMs < notBeforeElapsedMs { return notBeforeElapsedMs - nowElapsedMs }
        return 0
    }
}
