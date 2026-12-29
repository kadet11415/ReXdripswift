//
//  CGMOttaiTransmitter+Ingest.swift
//  xdrip
//
//  WS-5 mechanical split of CGMOttaiTransmitter.swift (no behavior change).
//  Stored properties, overrides, nested types and init stay in the main file;
//  moved members are internal (extensions cannot declare stored properties).
//
//  Packet handling, reading checks, dataNo bookkeeping, continuity, sample times.
//

import CoreBluetooth
import Foundation
import os

extension CGMOttaiTransmitter {
    // MARK: - live and history packets
    func handleGlucosePayload(_ cipher: [UInt8], live: Bool, notification: Bool = false) {
        if sessionKeyHex.isEmpty { return }
        if live && commandStatus >= 4 {
            handleEndedLiveBuffer(cipher)
            return
        }
        let receivedAtMs = nowMs()
        let kind = live ? "live" : "history"
        guard let payload = OttaiCrypto.decryptPayload(cipher, sessionKeyHex: sessionKeyHex) else {
            trace("%{public}@ decrypt failed len=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, kind, cipher.count)
            return
        }
        let widthBeforeFrame = learnedRecordSize
        learnRecordSize(payload)
        let width = OttaiParser.chooseRecordSize(payload, deviceVersion: materials.deviceVersion, learned: heldRecordSize())
        let records = OttaiParser.frameRecordsAtWidth(payload, bleSize: width)
        if records.isEmpty {
            trace("%{public}@ no records payloadLen=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, kind, payload.count)
            if live {
                afterDelay(1.8) { [weak self] in _ = self?.requestRecentHistory("empty-live") }
            } else if activeHistoryEndExclusive > 0 {
                // An empty answer is still an answer. Do not let it stop the chain.
                cancelHistoryWatchdog()
                historyRetryCount = 0
                advanceHistoryChunkChain()
            }
            return
        }
        // Live session-key monitor (JugglucoNG OttaiLiveSessionKeyMonitor): a co-resident
        // app re-authenticating can rotate the sensor's AES-ECB key without dropping us;
        // garbage dataNos must neither disable the ceiling nor emit, and three uncorroborated
        // frames trigger a re-auth. History frames are not monitored.
        if live {
            let latestDataNo = OttaiParser.parseFrameRecord(records.last!, payload: payload, width: width).dataNo
            let knownDataNo = lastAcceptedDataNo >= 0 ? lastAcceptedDataNo : lastDataNo
            let knownAtMs = lastAcceptedDataNo >= 0 ? lastAcceptedSampleMs : lastGlucoseAtMs
            switch sessionKeyMonitor.observe(latestDataNo: latestDataNo, nowMs: receivedAtMs,
                                              knownAcceptedDataNo: knownDataNo, knownAcceptedAtMs: knownAtMs) {
            case .coherent:
                break
            case .incoherent:
                restoreRecordSizeIfChanged(widthBeforeFrame)
                trace("live incoherent dataNo=%{public}d (lastAccepted=%{public}d); holding frame", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, latestDataNo, lastAcceptedDataNo)
                return
            case .staleSessionKey:
                restoreRecordSizeIfChanged(widthBeforeFrame)
                consecutiveStaleKeyRecoveries += 1
                let delayMs = OttaiLiveSessionKeyMonitor.staleKeyReconnectDelayMs(attempt: consecutiveStaleKeyRecoveries)
                staleKeyReconnectNotBeforeElapsedMs = Int64(ProcessInfo.processInfo.systemUptime * 1000) + Int64(delayMs)
                trace("live suspected stale session key (attempt=%{public}d dataNo=%{public}d lastAccepted=%{public}d — another app may be connected); re-authenticating in %{public}d s", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, consecutiveStaleKeyRecoveries, latestDataNo, lastAcceptedDataNo, delayMs / 1000)
                afterDelay(Double(delayMs) / 1000.0) { [weak self] in
                    self?.recoverAndReconnect("suspected stale session key")
                }
                return
            }
        }

        let activeMs = effectiveActiveTimeMs()
        let readings: [OttaiReading]
        if live {
            readings = [OttaiParser.toReading(OttaiParser.parseFrameRecord(records.last!, payload: payload, width: width), method: materials.method, coefficients: materials.coefficients, activeTimeMs: activeMs)]
        } else {
            readings = records.map {
                OttaiParser.toReading(OttaiParser.parseFrameRecord($0, payload: payload, width: width), method: materials.method, coefficients: materials.coefficients, activeTimeMs: activeMs)
            }
        }
        if !live && OttaiOutputFilter.isMisframedFrame(readings) {
            restoreRecordSizeIfChanged(widthBeforeFrame)
            trace("discarding misframed history; restoring record width=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, widthBeforeFrame)
            if activeHistoryEndExclusive > 0 {
                cancelHistoryWatchdog()
                historyRetryCount = 0
                advanceHistoryChunkChain()
            }
            return
        }
        let previousDataNo = lastDataNo
        // A dataNo far past the sensor's real position means a broken packet.
        // Throw those records away before we change any state.
        let ceiling = dataNoCeiling(live: live)
        let plausible = ceiling == Int.max ? readings : readings.filter { $0.record.dataNo <= ceiling }
        if plausible.count < readings.count {
            trace("%{public}@ dropped %{public}d corrupt records dataNo>ceiling=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, kind, readings.count - plausible.count, ceiling)
        }
        noteCeilingOutcome(offered: readings.count, kept: plausible.count, ceiling: ceiling, frontDataNo: OttaiParser.frontDataNo(payload), live: live)
        if live && !plausible.isEmpty { lastLiveFrameAtMs = receivedAtMs }
        if live, notification, let reading = plausible.last, reading.valid, reading.record.rawCurrent > 0 {
            lastLiveNotifyAtMs = receivedAtMs
        }

        var emitted: [(dataNo: Int, glucose: GlucoseData)] = []
        for (index, r) in plausible.enumerated() {
            if !r.valid {
                trace("%{public}@ record rejected dataNo=%{public}d runtime=%{public}d raw=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, kind, r.record.dataNo, r.record.runtimeSec, r.record.rawCurrent)
                continue
            }
            if materials.method.isEmpty {
                trace("no method — skipping emit dataNo=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, r.record.dataNo)
                continue
            }
            if let e = emitReading(r, live: live, receivedAtMs: receivedAtMs, batch: plausible, batchIndex: index) {
                emitted.append(e)
            }
        }
        let newestDataNo = records.map { OttaiParser.parseRecord($0).dataNo }.max() ?? -1
        trace("%{public}@ decoded records=%{public}d newestDataNo=%{public}d emitted=%{public}d activeMs=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, kind, records.count, newestDataNo, emitted.count, "\(effectiveActiveTimeMs())")

        if !emitted.isEmpty {
            deliverOrBuffer(emitted)
            if live {
                // Emitting proves the session key is healthy again (JugglucoNG: reset on emit).
                consecutiveStaleKeyRecoveries = 0
                staleKeyReconnectNotBeforeElapsedMs = 0
            }
        }

        if live {
            let liveDataNo = lastDataNo
            let previousForHistory = previousDataNoForHistory(previousDataNo, liveDataNo)
            if !initialFlushDone && !initialHistoryRequested && liveDataNo > 0 {
                // First live reading after a start: ask only for what xDrip is missing.
                if let range = Self.startupBackfillRange(liveDataNo: liveDataNo, lastDataNo: previousForHistory, deliveredDataNo: deliveredDataNo) {
                    if requestHistoryRange("room-backfill", start: range.start, count: range.count) { initialHistoryRequested = true }
                } else {
                    initialHistoryRequested = true
                    trace("skip history reason=room-backfill previous=%{public}d delivered=%{public}d live=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, previousForHistory, deliveredDataNo, liveDataNo)
                }
            } else if previousForHistory < 0 || liveDataNo - previousForHistory - 1 > 0 {
                historyGapPending = true
                afterDelay(1.5) { [weak self] in self?.requestHistoryAfterLive(previousForHistory, liveDataNo) }
            }
        } else {
            if !continueHistoryAfterPayload(plausible) {
                // A long history burst can end a few minutes behind the clock. Read
                // live right after it, unless live is already fresh.
                if shouldReadLiveAfterHistory(receivedAtMs) {
                    afterDelay(1.0) { [weak self] in
                        guard let self = self, self.commandStatus < 4 else { return }
                        self.readLiveGlucose("post-history")
                        self.scheduleLivePoll()
                    }
                }
            }
        }
    }

    /// An ended sensor gives no live readings. We only take the last dataNo from
    /// the live buffer and fetch history up to it. No glucose is published.
    func handleEndedLiveBuffer(_ cipher: [UInt8]) {
        guard let payload = OttaiCrypto.decryptPayload(cipher, sessionKeyHex: sessionKeyHex) else { return }
        let width = OttaiParser.chooseRecordSize(payload, deviceVersion: materials.deviceVersion, learned: heldRecordSize())
        let latest = OttaiParser.frameRecordsAtWidth(payload, bleSize: width)
            .map { OttaiParser.parseFrameRecord($0, payload: payload, width: width) }
            .max { $0.dataNo < $1.dataNo }
        guard let latest = latest else {
            trace("ended live buffer has no records", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
            return
        }
        let previousDataNo = lastDataNo
        noteSeenDataNo(latest.dataNo)
        // Only a confirmed activation time may date this backfill. A guessed time
        // would give wrong dates.
        if streamStartTimeMs <= 0 && materials.activeTimeMs > 0 {
            streamElapsedOffsetMs = latest.gridOffsetMs
            _ = seedStreamTimeAnchor(latest.dataNo, materials.activeTimeMs + Int64(latest.elapsedSec) * 1000, "ended-live")
        }
        trace("ended live buffer indexed dataNo=%{public}d; glucose suppressed", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, latest.dataNo)
        afterDelay(4.5) { [weak self] in
            guard let self = self, self.commandStatus >= 4, self.phase == .streaming, !self.sessionKeyHex.isEmpty else { return }
            guard !self.initialHistoryRequested else { return }
            // Include the last record itself: an ended sensor sends no live reading that would bring it.
            guard let range = Self.startupBackfillRange(liveDataNo: self.lastDataNo + 1, lastDataNo: previousDataNo, deliveredDataNo: self.deliveredDataNo) else {
                self.initialHistoryRequested = true
                trace("skip history reason=ended-backfill previous=%{public}d delivered=%{public}d last=%{public}d", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info, previousDataNo, self.deliveredDataNo, self.lastDataNo)
                return
            }
            if self.requestHistoryRange("ended-backfill", start: range.start, count: range.count) { self.initialHistoryRequested = true }
        }
    }

    /// The learned layout to frame with, or nil while nothing has proved one.
    func heldRecordSize() -> Int? { learnedRecordSize > 0 ? learnedRecordSize : nil }

    /// Learn the record size from a packet that is big enough to prove it. If a packet
    /// would choose a different size, log it once, with the counts for both sizes, so the
    /// log shows why. Only once, so a strange sensor cannot fill the log.
    func learnRecordSize(_ payload: [UInt8]) {
        let decisive = learnedRecordSize == 0
            ? OttaiParser.decisiveRecordSize(payload, deviceVersion: materials.deviceVersion)
            : OttaiParser.contentRecordSize(payload)
        if let decisive = decisive {
            recordSizeDisagreementLogged = false
            if decisive != learnedRecordSize {
                let previous = learnedRecordSize
                learnedRecordSize = decisive
                OttaiRegistry.saveRecordSize(sensorId, decisive)
                trace("record size learned=%{public}d previous=%{public}d len=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, decisive, previous, payload.count)
            }
            return
        }
        guard learnedRecordSize > 0 else { return }
        let wouldChoose = OttaiParser.chooseRecordSize(payload, deviceVersion: materials.deviceVersion)
        if wouldChoose == learnedRecordSize {
            recordSizeDisagreementLogged = false
            return
        }
        if recordSizeDisagreementLogged { return }
        recordSizeDisagreementLogged = true
        let (nine, eight) = OttaiParser.recordSizeEvidence(payload)
        trace("record size held=%{public}d payloadWould=%{public}d nine=%{public}d eight=%{public}d len=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, learnedRecordSize, wouldChoose, nine, eight, payload.count)
    }

    // MARK: - one reading and all its checks (same order as the Kotlin)
    func emitReading(_ r: OttaiReading, live: Bool, receivedAtMs: Int64, batch: [OttaiReading], batchIndex: Int) -> (dataNo: Int, glucose: GlucoseData)? {
        let mmol = Float(r.adjustGlucose)
        let mgdl = Double(mmol) * Self.mgdlPerMmoll
        notePlausibilitySample(r, mmol: mmol)
        if let reason = OttaiOutputFilter.hardRejectReason(record: r.record, mmol: mmol) {
            return rejectReading(r, mmol: mmol, live: live, reason: "hard-\(reason)")
        }
        if mgdl <= 1 { return rejectReading(r, mmol: mmol, live: live, reason: "mgdl=\(mgdl)") }
        if let reason = recentRejectedSampleReason(r, mmol: mmol) {
            return rejectReading(r, mmol: mmol, live: live, reason: reason)
        }
        repairAheadLastDataNoIfNeeded(acceptedDataNo: r.record.dataNo, live: live)
        let advancesDataNo = r.record.dataNo > lastDataNo
        var sampleMs = resolveSampleTimeMs(r, live: live, receivedAtMs: receivedAtMs)
        // Repeat keeps its saved time, including the seconds of the first notification.
        if sampleMs > 0 && !advancesDataNo && (r.record.sensorElapsedSec != nil || streamElapsedOffsetMs > 0) {
            if let savedMs = previousSampleMs(r.record.dataNo), (!live || savedMs <= receivedAtMs) {
                sampleMs = savedMs
            }
        }
        if sampleMs <= 0 {
            trace("no active-time anchor — skipping emit dataNo=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, r.record.dataNo)
            return nil
        }
        if OttaiRegistry.loadApiBase() == OttaiConstants.apiBaseGlobal, warmupAnchorMs() <= 0 {
            return rejectReading(r, mmol: mmol, live: live, reason: "activation-time unknown")
        }
        if OttaiConstants.isWithinWarmup(activationStartMs: warmupAnchorMs(), sampleMs: sampleMs, preheatPeriodMs: materials.preheatPeriodMs) {
            return rejectReading(r, mmol: mmol, live: live, reason: "warmup")
        }
        if let reason = continuityRejectReason(r, mmol: mmol, sampleMs: sampleMs, live: live, batch: batch, batchIndex: batchIndex) {
            noteContinuityRejection(dataNo: r.record.dataNo, sampleMs: sampleMs)
            return rejectReading(r, mmol: mmol, live: live, reason: reason)
        }
        if live && acceptedLiveTimes[r.record.dataNo] == nil {
            // Only accepted, new counters can confirm the sensor start time.
            let monitorMs = r.monitorTimeMs
            let hintMs = monitorMs > 0 && monitorMs <= receivedAtMs && receivedAtMs - monitorMs <= Self.currentSampleFreshMs
                ? monitorMs : receivedAtMs
            offerConfirmedActiveTime(hintMs - Int64(r.record.dataNo) * Self.recordIntervalMs - streamElapsedOffsetMs, dataNo: r.record.dataNo)
            if let corrected = arrivalCorrection.accept(anchor: streamStartTimeMs, counter: r.record.dataNo, received: receivedAtMs) {
                streamStartTimeMs = corrected
            }
            acceptedLiveTimes[r.record.dataNo] = sampleMs
            acceptedLiveOrder.append(r.record.dataNo)
            if acceptedLiveOrder.count > 64 {
                acceptedLiveTimes.removeValue(forKey: acceptedLiveOrder.removeFirst())
            }
        }
        let previousGlucoseAtMs = lastGlucoseAtMs
        let freshLiveSample = live && isFreshLiveSample(receivedAtMs: receivedAtMs, sampleMs: sampleMs)
        let newest = sampleMs >= previousGlucoseAtMs
        if newest && (!live || freshLiveSample) {
            lastGlucoseAtMs = sampleMs
        }
        rememberAcceptedReading(r, mmol: mmol, sampleMs: sampleMs)
        if advancesDataNo { noteSeenDataNo(r.record.dataNo) }
        trace("BG dataNo=%{public}d mmol=%{public}@ mgdl=%{public}@ raw=%{public}d T=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, r.record.dataNo, String(format: "%.2f", Double(mmol)), String(format: "%.0f", mgdl), r.record.rawCurrent, String(format: "%.1f", r.record.temperatureC))
        // Like the Kotlin: history is always kept. A live reading is kept only when
        // it is fresh and newer than the last one. An old record that comes from the
        // live characteristic is never shown as the current value.
        let shouldPersist = !live || (freshLiveSample && sampleMs > previousGlucoseAtMs)
        if !shouldPersist {
            trace("live sample not persisted (fresh=%{public}@ newer=%{public}@) dataNo=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, freshLiveSample.description, (sampleMs > previousGlucoseAtMs).description, r.record.dataNo)
            return nil
        }
        // xDrip only: the same reading also goes to the Syai cloud (if turned on)
        cloudUploader.enqueue(reading: r, mmol: Double(mmol), sampleMs: sampleMs, receivedAtMs: receivedAtMs, live: live)
        return (r.record.dataNo, GlucoseData(timeStamp: Date(timeIntervalSince1970: Double(sampleMs) / 1000.0), glucoseLevelRaw: mgdl))
    }

    /// WS-4: feeds the vendored 1:1 donor plausibility guard (SyaiPlausibilityGuard)
    /// with every decoded sample: unclamped mmol, raw current, dataNo as sequence.
    /// Same input set as the donor's ingest guard. Events are observability only
    /// (developer trace) — they never gate readings (WS-1 principle). The donor marks
    /// the sensor failed on `.broken`; that behavior is intentionally NOT adopted here.
    func notePlausibilitySample(_ r: OttaiReading, mmol: Float) {
        plausibilityGuardLock.lock()
        let event = plausibilityGuard.record(
            sequence: UInt16(truncatingIfNeeded: r.record.dataNo),
            current: Double(r.record.rawCurrent),
            glucoseMmolL: Double(mmol))
        plausibilityGuardLock.unlock()
        guard let event else { return }
        if event.level == .broken {
            trace("plausibility BROKEN: %{public}@ — dataNo=%{public}d mmol=%{public}0.2f current=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, event.reason.rawValue, r.record.dataNo, Double(mmol), r.record.rawCurrent)
        } else {
            trace("plausibility attention: %{public}@ — dataNo=%{public}d mmol=%{public}0.2f current=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .default, event.reason.rawValue, r.record.dataNo, Double(mmol), r.record.rawCurrent)
        }
    }

    func rejectReading(_ r: OttaiReading, mmol: Float, live: Bool, reason: String) -> (dataNo: Int, glucose: GlucoseData)? {
        rememberRejectedReading(r, mmol: mmol)
        trace("%{public}@ BG rejected reason=%{public}@ dataNo=%{public}d mmol=%{public}@ raw=%{public}d T=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, live ? "live" : "history", reason, r.record.dataNo, String(format: "%.2f", Double(mmol)), r.record.rawCurrent, String(format: "%.1f", r.record.temperatureC))
        return nil
    }

    func rememberRejectedReading(_ r: OttaiReading, mmol: Float) {
        let key = r.record.dataNo
        if recentlyRejectedSamples[key] == nil {
            recentlyRejectedOrder.append(key)
            if recentlyRejectedOrder.count > 64 {
                recentlyRejectedSamples.removeValue(forKey: recentlyRejectedOrder.removeFirst())
            }
        }
        recentlyRejectedSamples[key] = RejectedSample(rawCurrent: r.record.rawCurrent, mmol: mmol)
    }

    func recentRejectedSampleReason(_ r: OttaiReading, mmol: Float) -> String? {
        guard let rejected = recentlyRejectedSamples[r.record.dataNo] else { return nil }
        let sameRaw = rejected.rawCurrent == r.record.rawCurrent
        let sameValue = abs(rejected.mmol - mmol) < 0.05
        return (sameRaw || sameValue) ? "recent-rejected raw=\(rejected.rawCurrent) mmol=\(rejected.mmol)" : nil
    }

    func isFreshLiveSample(receivedAtMs: Int64, sampleMs: Int64) -> Bool {
        receivedAtMs > 0 && sampleMs > 0 &&
            abs(receivedAtMs - sampleMs) <= Self.currentSampleFreshMs + Self.currentSampleFloorGraceMs
    }

    func shouldReadLiveAfterHistory(_ receivedAtMs: Int64) -> Bool {
        if lastLiveFrameAtMs <= 0 { return true }
        let since = receivedAtMs - lastLiveFrameAtMs
        return since < 0 || since >= Self.recordIntervalMs
    }

    // MARK: - dataNo bookkeeping
    func noteSeenDataNo(_ dataNo: Int) {
        if dataNo <= lastDataNo { return }
        lastDataNo = dataNo
        OttaiRegistry.saveLastDataNo(sensorId, dataNo)
    }

    func isPersistedDataNoAheadOfLive(_ previousDataNo: Int, _ liveDataNo: Int) -> Bool {
        previousDataNo >= 0 && liveDataNo >= 0 && previousDataNo > liveDataNo + Self.maxReasonableDataNoAhead
    }

    func previousDataNoForHistory(_ previousDataNo: Int, _ liveDataNo: Int) -> Int {
        isPersistedDataNoAheadOfLive(previousDataNo, liveDataNo) ? -1 : previousDataNo
    }

    func repairAheadLastDataNoIfNeeded(acceptedDataNo: Int, live: Bool) {
        guard live, isPersistedDataNoAheadOfLive(lastDataNo, acceptedDataNo) else { return }
        trace("reset ahead lastDataNo previous=%{public}d acceptedLive=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, lastDataNo, acceptedDataNo)
        lastDataNo = acceptedDataNo - 1
        OttaiRegistry.saveLastDataNo(sensorId, lastDataNo)
        if deliveredDataNo > lastDataNo {
            deliveredDataNo = 0
            OttaiRegistry.saveDeliveredDataNo(sensorId, 0)
        }
    }

    /// The highest dataNo we accept. Only a real activation time (from the cloud
    /// or confirmed by two anchors) may set this limit.
    func dataNoCeiling(live: Bool) -> Int {
        if ceilingDistrusted { return Int.max }
        let start = materials.activeTimeMs
        let now = nowMs()
        if start > 0 && start < now {
            let elapsed = Int(min((now - start) / Self.recordIntervalMs, Int64(Int.max / 2)))
            return elapsed + Self.maxReasonableDataNoAhead
        }
        if live { return Int.max }
        return lastDataNo > 0 ? lastDataNo + Self.maxReasonableDataNoAhead : Int.max
    }

    func noteCeilingOutcome(offered: Int, kept: Int, ceiling: Int, frontDataNo: Int, live: Bool) {
        if offered <= 0 || ceiling == Int.max { return }
        if kept > 0 { consecutiveCeilingFullDrops = 0; lastCeilingDroppedDataNo = -1; return }
        // A wrong-key payload rejects everything; only trust a ceiling drop when consecutive
        // dropped payloads agree on a coherent counter region (JugglucoNG noteCeilingOutcome).
        if OttaiLiveSessionKeyMonitor.isCoherentCeilingDrop(previousDataNo: lastCeilingDroppedDataNo, currentDataNo: frontDataNo, live: live) {
            consecutiveCeilingFullDrops += 1
        } else {
            consecutiveCeilingFullDrops = 1
        }
        lastCeilingDroppedDataNo = frontDataNo
        if !ceilingDistrusted && consecutiveCeilingFullDrops >= Self.maxConsecutiveCeilingFullDrops {
            ceilingDistrusted = true
            trace("dataNo ceiling=%{public}d rejected %{public}d payloads in a row — distrusting it for this session", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, ceiling, consecutiveCeilingFullDrops)
        }
    }

    /// Restore the learned record width after a frame that must not train the next one
    /// (JugglucoNG restoreRecordSizeIfChanged).
    func restoreRecordSizeIfChanged(_ width: Int) {
        guard learnedRecordSize != width else { return }
        learnedRecordSize = width
        OttaiRegistry.saveRecordSize(sensorId, width)
        trace("record size restored=%{public}d after a discarded frame", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, width)
    }

    // MARK: - continuity check (spike filter)
    func rememberAcceptedReading(_ r: OttaiReading, mmol: Float, sampleMs: Int64) {
        recentlyRejectedSamples.removeValue(forKey: r.record.dataNo)
        noteContinuityEvaluated(dataNo: r.record.dataNo, sampleMs: sampleMs)
        // The baseline only moves forward. An old history record must not replace
        // a newer baseline.
        if lastAcceptedDataNo >= 0 && r.record.dataNo < lastAcceptedDataNo { return }
        lastAcceptedDataNo = r.record.dataNo
        lastAcceptedSampleMs = sampleMs
        lastAcceptedMmol = mmol
        lastAcceptedRawCurrent = r.record.rawCurrent
        consecutiveContinuityRejects = 0
        OttaiRegistry.saveContinuityBaseline(sensorId, dataNo: r.record.dataNo, sampleMs: sampleMs, mmol: mmol, rawCurrent: r.record.rawCurrent)
    }

    func noteContinuityRejection(dataNo: Int, sampleMs: Int64) {
        consecutiveContinuityRejects += 1
        noteContinuityEvaluated(dataNo: dataNo, sampleMs: sampleMs)
    }

    func noteContinuityEvaluated(dataNo: Int, sampleMs: Int64) {
        if dataNo < lastEvaluatedDataNo { return }
        lastEvaluatedDataNo = dataNo
        lastEvaluatedSampleMs = sampleMs
    }

    func isAdjacentSample(previousDataNo: Int, previousSampleMs: Int64, dataNo: Int, sampleMs: Int64) -> Bool {
        if previousDataNo < 0 { return false }
        if (1 ... 2).contains(dataNo - previousDataNo) { return true }
        if previousSampleMs <= 0 || sampleMs <= previousSampleMs { return false }
        return (1 ... (2 * Self.recordIntervalMs + 15_000)).contains(sampleMs - previousSampleMs)
    }

    func isAdjacentToLastEvaluated(dataNo: Int, sampleMs: Int64) -> Bool {
        isAdjacentSample(previousDataNo: lastEvaluatedDataNo, previousSampleMs: lastEvaluatedSampleMs, dataNo: dataNo, sampleMs: sampleMs)
    }

    func isImmediatelyBeforeLastAccepted(dataNo: Int, sampleMs: Int64) -> Bool {
        let nextDataNo = lastAcceptedDataNo
        if nextDataNo < 0 { return false }
        if (1 ... 2).contains(nextDataNo - dataNo) { return true }
        let nextMs = lastAcceptedSampleMs
        if nextMs <= 0 || sampleMs >= nextMs { return false }
        return (1 ... (2 * Self.recordIntervalMs + 15_000)).contains(nextMs - sampleMs)
    }

    func continuityRejectReason(_ r: OttaiReading, mmol: Float, sampleMs: Int64, live: Bool, batch: [OttaiReading], batchIndex: Int) -> String? {
        // After a few rejections in a row, give up and take the next sample as the
        // new baseline (the sensor may really have jumped, e.g. an electrode restart).
        if consecutiveContinuityRejects >= Self.maxConsecutiveContinuityRejects {
            trace("continuity gate yielding after %{public}d consecutive rejections; re-baselining on dataNo=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, consecutiveContinuityRejects, r.record.dataNo)
            return nil
        }
        if isAdjacentToLastEvaluated(dataNo: r.record.dataNo, sampleMs: sampleMs),
           OttaiOutputFilter.isOneMinuteRawExcursion(candidateMmol: mmol, candidateRaw: r.record.rawCurrent, baselineMmol: lastAcceptedMmol, baselineRaw: lastAcceptedRawCurrent) {
            return "continuity-prev dataNo=\(lastAcceptedDataNo) mmol=\(lastAcceptedMmol) raw=\(lastAcceptedRawCurrent)"
        }
        if !live,
           isImmediatelyBeforeLastAccepted(dataNo: r.record.dataNo, sampleMs: sampleMs),
           OttaiOutputFilter.isOneMinuteRawExcursion(candidateMmol: mmol, candidateRaw: r.record.rawCurrent, baselineMmol: lastAcceptedMmol, baselineRaw: lastAcceptedRawCurrent) {
            return "continuity-next dataNo=\(lastAcceptedDataNo) mmol=\(lastAcceptedMmol) raw=\(lastAcceptedRawCurrent)"
        }
        if !live, let reason = historyIsolatedSpikeReason(batch, batchIndex, r, mmol) { return reason }
        return nil
    }

    func historyIsolatedSpikeReason(_ batch: [OttaiReading], _ batchIndex: Int, _ candidate: OttaiReading, _ candidateMmol: Float) -> String? {
        let previous = neighborSample(batch, start: batchIndex - 1, step: -1)
        let next = neighborSample(batch, start: batchIndex + 1, step: 1)
        let previousAdjacent = previous.map { (1 ... 2).contains(candidate.record.dataNo - $0.dataNo) } ?? false
        let nextAdjacent = next.map { (1 ... 2).contains($0.dataNo - candidate.record.dataNo) } ?? false
        if previousAdjacent, nextAdjacent, let p = previous, let n = next {
            let neighborsAgree = abs(p.mmol - n.mmol) < OttaiOutputFilter.singleSampleDeltaMmol
            if neighborsAgree,
               OttaiOutputFilter.isOneMinuteRawExcursion(candidateMmol: candidateMmol, candidateRaw: candidate.record.rawCurrent, baselineMmol: p.mmol, baselineRaw: p.rawCurrent),
               OttaiOutputFilter.isOneMinuteRawExcursion(candidateMmol: candidateMmol, candidateRaw: candidate.record.rawCurrent, baselineMmol: n.mmol, baselineRaw: n.rawCurrent) {
                return "history-isolated prev=\(p.dataNo) next=\(n.dataNo)"
            }
        }
        if !previousAdjacent, nextAdjacent, candidate.record.dataNo <= 5, let n = next,
           OttaiOutputFilter.isOneMinuteRawExcursion(candidateMmol: candidateMmol, candidateRaw: candidate.record.rawCurrent, baselineMmol: n.mmol, baselineRaw: n.rawCurrent) {
            return "history-start next=\(n.dataNo)"
        }
        return nil
    }

    func neighborSample(_ batch: [OttaiReading], start: Int, step: Int) -> NeighborSample? {
        var index = start
        while batch.indices.contains(index) {
            let reading = batch[index]
            if reading.valid {
                let mmol = Float(reading.adjustGlucose)
                if OttaiOutputFilter.hardRejectReason(record: reading.record, mmol: mmol) == nil {
                    return NeighborSample(dataNo: reading.record.dataNo, mmol: mmol, rawCurrent: reading.record.rawCurrent)
                }
            }
            index += step
        }
        return nil
    }

    // MARK: - sample times
    func effectiveActiveTimeMs() -> Int64 {
        if materials.activeTimeMs > 0 { return materials.activeTimeMs }
        if streamStartTimeMs > 0 { return streamStartTimeMs }
        return provisionalActiveTimeMs > 0 ? provisionalActiveTimeMs : 0
    }

    /// The start time the warmup check may trust: the cloud time, or else the
    /// moment we sent the activation command. Never a guessed time.
    func warmupAnchorMs() -> Int64 {
        materials.activeTimeMs > 0 ? materials.activeTimeMs : (activationCommandSentAtMs > 0 ? activationCommandSentAtMs : 0)
    }

    func resolveSampleTimeMs(_ r: OttaiReading, live: Bool, receivedAtMs: Int64) -> Int64 {
        if live, let accepted = acceptedLiveTimes[r.record.dataNo] { return accepted }
        // History can arrive first. Use the confirmed activation time plus
        // the seconds in the packet, even if we already estimated record zero.
        if !live && streamStartTimeMs == 0 && streamElapsedOffsetMs == 0 &&
            materials.activeTimeMs > 0 && r.record.sensorElapsedSec != nil {
            let monitorMs = materials.activeTimeMs + Int64(r.record.elapsedSec) * 1000
            streamElapsedOffsetMs = r.record.gridOffsetMs
            return seedStreamTimeAnchor(r.record.dataNo, monitorMs, "monitor")
        }
        if streamStartTimeMs > 0 && (streamStartReliable || !live) {
            let anchored = streamSampleMs(r.record)
            if live && receivedAtMs > 0 && anchored > receivedAtMs {
                // Dating only: dated at arrival; the anchor itself is left to correct.
                return receivedAtMs
            }
            return live && receivedAtMs > 0 ? min(anchored, receivedAtMs) : anchored
        }
        if live && receivedAtMs > 0 && r.record.dataNo >= 0 {
            streamElapsedOffsetMs = r.record.gridOffsetMs
            // Use a known activation time. If it is missing, estimate it
            // from the first live reading. The cgm-info time can change.
            let monitorMs: Int64
            if streamElapsedOffsetMs == 0 || materials.activeTimeMs > 0 {
                monitorMs = r.monitorTimeMs
            } else if activationCommandSentAtMs > 0 {
                monitorMs = activationCommandSentAtMs + Int64(r.record.elapsedSec) * 1000
            } else {
                monitorMs = 0
            }
            // Older versions may have saved the time of record zero as the start.
            // If we already used the sensor clock, an early packet must not undo the delay.
            let legacyMs = monitorMs - streamElapsedOffsetMs
            if materials.activeTimeMs > 0 && streamElapsedOffsetMs > 0 && monitorMs > receivedAtMs &&
                legacyMs <= receivedAtMs && receivedAtMs - legacyMs <= Self.currentSampleFreshMs {
                let previousNo = lastDataNo
                let previousMs = previousSampleMs(previousNo)
                let previousLegacyMs = materials.activeTimeMs + Int64(previousNo) * Self.recordIntervalMs
                if previousMs == nil || previousMs! - previousLegacyMs < Self.recordIntervalMs / 2 {
                    streamElapsedOffsetMs = 0
                    return seedStreamTimeAnchor(r.record.dataNo, legacyMs, "legacy-grid", reliable: true, receivedAtMs: receivedAtMs)
                }
            }
            if monitorMs > 0 && monitorMs <= receivedAtMs && receivedAtMs - monitorMs <= Self.currentSampleFreshMs {
                return seedStreamTimeAnchor(r.record.dataNo, monitorMs, "monitor-live", reliable: true, receivedAtMs: receivedAtMs)
            }
            if monitorMs > 0 {
                trace("ignore stale live monitor timestamp dataNo=%{public}d delta=%{public}ds", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, r.record.dataNo, Int(abs(receivedAtMs - monitorMs) / 1000))
            }
            return seedStreamTimeAnchor(r.record.dataNo, receivedAtMs, "live", reliable: true, receivedAtMs: receivedAtMs)
        }
        if r.monitorTimeMs > 0 {
            return seedStreamTimeAnchor(r.record.dataNo, r.monitorTimeMs, "monitor")
        }
        let activeMs = effectiveActiveTimeMs()
        if activeMs > 0 {
            return seedStreamTimeAnchor(r.record.dataNo, activeMs + Int64(r.record.elapsedSec) * 1000, "active")
        }
        return r.monitorTimeMs
    }

    /// Sample time on the current stream grid: sensor clock when we have it, record-number grid otherwise.
    func streamSampleMs(_ record: OttaiRecord) -> Int64 {
        let offset = streamElapsedOffsetMs
        if offset > 0, record.sensorElapsedSec != nil, abs(Int64(record.gridOffsetMs) - offset) < Self.recordIntervalMs / 2 {
            return streamStartTimeMs - offset + Int64(record.sensorElapsedSec!) * 1000
        }
        return streamStartTimeMs + Int64(record.dataNo) * Self.recordIntervalMs
    }

    /// Previously saved time of a reading we already dated. Without the upstream dating
    /// journal we only have the live-acceptance cache and the last accepted sample.
    func previousSampleMs(_ dataNo: Int) -> Int64? {
        if dataNo == lastAcceptedDataNo && lastAcceptedSampleMs > 0 { return lastAcceptedSampleMs }
        return acceptedLiveTimes[dataNo]
    }

    func seedStreamTimeAnchor(_ dataNo: Int, _ sampleHintMs: Int64, _ reason: String, reliable: Bool = false, receivedAtMs: Int64 = 0) -> Int64 {
        if dataNo < 0 || sampleHintMs <= 0 { return sampleHintMs }
        let sampleMs = sampleHintMs
        let start = sampleMs - Int64(dataNo) * Self.recordIntervalMs
        if start > 0 {
            let old = streamStartTimeMs
            // A time from the real clock is never replaced by a guessed time.
            if old > 0 && streamStartReliable && !reliable {
                return old + Int64(dataNo) * Self.recordIntervalMs
            }
            streamStartTimeMs = start
            streamStartReliable = reliable
            arrivalCorrection.seed(start: start, arrivalStart: reliable && receivedAtMs > 0 ? receivedAtMs - Int64(dataNo) * Self.recordIntervalMs : 0)
            // The grid anchor moves with the sensor clock; offer the corrected start too.
            if reliable { offerConfirmedActiveTime(start - streamElapsedOffsetMs, dataNo: dataNo) }
            if old == 0 || abs(old - start) > Self.recordIntervalMs {
                trace("stream time anchor dataNo=%{public}d start=%{public}@ source=%{public}@ reliable=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, dataNo, "\(start / 1000)", reason, reliable.description)
            }
        }
        return sampleMs
    }

    /// Two start times, found on their own, must agree before we save the
    /// activation time. A broken dataNo gives a time far away; a real pair is
    /// within a minute or two.
    func offerConfirmedActiveTime(_ startMs: Int64, dataNo: Int) {
        if startMs <= 0 || materials.activeTimeMs > 0 { return }
        let now = nowMs()
        if startMs > now || now - startMs > OttaiConstants.extendedLifetimeMs {
            trace("implausible activation start=%{public}@ ignored", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, "\(startMs / 1000)")
            return
        }
        let pending = pendingConfirmedStartMs
        if pending <= 0 {
            pendingConfirmedStartMs = startMs
            pendingConfirmedDataNo = dataNo
            trace("activation start candidate=%{public}@ awaiting corroboration", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, "\(startMs / 1000)")
            return
        }
        guard pendingConfirmedDataNo != dataNo else { return }
        if abs(pending - startMs) <= Self.confirmedStartAgreementMs {
            materials.activeTimeMs = startMs
            provisionalActiveTimeMs = 0
            OttaiRegistry.saveActiveTimeMs(sensorId, startMs)
            OttaiRegistry.saveProvisionalActiveTime(sensorId, 0)
            trace("confirmed activeTime=%{public}@ persisted from live anchor", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, "\(startMs / 1000)")
            reportSensorSessionIfNeeded()
            return
        }
        trace("activation start candidates disagree: %{public}@ vs %{public}@; re-arming corroboration", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, "\(pending / 1000)", "\(startMs / 1000)")
        pendingConfirmedStartMs = startMs
        pendingConfirmedDataNo = dataNo
    }

    func setProvisionalActiveTime(_ activeTimeMs: Int64, _ reason: String) {
        if activeTimeMs <= 0 || materials.activeTimeMs > 0 { return }
        // The guessed time may only move to an earlier moment.
        if provisionalActiveTimeMs > 0 && activeTimeMs >= provisionalActiveTimeMs { return }
        provisionalActiveTimeMs = activeTimeMs
        OttaiRegistry.saveProvisionalActiveTime(sensorId, activeTimeMs)
        trace("provisional activeTime set source=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, reason)
    }

    /// The delegate reconstructs the start from the newest measurement, not delivery time.
    /// A delayed/backfilled batch must retain the original session and warm-up boundary.
    static func sensorAge(for readings: [GlucoseData], activeTimeMs: Int64) -> TimeInterval? {
        guard activeTimeMs > 0, !readings.isEmpty,
              readings.allSatisfy({ $0.timeStamp.timeIntervalSince1970.isFinite }),
              let latest = readings.map(\.timeStamp).max() else { return nil }
        let age = latest.timeIntervalSince1970 - Double(activeTimeMs) / 1000.0
        return age.isFinite && age >= 0 ? age : nil
    }

    /// xDrip only: tell xDrip when this sensor started, so the home screen shows the
    /// warm-up countdown and the sensor age. Without this, the session is only created
    /// when the first reading is processed — and during the warm-up no reading is
    /// processed, so the screen said "waiting for data" with no countdown.
    /// Reports each start once. Does nothing when xDrip already has a session within
    /// 10 minutes of ours (a report stops and starts the xDrip sensor session).
    func reportSensorSessionIfNeeded() {
        let startMs = effectiveActiveTimeMs()
        guard startMs > 0, startMs != lastReportedSensorStartMs, let token = delivery.token() else { return }
        lastReportedSensorStartMs = startMs
        if let existing = UserDefaults.standard.activeSensorStartDate,
           abs(existing.timeIntervalSince1970 - Double(startMs) / 1000.0) < 10 * 60 {
            return
        }
        trace("reporting sensor session start=%{public}@ to xDrip", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, "\(startMs / 1000)")
        DispatchQueue.main.async { [weak self] in
            guard let self, self.delivery.allows(token) else { return }
            self.cgmTransmitterDelegate?.newSensorDetected(sensorStartDate: Date(timeIntervalSince1970: Double(startMs) / 1000.0))
        }
    }
}
