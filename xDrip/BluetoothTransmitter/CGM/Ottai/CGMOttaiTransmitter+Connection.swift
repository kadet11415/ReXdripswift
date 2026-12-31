//
//  CGMOttaiTransmitter+Connection.swift
//  xdrip
//
//  WS-5 mechanical split of CGMOttaiTransmitter.swift (no behavior change).
//  Stored properties, overrides, nested types and init stay in the main file;
//  moved members are internal (extensions cannot declare stored properties).
//
//  Connection/discovery/command-byte/transport sections.
//

import CoreBluetooth
import Foundation
import os

extension CGMOttaiTransmitter {
    // MARK: - connect / disconnect
    /// Every connection starts from zero. The sensor gives a new login challenge
    /// each time, and the characteristic objects from the old connection are no
    /// longer valid. Without this reset, a reconnect after a Bluetooth drop kept
    /// the old session key and old handles: no new login, every write failed with
    /// "The handle is invalid", the sensor dropped the link again, and so on until
    /// the user switched the connection off and on by hand.
    func resetConnectionState() {
        interruptLifetimeOperation()
        // WS-4: a new connection is a new plausibility session (donor resets the guard
        // on pairing / bound-sensor / session start).
        plausibilityGuardLock.lock()
        plausibilityGuard = SyaiPlausibilityGuard()
        plausibilityGuardLock.unlock()
        sessionKeyMonitor.resetForNewSession()
        lastCeilingDroppedDataNo = -1
        lifetimeReadOwner = nil
        lifetimeReadsBlocked = false
        commandReadOutstanding = false
        delivery.invalidate()
        lastReportedSensorStartMs = 0
        connectionGeneration += 1
        connectionID = UUID().uuidString
        phase = .idle
        authStep = .none
        actStep = .none
        commandStatus = -1
        discoveredServices.removeAll()
        rediscoveredServices.removeAll()
        characteristics.removeAll()
        connectedPeripheral = nil
        deviceTimeBytes = []
        appKeyPair = nil
        if !sessionKeyHex.isEmpty { lastDerivedSessionHex = sessionKeyHex }
        sessionKeyHex = ""
        serverAuthHostBytes = nil
        serverAuthFlagBytes = nil
        serverActivating = false
        serverFrames = nil
        globalActivationWrites = []
        globalActivationWriteRetried = false
        globalActivationWriteIndex = 0
        globalActivationFirmware = ""
        preparingCNFactory = false
        preparingSyaiFactory = false
        syaiLegacyFirmwareValidated = false
        preparationBindInFlight = false
        pendingActivation = false
        expectedRediscoveryCount = 0
        liveReadInFlight = false
        lastVerifyFailed = false
        historyGapPending = false
        livePollTimer?.cancel()
        livePollTimer = nil
        clearPendingHistoryRange()
    }

    /// Drop the link, so the base class reconnects and the login starts again.
    /// Does nothing if a newer connection came in the meantime.
    func recoverAndReconnect(_ reason: String) {
        let gen = connectionGeneration
        trace("%{public}@ — reconnecting", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, reason)
        workQueue.asyncAfter(deadline: .now() + Self.reauthDelay) { [weak self] in
            guard let self = self, self.connectionGeneration == gen else { return }
            self.disconnect()
        }
    }

    /// The sensor refused the auth write. When the device signature also failed, we
    /// are most likely talking to the wrong physical sensor (an old one with the same
    /// name). After two such logins, forget it and scan for another sensor.
    func handleAuthWriteFailure() {
        if lastVerifyFailed { wrongSensorStrikes += 1 }
        if lastVerifyFailed && wrongSensorStrikes >= 2 {
            rotateAwayFromWrongSensor()
        } else {
            recoverAndReconnect("auth write failed")
        }
    }

    func rotateAwayFromWrongSensor() {
        wrongSensorStrikes = 0
        serverAuthSignatureFailures = 0
        if let address = deviceAddress {
            rejectedIdentifiersLock.lock()
            rejectedPeripheralIdentifiers.insert(address)
            rejectedIdentifiersLock.unlock()
        }
        trace("login keeps failing with a bad device signature — this looks like the wrong sensor; forgetting it and scanning for another one", log: log, category: ConstantsLog.categoryCGMOttai, type: .error)
        disconnectAndForget()
        workQueue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            _ = self?.startScanning()
        }
    }

    func afterDelay(_ seconds: TimeInterval, _ block: @escaping () -> Void) {
        let gen = connectionGeneration
        workQueue.asyncAfter(deadline: .now() + seconds) { [weak self] in
            guard let self = self, self.connectionGeneration == gen else { return }
            block()
        }
    }

    // MARK: - service discovery
    func char(_ uuidString: String) -> CBCharacteristic? {
        characteristics[CBUUID(string: uuidString).full128]
    }

    func onServicesDiscovered() {
        authKeys = materials.authKeys
        let hasAuthKeys = authKeys != nil
        let pendingBind = OttaiRegistry.loadPendingBind(sensorId) > 0
        let bootstrapPending = OttaiRegistry.isV3CredentialBootstrapPending(sensorId)
        let sessionAvailable = OttaiCloudClient.isSignedIn
        let activationRequestedNow = (activationRequested && activationContextIsCurrent())
            // A synthetic activation is a durable intent (checkpoint flag). If a connection
            // ends mid-chain (the sensor reboots after the RTC write), the in-memory request
            // is lost and commandStatus reads -1; the stored flag must resume the chain on
            // the next connection while activation is still unconfirmed.
            || (syntheticActivationStored && !activationHasStarted)
        let mode = ottaiAuthEntryMode(
            hasAuthKeys: hasAuthKeys,
            pendingBind: pendingBind,
            bootstrapPending: bootstrapPending,
            sessionAvailable: sessionAvailable,
            activationRequested: activationRequestedNow
        )
        // Diagnostics: the old `.blocked` line was a black box. Print every gate input so the
        // console shows exactly which condition keeps a new sensor from activating.
        trace("entry-mode gate: %{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info,
              "sensor=\(sensorId) hasAuthKeys=\(hasAuthKeys) pendingBind=\(pendingBind) bootstrapPending=\(bootstrapPending) session=\(sessionAvailable) activationReq=\(activationRequestedNow) mode=\(mode)")
        switch mode {
        case .storedMaterialAuth:
            phase = .enablingNotify
            // order: history, live, cgm-info
            for uuid in [OttaiConstants.charGlucoseHistory, OttaiConstants.charGlucoseLive, OttaiConstants.charCgmInfoNotify] {
                if let ch = char(uuid) { setNotifyValue(true, for: ch) }
            }
            afterDelay(0.6) { [weak self] in self?.startAuth() }
        case .awaitingBind:
            trace("sensor activated through the server; waiting for the bind", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
            startPendingBind()
        case .serverAssistedActivation:
            guard OttaiRegion.region(forApiBase: OttaiRegistry.loadApiBase()) != nil else {
                giveUpServerActivation("This sensor account has no supported authentication and preparation flow.")
                return
            }
            // NG subscribes right after discovery; this sensor drops a connection that never
            // subscribes within its ~2s window. Subscribe now and keep the link warm with
            // periodic cmd reads until the activation writes land and streaming starts.
            for uuid in [OttaiConstants.charGlucoseHistory, OttaiConstants.charGlucoseLive, OttaiConstants.charCgmInfoNotify] {
                if let ch = char(uuid) { setNotifyValue(true, for: ch) }
            }
            scheduleActivationKeepAlive()
            // One-shot per session: ask the server about the produce-time (warranty) window
            // so the sensor card can explain an activation that the firmware cannot complete.
            if !warrantyProbeDone, !OttaiRegistry.isWarrantyExpired(sensorId) {
                warrantyProbeDone = true
                let mac = sensorId
                let context = OttaiRegistry.accountContext()
                DispatchQueue.global().async {
                    _ = OttaiCloudClient.perform { OttaiCloudClient.checkActivationBootstrap(mac: mac, requestedContext: context) }
                }
            }
            serverActivationStarts += 1
            if serverActivationStarts > Self.maxServerActivationStarts {
                let warrantyClause = OttaiRegistry.isWarrantyExpired(sensorId)
                    ? ", the server also reports the sensor's produce-time (warranty) window has expired"
                    : ""
                giveUpServerActivation("Activation did not complete after \(Self.maxServerActivationStarts) connections: the server refused the bind (\(OttaiCloudClient.lastFailure?.code ?? "unknown code")), and the sensor never committed the lifetime write (its service 180A rejects writes with an invalid handle on firmware V1.5.SH*).\(warrantyClause)")
                return
            }
            trace("starting server-assisted activation attempt=%{public}d/%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, serverActivationStarts, Self.maxServerActivationStarts)
            serverActivating = true
            startAuth()
        case .blocked:
            // No keys yet, or a new sensor waiting for Activate. Stay connected and do nothing.
            trace("no auth keys and no activation request — idle", log: log, category: ConstantsLog.categoryCGMOttai, type: .error)
        }
    }

    // MARK: - command byte
    func handleCommandStatus(_ status: Int) {
        let previous = commandStatus
        commandStatus = status
        OttaiRegistry.saveSensorStatus(sensorId, status)
        NSLog("OTTAI-DEBUG-RAW cmd status=%d", status)
        trace("cmd/activation status=%{public}d (official: 3=activated, <3=needs activation)", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, status)
        if status < 0 { return }
        if OttaiConstants.commandNeedsActivation(status) {
            livePollTimer?.cancel(); livePollTimer = nil
            guard !activationHasStarted else {
                trace("activation blocked: this sensor was already confirmed started", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
                return
            }
            if activationCommandSentAtMs > 0, activationContextIsCurrent() {
                if OttaiRegistry.loadActivationCheckpoint(sensorId)?.commandConnectionID == connectionID {
                    // A duplicate Activate tap or a delayed ACK must not reset/replay the command.
                    return
                }
                guard clearCommandAfterFreshInactiveRead() else { return }
            }
            // activationRequested is only in memory. If this object is destroyed and created
            // again during a retry (the app came to the foreground, or a reconnect came in
            // between), the flag is lost while the user's request is not finished. The saved
            // flag "activation was requested for this sensor" survives that, so a new object
            // still finishes the job instead of waiting for activation forever.
            let explicitlyRequested = activationRequested && activationContextIsCurrent()
            if OttaiConstants.shouldStartActivation(commandStatus: status, explicitlyRequested: explicitlyRequested),
               actStep == .none, !pendingActivation {
                activationRequested = false
                trace("sensor command status=%{public}d and user requested activation; starting activation sequence", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, status)
                afterDelay(0.25) { [weak self] in self?.requestActivationWithRediscovery() }
            } else {
                trace("sensor needs activation status=%{public}d; awaiting explicit user action", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, status)
            }
            return
        }
        if status == 3 {
            if let checkpoint = OttaiRegistry.loadActivationCheckpoint(sensorId), activationContextIsCurrent(),
               checkpoint.commandSentAtMs > 0, authKeys != nil {
                if materials.activeTimeMs <= 0 { setProvisionalActiveTime(checkpoint.commandSentAtMs, "activation-confirmed") }
                OttaiRegistry.setActivationAttempted(sensorId, false)
                activationRequested = false
                if var preparation = OttaiRegistry.loadPreparationCheckpoint(sensorId), preparation.materialsSaved,
                   preparation.factoryComplete, let account = activationAccount,
                   preparation.matches(sensorID: sensorId, bluetoothID: deviceAddress ?? "", account: account) {
                    preparation.confirmedStartMs = checkpoint.commandSentAtMs
                    guard OttaiRegistry.savePreparationCheckpoint(preparation) else {
                        failActivation("The activation landed but its physical start checkpoint could not be saved. Read its state again; do not reactivate."); return
                    }
                    materials.activeTimeMs = checkpoint.commandSentAtMs
                    OttaiRegistry.saveActiveTimeMs(sensorId, checkpoint.commandSentAtMs)
                    OttaiRegistry.clearActivationCheckpoint(sensorId)
                    OttaiRegistry.saveActivationStatus(sensorId, nil)
                } else if activationAccount?.apiBase == OttaiConstants.apiBaseGlobal,
                   OttaiRegistry.loadSessionProfile() == .globalPhone {
                    var confirmed = checkpoint
                    confirmed.confirmed = true
                    if OttaiRegistry.saveActivationCheckpoint(confirmed) {
                        OttaiRegistry.savePendingBind(sensorId, activatedAtMs: checkpoint.commandSentAtMs)
                        startPendingBind()
                    }
                } else {
                    OttaiRegistry.clearActivationCheckpoint(sensorId)
                }
            }
            actStep = .none
            pendingActivation = false
            activationRequested = false
            forceRearmRequested = false
            globalActivationWrites.removeAll()
            // activationCommandSentAtMs is kept on purpose (same as the Kotlin): it is the
            // warmup anchor for a sensor we just started, until the real start is confirmed.
            if previous >= 4 { trace("ended-sensor recovery accepted; normal streaming restored", log: log, category: ConstantsLog.categoryCGMOttai, type: .info) }
            if previous != 3 { startStreamingAfterCommandStatus() }
            return
        }
        // NG parity: requestForceActivation re-arms an ended/expired (cmd>3) sensor when the
        // user explicitly requested activation and we hold the session key to write with.
        // The legacy "the user needs a new sensor" stance stays for everything else.
        if status >= 4, activationRequested, activationContextIsCurrent(), !sessionKeyHex.isEmpty,
           activationCommandSentAtMs == 0 {
            forceRearmRequested = true
            // The cmd>=3 read above re-persisted activationStarted; a force re-arm is a fresh
            // intent, so the !activationHasStarted guards must see a clean slate.
            OttaiRegistry.clearActivationStarted(sensorId)
            activationRequested = false
            trace("force re-arm: ended sensor cmd=%{public}d — writing activation frames like NG requestForceActivation",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .info, status)
            afterDelay(0.25) { [weak self] in self?.requestActivationWithRediscovery() }
            return
        }
        // 4 or more = the sensor has ended. We do not try to restart it: the sensor refused
        // every restart in the logs we have (the lifetime write always fails). We only read
        // the live buffer once, to learn the last dataNo, and fetch the history up to it. No
        // glucose is shown from this read. The user needs a new sensor.
        livePollTimer?.cancel(); livePollTimer = nil
        actStep = .none
        pendingActivation = false
        activationRequested = false
        trace("sensor ended cmd=%{public}d; no lifetime write will be attempted automatically", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, status)
        afterDelay(0.5) { [weak self] in
            guard let self = self, self.commandStatus >= 4 else { return }
            self.readLiveGlucose("ended-history-index")
        }
    }

    func startStreamingAfterCommandStatus() {
        afterDelay(0.25) { [weak self] in self?.readChar(OttaiConstants.charCgmInfoNotify) }
        afterDelay(0.7) { [weak self] in
            self?.readLiveGlucose("command-status-3")
            self?.scheduleLivePoll()
        }
        // Read once on entering streaming, including after our own activation. A write
        // acknowledgement is not a read-back or evidence of actual usable lifetime.
        afterDelay(1.2) { [weak self] in self?.readLifetimeForDisplay() }
        // History backfill that does not wait for the first live reading.
        afterDelay(Self.initialHistoryDelay) { [weak self] in self?.runInitialHistoryBackfill() }
    }

    /// The first history backfill. Only runs if the live path did not do it already.
    func runInitialHistoryBackfill() {
        guard phase == .streaming, !sessionKeyHex.isEmpty, commandStatus == 3 else { return }
        guard !initialHistoryRequested, !initialFlushDone else { return }
        let sensorAgeMs = warmupAnchorMs() > 0 ? nowMs() - warmupAnchorMs() : -1
        if sensorAgeMs >= 0 && sensorAgeMs < Self.initialHistoryMinSensorAgeMs {
            let wait = Double(Self.initialHistoryMinSensorAgeMs - sensorAgeMs) / 1000.0
            trace("initial history backfill deferred %{public}ds — sensor is %{public}ds old", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, Int(wait), Int(sensorAgeMs / 1000))
            afterDelay(wait) { [weak self] in self?.runInitialHistoryBackfill() }
            return
        }
        guard lastDataNo > 0 else {
            readLiveGlucose("initial-history-probe")
            return
        }
        // Without a live reading we only know the last record we saw. Ask for the part
        // of it xDrip never got; the live path asks for anything newer later.
        guard let range = Self.startupBackfillRange(liveDataNo: lastDataNo + 1, lastDataNo: lastDataNo, deliveredDataNo: deliveredDataNo) else { return }
        if requestHistoryRange("initial", start: range.start, count: range.count) { initialHistoryRequested = true }
    }

    // MARK: - cgm-info packets
    func handleCgmInfo(_ value: [UInt8]) {
        let head = value.prefix(2).map { String(format: "%02x", $0) }.joined()
        trace("cgm-info len=%{public}d head=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, value.count, head)
        // Note: the 0x0477 packet is NOT glucose. Nothing is published from cgm-info.
        guard value.count >= 4, value[0] == 0x07, value[1] == 0x77 else { return }
        let seconds = Int(value[2]) | (Int(value[3]) << 8)
        guard seconds >= 5, seconds <= 3600 else { return }
        let next = min(Int64(seconds) * 1000, Self.maxLivePollIntervalMs)
        if next == livePollIntervalMs { return }
        livePollIntervalMs = next
        trace("live poll interval=%{public}ds from cgm-info raw=%{public}ds", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, Int(next / 1000), seconds)
        if phase == .streaming, !sessionKeyHex.isEmpty { scheduleLivePoll() }
    }

    func handleMaxActiveRead(_ value: [UInt8]) {
        guard let owner = lifetimeReadOwner else { return }
        lifetimeReadOwner = nil
        let duration = OttaiLifetimeTransaction.decode(value, sessionKeyHex: sessionKeyHex)
        if var transaction = lifetimeTransaction {
            guard owner == transaction.id, lifetimeContextIsCurrent() else {
                failLifetimeOperation("The lifetime reply belongs to another operation or session."); return
            }
            let effect = transaction.duration(duration)
            lifetimeTransaction = transaction
            runLifetimeEffect(effect)
        } else if owner == "display", let duration {
            adoptActivatedMaxActive(duration, evidence: .sensorReadback)
        }
    }

    func readLifetimeForDisplay() {
        guard lifetimeTransaction == nil, lifetimeReadOwner == nil, !lifetimeReadsBlocked,
              !sessionKeyHex.isEmpty, actStep == .none || actStep == .done else { return }
        lifetimeReadOwner = "display"
        readChar(OttaiConstants.charMaxActiveTime)
        afterDelay(10) { [weak self] in
            guard let self, self.lifetimeReadOwner == "display" else { return }
            self.lifetimeReadOwner = nil
            self.lifetimeReadsBlocked = true
        }
    }

    /// Explicit user action only. A remaining durable intent is reconciled using reads;
    /// reconnect, restart and app upgrade never submit a second write.
    func extendActiveSensorLifetime() {
        workQueue.async { [weak self] in self?.beginActiveLifetimeOperation() }
    }

    func beginActiveLifetimeOperation() {
        guard lifetimeTransaction == nil, lifetimeReadOwner == nil, !lifetimeReadsBlocked,
              !commandReadOutstanding, actStep == .none || actStep == .done,
              !pendingActivation, !activationRequested, !serverActivating,
              phase == .streaming, !sessionKeyHex.isEmpty, authKeys != nil else {
            OttaiRegistry.saveLifetimeStatus(sensorId, "Lifetime is busy or the connection is not ready. Reconnect and retry."); return
        }
        #if DEBUG
        let account = lifetimeTestContext ? (lifetimeAccount ?? OttaiRegistry.accountContext()) : OttaiRegistry.accountContext()
        #else
        let account = OttaiRegistry.accountContext()
        #endif
        #if DEBUG
        let sessionAvailable = lifetimeTestContext || OttaiCloudClient.isSignedIn
        #else
        let sessionAvailable = OttaiCloudClient.isSignedIn
        #endif
        guard sessionAvailable, let bluetoothID = deviceAddress, UUID(uuidString: bluetoothID) != nil else {
            OttaiRegistry.saveLifetimeStatus(sensorId, "Sign in and connect to this sensor before changing its lifetime."); return
        }
        let pending = OttaiRegistry.loadLifetimeIntent(sensorId)
        guard !OttaiRegistry.hasLifetimeIntent(sensorId) || pending != nil else {
            OttaiRegistry.saveLifetimeStatus(sensorId, "The saved lifetime request is unreadable. No new write was sent."); return
        }
        if let pending, !pending.matches(sensorID: sensorId, bluetoothID: bluetoothID, account: account) {
            OttaiRegistry.saveLifetimeStatus(sensorId, "An unresolved lifetime request belongs to another account or Bluetooth sensor. Restore that connection and read its result first."); return
        }
        lifetimeAccount = account
        lifetimeBluetoothID = bluetoothID
        lifetimeConnectionID = connectionID
        let transaction = OttaiLifetimeTransaction(mode: pending == nil ? .extendActive : .reconcile)
        lifetimeTransaction = transaction
        OttaiRegistry.saveLifetimeStatus(sensorId, pending == nil ? "Checking the active sensor before requesting 30 days total…" : "Reading the previous request result; no lifetime write will be sent…")
        runLifetimeEffect(transaction.firstEffect)
    }

    func beginActivationLifetime(_ targetMs: Int64) {
        guard lifetimeTransaction == nil, lifetimeReadOwner == nil, !lifetimeReadsBlocked,
              activationContextIsCurrent(), !sessionKeyHex.isEmpty else {
            failActivation("The lifetime read-back is busy or unavailable. Reconnect before starting the sensor."); return
        }
        lifetimeAccount = activationAccount
        lifetimeBluetoothID = deviceAddress ?? ""
        lifetimeConnectionID = connectionID
        let transaction = OttaiLifetimeTransaction(mode: .activation, targetMs: targetMs)
        lifetimeTransaction = transaction
        runLifetimeEffect(transaction.firstEffect)
    }

    func lifetimeContextIsCurrent() -> Bool {
        #if DEBUG
        if lifetimeTestContext {
            return !released && lifetimeConnectionID == connectionID && lifetimeBluetoothID == deviceAddress
                && !sessionKeyHex.isEmpty && (lifetimeTransaction?.mode != .activation || activationContextIsCurrent())
        }
        #endif
        guard !released, let account = lifetimeAccount, OttaiRegistry.isCurrent(account),
              lifetimeBluetoothID == deviceAddress, lifetimeConnectionID == connectionID,
              !sessionKeyHex.isEmpty, connectedPeripheral?.state == .connected else { return false }
        if lifetimeTransaction?.mode == .activation { return activationContextIsCurrent() }
        return true
    }

    func runLifetimeEffect(_ effect: OttaiLifetimeTransaction.Effect) {
        guard let transaction = lifetimeTransaction else { return }
        switch effect {
        case .none: return
        case .failed(let message):
            failLifetimeOperation(message); return
        case .activationVerified(let duration):
            guard lifetimeContextIsCurrent() else { failLifetimeOperation("The activation session changed during read-back."); return }
            lifetimeTransaction = nil
            adoptActivatedMaxActive(duration, evidence: .sensorReadback)
            if actStep == .globalM8 {
                globalActivationWriteIndex += 1
                writeGlobalActivationStep()
            } else { advanceActivation() }
            return
        case .activeVerified(let duration, let wrote):
            guard lifetimeContextIsCurrent() else { failLifetimeOperation("The active sensor session changed during read-back."); return }
            lifetimeTransaction = nil
            adoptActivatedMaxActive(duration, evidence: .sensorReadback)
            OttaiRegistry.clearLifetimeIntent(sensorId)
            let days = duration / 86_400_000
            OttaiRegistry.saveLifetimeStatus(sensorId, "Lifetime parameter read from the active sensor: \(days) days total from its original start. \(wrote ? "Requested parameter confirmed." : "Read-only check completed.") Actual operation beyond the original expiry is unverified.")
            return
        case .readStatus:
            guard lifetimeContextIsCurrent(), charIsReadable(OttaiConstants.charCommand) else {
                failLifetimeOperation("The sensor status cannot be read on this connection."); return
            }
            readChar(OttaiConstants.charCommand)
        case .readDuration:
            guard lifetimeContextIsCurrent(), lifetimeReadOwner == nil, charIsReadable(OttaiConstants.charMaxActiveTime) else {
                failLifetimeOperation("The lifetime characteristic cannot be read. No activation was sent."); return
            }
            lifetimeReadOwner = transaction.id
            readChar(OttaiConstants.charMaxActiveTime)
        case .persistAndWrite:
            guard lifetimeContextIsCurrent(), (transaction.mode == .activation || commandStatus == 3),
                  charIsReadable(OttaiConstants.charMaxActiveTime),
                  charIsWritable(OttaiConstants.charMaxActiveTime),
                  let encrypted = OttaiCrypto.encryptPayload(longToBytesLE(transaction.targetMs / 1000), sessionKeyHex: sessionKeyHex) else {
                failLifetimeOperation("The lifetime characteristic or authenticated encryption is unavailable. No activation was sent."); return
            }
            if transaction.mode == .extendActive {
                let originalStart = effectiveActiveTimeMs()
                guard originalStart <= 0 || nowMs() - originalStart < transaction.targetMs else {
                    failLifetimeOperation("This sensor has already reached 30 days from its original start. No lifetime write was sent."); return
                }
                guard let account = lifetimeAccount else { failLifetimeOperation("The account changed."); return }
                let intent = OttaiLifetimeIntent(sensorID: sensorId, bluetoothID: lifetimeBluetoothID,
                    apiBase: account.apiBase, userID: account.userId, targetMs: transaction.targetMs, requestedAtMs: nowMs())
                guard OttaiRegistry.saveLifetimeIntent(intent) else { failLifetimeOperation("Could not save the lifetime request. No write was sent."); return }
            }
            lifetimeTransaction?.writeIssued()
            guard writeChar(OttaiConstants.charMaxActiveTime, encrypted) else {
                failLifetimeOperation("The lifetime write could not be submitted. Reconnect and read its result."); return
            }
        }
        armLifetimeTimeout()
    }

    func armLifetimeTimeout() {
        guard let transaction = lifetimeTransaction else { return }
        let id = transaction.id, stage = transaction.stage
        afterDelay(10) { [weak self] in
            guard let self, self.lifetimeTransaction?.id == id, self.lifetimeTransaction?.stage == stage else { return }
            self.failLifetimeOperation("The lifetime operation timed out. Reconnect and read its result; no activation was sent.")
        }
    }

    func failLifetimeOperation(_ message: String) {
        let activation = lifetimeTransaction?.mode == .activation
        lifetimeTransaction = nil
        lifetimeReadOwner = nil
        // Late ATT replies in this connection must not satisfy another operation.
        lifetimeReadsBlocked = true
        OttaiRegistry.saveLifetimeStatus(sensorId, message)
        if activation { failActivation(message) }
    }

    func interruptLifetimeOperation() {
        guard lifetimeTransaction != nil else { return }
        // The sensor drops the connection ~100ms after the lifetime write, before its
        // read-back completes. If the activate frame was already in flight or written on
        // this connection, that drop is expected, not a failure: keep the request alive and
        // let the next connection read the command byte (3 = confirmed, 2 = replay).
        if lifetimeTransaction?.mode == .activation,
           !globalActivationWrites.isEmpty,
           globalActivationWriteIndex >= globalActivationWrites.count - 1 {
            lifetimeTransaction = nil
            actStep = .none
            pendingActivation = false
            trace("connection dropped after the activate write — keeping the request; the next connection reads the command byte",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
            // The base reconnect policy can swallow this drop into a known-peripheral retry
            // that never fires; schedule explicit retries so the cmd-byte read still happens.
            afterDelay(1.0) { [weak self] in
                guard let self = self, let central = self.centralManager, self.connectedPeripheral == nil else { return }
                self.reconnectAfterDisconnect(central)
                afterDelay(4.0) { [weak self] in
                    guard let self = self, let central = self.centralManager, self.connectedPeripheral == nil else { return }
                    self.reconnectAfterDisconnect(central)
                }
            }
            return
        }
        failLifetimeOperation("The connection ended before lifetime verification. Reconnect and read the result; no request will be replayed automatically.")
    }

    /// Keep the sensor's ~2s connection window alive while the activation chain is running:
    /// periodic cmd reads double as keep-alive and as the confirmation poll (3 = activated).
    func scheduleActivationKeepAlive() {
        let gen = connectionGeneration
        afterDelay(0.8) { [weak self] in
            guard let self = self, self.connectionGeneration == gen,
                  self.connectedPeripheral != nil, self.phase != .streaming else { return }
            self.readChar(OttaiConstants.charCommand)
            self.scheduleActivationKeepAlive()
        }
    }

    func charIsReadable(_ uuid: String) -> Bool {
        #if DEBUG
        if let availability = lifetimeTestReadable { return availability(uuid) }
        if lifetimeTestRead != nil { return true }
        #endif
        return char(uuid)?.properties.contains(.read) == true
    }

    func charIsWritable(_ uuid: String) -> Bool {
        #if DEBUG
        if lifetimeTestWrite != nil { return true }
        #endif
        return char(uuid)?.properties.contains(.write) == true
    }

    func isCurrentCallback(_ peripheral: CBPeripheral, _ characteristic: CBCharacteristic) -> Bool {
        !released && peripheral.state == .connected && connectedPeripheral === peripheral
            && char(characteristic.uuid.full128) === characteristic
    }

    // MARK: - live poll
    func scheduleLivePoll() {
        livePollTimer?.cancel()
        guard phase == .streaming, !sessionKeyHex.isEmpty else { return }
        let delayMs = min(max(livePollIntervalMs, 5_000), 3_600_000)
        let timer = DispatchSource.makeTimerSource(queue: workQueue)
        timer.schedule(deadline: .now() + .milliseconds(Int(delayMs)))
        timer.setEventHandler { [weak self] in self?.livePollFired() }
        timer.resume()
        livePollTimer = timer
    }

    func livePollFired() {
        guard phase == .streaming, !sessionKeyHex.isEmpty, commandStatus < 4 else { return }
        // Wait while notifications keep coming on time.
        let sinceNotifyMs = nowMs() - lastLiveNotifyAtMs
        if lastLiveNotifyAtMs > 0 && sinceNotifyMs < livePollIntervalMs {
            scheduleLivePoll()
            return
        }
        readLiveGlucose("poll")
        scheduleLivePoll()
    }

    // MARK: - history requests, block chain and watchdog
    /// What to ask the sensor for right after a start. `liveDataNo` is the record that
    /// just came in (the range ends before it). `lastDataNo` is the last record we saw
    /// before it (0 or less = nothing known). `deliveredDataNo` is the saved mark of what
    /// xDrip already has. Nil when nothing is missing. The Kotlin uses previousDataNo the
    /// same way; the delivered mark also covers readings that were still in the start
    /// buffer when the app died. A sensor we know nothing about gets the last 24 h. That
    /// is also the most one start ever asks for.
    static func startupBackfillRange(liveDataNo: Int, lastDataNo: Int, deliveredDataNo: Int) -> (start: Int, count: Int)? {
        guard liveDataNo > 0 else { return nil }
        let oldest = max(0, liveDataNo - initialBackfillRecords)
        guard lastDataNo > 0 else { return (oldest, liveDataNo - oldest) }
        var basis = lastDataNo
        if deliveredDataNo > 0 && deliveredDataNo < basis { basis = deliveredDataNo }
        let start = max(basis + 1, oldest)
        let count = liveDataNo - start
        return count > 0 ? (start, count) : nil
    }

    @discardableResult
    func requestRecentHistory(_ reason: String) -> Bool {
        let endExclusive = lastDataNo
        guard endExclusive > 0 else { return false }
        let start = max(0, endExclusive - Self.recentHistoryRecords)
        return requestHistoryRange(reason, start: start, count: endExclusive - start)
    }

    func requestHistoryAfterLive(_ previousDataNo: Int, _ liveDataNo: Int) {
        historyGapPending = false
        guard liveDataNo > 0 else { return }
        let missingBeforeLive = liveDataNo - previousDataNo - 1
        if previousDataNo >= 0 && missingBeforeLive <= 0 { return }
        let count = previousDataNo < 0 ? liveDataNo : missingBeforeLive
        guard count > 0, count <= 0xFFFF else { return }
        let start = previousDataNo < 0 ? 0 : previousDataNo + 1
        _ = requestHistoryRange("post-live", start: start, count: count)
    }

    @discardableResult
    func requestHistoryRange(_ reason: String, start: Int, count: Int) -> Bool {
        if start < 0 || count <= 0 || count > 0xFFFF { return false }
        let bypassCooldown = reason == "manual" || reason == "room-backfill" || reason == "initial" || reason == "ended-backfill"
        if !bypassCooldown && nowMs() - lastHistoryRequestAtMs < Self.historyRequestCooldownMs { return false }
        clearPendingHistoryRange()
        let requestCount = min(count, Self.historyRequestChunkRecords)
        let issued = issueHistoryRequest(reason, start: start, count: requestCount)
        if issued && requestCount < count {
            pendingHistoryReason = reason
            pendingHistoryNextStart = start + requestCount
            pendingHistoryEndExclusive = start + count
            trace("history chunked reason=%{public}@ start=%{public}d count=%{public}d first=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, reason, start, count, requestCount)
        }
        return issued
    }

    func issueHistoryRequest(_ reason: String, start: Int, count: Int) -> Bool {
        guard phase == .streaming, !sessionKeyHex.isEmpty, start >= 0, count > 0 else { return false }
        let payload = shortLE(start) + shortLE(count)
        guard writeChar(OttaiConstants.charHistoryRequest, payload) else { return false }
        lastHistoryRequestAtMs = nowMs()
        if start != activeHistoryStart || start + count != activeHistoryEndExclusive { historyChunkBestDataNo = -1 }
        activeHistoryStart = start
        activeHistoryEndExclusive = start + count
        armHistoryWatchdog()
        trace("request history reason=%{public}@ start=%{public}d count=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, reason, start, count)
        return true
    }

    func requestPendingHistoryChunk() {
        guard let reason = pendingHistoryReason else { return }
        let start = pendingHistoryNextStart
        let endExclusive = pendingHistoryEndExclusive
        let remaining = endExclusive - start
        if remaining <= 0 { clearPendingHistoryRange(); return }
        let count = min(remaining, Self.historyRequestChunkRecords)
        guard issueHistoryRequest("\(reason)-chunk", start: start, count: count) else {
            clearPendingHistoryRange()
            return
        }
        pendingHistoryNextStart = start + count
        if pendingHistoryNextStart >= endExclusive {
            pendingHistoryReason = nil
            pendingHistoryNextStart = 0
            pendingHistoryEndExclusive = 0
        }
    }

    /// Returns true while the chain is still running.
    func continueHistoryAfterPayload(_ readings: [OttaiReading]) -> Bool {
        let activeEnd = activeHistoryEndExclusive
        if activeEnd <= 0 { return pendingHistoryReason != nil }
        guard let maxDataNo = readings.map({ $0.record.dataNo }).max() else { return false }
        if maxDataNo > historyChunkBestDataNo { historyRetryCount = 0; historyChunkBestDataNo = maxDataNo }
        if maxDataNo + 1 < activeEnd {
            armHistoryWatchdog() // only part of the block came
            return true
        }
        cancelHistoryWatchdog()
        activeHistoryEndExclusive = -1
        activeHistoryStart = -1
        if pendingHistoryReason == nil { return false }
        scheduleNextChunk()
        trace("history chunk complete through=%{public}d next=%{public}d end=%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, maxDataNo, pendingHistoryNextStart, pendingHistoryEndExclusive)
        return true
    }

    func advanceHistoryChunkChain() {
        activeHistoryEndExclusive = -1
        activeHistoryStart = -1
        if pendingHistoryReason == nil { return }
        scheduleNextChunk()
    }

    func scheduleNextChunk() {
        historyChunkWork?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.requestPendingHistoryChunk() }
        historyChunkWork = work
        workQueue.asyncAfter(deadline: .now() + Self.historyChunkDelay, execute: work)
    }

    func armHistoryWatchdog() {
        historyWatchdog?.cancel()
        let work = DispatchWorkItem { [weak self] in self?.checkHistoryWatchdog() }
        historyWatchdog = work
        workQueue.asyncAfter(deadline: .now() + Self.historyPageTimeout, execute: work)
    }

    func cancelHistoryWatchdog() {
        historyWatchdog?.cancel()
        historyWatchdog = nil
    }

    func checkHistoryWatchdog() {
        guard phase == .streaming, !sessionKeyHex.isEmpty else { return }
        let end = activeHistoryEndExclusive
        let start = activeHistoryStart
        if end <= 0 { return }
        if start < 0 || end <= start { historyRetryCount = 0; advanceHistoryChunkChain(); return }
        if historyRetryCount < Self.historyMaxRetries {
            historyRetryCount += 1
            trace("history page watchdog: no progress for chunk [%{public}d,%{public}d) — retry %{public}d/%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, start, end, historyRetryCount, Self.historyMaxRetries)
            if !issueHistoryRequest("watchdog-retry", start: start, count: end - start) { advanceHistoryChunkChain() }
        } else {
            trace("history page watchdog: chunk [%{public}d,%{public}d) failed after retries — skipping", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, start, end)
            historyRetryCount = 0
            advanceHistoryChunkChain()
        }
    }

    func clearPendingHistoryRange() {
        historyChunkWork?.cancel(); historyChunkWork = nil
        cancelHistoryWatchdog()
        historyRetryCount = 0
        historyChunkBestDataNo = -1
        pendingHistoryReason = nil
        pendingHistoryNextStart = 0
        pendingHistoryEndExclusive = 0
        activeHistoryEndExclusive = -1
        activeHistoryStart = -1
    }

    // MARK: - Bluetooth helpers
    func readLiveGlucose(_ reason: String) {
        guard !sessionKeyHex.isEmpty else { return }
        trace("read live glucose reason=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, reason)
        liveReadInFlight = true
        readChar(OttaiConstants.charGlucoseLive)
    }

    func readChar(_ characteristic: String) {
        if characteristic == OttaiConstants.charCommand { commandReadOutstanding = true }
        #if DEBUG
        if let hook = lifetimeTestRead { hook(characteristic); return }
        #endif
        guard let ch = char(characteristic) else {
            trace("read skipped: characteristic %{public}@ not discovered", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, String(characteristic.prefix(8)))
            return
        }
        readValueForCharacteristic(for: ch)
    }

    @discardableResult
    func writeChar(_ characteristic: String, _ value: [UInt8]) -> Bool {
        #if DEBUG
        if let hook = lifetimeTestWrite { return hook(characteristic, value) }
        #endif
        guard let ch = char(characteristic) else {
            trace("write skipped: characteristic %{public}@ not discovered", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, String(characteristic.prefix(8)))
            return false
        }
        // The sensor's writable characteristics advertise write-without-response only; a Write
        // Request to them comes back "handle is invalid". Pick the type the ATT table supports.
        let writeType: CBCharacteristicWriteType = ch.properties.contains(.write) ? .withResponse : .withoutResponse
        let issued = writeDataToPeripheral(data: Data(value), characteristicToWriteTo: ch, type: writeType)
        NSLog("OTTAI-DEBUG-RAW writeChar %@ len=%d issued=%d props=%d type=%@", String(characteristic.prefix(8)), value.count, issued, ch.properties.rawValue, writeType == .withResponse ? "resp" : "noresp")
        return issued
    }

    /// File-local protocol seams. Tests supply a transport only; all advancement,
    /// persistence and reply handling still runs through the production methods.
    #if DEBUG
    func configureLifetimeTest(sessionKeyHex: String, account: OttaiAccountContext) {
        workQueue.sync {
            lifetimeTestContext = true
            self.sessionKeyHex = sessionKeyHex
            lifetimeAccount = account
            activationAccount = account
            authKeys = [[UInt8](repeating: 0, count: 16)]
            phase = .streaming
            authStep = .done
        }
    }
    #endif

    func beginLifetimeTest(activation: Bool, targetMs: Int64 = OttaiConstants.extendedLifetimeMs) {
        workQueue.sync {
            if activation {
                commandStatus = 2
                actStep = .maxActive
                maxActiveAttemptMs = targetMs
                beginActivationLifetime(targetMs)
            } else { beginActiveLifetimeOperation() }
        }
    }

    func beginActivationTransportTest(global: Bool, materials: OttaiRegistry.DeviceMaterials) throws {
        try workQueue.sync {
            self.materials = materials
            commandStatus = 2
            maxActiveCandidatesMs = [OttaiConstants.extendedLifetimeMs]
            maxActiveCandidateIndex = 0
            maxActiveAttemptMs = OttaiConstants.extendedLifetimeMs
            if global {
                globalActivationWrites = try OttaiGlobalActivation.writes(materials: materials, sessionKeyHex: sessionKeyHex,
                    durationMs: OttaiConstants.extendedLifetimeMs)
                globalActivationWriteIndex = 0
                actStep = .globalM8
                writeGlobalActivationStep()
            } else {
                actStep = .rtc
                writeRtc()
            }
        }
    }

    func prepareLegacySyaiColdStartTest() {
        workQueue.sync {
            activationAccount = nil
            authKeys = nil
            materials.keyAHex = ""
            phase = .idle
            commandStatus = 2
        }
    }

    func beginLegacySyaiAuthenticationTest(material: OttaiCloudClient.V3AuthMaterial) {
        workQueue.sync {
            guard usesLegacySyaiServerActivation else { return }
            authKeys = nil
            serverActivating = true
            phase = .auth
            sessionKeyHex = ""
            applyServerAuthentication(material)
        }
    }

    func beginPreparationProofTest() {
        workQueue.sync {
            authKeys = nil
            serverActivating = true
            phase = .auth
            serverAuthFlagBytes = [UInt8](repeating: 1, count: 32)
            authStep = .writeAppSign
            sessionKeyHex = ""
            handleWriteAck(uuid: OttaiConstants.charAuthSign)
        }
    }

    func finishActivationDiscoveryTest() {
        workQueue.sync {
            guard pendingActivation else { return }
            pendingActivation = false
            if serverActivating {
                if usesLegacySyaiServerActivation { startServerActivationWrites() }
                else { readServerFirmware() }
            } else { startActivationWrites() }
        }
    }

    func finishPreparationDiscoveryTest() {
        workQueue.sync {
            guard pendingActivation, serverActivating else { return }
            pendingActivation = false
            readServerFirmware()
        }
    }

    func resumeActivationTransportTest(materials: OttaiRegistry.DeviceMaterials) {
        workQueue.sync {
            self.materials = materials
            commandStatus = 2
            actStep = .none
            startActivationWrites()
        }
    }

    func receiveLifetimeTest(uuid: String, value: [UInt8]) {
        workQueue.sync { handleValue(uuid: uuid, value: value) }
    }

    func acknowledgeLifetimeTest(uuid: String) {
        workQueue.sync { handleWriteAck(uuid: uuid) }
    }

    func failLifetimeTest() {
        workQueue.sync { failLifetimeOperation("The lifetime operation timed out. Reconnect and read its result; no activation was sent.") }
    }

    func disconnectLifetimeTest() { workQueue.sync { resetConnectionState() } }

    /// Only supplies a deterministic transport state; encrypted frames still enter
    /// handleValue/handleGlucosePayload and the production acceptance pipeline.
    func configureStreamingTest(materials: OttaiRegistry.DeviceMaterials) {
        workQueue.sync {
            self.materials = materials
            authKeys = materials.authKeys
            phase = .streaming
            commandStatus = 3
            authStep = .done
            initialFlushDone = true
            initialHistoryRequested = true
            liveReadInFlight = false
        }
    }

    #if DEBUG
    func streamingTestSnapshot() -> StreamingTestSnapshot {
        workQueue.sync {
            StreamingTestSnapshot(lastLiveNotifyAtMs: lastLiveNotifyAtMs, lastLiveFrameAtMs: lastLiveFrameAtMs,
                streamStartTimeMs: streamStartTimeMs, acceptedLiveTimes: acceptedLiveTimes,
                confirmedActiveTimeMs: materials.activeTimeMs, learnedRecordSize: learnedRecordSize)
        }
    }
    #endif

    func pollStreamingTest() {
        workQueue.sync { livePollFired() }
    }
}
