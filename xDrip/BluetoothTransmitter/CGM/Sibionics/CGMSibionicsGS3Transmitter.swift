// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from JugglucoNG SibionicsGs3BleManager.kt + ReXdripswift CGMSibionicsTransmitter.swift.
//
// Sibionics GS3 CN transmitter. Unlike GS1 (continuous sample stream decoded by a packet
// assembler), GS3 is request/response: a GS3Session state machine drives an auth handshake and
// then pulls 16-byte glucose pages. The session emits Actions (send / page / note / failed); this
// class serialises the sends onto the write characteristic, feeds notifications back into the
// session, and turns each page into readings via the storage policy (V3) or a plausibility filter
// (V2). Readings are timestamped from a re-based anchor, published newest-first through the CGM
// delegate, and the resume state (cursor, anchor, clock boundaries, storage-policy progress) is
// persisted to disk so a BLE drop or app restart resumes mid-history.
import CoreBluetooth
import Foundation
import OSLog

// MARK: - Resume-state persistence

/// Persisted floor anchor (record index, delta mmol/L x10) that seeds the storage policy.
struct GS3StoredAnchor: Codable, Equatable {
    let index: Int
    let delta: Int
}

/// Everything needed to resume a GS3 session after a BLE drop or app restart.
struct GS3ResumeState: Codable {
    var cursor: Int = 0
    var anchorMs: Int64 = 0
    var previousAnchorMs: Int64 = 0
    var minIndex: Int = 0
    var boundaries: [GS3ClockBoundary] = []
    var lastLiveIndex: Int = -1
    var lastReadingTimeMs: Int64 = 0
    var lastGlucoseMgdl: Float = 0
    var lastRawMgdl: Float = 0
    var storageWatermark: Int = 0
    var storageFloorAnchor: GS3StoredAnchor?
    var pendingRevisions: [GS3StorageDecision] = []
}

// MARK: - Transmitter

final class CGMSibionicsGS3Transmitter: BluetoothTransmitter, CGMTransmitter {
    // MARK: UUIDs (GS3 CN uses the FF30 service; GS1 uses a different one)
    private static let serviceUUIDString = "0000FF30-0000-1000-8000-00805F9B34FB"
    private static let notifyUUIDString = "0000FF31-0000-1000-8000-00805F9B34FB"
    private static let writeUUIDString = "0000FF32-0000-1000-8000-00805F9B34FB"
    private static let deviceInformationUUIDString = "0000180A-0000-1000-8000-00805F9B34FB"
    private static let serviceCBUUIDs = [CBUUID(string: CGMSibionicsGS3Transmitter.serviceUUIDString), CBUUID(string: CGMSibionicsGS3Transmitter.deviceInformationUUIDString), SibionicsBattery.serviceCBUUID]

    // MARK: Timing (seconds; mirrors SibionicsGs3BleManager constants)
    private static let reconnectDelay: TimeInterval = 8
    private static let failedReconnectDelay: TimeInterval = 60
    private static let identityReadTimeout: TimeInterval = 4
    private static let staleDataCheck: TimeInterval = 90
    private static let staleDataDisconnect: TimeInterval = 180
    private static let linkWatchdog: TimeInterval = 195
    // Discovery retry/timeout window (JugglucoNG 5b54d443b): one discovery at a time,
    // retry a refused, failed or incomplete layout twice, never wait forever.
    private static let discoveryTimeout: TimeInterval = 9
    private static let discoveryRetryDelay: TimeInterval = 3
    private static let discoveryMaxRetries = 2
    private static let authStepTimeout: TimeInterval = 5
    private static let handshakeStepTimeout: TimeInterval = 15
    private static let currentFreshMs: Int64 = 180_000
    private static let maxFutureDriftMs: Int64 = 120_000

    private enum Phase {
        case idle, discovering, readingIdentity, enablingNotify, handshake, streaming, error
    }

    // MARK: Configuration
    private weak var cgmDelegate: CGMTransmitterDelegate?
    private let sensorCode: String?
    private let selectedUUID: UUID?
    private let authorized: Bool
    private let delivery = CGMDeliveryGate()
    private let statusLog = OSLog(subsystem: ConstantsLog.subSystem, category: ConstantsLog.categoryBlueToothTransmitter)

    // MARK: BLE
    private weak var activePeripheral: CBPeripheral?
    private var writeCharacteristic: CBCharacteristic?
    private var notifyCharacteristic: CBCharacteristic?
    private var serialCharacteristic: CBCharacteristic?
    private var notifyReady = false
    private var beganConnection = false
    private var mtu: Int = 23

    // MARK: Session / protocol state
    private var session: GS3Session?
    private var phase: Phase = .idle
    private var identityMac: [UInt8]?
    private var storagePolicy = GS3StoragePolicy()

    // MARK: Resume state (anchor, live tracking, storage progress)
    private var resume = GS3ResumeState()
    private var anchorMs: Int64 = 0
    private var previousAnchorMs: Int64 = 0
    private var minIndex = 0
    private var clockBoundaries: [GS3ClockBoundary] = []
    private var lastLiveIndex = -1
    private var latestReadingTimeMs: Int64 = 0
    private var latestGlucoseMgdl: Float = 0
    private var latestRawMgdl: Float = 0
    private var latestRawIndex = -1
    private var historyRetryPending = false

    // MARK: Write serialisation
    private var pendingWrites: [(label: String, data: [UInt8])] = []
    private var writeInFlight = false

    // MARK: Timers
    private var staleDataWork: DispatchWorkItem?
    private var linkWatchdogWork: DispatchWorkItem?
    private var stepTimeoutWork: DispatchWorkItem?
    private var identityReadWork: DispatchWorkItem?
    private var reconnectWork: DispatchWorkItem?
    private var discoveryTimeoutWork: DispatchWorkItem?
    private var discoveryPending = false
    private var discoveryRetries = 0
    private var stepTimeoutKey = ""
    private var lastFrameMs: Int64 = 0
    private var lastPageMs: Int64 = 0
    private var retries = 0

    // MARK: Standard Battery Service (JugglucoNG feature/sibionics-battery-info)
    private var batteryLevelCharacteristic: CBCharacteristic?
    private var batteryReadPurpose: SibionicsBatteryReadPurpose?
    private var lastBatteryPercent = -1
    private var batteryStabilizationComplete = false
    private var batterySessionAttemptCount = 0
    private var batterySessionSamples: [Int] = []
    private var batteryStabilizationScheduled = false
    private var batteryPeriodicScheduled = false
    private var manualBatteryRefreshQueued = false
    private var batteryReadTimeoutWork: DispatchWorkItem?
    private var batteryStabilizationWork: DispatchWorkItem?
    private var batteryPeriodicWork: DispatchWorkItem?

    // MARK: Status
    private let statusLock = NSLock()
    private var statusValue = "Waiting for connection"

    private var canOperate: Bool {
        authorized && selectedUUID != nil && delivery.token() != nil
    }

    init(address: String?, name: String?, code: String?, mac: String?, authorized: Bool,
         bluetoothTransmitterDelegate: BluetoothTransmitterDelegate, cGMTransmitterDelegate: CGMTransmitterDelegate) {
        selectedUUID = address.flatMap(UUID.init(uuidString:))
        sensorCode = code
        self.authorized = authorized
        cgmDelegate = cGMTransmitterDelegate
        let known: DeviceAddressAndName = address.map {
            .alreadyConnectedBefore(address: $0, name: name ?? "GS3 CN")
        } ?? .notYetConnected(expectedName: name)
        super.init(addressAndName: known,
                   CBUUID_Advertisement: Self.serviceUUIDString,
                   servicesCBUUIDs: Self.serviceCBUUIDs,
                   CBUUID_ReceiveCharacteristic: Self.notifyUUIDString,
                   CBUUID_WriteCharacteristic: Self.writeUUIDString,
                   bluetoothTransmitterDelegate: bluetoothTransmitterDelegate)
        loadResumeState()
    }

    // MARK: - CGMTransmitter

    func cgmTransmitterType() -> CGMTransmitterType { .sibionicsGS3CN }
    func getCBUUID_Service() -> String { Self.serviceUUIDString }
    func getCBUUID_Receive() -> String { Self.notifyUUIDString }
    func isWebOOPEnabled() -> Bool { true }
    func nonWebOOPAllowed() -> Bool { false }
    func needsSensorStartTime() -> Bool { false }
    func needsSensorStartCode() -> Bool { false }
    func sensorWarmupDurationInMinutes() -> Double? { 30 }
    func requestNewReading() { runOnCentralQueue { [weak self] in self?.requestNextPageNow() } }
    override func shouldTimeoutStalledConnectionSetup() -> Bool { true }

    override func shouldConnectToDiscoveredPeripheral(_ peripheral: CBPeripheral) -> Bool {
        peripheral.identifier == selectedUUID
    }

    override func connect() {
        if canOperate { super.connect() }
    }

    // MARK: - Connection lifecycle

    override func centralManagerDidUpdateState(_ central: CBCentralManager) {
        super.centralManagerDidUpdateState(central)
        if central.state == .poweredOn, canOperate, !beganConnection {
            startScanning()
        }
    }

    override func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        resetTransport()
        activePeripheral = peripheral
        phase = .discovering
        super.centralManager(central, didConnect: peripheral)
        discoveryPending = true
        armDiscoveryTimeout()
    }

    override func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        super.centralManager(central, didFailToConnect: peripheral, error: error)
        if isCurrent(peripheral) { scheduleReconnect(after: Self.failedReconnectDelay, reason: "connect failed") }
    }

    override func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        let wasCurrent = isCurrent(peripheral)
        super.centralManager(central, didDisconnectPeripheral: peripheral, error: error)
        discoveryTimeoutWork?.cancel(); discoveryTimeoutWork = nil
        if wasCurrent, canOperate {
            scheduleReconnect(after: Self.reconnectDelay, reason: "disconnected")
        }
    }

    override func centralManager(_ central: CBCentralManager, willRestoreState dict: [String: Any]) {
        // The base class takes its first restored peripheral; only restore ours.
        super.centralManager(central, willRestoreState: dict)
    }

    override func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        super.peripheral(peripheral, didDiscoverServices: error)
        guard isCurrent(peripheral) else { return }
        discoveryPending = false
        discoveryTimeoutWork?.cancel(); discoveryTimeoutWork = nil
        if let error = error {
            // A refused or failed discovery is retryable (JugglucoNG 5b54d443b).
            retryDiscovery(peripheral, reason: "service discovery error: \(error.localizedDescription)")
            return
        }
        let hasGS3 = peripheral.services?.contains(where: { $0.uuid == CBUUID(string: Self.serviceUUIDString) }) == true
        if !hasGS3 {
            // A previously streaming sensor can briefly report success without FF30;
            // retry the incomplete layout before giving the link up.
            retryDiscovery(peripheral, reason: "FF30 missing")
            return
        }
        for service in peripheral.services ?? [] where service.uuid == CBUUID(string: Self.serviceUUIDString)
            || service.uuid == CBUUID(string: Self.deviceInformationUUIDString)
            || service.uuid == SibionicsBattery.serviceCBUUID {
            peripheral.discoverCharacteristics(nil, for: service)
        }
    }

    override func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        super.peripheral(peripheral, didDiscoverCharacteristicsFor: service, error: error)
        guard isCurrent(peripheral) else { return }
        let chars = service.characteristics ?? []
        if service.uuid == CBUUID(string: Self.serviceUUIDString) {
            writeCharacteristic = chars.first(where: { $0.uuid == CBUUID(string: Self.writeUUIDString) })
            notifyCharacteristic = chars.first(where: { $0.uuid == CBUUID(string: Self.notifyUUIDString) })
            if writeCharacteristic == nil || notifyCharacteristic == nil {
                // FF30 without FF31/FF32 is an incomplete layout (JugglucoNG 5b54d443b).
                retryDiscovery(peripheral, reason: "FF31/FF32 missing")
                return
            }
        } else if service.uuid == SibionicsBattery.serviceCBUUID {
            batteryLevelCharacteristic = chars.first(where: { $0.uuid == SibionicsBattery.levelCharacteristicCBUUID })
            trace("GS3 standard battery characteristic available=%{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, (batteryLevelCharacteristic != nil).description)
        } else if service.uuid == CBUUID(string: Self.deviceInformationUUIDString) {
            serialCharacteristic = chars.first(where: { $0.uuid == GS3Identity.serialNumberString })
        }
        // Once write+notify+serial are known, read the serial to derive the protocol identity.
        guard writeCharacteristic != nil, notifyCharacteristic != nil,
              let serial = serialCharacteristic, phase == .discovering else { return }
        phase = .readingIdentity
        setStatus("Reading identity")
        armIdentityReadTimeout()
        peripheral.readValue(for: serial)
    }

    override func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        if isCurrent(peripheral), characteristic.uuid == SibionicsBattery.levelCharacteristicCBUUID, batteryReadPurpose != nil {
            handleBatteryRead(value: characteristic.value, error: error)
            return
        }
        if isCurrent(peripheral), characteristic.uuid == GS3Identity.serialNumberString,
           phase == .readingIdentity {
            identityReadWork?.cancel(); identityReadWork = nil
            let mac = GS3Identity.macFromSerialNumber(value: characteristic.value)
            if let mac {
                rememberIdentity(mac)
                enableNotifications()
            } else {
                // Serial unreadable: fall back to the advertisement identity, else fail.
                attemptAdvertisementIdentityOrFail()
            }
            return
        }
        guard isCurrent(peripheral), beganConnection, notifyReady,
              characteristic.uuid == CBUUID(string: Self.notifyUUIDString),
              error == nil, let data = characteristic.value, !data.isEmpty else {
            if error != nil { retryResponse("GS3 notification failed") }
            return
        }
        requestSignalStrengthForTraceIfNeeded(from: peripheral)
        lastFrameMs = nowMs()
        handleIncoming(bytes: [UInt8](data))
    }

    override func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        super.peripheral(peripheral, didUpdateNotificationStateFor: characteristic, error: error)
        guard isCurrent(peripheral), characteristic.uuid == CBUUID(string: Self.notifyUUIDString) else { return }
        if characteristic.isNotifying {
            notifyReady = true
            startHandshakeAfterBatterySetup()
        } else if error != nil {
            // CCCD write refused; the handshake can still proceed (acks arrive as writes).
            setStatus("CCCD write refused; starting handshake anyway")
            notifyReady = true
            startHandshakeAfterBatterySetup()
        }
    }

    override func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        super.peripheral(peripheral, didWriteValueFor: characteristic, error: error)
        guard isCurrent(peripheral), characteristic.uuid == CBUUID(string: Self.writeUUIDString) else { return }
        writeInFlight = false
        if error != nil { retryResponse("GS3 write failed") }
        pumpWrites()
    }

    func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        guard isCurrent(peripheral) else { return }
        pumpWrites()
    }

    override func reconnectAfterDisconnect(_ central: CBCentralManager) {
        super.reconnectAfterDisconnect(central)
        if canOperate { scheduleReconnect(after: Self.reconnectDelay, reason: "reconnect") }
    }

    // MARK: - Identity / notifications / handshake

    private func rememberIdentity(_ mac: [UInt8]) {
        identityMac = mac
        trace("GS3 identity mac=%{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, GS3Identity.format(mac: mac))
    }

    private func attemptAdvertisementIdentityOrFail() {
        // The advertisement MAC is captured in didDiscover; try it before giving up.
        if let mac = identityMac {
            rememberIdentity(mac)
            enableNotifications()
        } else {
            failSession("GS3 identity unavailable")
        }
    }

    private func armIdentityReadTimeout() {
        identityReadWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.phase == .readingIdentity else { return }
            trace("GS3 serial number read timed out", log: self.statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info)
            self.attemptAdvertisementIdentityOrFail()
        }
        identityReadWork = work
        runOnCentralQueue(after: Self.identityReadTimeout) { if !work.isCancelled { work.perform() } }
    }

    private func enableNotifications() {
        guard let peripheral = activePeripheral, let notify = notifyCharacteristic, canOperate else { return }
        phase = .enablingNotify
        setStatus("Enabling notifications")
        peripheral.setNotifyValue(true, for: notify)
        // If the CCCD confirmation never arrives, start the handshake anyway after a grace period.
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.phase == .enablingNotify else { return }
            trace("GS3 CCCD write never confirmed; starting handshake", log: self.statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info)
            self.startHandshake()
        }
        runOnCentralQueue(after: 2) { if !work.isCancelled { work.perform() } }
    }

    private func startHandshake() {
        guard canOperate, phase != .handshake, phase != .streaming else { return }
        guard let mac = identityMac else {
            failSession("GS3 identity unavailable")
            return
        }
        let newSession = GS3Session(mac: mac, initialCursor: resume.cursor) { [weak self] in self?.nowMs() ?? 0 }
        session = newSession
        phase = .handshake
        beganConnection = true
        setStatus("Authenticating")
        trace("GS3 handshake identity=%{public}@ cursor=%{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, GS3Identity.format(mac: mac), resume.cursor.description)
        apply(newSession.start())
    }

    // MARK: - Session driving

    private func handleIncoming(bytes: [UInt8]) {
        guard let session, canOperate else { return }
        lastFrameMs = nowMs()
        armLinkWatchdog()
        apply(session.onNotification(raw: bytes))
    }

    private func apply(_ actions: [GS3Session.Action]) {
        guard let session else { return }
        for action in actions {
            switch action {
            case .send(let label, _, let wire, _):
                enqueueWrite(label: label, data: wire)
            case .page(let page):
                lastPageMs = nowMs()
                if case .glucosePage(let cmd, _, _, let records) = page, cmd == GS3Protocol.cmdDataHistory, records.isEmpty {
                    historyRetryPending = false
                }
                let stored = session.storePage(page: page) { [weak self] nextCursor in
                    self?.processPage(page, nextCursor: nextCursor) ?? true
                }
                _ = stored
                if phase == .streaming, !historyRetryPending {
                    scheduleStaleDataCheck()
                }
            case .note(let text):
                trace("GS3 %{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, text)
            case .failed(let reason):
                failSession(reason)
                return
            }
        }
        guard canOperate else { return }
        let current = session
        switch current.state {
        case .streaming:
            stepTimeoutWork?.cancel(); stepTimeoutWork = nil; stepTimeoutKey = ""
            if phase != .streaming {
                phase = .streaming
                lastPageMs = nowMs()
                scheduleStaleDataCheck()
                armLinkWatchdog()
                scheduleBatteryRefreshAfterStreaming()
                if latestReadingTimeMs <= 0 || nowMs() - latestReadingTimeMs > Self.currentFreshMs {
                    setStatus(waitingForDataStatus())
                }
                trace("GS3 streaming v3=%{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, current.isV3.description)
            }
        case .waitingAuth:
            armStepTimeout(key: "auth-\(current.sendCount)", delay: Self.authStepTimeout)
        default:
            armStepTimeout(key: "\(stateName(current.state))-\(current.sendCount)", delay: Self.handshakeStepTimeout)
        }
    }

    private func stateName(_ state: GS3Session.State) -> String {
        switch state {
        case .idle: return "idle"
        case .waitingAuth: return "waitingAuth"
        case .waitingSysinfo3: return "waitingSysinfo3"
        case .waitingBindIn: return "waitingBindIn"
        case .waitingSysinfo15: return "waitingSysinfo15"
        case .waitingIdBind: return "waitingIdBind"
        case .waitingSysinfo1: return "waitingSysinfo1"
        case .waitingSysinfo7: return "waitingSysinfo7"
        case .waitingActivate: return "waitingActivate"
        case .waitingTime: return "waitingTime"
        case .streaming: return "streaming"
        case .failed: return "failed"
        }
    }

    private func armStepTimeout(key: String, delay: TimeInterval) {
        if key == stepTimeoutKey { return }
        stepTimeoutKey = key
        stepTimeoutWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.stepTimeoutKey = ""
            guard let session = self.session, self.canOperate else { return }
            if self.phase == .enablingNotify { self.startHandshake(); return }
            trace("GS3 step timeout state=%{public}@", log: self.statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, self.stateName(session.state))
            self.apply(session.onStepTimeout())
        }
        stepTimeoutWork = work
        runOnCentralQueue(after: delay) { if !work.isCancelled { work.perform() } }
    }

    private func requestNextPageNow() {
        guard let session, canOperate, phase == .streaming else { return }
        if let action = session.requestNextPage() {
            apply([action])
        }
    }

    // MARK: - Write serialisation

    private func enqueueWrite(label: String, data: [UInt8]) {
        pendingWrites.append((label: label, data: data))
        pumpWrites()
    }

    private func pumpWrites() {
        guard let peripheral = activePeripheral, let characteristic = writeCharacteristic,
              canOperate, !writeInFlight, !pendingWrites.isEmpty else { return }
        let next = pendingWrites.removeFirst()
        let type: CBCharacteristicWriteType = characteristic.properties.contains(.write) ? .withResponse : .withoutResponse
        if type == .withoutResponse, !peripheral.canSendWriteWithoutResponse {
            pendingWrites.insert(next, at: 0)
            return
        }
        writeInFlight = true
        peripheral.writeValue(Data(next.data), for: characteristic, type: type)
        if type == .withResponse {
            // Watch for a missing write callback.
            let work = DispatchWorkItem { [weak self] in
                guard let self, self.writeInFlight else { return }
                self.retryResponse("GS3 write callback timed out")
            }
            runOnCentralQueue(after: 4) { if !work.isCancelled { work.perform() } }
        }
    }

    // MARK: - Page processing

    private func processPage(_ page: GS3Protocol.Message, nextCursor: Int) -> Bool {
        guard let session, case .glucosePage(_, _, _, let records) = page else { return true }
        let now = lastPageMs
        let recordByIndex = Dictionary(records.map { ($0.index, $0) }, uniquingKeysWith: { first, _ in first })
        let useV3Policy = session.isV3 && records.allSatisfy { $0.raw.count >= GS3Protocol.recordSize }

        var decisions: [GS3StorageDecision] = []
        var revisionDecisions: [GS3StorageDecision] = []
        var plausibleRecords: [GS3Record] = []
        var storableIndexes = Set<Int>()

        if useV3Policy {
            let v3Records = records.compactMap { $0.toV3GsRecord() }
            let evaluation = storagePolicy.evaluate(v3Records)
            if !evaluation.revisions.isEmpty {
                updateStorageProgress(savedCursor: session.cursor)
                saveResumeState()
            }
            decisions = evaluation.decisions
            let decisionIndexes = Set(decisions.map { $0.index })
            revisionDecisions = storagePolicy.pendingRevisionDecisions().filter { !decisionIndexes.contains($0.index) }
            storableIndexes = decisionIndexes
        } else {
            plausibleRecords = records.filter { $0.isPlausible }
            storableIndexes = Set(plausibleRecords.map { $0.index })
        }

        let previousStart = anchorMs
        let previousPriorStart = previousAnchorMs
        let previousMinIndex = minIndex
        let reference = records.filter { storableIndexes.contains($0.index) }.min(by: { $0.ageRecords < $1.ageRecords })
            ?? (previousStart <= 0 ? records.min(by: { $0.ageRecords < $1.ageRecords }) : nil)
        let resolvedAnchor: GS3Anchor
        if let reference {
            resolvedAnchor = GS3ReadingTime.resolveAnchor(
                previousAnchorMs: previousStart,
                previousMinIndex: previousMinIndex,
                reference: reference,
                lastLiveIndex: lastLiveIndex,
                maxStoredIndex: session.cursor,
                latestReadingTimeMs: latestReadingTimeMs,
                now: now,
                priorAnchorMs: previousPriorStart,
                boundaries: clockBoundaries)
        } else {
            resolvedAnchor = GS3Anchor(anchorMs: previousStart, minIndex: previousMinIndex, previousAnchorMs: previousPriorStart, boundaries: clockBoundaries)
        }
        let anchor = resolvedAnchor.anchorMs
        let resolvedMinIndex = resolvedAnchor.minIndex
        let priorAnchor = resolvedAnchor.previousAnchorMs

        var futureDriftCount = 0
        var readings = [GS3Reading]()
        var storedDecisions = [GS3StorageDecision]()
        var revisionReadings = [GS3Reading]()
        var storedRevisionDecisions = [GS3StorageDecision]()

        if useV3Policy {
            for decision in decisions {
                guard let sampleMs = GS3ReadingTime.sampleTimeMs(index: decision.index, cursor: session.cursor, anchorMs: anchor, previousAnchorMs: priorAnchor, minIndex: resolvedMinIndex, isRevision: false, boundaries: resolvedAnchor.boundaries) else { continue }
                if sampleMs > now + Self.maxFutureDriftMs { futureDriftCount += 1; continue }
                readings.append(GS3Reading(index: decision.index, sampleMs: sampleMs, autoMgdl: decision.autoMgdl ?? .nan, rawMgdl: decision.rawMgdl ?? .nan, tempC: decision.tempC, trend: recordByIndex[decision.index]?.trend ?? .notDetermined))
                storedDecisions.append(decision)
            }
            for decision in revisionDecisions {
                guard let sampleMs = GS3ReadingTime.sampleTimeMs(index: decision.index, cursor: session.cursor, anchorMs: anchor, previousAnchorMs: priorAnchor, minIndex: resolvedMinIndex, isRevision: true, boundaries: resolvedAnchor.boundaries) else { continue }
                if sampleMs > now + Self.maxFutureDriftMs { continue }
                revisionReadings.append(GS3Reading(index: decision.index, sampleMs: sampleMs, autoMgdl: decision.autoMgdl ?? .nan, rawMgdl: decision.rawMgdl ?? .nan, tempC: decision.tempC))
                storedRevisionDecisions.append(decision)
            }
        } else {
            for rec in plausibleRecords {
                guard let sampleMs = GS3ReadingTime.sampleTimeMs(index: rec.index, cursor: session.cursor, anchorMs: anchor, previousAnchorMs: priorAnchor, minIndex: resolvedMinIndex, isRevision: false, boundaries: resolvedAnchor.boundaries) else { continue }
                if sampleMs > now + Self.maxFutureDriftMs { futureDriftCount += 1; continue }
                readings.append(GS3Reading(index: rec.index, sampleMs: sampleMs, autoMgdl: rec.mgdl, rawMgdl: .nan, tempC: 0, trend: .notDetermined))
            }
        }
        readings.sort { $0.index < $1.index }
        revisionReadings.sort { $0.index < $1.index }

        if futureDriftCount > 0 {
            trace("GS3 page held: %{public}@ future-dated record(s); cursor unchanged", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, futureDriftCount.description)
            return false
        }
        let batchReadings = (readings + revisionReadings).sorted { $0.index < $1.index }
        let live = readings.last.flatMap { reading -> GS3Reading? in
            guard let record = recordByIndex[reading.index],
                  reading.hasAuto,
                  GS3ReadingTime.isNewLiveRecord(record: record, lastLiveIndex: lastLiveIndex),
                  abs(now - reading.sampleMs) <= Self.currentFreshMs else { return nil }
            return reading
        }

        let anchorChanged = anchor != previousStart || resolvedMinIndex != previousMinIndex || priorAnchor != previousPriorStart
        if anchorChanged {
            anchorMs = anchor
            previousAnchorMs = priorAnchor
            minIndex = resolvedMinIndex
            clockBoundaries = resolvedAnchor.boundaries
            trace("GS3 session anchor start=%{public}@ previous=%{public}@ minIndex=%{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, anchor.description, previousStart.description, resolvedMinIndex.description)
        }

        let revisedCurrent = live == nil
            ? revisionReadings.filter { $0.index == lastLiveIndex && $0.hasAuto }.max(by: { $0.index < $1.index })
            : nil
        let liveToPersist = live ?? revisedCurrent
        let previousCursor = session.cursor

        // RX adaptation: publishing is fire-and-forget, so the only fallible "storage" step is the
        // resume-state checkpoint. A failed checkpoint keeps the cursor behind and retries history.
        var checkpointSaved = true
        if nextCursor != previousCursor || anchorChanged || liveToPersist != nil {
            checkpointSaved = saveResumeState(nextCursor: nextCursor, live: liveToPersist)
        }
        if !checkpointSaved {
            historyRetryPending = true
            setStatus("GS3 checkpoint failed; cursor unchanged")
            if let live { publishReadings([live]) }
            return false
        }

        if useV3Policy {
            storagePolicy.commitStored(storedDecisions + storedRevisionDecisions)
            updateStorageProgress(savedCursor: nextCursor)
            saveResumeState()
        }
        if let live, live.index > lastLiveIndex { lastLiveIndex = live.index }
        if let newest = batchReadings.max(by: { $0.sampleMs < $1.sampleMs }) {
            if newest.hasAuto { latestGlucoseMgdl = newest.autoMgdl }
            latestReadingTimeMs = max(latestReadingTimeMs, newest.sampleMs)
        }
        if let rawReading = batchReadings.filter({ $0.hasRaw }).max(by: { $0.index < $1.index }), rawReading.index >= latestRawIndex {
            latestRawIndex = rawReading.index
            latestRawMgdl = rawReading.rawMgdl
        }
        if page.isHistoryPage || nextCursor > previousCursor { historyRetryPending = false }

        if !batchReadings.isEmpty { publishReadings(batchReadings) }
        return true
    }

    // MARK: - Publish

    private func publishReadings(_ readings: [GS3Reading]) {
        guard let token = delivery.token() else { return }
        let startDate = anchorMs > 0 ? Date(timeIntervalSince1970: Double(anchorMs) / 1000.0) : nil
        DispatchQueue.main.async { [weak self] in
            guard let self, self.canOperate, self.delivery.allows(token) else { return }
            var glucose = [GlucoseData]()
            for reading in readings.sorted(by: { $0.sampleMs > $1.sampleMs }) {
                let value = reading.hasAuto ? reading.autoMgdl : (reading.hasRaw ? reading.rawMgdl : nil)
                guard let value, value.isFinite, value > 0 else { continue }
                glucose.append(GlucoseData(timeStamp: Date(timeIntervalSince1970: Double(reading.sampleMs) / 1000.0), glucoseLevelRaw: Double(value)))
            }
            guard !glucose.isEmpty else { return }
            if let startDate {
                self.cgmDelegate?.sensorSessionObserved(startDate: startDate, from: self)
            }
            self.bluetoothTransmitterDelegate?.heartBeat()
            let latest = glucose.first?.timeStamp
            let sensorAge: TimeInterval?
            if let startDate, let latest {
                sensorAge = latest.timeIntervalSince(startDate)
            } else {
                sensorAge = nil
            }
            self.cgmDelegate?.cgmTransmitterInfoReceived(glucoseData: &glucose, transmitterBatteryInfo: lastBatteryPercent >= 0 ? .percentage(percentage: lastBatteryPercent) : nil, sensorAge: sensorAge)
        }
    }

    // MARK: - Timers / watchdogs

    private func scheduleStaleDataCheck() {
        staleDataWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.canOperate, self.phase == .streaming, let session = self.session else { return }
            let elapsed = Double(self.nowMs() - self.lastPageMs) / 1000.0
            if elapsed > Self.staleDataDisconnect {
                self.recoverConnection("no data for over \(Int(Self.staleDataDisconnect))s")
                return
            }
            if elapsed >= Self.staleDataCheck || self.historyRetryPending {
                if let action = session.requestNextPage() { self.apply([action]) }
            }
            self.scheduleStaleDataCheck()
        }
        staleDataWork = work
        runOnCentralQueue(after: Self.staleDataCheck) { if !work.isCancelled { work.perform() } }
    }

    private func armLinkWatchdog() {
        linkWatchdogWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.canOperate else { return }
            if Double(self.nowMs() - self.lastFrameMs) / 1000.0 >= Self.linkWatchdog {
                self.recoverConnection("link watchdog (phase=\(self.phaseLabel))")
            } else {
                self.armLinkWatchdog()
            }
        }
        linkWatchdogWork = work
        runOnCentralQueue(after: Self.linkWatchdog) { if !work.isCancelled { work.perform() } }
    }

    private func scheduleReconnect(after delay: TimeInterval, reason: String) {
        reconnectWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.canOperate else { return }
            trace("GS3 reconnecting: %{public}@", log: self.statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, reason)
            self.recoverConnection(reason)
        }
        reconnectWork = work
        runOnCentralQueue(after: delay) { if !work.isCancelled { work.perform() } }
    }

    // MARK: - Standard Battery Service (JugglucoNG feature/sibionics-battery-info)

    /// Requests a fresh optional battery telemetry read without reconnecting.
    func requestBatteryRefresh() -> Bool {
        guard canOperate, phase == .streaming, batteryLevelCharacteristic != nil,
              batteryReadPurpose == nil, !manualBatteryRefreshQueued else { return false }
        manualBatteryRefreshQueued = true
        runOnCentralQueue { [weak self] in
            guard let self else { return }
            self.manualBatteryRefreshQueued = false
            guard self.canOperate, self.phase == .streaming else { return }
            if !self.batteryStabilizationComplete {
                self.batteryStabilizationWork?.cancel()
                self.batteryStabilizationScheduled = false
            }
            _ = self.requestBatteryRead(purpose: self.batteryStabilizationComplete ? .manual : .stabilization)
        }
        return true
    }

    /// The CCCD confirmation leads into one optional battery read; the handshake waits for
    /// it (or its timeout) so setup reads never interleave with protocol traffic.
    private func startHandshakeAfterBatterySetup() {
        if requestBatteryRead(purpose: .setup) { return }
        startHandshake()
    }

    private func requestBatteryRead(purpose: SibionicsBatteryReadPurpose) -> Bool {
        guard canOperate, let peripheral = activePeripheral, let characteristic = batteryLevelCharacteristic else { return false }
        if batteryReadPurpose != nil { return false }
        if purpose != .setup, phase != .streaming { return false }
        batteryReadPurpose = purpose
        peripheral.readValue(for: characteristic)
        armBatteryReadTimeout(purpose: purpose)
        return true
    }

    private func armBatteryReadTimeout(purpose: SibionicsBatteryReadPurpose) {
        batteryReadTimeoutWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.batteryReadPurpose == purpose else { return }
            self.batteryReadPurpose = nil
            self.batteryReadTimeoutWork = nil
            trace("GS3 standard battery read timed out (purpose=%{public}@)", log: self.statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, String(describing: purpose))
            self.finishBatteryRead(purpose: purpose, percent: nil)
        }
        batteryReadTimeoutWork = work
        runOnCentralQueue(after: SibionicsBattery.readTimeout) { if !work.isCancelled { work.perform() } }
    }

    private func handleBatteryRead(value: Data?, error: Error?) {
        guard let purpose = batteryReadPurpose else { return }
        batteryReadPurpose = nil
        batteryReadTimeoutWork?.cancel(); batteryReadTimeoutWork = nil
        let percent = error == nil ? SibionicsBattery.parsePercent(value) : nil
        if let percent {
            lastBatteryPercent = percent
            trace("GS3 standard battery level=%{public}d%%", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, percent)
        } else {
            trace("GS3 standard battery read failed (bytes=%{public}d)", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, value?.count ?? 0)
        }
        finishBatteryRead(purpose: purpose, percent: percent)
    }

    private func finishBatteryRead(purpose: SibionicsBatteryReadPurpose, percent: Int?) {
        if purpose == .setup || purpose == .stabilization {
            batterySessionAttemptCount += 1
            if let percent { batterySessionSamples.append(percent) }
            let decision = SibionicsBattery.stabilizationDecision(attemptCount: batterySessionAttemptCount, successfulSamples: batterySessionSamples)
            trace("GS3 battery stabilization=%{public}@ attempts=%{public}d samples=%{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, String(describing: decision), batterySessionAttemptCount, batterySessionSamples.map(String.init).joined(separator: ","))
            switch decision {
            case .cont:
                if phase == .streaming { scheduleBatteryStabilization() }
            case .stable, .exhausted:
                batteryStabilizationComplete = true
                schedulePeriodicBatteryRefresh(resetDelay: true)
            }
        } else {
            schedulePeriodicBatteryRefresh(resetDelay: true)
        }
        if purpose == .setup { startHandshake() }
    }

    private func scheduleBatteryRefreshAfterStreaming() {
        guard batteryLevelCharacteristic != nil, batteryReadPurpose == nil else { return }
        if batteryStabilizationComplete {
            schedulePeriodicBatteryRefresh()
        } else {
            scheduleBatteryStabilization()
        }
    }

    private func scheduleBatteryStabilization() {
        guard !batteryStabilizationScheduled else { return }
        batteryStabilizationScheduled = true
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.batteryStabilizationScheduled = false
            guard self.canOperate, self.phase == .streaming, !self.batteryStabilizationComplete else { return }
            _ = self.requestBatteryRead(purpose: .stabilization)
        }
        batteryStabilizationWork = work
        runOnCentralQueue(after: SibionicsBattery.stabilizationInterval) { if !work.isCancelled { work.perform() } }
    }

    private func schedulePeriodicBatteryRefresh(resetDelay: Bool = false) {
        guard batteryLevelCharacteristic != nil else { return }
        if batteryPeriodicScheduled, !resetDelay { return }
        batteryPeriodicWork?.cancel()
        batteryPeriodicScheduled = true
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.batteryPeriodicScheduled = false
            guard self.canOperate, self.phase == .streaming else { return }
            _ = self.requestBatteryRead(purpose: .periodic)
        }
        batteryPeriodicWork = work
        runOnCentralQueue(after: SibionicsBattery.periodicInterval) { if !work.isCancelled { work.perform() } }
    }

    /// Clears the per-connection battery state (lastBatteryPercent intentionally survives
    /// reconnects until a fresh read replaces it), mirroring the Kotlin resetBatterySession.
    private func resetBatterySession() {
        batteryReadPurpose = nil
        batteryStabilizationComplete = false
        batterySessionAttemptCount = 0
        batterySessionSamples.removeAll()
        batteryStabilizationScheduled = false
        batteryPeriodicScheduled = false
        manualBatteryRefreshQueued = false
        batteryReadTimeoutWork?.cancel(); batteryReadTimeoutWork = nil
        batteryStabilizationWork?.cancel(); batteryStabilizationWork = nil
        batteryPeriodicWork?.cancel(); batteryPeriodicWork = nil
    }

    // MARK: - Persistence

    private var resumeStateURL: URL? {
        let key = (sensorCode?.isEmpty == false ? sensorCode : selectedUUID?.uuidString) ?? "gs3"
        let safe = key.replacingOccurrences(of: ":", with: "_")
        do {
            let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            let dir = base.appendingPathComponent("GS3Sessions", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir.appendingPathComponent("\(safe).json")
        } catch {
            return nil
        }
    }

    private func loadResumeState() {
        guard let url = resumeStateURL,
              let data = try? Data(contentsOf: url),
              let state = try? JSONDecoder().decode(GS3ResumeState.self, from: data) else { return }
        resume = state
        anchorMs = state.anchorMs
        previousAnchorMs = state.previousAnchorMs
        minIndex = state.minIndex
        clockBoundaries = state.boundaries
        lastLiveIndex = state.lastLiveIndex
        latestReadingTimeMs = state.lastReadingTimeMs
        latestGlucoseMgdl = state.lastGlucoseMgdl
        latestRawMgdl = state.lastRawMgdl
        let seededAnchors: [Int: Int]
        if let floor = state.storageFloorAnchor { seededAnchors = [floor.index: floor.delta] } else { seededAnchors = [:] }
        var seededPending = [Int: GS3StorageDecision]()
        for decision in state.pendingRevisions { seededPending[decision.index] = decision }
        storagePolicy = GS3StoragePolicy(initialWatermark: state.storageWatermark, seededAnchors: seededAnchors, seededPendingRevisions: seededPending)
    }

    private func saveResumeState(nextCursor: Int? = nil, live: GS3Reading? = nil) -> Bool {
        guard let url = resumeStateURL else { return false }
        if let nextCursor { resume.cursor = nextCursor }
        else { resume.cursor = session?.cursor ?? resume.cursor }
        resume.anchorMs = anchorMs
        resume.previousAnchorMs = previousAnchorMs
        resume.minIndex = minIndex
        resume.boundaries = clockBoundaries
        resume.lastLiveIndex = lastLiveIndex
        resume.lastReadingTimeMs = latestReadingTimeMs
        resume.lastGlucoseMgdl = latestGlucoseMgdl
        resume.lastRawMgdl = latestRawMgdl
        if let live {
            if live.hasAuto { resume.lastGlucoseMgdl = live.autoMgdl }
            if live.hasRaw { resume.lastRawMgdl = live.rawMgdl }
        }
        do {
            let data = try JSONEncoder().encode(resume)
            try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            return true
        } catch {
            return false
        }
    }

    private func updateStorageProgress(savedCursor: Int) {
        let pending = storagePolicy.pendingRevisions
        let minPending = pending.keys.min()
        var effectiveWatermark = max(storagePolicy.watermark, savedCursor)
        if let minPending { effectiveWatermark = min(effectiveWatermark, max(minPending - 1, 0)) }
        let floor = storagePolicy.anchorsSnapshot().filter { $0.key <= effectiveWatermark }.max(by: { $0.key < $1.key })
        resume.storageWatermark = effectiveWatermark
        if let (index, delta) = floor { resume.storageFloorAnchor = GS3StoredAnchor(index: index, delta: delta) }
        resume.pendingRevisions = pending.values.sorted { $0.index < $1.index }
    }

    // MARK: - Helpers

    private func isCurrent(_ peripheral: CBPeripheral) -> Bool {
        canOperate && peripheral.identifier == selectedUUID && activePeripheral === peripheral
    }

    private func resetTransport() {
        staleDataWork?.cancel(); linkWatchdogWork?.cancel(); stepTimeoutWork?.cancel()
        identityReadWork?.cancel(); reconnectWork?.cancel()
        staleDataWork = nil; linkWatchdogWork = nil; stepTimeoutWork = nil
        identityReadWork = nil; reconnectWork = nil
        delivery.invalidate()
        session = nil; phase = .discovering; identityMac = nil
        writeCharacteristic = nil; notifyCharacteristic = nil; serialCharacteristic = nil; batteryLevelCharacteristic = nil
        notifyReady = false; beganConnection = false
        pendingWrites.removeAll(); writeInFlight = false; stepTimeoutKey = ""
        activePeripheral = nil; retries = 0
        discoveryTimeoutWork?.cancel(); discoveryTimeoutWork = nil
        discoveryPending = false; discoveryRetries = 0
        historyRetryPending = false
        lastFrameMs = 0; lastPageMs = 0
        resetBatterySession()
    }

    private func retryResponse(_ message: String) {
        guard canOperate else { return }
        retries += 1
        setStatus(message)
        if retries > 3 { recoverConnection("\(message); reconnecting") }
    }

    /// Re-run discovery up to twice, three seconds apart, then give the link up
    /// (JugglucoNG 5b54d443b). A refused, failed or incomplete layout all retry.
    private func retryDiscovery(_ peripheral: CBPeripheral, reason: String) {
        guard canOperate, phase == .discovering else { return }
        if discoveryRetries < Self.discoveryMaxRetries {
            discoveryRetries += 1
            setStatus("\(reason); service discovery retry \(discoveryRetries)")
            trace("GS3 %{public}@; service discovery retry %{public}d", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, reason, discoveryRetries)
            let attempt = discoveryRetries
            runOnCentralQueue(after: Self.discoveryRetryDelay) { [weak self] in
                guard let self, self.canOperate, self.phase == .discovering, self.discoveryRetries == attempt else { return }
                self.discoveryPending = true
                self.armDiscoveryTimeout()
                peripheral.discoverServices(Self.serviceCBUUIDs)
            }
            return
        }
        recoverConnection("\(reason); service discovery failed")
    }

    /// One discovery at a time, and never wait forever for its callback: a silent
    /// discovery closes the link before retrying (JugglucoNG 5b54d443b).
    private func armDiscoveryTimeout() {
        discoveryTimeoutWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.canOperate, self.phase == .discovering, self.discoveryPending else { return }
            self.recoverConnection("service discovery timeout")
        }
        discoveryTimeoutWork = work
        runOnCentralQueue(after: Self.discoveryTimeout) { if !work.isCancelled { work.perform() } }
    }

    private func recoverConnection(_ message: String) {
        guard canOperate else { return }
        resetTransport()
        setStatus(message)
        stopConnectAndRestartScanning(forgetDeviceOnTimeout: false)
    }

    private func failSession(_ reason: String) {
        guard canOperate else { return }
        phase = .error
        setStatus(reason)
        trace("GS3 session failed: %{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .error, reason)
        scheduleReconnect(after: Self.failedReconnectDelay, reason: reason)
    }

    private func halt(_ message: String) {
        delivery.stop()
        staleDataWork?.cancel(); linkWatchdogWork?.cancel(); stepTimeoutWork?.cancel()
        batteryLevelCharacteristic = nil
        resetBatterySession()
        setStatus(message)
        stopScanning()
        disconnect()
        DispatchQueue.main.async { [weak self] in
            guard let self, !self.delivery.isReleased else { return }
            self.bluetoothTransmitterDelegate?.error(message: message)
        }
    }

    override func prepareForRelease() {
        delivery.release()
        saveResumeState()
        runOnCentralQueue { [weak self] in self?.resetTransport() }
        super.prepareForRelease()
    }

    private var phaseLabel: String {
        switch phase {
        case .idle: return "idle"
        case .discovering: return "discovering"
        case .readingIdentity: return "readingIdentity"
        case .enablingNotify: return "enablingNotify"
        case .handshake: return "handshake"
        case .streaming: return "streaming"
        case .error: return "error"
        }
    }

    private func waitingForDataStatus() -> String {
        if let session, session.isV3 { return "Waiting for GS3 data (V3)" }
        return "Waiting for GS3 data (V2)"
    }

    private func setStatus(_ value: String) {
        statusLock.lock()
        let changed = statusValue != value
        statusValue = value
        statusLock.unlock()
        if changed {
            trace("GS3 status: %{public}@", log: statusLog, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, value)
        }
    }

    private func nowMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }
}