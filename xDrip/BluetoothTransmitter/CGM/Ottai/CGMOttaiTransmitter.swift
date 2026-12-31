//
//  CGMOttaiTransmitter.swift
//  xdrip
//
//  Ottai / Syai CGM Bluetooth transmitter.
//
//  This is a Swift copy of OttaiBleManager.kt from JugglucoNG (the working
//  Android driver), built on xDrip's BluetoothTransmitter class. The
//  encryption, login math, packet parsing and the glucose formula live in the
//  Core/ files. This class talks to the sensor step by step, checks every
//  reading the same way the Android code does, and gives the good readings to
//  xDrip.
//
//  Same as the Kotlin where iOS allows it:
//    - connect -> reset -> find services -> turn on notifications (history,
//      live, cgm-info) -> login (Auth V2) -> read the command byte:
//      3 = streaming, 0..2 = needs activation, 4 or more = sensor ended
//      (read the live buffer only to learn the last dataNo, fetch history, no live)
//    - the live poll time comes from the 0x0777 cgm-info packet (4 or more
//      bytes, 5..3600 s, at most 60 s); the poll waits while live
//      notifications keep coming
//    - sample times come from a "stream anchor" (start = sample - dataNo * 60 s);
//      the start is saved as the activation time only after two anchors agree
//    - a dataNo limit against broken packets, with a "stop trusting the limit" rule
//    - all the checks, in this order: hard reject -> recently rejected -> warmup
//      -> continuity (one-minute jump, lonely spike in history) -> freshness
//    - history comes in blocks of 270 records, 750 ms apart, with a 12 s watchdog
//  Different on purpose (xDrip has no Room database):
//    - the first readings after connect are collected and given to xDrip ONCE,
//      newest first, so its 5-minute filter can fill the chart from empty
//    - after a start, the first backfill asks only for the records after the last
//      one xDrip already has (a saved "delivered" mark; the Kotlin uses
//      previousDataNo the same way). Only a sensor we know nothing about gets the
//      last 24 h. Missing windows are not saved between sessions
//    - NFC wake, connection priority and the outage probe do not exist on iOS
//
//  Threads: everything in this class runs on `workQueue` (one at a time).
//  CoreBluetooth callbacks are sent there in order. The base class helpers
//  (read, write, notify, disconnect) switch to their own queue, so we can call
//  them from `workQueue`. Readings go to xDrip on the main queue (Core Data).
//

import CoreBluetooth
import Foundation
import os

final class CGMOttaiTransmitter: BluetoothTransmitter, CGMTransmitter {

    // MARK: - constants (same values as OttaiBleManager.kt)

    let log = OSLog(subsystem: ConstantsLog.subSystem, category: ConstantsLog.categoryCGMOttai)

    // mg/dL per mmol/L: the blood-glucose molar mass (180.1559 g/mol), matching
    // Nightscout's MMOL_TO_MGDL, Android xDrip and the vendored SyaiGlucoseDecoder.
    // The donor pins its RPN literal to the same value; OttaiSafetyNumbersTests keeps
    // the two in sync. Internal (not private) so the test target can pin it.
    static let mgdlPerMmoll: Double = 18.01559
    static let recordIntervalMs: Int64 = 60_000
    static let maxLivePollIntervalMs: Int64 = 60_000
    static let historyRequestChunkRecords = 270
    static let historyChunkDelay: TimeInterval = 0.75
    static let historyPageTimeout: TimeInterval = 12.0
    static let historyMaxRetries = 3
    static let historyRequestCooldownMs: Int64 = 60_000
    static let recentHistoryRecords = 60
    /// xDrip only: how far back the first backfill goes (the Kotlin uses a database diff instead).
    static let initialBackfillRecords = 24 * 60
    static let initialHistoryDelay: TimeInterval = 4.0
    static let initialHistoryMinSensorAgeMs: Int64 = 3 * 60_000
    static let maxReasonableDataNoAhead = 120
    static let maxConsecutiveCeilingFullDrops = 3
    static let currentSampleFreshMs: Int64 = 120_000
    static let currentSampleFloorGraceMs: Int64 = recordIntervalMs
    static let confirmedStartAgreementMs: Int64 = 2 * recordIntervalMs
    static let maxConsecutiveContinuityRejects = 3
    static let postActivationConfirmDelay: TimeInterval = 1.0
    static let postActivationConfirmRetry: TimeInterval = 1.5
    static let postActivationConfirmMaxAttempts = 4
    static let reauthDelay: TimeInterval = 3.0
    /// Server-assisted activation: connections per user request, as in SyaiKit.
    static let maxServerActivationStarts = 3
    static let pendingBindRetryDelay: TimeInterval = 60.0

    // MARK: - identity / materials

    let sensorId: String
    var materials: OttaiRegistry.DeviceMaterials
    var authKeys: [[UInt8]]?
    var macBytes: [UInt8] { OttaiCrypto.hexToBytes(sensorId) }

    weak var cgmTransmitterDelegate: CGMTransmitterDelegate?

    /// xDrip only: sends the accepted readings to the Syai cloud when the user turned that on.
    let cloudUploader: OttaiCloudUploader

    // MARK: - state for one connection (reset on every connect)

    enum Phase { case idle, enablingNotify, auth, streaming }
    enum AuthStep { case none, readDeviceTime, readDeviceParam, readDeviceSign, writeAppParam, writeAppSign, done }
    enum ActStep {
        case none, rtc, maxActive, destruction, command, done, globalM8, globalFirmware, globalCmdGate
        case serverFirmware, serverCmdGate, serverCoefficient, serverDuration, serverRtc, serverActivate
        var isServer: Bool {
            [.serverFirmware, .serverCmdGate, .serverCoefficient, .serverDuration, .serverRtc, .serverActivate].contains(self)
        }
    }

    var phase: Phase = .idle
    var authStep: AuthStep = .none
    var actStep: ActStep = .none
    private let commandStatusLock = NSLock()
    private var storedCommandStatus = -1
    var commandStatus: Int {
        get {
            commandStatusLock.lock()
            defer { commandStatusLock.unlock() }
            return storedCommandStatus
        }
        set {
            commandStatusLock.lock()
            storedCommandStatus = newValue
            commandStatusLock.unlock()
        }
    }
    var connectionGeneration = 0
    var connectionID = UUID().uuidString

    var characteristics: [String: CBCharacteristic] = [:]
    var discoveredServices = Set<CBUUID>()
    weak var connectedPeripheral: CBPeripheral?

    var deviceTimeBytes: [UInt8] = []
    var deviceParamIndex = 0
    var deviceParamTime: [UInt8] = []
    var devicePubX: [UInt8] = []
    var devicePubY: [UInt8] = []
    var appKeyPair: OttaiBleAuth.KeyPair?
    var appIndex = 0
    var appTime3: [UInt8] = []
    var sessionKeyHex = ""
    var lastDerivedSessionHex = ""
    var warrantyProbeDone = false
    var otaJudgeAsked = false
    var lastAuthDevHex = ""
    // Survives reconnects so two fresh challenges can identify a wrong sensor.
    var serverAuthSignatureFailures = 0
    var serverAuthHostBytes: [UInt8]?
    var serverAuthFlagBytes: [UInt8]?
    var serverActivating = false
    var serverFrames: (coefficient: [UInt8], duration: [UInt8], activate: [UInt8])?
    /// Compatibility with 4245: Syai's server owns this session and its activation
    /// frames. It is not the CN/Global 30-day provisioning/read-back operation.
    var usesLegacySyaiServerActivation: Bool {
        OttaiRegion.isSyaiFamily(activationAccount?.apiBase)
            && OttaiRegistry.loadPreparationCheckpoint(sensorId) == nil
    }
    var preparingSyaiFactory = false
    var syaiLegacyFirmwareValidated = false


    var pendingActivation = false
    var rediscoveredServices = Set<CBUUID>()
    /// How many services the sensor reported in the re-discovery before activation.
    var expectedRediscoveryCount = 0
    /// Cloud activation path chosen for the sensor currently being prepared/activated.
    var activationRoute: OttaiActivationRoute = .v3ServerAssisted
    /// NG `requestForceActivation` parity: an explicit Start on an authenticated ended/
    /// expired sensor (cmd>=4) may write the activation frames anyway.
    var forceRearmRequested = false
    /// The server refuses this sensor's bind for every body/header variant (expired produce
    /// window; the official app agrees). Activate locally instead: default duration, the
    /// sensor's factory calibration, no coefficients write. See beginLocalSyntheticActivation.
    var localSyntheticActivation = false
    var activationConfirmAttempt = 0

    /// The three services the normal (streaming) connection needs.
    private static let requiredServices: Set<CBUUID> = [
        CBUUID(string: OttaiConstants.serviceAuth),
        CBUUID(string: OttaiConstants.serviceCgm),
        CBUUID(string: OttaiConstants.serviceDeviceInfo),
    ]

    var livePollTimer: DispatchSourceTimer?
    var liveReadInFlight = false

    // history block chain (for one connection)
    var activeHistoryStart = -1
    var activeHistoryEndExclusive = -1
    var pendingHistoryReason: String?
    var pendingHistoryNextStart = 0
    var pendingHistoryEndExclusive = 0
    var historyRetryCount = 0
    var historyChunkBestDataNo = -1
    var historyWatchdog: DispatchWorkItem?
    var historyChunkWork: DispatchWorkItem?
    var lastHistoryRequestAtMs: Int64 = 0

    // MARK: - state that stays across reconnects

    var lastDataNo = 0
    /// The last dataNo that xDrip has stored, with no older records still on the way.
    /// Saved, so the next start asks the sensor only for what came after it. It stays
    /// behind `lastDataNo` while a gap fill is planned or history blocks are still coming.
    var deliveredDataNo = 0
    /// True from the moment a gap fill after a live reading is planned until it has been
    /// sent (or found unnecessary). See `noteDelivered(upTo:)`.
    var historyGapPending = false
    // The record size (8 or 9 bytes) learned from this sensor. 0 until a big enough
    // packet has shown it. A small live packet (one record) cannot tell the two sizes
    // apart, so it must not choose. See OttaiParser.decisiveRecordSize.
    var learnedRecordSize = 0
    // Log only once while packets keep disagreeing with the learned size.
    var recordSizeDisagreementLogged = false
    var lastGlucoseAtMs: Int64 = 0
    /// WS-6 (в): applicator MAC scanned from the QR code. When set, the discovery
    /// pre-filter only lets peripherals carrying that MAC through (see
    /// OttaiApplicatorScan). nil = no filter.
    var scannedApplicatorMAC: String?
    /// WS-6 (в): true once a discovery matching the applicator filter passed through.
    var applicatorFilterMatched = false
    private var applicatorFilterWorkItem: DispatchWorkItem?
    var lastLiveFrameAtMs: Int64 = 0
    var lastLiveNotifyAtMs: Int64 = 0
    var livePollIntervalMs: Int64 = recordIntervalMs
    var activatedMaxActiveMs: Int64 = 0
    var activationRequested = false
    var activationCommandSentAtMs: Int64 = 0
    var maxActiveCandidatesMs: [Int64] = []
    var maxActiveCandidateIndex = 0
    var maxActiveAttemptMs: Int64 = 0
    var serverActivationStarts = 0
    /// Persisted before sending ACTIVATE; remains uncertain until a fresh command read.
    var serverActivateAttemptedAtMs: Int64 = 0
    var pendingBindInFlight = false
    var activationAccount: OttaiAccountContext?
    var globalActivationWrites: [OttaiGlobalActivation.Write] = []
    var globalActivationWriteRetried = false
    var globalActivationWriteIndex = 0
    var globalActivationFirmware = ""
    var released = false
    var preparationBindInFlight = false
    var preparingCNFactory = false
    var lifetimeTransaction: OttaiLifetimeTransaction?
    var lifetimeAccount: OttaiAccountContext?
    var lifetimeBluetoothID = ""
    var lifetimeConnectionID = ""
    var lifetimeReadOwner: String?
    var lifetimeReadsBlocked = false
    var commandReadOutstanding = false
    #if DEBUG
    var lifetimeTestRead: ((String) -> Void)?
    var lifetimeTestWrite: ((String, [UInt8]) -> Bool)?
    var lifetimeTestReadable: ((String) -> Bool)?
    var preparationTestRediscover: (() -> Void)?
    var activationTestRediscover: (() -> Void)?
    var preparationTestMaterialFetch: ((Bool, () -> Bool) -> OttaiRegistry.DeviceMaterials?)?
    var preparationTestSend: OttaiGlobalContract.Send?
    var preparationTestLocalReauth: (() -> Void)?
    var serverActivationTestPendingBind: (() -> Void)?
    var streamingTestNow: (() -> Int64)?
    var lifetimeTestContext = false
    #endif

    // stream time anchor (see seedStreamTimeAnchor / offerConfirmedActiveTime)
    var provisionalActiveTimeMs: Int64 = 0
    var streamStartTimeMs: Int64 = 0
    var streamStartReliable = false
    /// Sensor-clock offset (ms) of the current 9-byte record grid, 0 when unknown or 8-byte.
    var streamElapsedOffsetMs: Int64 = 0
    var pendingConfirmedStartMs: Int64 = 0
    var pendingConfirmedDataNo = -1
    var arrivalCorrection = OttaiArrivalStartCorrection()
    var acceptedLiveTimes: [Int: Int64] = [:]
    var acceptedLiveOrder: [Int] = []

    // dataNo limit
    var consecutiveCeilingFullDrops = 0
    var ceilingDistrusted = false

    // wrong-sensor guard. On iOS the stored BLE address is not the sensor id, so it
    // can point to an old sensor while the keys are for a new one. When the login
    // fails twice with a bad device signature, we forget that peripheral and scan
    // again, skipping the rejected one for the rest of this app run.
    var lastVerifyFailed = false
    var wrongSensorStrikes = 0
    var rejectedPeripheralIdentifiers = Set<String>()
    let rejectedIdentifiersLock = NSLock()

    // continuity check
    struct RejectedSample { let rawCurrent: Int; let mmol: Float }
    var recentlyRejectedSamples: [Int: RejectedSample] = [:]
    var recentlyRejectedOrder: [Int] = []
    var lastAcceptedDataNo = -1
    var lastAcceptedSampleMs: Int64 = 0
    var lastAcceptedMmol: Float = 0
    var lastAcceptedRawCurrent = 0
    var lastEvaluatedDataNo = -1
    var lastEvaluatedSampleMs: Int64 = 0
    var consecutiveContinuityRejects = 0

    // Session-key staleness monitor (JugglucoNG bf5738a38): a stale AES-ECB session key
    // keeps decrypting into old samples; detect it and drop the link instead of silently
    // discarding records. Reset per connection (resetConnectionState).
    let sessionKeyMonitor = OttaiLiveSessionKeyMonitor()
    var lastCeilingDroppedDataNo = -1
    var consecutiveStaleKeyRecoveries = 0
    var staleKeyReconnectNotBeforeElapsedMs: Int64 = 0

    // WS-4: vendored 1:1 donor plausibility guard (SyaiPlausibilityGuard). Fed with
    // every decoded sample in emitReading — unclamped mmol + raw current + dataNo as
    // sequence, the same input the donor's ingest guard sees. Observability only: it
    // never gates readings (WS-1 principle). The lock guards the mutating struct —
    // emitReading can run on BLE/work queues.
    var plausibilityGuard = SyaiPlausibilityGuard()
    let plausibilityGuardLock = NSLock()

    // xDrip only: the last sensor session start reported to xDrip (see reportSensorSessionIfNeeded)
    var lastReportedSensorStartMs: Int64 = 0

    // xDrip only: the first readings are collected here (see the file header)
    var initialFlushDone = false
    var initialHistoryRequested = false
    var initialBuffer: [Int: GlucoseData] = [:]
    var flushGeneration = 0

    let workQueue = DispatchQueue(label: "CGMOttaiTransmitter.work")
    let delivery = CGMDeliveryGate()

    // MARK: - init

    init(address: String?, name: String?, sensorId: String,
         bluetoothTransmitterDelegate: BluetoothTransmitterDelegate,
         cGMTransmitterDelegate: CGMTransmitterDelegate) {

        let canonical = OttaiConstants.canonicalSensorId(sensorId).isEmpty ? sensorId : OttaiConstants.canonicalSensorId(sensorId)
        self.sensorId = canonical
        self.materials = OttaiRegistry.loadMaterials(sensorId: canonical)
        self.authKeys = materials.authKeys
        self.cgmTransmitterDelegate = cGMTransmitterDelegate
        self.cloudUploader = OttaiCloudUploader(sensorId: canonical)

        // load the saved state (restoreFromPersistence in the Kotlin)
        self.lastDataNo = OttaiRegistry.loadLastDataNo(canonical)
        self.deliveredDataNo = OttaiRegistry.loadDeliveredDataNo(canonical)
        self.learnedRecordSize = OttaiRegistry.loadRecordSize(canonical)
        self.activatedMaxActiveMs = OttaiRegistry.loadAcceptedMaxActive(canonical)
        if materials.activeTimeMs > 0 {
            OttaiRegistry.saveProvisionalActiveTime(canonical, 0)
            self.provisionalActiveTimeMs = 0
        } else {
            self.provisionalActiveTimeMs = OttaiRegistry.loadProvisionalActiveTime(canonical)
        }
        if let b = OttaiRegistry.loadContinuityBaseline(canonical) {
            lastAcceptedDataNo = b.dataNo
            lastAcceptedSampleMs = b.sampleMs
            lastAcceptedMmol = b.mmol
            lastAcceptedRawCurrent = b.rawCurrent
            lastEvaluatedDataNo = b.dataNo
            lastEvaluatedSampleMs = b.sampleMs
        }

        // On iOS the "address" is a CoreBluetooth id, not the sensor MAC. If we have
        // one (reconnect), use it. If not, scan for a new device.
        let storedAddress = address ?? OttaiRegistry.findRecord(canonical)?.address
        let account = OttaiRegistry.accountContext()
        if let checkpoint = OttaiRegistry.loadActivationCheckpoint(canonical),
           checkpoint.matches(sensorID: canonical, bluetoothID: storedAddress ?? "", account: account) {
            self.activationAccount = account
            OttaiRegistry.saveActivationStatus(self.sensorId, nil)
            self.activationRequested = !checkpoint.confirmed
            self.serverActivateAttemptedAtMs = checkpoint.commandSentAtMs
            self.activationCommandSentAtMs = checkpoint.commandSentAtMs
        }
        let newAddressAndName: BluetoothTransmitter.DeviceAddressAndName
        if let a = storedAddress, !a.isEmpty {
            newAddressAndName = .alreadyConnectedBefore(address: a, name: name)
        } else {
            newAddressAndName = .notYetConnected(expectedName: "Ottai")
        }

        super.init(addressAndName: newAddressAndName,
                   CBUUID_Advertisement: "181F",
                   servicesCBUUIDs: [CBUUID(string: OttaiConstants.serviceAuth),
                                     CBUUID(string: OttaiConstants.serviceCgm),
                                     CBUUID(string: OttaiConstants.serviceDeviceInfo)],
                   CBUUID_ReceiveCharacteristic: OttaiConstants.charGlucoseLive,
                   CBUUID_WriteCharacteristic: OttaiConstants.charCommand,
                   bluetoothTransmitterDelegate: bluetoothTransmitterDelegate)
    }

    // MARK: - CGMTransmitter

    func cgmTransmitterType() -> CGMTransmitterType { .ottai }
    func sensorWarmupDurationInMinutes() -> Double? {
        Double(max(OttaiConstants.warmupSuppressMs, materials.preheatPeriodMs)) / 60_000
    }
    func getCBUUID_Service() -> String { OttaiConstants.serviceCgm }
    func getCBUUID_Receive() -> String { OttaiConstants.charGlucoseLive }
    func maxSensorAgeInDays() -> Double? {
        let ms = OttaiConstants.expectedLifetimeMs(cloudActiveExpireMs: materials.activeExpireTimeMs, acceptedMaxActiveMs: activatedMaxActiveMs)
        return Double(ms) / Double(24 * 3600 * 1000)
    }
    func needsSensorStartTime() -> Bool { false }
    func needsSensorStartCode() -> Bool { false }
    /// The sensor sends glucose that is already calibrated (the cloud formula does it).
    /// Without this, xDrip keeps asking the user for a calibration value.
    func isWebOOPEnabled() -> Bool { true }
    /// The user cannot switch the calibrated mode off.
    func nonWebOOPAllowed() -> Bool { false }

    /// xDrip "start sensor" = the Ottai activation. It cannot be undone.
    /// The sensor's last command byte (3 = active, 4+ = ended, 0..2 = not started).
    /// The settings screen uses it to warn before a repeated activation.
    var sensorCommandStatus: Int { commandStatus }
    var isPreparingOrActivating: Bool {
        workQueue.sync { preparationBindInFlight || pendingActivation || serverActivating || lifetimeTransaction != nil || (actStep != .none && actStep != .done) }
    }


    var activationHasStarted: Bool {
        // A sent command or a cloud-provided start is not physical confirmation.
        // Uncertain commands keep their durable checkpoint and only read back status.
        OttaiRegistry.activationStarted(sensorId) || OttaiRegistry.loadPendingBind(sensorId) > 0
            || OttaiRegistry.loadActivationCheckpoint(sensorId)?.confirmed == true
    }

    /// Remember the user's request until the sensor state is known.
    /// Never restart a sensor that has already started or ended.
    func startSensor(sensorCode: String?, startDate: Date) {
        workQueue.async { [weak self] in
            guard let self = self, !self.released else { return }
            guard self.actStep == .none, !self.pendingActivation else {
                trace("activation is already in progress", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info)
                return
            }
            // A new Start evaluates a (possibly different) sensor: forget the previous
            // cloud-route choice until the router picks one for this sensor.
            self.activationRoute = .v3ServerAssisted
            // NG parity: an ended sensor (cmd>=4) may be re-armed while still inside its
            // managed lifetime (activeTime + EXTENDED_LIFETIME). Outside that window — or
            // for a running/started sensor — the refusal guards below apply.
            let endedRecoverable = self.commandStatus >= 4
                && OttaiConstants.shouldAttemptEndedSensorRecovery(
                    commandStatus: self.commandStatus,
                    activeTimeMs: self.materials.activeTimeMs,
                    nowMs: self.nowMs())
            if !endedRecoverable {
                // The persisted activationStarted flag is advisory — it is set by ANY cmd>=3
                // read (including a pre-auth placeholder). It must not block a sensor with no
                // durable activation evidence (NG never consults a persisted started flag).
                let durableEvidence = self.authKeys != nil
                    || OttaiRegistry.loadPendingBind(sensorId) > 0
                    || OttaiRegistry.loadActivationCheckpoint(sensorId)?.confirmed == true
                if self.commandStatus == 3 || (self.activationHasStarted && durableEvidence) {
                    trace("activation refused: this sensor has already started", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error)
                    return
                }
                if self.commandStatus >= 4 {
                    trace("activation refused — the sensor has ended (cmd=%{public}d) and cannot be started again", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error, self.commandStatus)
                    return
                }
            } else {
                trace("re-arming ended sensor (cmd=%{public}d) inside its managed lifetime", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info, self.commandStatus)
            }
            guard self.lifetimeTransaction == nil, !self.lifetimeReadsBlocked, self.actStep == .none, !self.pendingActivation, !self.serverActivating, !self.activationRequested else {
                trace("activation already in progress — duplicate request ignored", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info)
                return
            }
            #if DEBUG
            let signedIn = self.lifetimeTestContext || OttaiCloudClient.isSignedIn
            #else
            let signedIn = OttaiCloudClient.isSignedIn
            #endif
            guard OttaiConstants.looksLikeMac(self.sensorId), signedIn,
                  let bluetoothID = self.deviceAddress, UUID(uuidString: bluetoothID) != nil else {
                trace("activation refused — signed-in account, Cloud ID and selected Bluetooth sensor are required", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error)
                return
            }
            #if DEBUG
            let account = self.lifetimeTestContext ? (self.lifetimeAccount ?? OttaiRegistry.accountContext()) : OttaiRegistry.accountContext()
            #else
            let account = OttaiRegistry.accountContext()
            #endif
            let savedPreparation = OttaiRegistry.loadPreparationCheckpoint(self.sensorId)
            guard !OttaiRegistry.hasPreparationCheckpoint(self.sensorId) || savedPreparation != nil else {
                OttaiRegistry.saveActivationStatus(self.sensorId, "The saved preparation checkpoint cannot be read. No activation intent was recorded."); return
            }
            if var savedPreparation, !savedPreparation.matches(sensorID: self.sensorId, bluetoothID: bluetoothID, account: account) {
                // The CB identifier is per-connection identity, not sensor identity. A
                // stale/empty bluetoothID on an intent-only (unconfirmed) preparation must
                // be repaired, not fatal — otherwise every Start silently returns here and
                // the entry-mode gate stays .blocked forever. A confirmed preparation stays
                // authoritative across accounts/phones.
                let sameSensorAccount = savedPreparation.sensorID == OttaiConstants.canonicalSensorId(self.sensorId)
                    && savedPreparation.apiBase == account.apiBase
                    && savedPreparation.userID == account.userId
                guard sameSensorAccount, savedPreparation.confirmedStartMs == 0 else {
                    OttaiRegistry.saveActivationStatus(self.sensorId, "The unfinished preparation belongs to another account or Bluetooth sensor."); return
                }
                savedPreparation.bluetoothID = bluetoothID
                guard OttaiRegistry.savePreparationCheckpoint(savedPreparation) else {
                    trace("activation refused — could not persist the repaired preparation checkpoint", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error)
                    return
                }
                trace("repaired stale preparation bluetoothID (sensor/account unchanged, intent-only checkpoint)", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info)
            }
            let saved = OttaiRegistry.loadActivationCheckpoint(self.sensorId)
            // Without a fresh status, preserve an uncertain sent command and only read it back.
            // An ended-sensor re-arm starts a fresh intent: the previous one is already
            // confirmed, and reusing it would trip the !intent.confirmed guard below.
            let intent: OttaiActivationAttempt
            if !endedRecoverable, let saved, saved.commandSentAtMs > 0,
               saved.matches(sensorID: self.sensorId, bluetoothID: bluetoothID, account: account) {
                intent = saved
            } else {
                intent = OttaiActivationAttempt(sensorID: self.sensorId, bluetoothID: bluetoothID,
                    apiBase: account.apiBase, userID: account.userId, authorizedAtMs: self.nowMs())
            }
            guard !intent.confirmed, OttaiRegistry.saveActivationCheckpoint(intent) else {
                trace("activation refused — could not persist activation intent", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error)
                return
            }
            if !OttaiRegion.isSyaiFamily(account.apiBase),
               self.authKeys == nil || account.apiBase == OttaiConstants.apiBase || savedPreparation?.factoryComplete == false {
                var preparation = savedPreparation ?? OttaiPreparationCheckpoint(sensorID: self.sensorId, bluetoothID: bluetoothID,
                    apiBase: account.apiBase, userID: account.userId, authorizedAtMs: self.nowMs())
                if self.authKeys != nil, savedPreparation == nil {
                    preparation.storedMaterials = true
                    let validFactory: Bool
                    if account.apiBase == OttaiConstants.apiBase { validFactory = (try? OttaiCNPreparation.preflight(materials: self.materials)) != nil }
                    else { validFactory = (try? OttaiGlobalActivation.preflight(materials: self.materials)) != nil }
                    preparation.materialsSaved = OttaiCloudClient.materialsAreComplete(self.materials) && validFactory
                } else if savedPreparation != nil, !preparation.factoryComplete {
                    // A new explicit retry refreshes incomplete factory metadata once.
                    // Automatic reconnect never invalidates prepared materials.
                    preparation.materialsSaved = false
                }
                guard OttaiRegistry.savePreparationCheckpoint(preparation) else {
                    OttaiRegistry.saveActivationStatus(self.sensorId, "Could not save the fresh sensor preparation intent."); return
                }
            }
            self.activationAccount = account
            self.serverActivateAttemptedAtMs = intent.commandSentAtMs
            self.activationCommandSentAtMs = intent.commandSentAtMs
            if self.effectiveActiveTimeMs() > 0 || self.activationCommandSentAtMs > 0 {
                trace("activation intent retained; a fresh inactive state is required before writes", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info)
            }
            self.activationRequested = true
            OttaiRegistry.setActivationAttempted(self.sensorId, true)
            // New sensor without keyA: an idle connected link starts the server activation now.
            if self.authKeys == nil {
                self.serverActivationStarts = 0
                if self.phase == .idle, self.connectedPeripheral?.state == .connected,
                   Self.requiredServices.isSubset(of: self.discoveredServices) {
                    self.onServicesDiscovered()
                } else {
                    trace("server-assisted activation deferred until the sensor is connected", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info)
                }
                return
            }
            if self.phase == .streaming, !self.sessionKeyHex.isEmpty, self.commandStatus >= 0 {
                self.requestActivationWithRediscovery()
            } else {
                trace("activation deferred — not authenticated or sensor state unknown (phase=%{public}@, cmd=%{public}d); will run after the next status read", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info, "\(self.phase)", self.commandStatus)
            }
        }
    }

    // MARK: - connect / disconnect — WS-5: methods moved to extension(s)


    override func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        // This is queued BEFORE super starts service discovery. The discovery
        // callbacks go to the same queue, so the reset always runs first.
        workQueue.async { [weak self] in self?.resetConnectionState() }
        super.centralManager(central, didConnect: peripheral)
    }

    override func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        workQueue.async { [weak self] in
            guard let self = self else { return }
            self.connectionGeneration += 1
            self.livePollTimer?.cancel()
            self.livePollTimer = nil
            self.interruptLifetimeOperation()
            self.connectionGeneration += 1
            self.connectedPeripheral = nil
            self.characteristics.removeAll()
            self.lifetimeReadOwner = nil
            self.commandReadOutstanding = false
            self.phase = .idle
            self.sessionKeyHex = ""
            self.clearPendingHistoryRange()
        }
        super.centralManager(central, didDisconnectPeripheral: peripheral, error: error)
    }




    override func shouldConnectToDiscoveredPeripheral(_ peripheral: CBPeripheral) -> Bool {
        rejectedIdentifiersLock.lock()
        let rejected = rejectedPeripheralIdentifiers.contains(peripheral.identifier.uuidString)
        rejectedIdentifiersLock.unlock()
        return !rejected
    }

    // WS-6 (в): applicator QR pre-filter. The base didDiscover does not hand
    // advertisement data to shouldConnectToDiscoveredPeripheral, so filter here
    // (the G5 override pattern): while a scanned MAC is set, only discoveries
    // carrying that MAC (manufacturer data or advertisement name) proceed.
    override func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral, advertisementData: [String: Any], rssi RSSI: NSNumber) {
        if let scannedMAC = scannedApplicatorMAC {
            let mfg = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data
            let name = (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? peripheral.name
            guard OttaiApplicatorScan.matches(scannedMAC: scannedMAC, name: name, manufacturerData: mfg) else { return }
            applicatorFilterMatched = true
        }
        super.centralManager(central, didDiscover: peripheral, advertisementData: advertisementData, rssi: RSSI)
    }

    /// WS-6 (в): arm/disarm the applicator QR pre-filter (soft). While armed, only
    /// discoveries carrying `mac` proceed; if none does within `timeout`, the filter
    /// disarms itself and `onNoMatch` fires (user falls back to the full scan).
    func setApplicatorFilter(mac: String?, timeout: TimeInterval = 10, onNoMatch: (() -> Void)? = nil) {
        applicatorFilterWorkItem?.cancel()
        applicatorFilterWorkItem = nil
        scannedApplicatorMAC = mac
        guard let mac else { return }
        let item = DispatchWorkItem { [weak self] in
            guard let self, self.scannedApplicatorMAC == mac, !self.applicatorFilterMatched else { return }
            self.scannedApplicatorMAC = nil
            onNoMatch?()
        }
        applicatorFilterWorkItem = item
        DispatchQueue.main.asyncAfter(deadline: .now() + timeout, execute: item)
    }


    // MARK: - service discovery — WS-5: methods moved to extension(s)

    override func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        // Remember how many services the sensor has, so the re-discovery before an
        // activation waits for ALL of them (like Android's all-or-nothing discovery).
        let count = peripheral.services?.count ?? 0
        let discovered = Set(peripheral.services?.map(\.uuid) ?? [])
        let missingOttaiServices = !discovered.isSuperset(of: Self.requiredServices)
        workQueue.async { [weak self] in
            guard let self = self, self.pendingActivation else { return }
            self.expectedRediscoveryCount = count
        }
        // A cached peripheral with a stale address (e.g. a nearby iPhone) can win the
        // retrievePeripherals race and connect without the Ottai services; the entry gate
        // then never fires and the chain stalls. Reject it and scan for the real sensor.
        if missingOttaiServices, error == nil {
            workQueue.async { [weak self] in
                guard let self = self, self.phase == .idle, !self.pendingActivation else { return }
                self.handleWrongPeripheralDiscovery(peripheral)
            }
        }
        super.peripheral(peripheral, didDiscoverServices: error)
    }

    func handleWrongPeripheralDiscovery(_ peripheral: CBPeripheral) {
        rejectedIdentifiersLock.lock()
        rejectedPeripheralIdentifiers.insert(peripheral.identifier.uuidString)
        rejectedIdentifiersLock.unlock()
        trace("connected peripheral name=%{public}@ lacks the Ottai services — forgetting it and scanning for the sensor",
              log: log, category: ConstantsLog.categoryCGMOttai, type: .error, peripheral.name ?? "'unknown'")
        // The base class persists the wrong address/name on didConnect; drop them so the
        // retrievePeripherals race cannot resurrect this peripheral on the next power-on.
        UserDefaults.standard.removeObject(forKey: "bt.lastKnownDeviceAddress")
        UserDefaults.standard.removeObject(forKey: "bt.lastKnownDeviceName")
        disconnectAndForget()
        // Without an expected name the scan would grab the first peripheral it sees
        // again (the very one we just rejected); only Ottai-named advertisements qualify.
        updateExpectedDeviceName(name: "Ottai")
        workQueue.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            guard let self = self, self.connectedPeripheral == nil else { return }
            _ = self.startScanning()
        }
    }
    override func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        let chars = service.characteristics ?? []
        let serviceUUID = service.uuid
        workQueue.async { [weak self] in
            guard let self = self else { return }
            if let error = error {
                trace("in didDiscoverCharacteristicsFor, error %{public}@", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error, error.localizedDescription)
            }
            self.connectedPeripheral = peripheral
            for ch in chars { self.characteristics[ch.uuid.full128] = ch }
            NSLog("OTTAI-DEBUG-RAW discovered svc=%@ chars=%@", String(serviceUUID.uuidString.prefix(8)),
                  chars.map { String($0.uuid.uuidString.prefix(8)) + ":" + String($0.properties.rawValue) }.joined(separator: " "))
            if self.phase == .idle {
                self.discoveredServices.insert(serviceUUID)
                if Self.requiredServices.isSubset(of: self.discoveredServices) { self.onServicesDiscovered() }
            } else if self.pendingActivation {
                self.rediscoveredServices.insert(serviceUUID)
                if self.expectedRediscoveryCount > 0, self.rediscoveredServices.count >= self.expectedRediscoveryCount {
                    self.pendingActivation = false
                    trace("post-auth re-discovery complete — starting activation", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info)
                    if self.serverActivating {
                        if self.usesLegacySyaiServerActivation { self.startServerActivationWrites() }
                        else { self.readServerFirmware() }
                    } else { self.startActivationWrites() }
                }
            }
        }
    }



    // MARK: - login (Auth V2 / V3) — WS-5: methods moved to extension(s)


    override func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        let uuid = characteristic.uuid.full128
        let value = [UInt8](characteristic.value ?? Data())
        workQueue.async { [weak self] in
            guard let self = self else { return }
            guard self.isCurrentCallback(peripheral, characteristic) else { return }
            if let error = error {
                if uuid == OttaiConstants.charCommand { self.commandReadOutstanding = false }
                if self.lifetimeTransaction != nil,
                   uuid == OttaiConstants.charMaxActiveTime || uuid == OttaiConstants.charCommand {
                    self.failLifetimeOperation("The sensor lifetime/state read failed. Reconnect and read it again before retrying.")
                    return
                }
                if self.actStep == .globalFirmware || self.actStep == .globalCmdGate {
                    self.failActivation("Could not verify the sensor firmware and state. Reconnect before retrying activation.")
                    return
                }
                trace("read err %{public}@ %{public}@ phase=%{public}@", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error, characteristic.uuid.uuidString, error.localizedDescription, "\(self.phase)")
                // The maxActive read is only for display. Never let it break a stream.
                if uuid == OttaiConstants.charMaxActiveTime { self.lifetimeReadOwner = nil; self.lifetimeReadsBlocked = true; return }
                if self.actStep == .serverFirmware, uuid == OttaiConstants.charSoftwareVersion { self.readServerCmdGate(); return }
                if self.phase == .auth { self.recoverAndReconnect("auth read failed") }
                return
            }
            self.handleValue(uuid: uuid, value: value)
        }
    }






    override func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        let uuid = characteristic.uuid.full128
        let current = isCurrentCallback(peripheral, characteristic)
        NSLog("OTTAI-DEBUG-RAW didWrite %@ err=%@ current=%d actStep=%@", String(uuid.prefix(8)), error?.localizedDescription ?? "nil", current ? 1 : 0, String(describing: actStep))
        workQueue.async { [weak self] in
            guard let self = self else { return }
            guard self.isCurrentCallback(peripheral, characteristic) else { return }
            if let error = error {
                NSLog("OTTAI-DEBUG-RAW didWrite async err=%@ writes=%d idx=%d ctx=%d actStep=%@", error.localizedDescription, self.globalActivationWrites.count, self.globalActivationWriteIndex, self.activationContextIsCurrent() ? 1 : 0, String(describing: self.actStep))
                NSLog("OTTAI-DEBUG-RAW err-branch matchMax=%d lifetime=%@", uuid == OttaiConstants.charMaxActiveTime ? 1 : 0, self.lifetimeTransaction != nil ? "set" : "nil")
                let skipHit = (error as NSError).localizedDescription.localizedCaseInsensitiveContains("handle is invalid")
                let idxHit = self.globalActivationWrites.indices.contains(self.globalActivationWriteIndex)
                NSLog("OTTAI-DEBUG-RAW skip-cond skipHit=%d idxHit=%d writes=%d idx=%d", skipHit ? 1 : 0, idxHit ? 1 : 0, self.globalActivationWrites.count, self.globalActivationWriteIndex)
                if skipHit, idxHit {
                    // The sensor rebinds its service handles after connecting, so the handle
                    // held for the first write of a connection is stale. Rediscover and retry
                    // the duration frame once before treating it as a missing characteristic.
                    let retryFrame = self.globalActivationWrites[self.globalActivationWriteIndex]
                    if !self.globalActivationWriteRetried, retryFrame.kind == .duration {
                        self.globalActivationWriteRetried = true
                        NSLog("OTTAI-DEBUG-RAW handle invalid on duration — read probe + rediscovering, retrying once")
                        self.readChar(retryFrame.characteristic)
                        self.connectedPeripheral?.discoverServices(nil)
                        let idx = self.globalActivationWriteIndex
                        afterDelay(0.8) { [weak self] in
                            guard let self = self, self.globalActivationWriteIndex == idx,
                                  self.globalActivationWrites.indices.contains(idx) else { return }
                            self.writeChar(self.globalActivationWrites[idx].characteristic, self.globalActivationWrites[idx].bytes)
                        }
                        return
                    }
                    // The sensor's ATT database no longer owns this characteristic (stale GATT
                    // cache, or firmware that drops it before activation). NG skips an absent
                    // maxActive char the same way; skip the frame and continue the chain.
                    // Checked BEFORE the lifetime guard: an invalid handle is not a refusal
                    // of the lifetime write, it is a missing characteristic.
                    NSLog("OTTAI-DEBUG-RAW skipping frame %@ idx=%d", String(uuid.prefix(8)), self.globalActivationWriteIndex)
                    self.advanceGlobalActivation(acknowledgedUUID: uuid)
                    return
                }
                if uuid == OttaiConstants.charMaxActiveTime, self.lifetimeTransaction != nil {
                    if self.lifetimeTransaction?.mode == .activation, (error as NSError).domain == CBATTErrorDomain, self.retryMaxActiveTime() { return }
                    self.failLifetimeOperation("The sensor refused the lifetime write: \(error.localizedDescription)")
                    return
                }
                trace("write err %{public}@ %{public}@ authStep=%{public}@ actStep=%{public}@", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error, characteristic.uuid.uuidString, error.localizedDescription, "\(self.authStep)", "\(self.actStep)")
                if self.actStep == .maxActive, uuid == OttaiConstants.charMaxActiveTime, self.retryMaxActiveTime() { return }
                if self.actStep.isServer {
                    self.failServerActivationWrite(error.localizedDescription)
                } else if self.actStep != .none {
                    self.failActivation("aborted after \(self.actStep) write error")
                } else if self.authStep == .writeAppParam || self.authStep == .writeAppSign {
                    self.handleAuthWriteFailure()
                } else if uuid == OttaiConstants.charHistoryRequest, self.activeHistoryEndExclusive > 0 {
                    // The sensor said no to this window (for example the start is past its
                    // last record). Treat it as an empty answer, so the chain goes on.
                    self.cancelHistoryWatchdog()
                    self.historyRetryCount = 0
                    self.advanceHistoryChunkChain()
                }
                return
            }
            self.handleWriteAck(uuid: uuid)
        }
    }



    // MARK: - server-assisted activation (new Syai sensors, as in SyaiKit) — WS-5: methods moved to extension(s)
    //
    // The server checks the sensor identity. BindV3 then returns keyA.
    // A new local login writes factory settings and sets the sensor lifetime.




















    // MARK: - command byte — WS-5: methods moved to extension(s)




    // MARK: - live and history packets — WS-5: methods moved to extension(s)





    // MARK: - one reading and all its checks (same order as the Kotlin) — WS-5: methods moved to extension(s)



    /// WS-4: guard state exposed for diagnostics/UI. Never gates readings.
    var plausibilityAttentionActive: Bool {
        plausibilityGuardLock.lock()
        defer { plausibilityGuardLock.unlock() }
        return plausibilityGuard.attentionActive
    }






    // MARK: - dataNo bookkeeping — WS-5: methods moved to extension(s)







    // MARK: - continuity check (spike filter) — WS-5: methods moved to extension(s)








    struct NeighborSample { let dataNo: Int; let mmol: Float; let rawCurrent: Int }



    // MARK: - sample times — WS-5: methods moved to extension(s)









    // MARK: - giving readings to xDrip (see the file header) — WS-5: methods moved to extension(s)





    // MARK: - cgm-info packets — WS-5: methods moved to extension(s)















    // MARK: - live poll — WS-5: methods moved to extension(s)



    // MARK: - history requests, block chain and watchdog — WS-5: methods moved to extension(s)














    // MARK: - activation (cannot be undone) — WS-5: methods moved to extension(s)






















    // MARK: - Bluetooth helpers — WS-5: methods moved to extension(s)




    override func prepareForRelease() {
        delivery.release()
        workQueue.async { [weak self] in
            guard let self = self else { return }
            self.released = true
            self.connectionGeneration += 1
            self.interruptLifetimeOperation()
            self.connectedPeripheral = nil
            self.characteristics.removeAll()
            self.phase = .idle
            self.actStep = .none
            self.pendingActivation = false
            self.activationRequested = false
            self.sessionKeyHex = ""
            self.livePollTimer?.cancel()
            self.livePollTimer = nil
            self.clearPendingHistoryRange()
        }
        super.prepareForRelease()
    }

    #if DEBUG













    struct StreamingTestSnapshot {
        let lastLiveNotifyAtMs: Int64
        let lastLiveFrameAtMs: Int64
        let streamStartTimeMs: Int64
        let acceptedLiveTimes: [Int: Int64]
        let confirmedActiveTimeMs: Int64
        let learnedRecordSize: Int
    }



    #endif

    // MARK: - small helpers

    func nowMs() -> Int64 {
        #if DEBUG
        if let clock = streamingTestNow { return clock() }
        #endif
        return Int64(Date().timeIntervalSince1970 * 1000)
    }
    func shortLE(_ v: Int) -> [UInt8] { [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF)] }
    func longToBytesLE(_ v: Int64) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 8)
        for i in 0 ..< 8 { out[i] = UInt8((v >> (i * 8)) & 0xFF) }
        return out
    }
}

// WS-5 split: opened up (internal) so CGMOttaiTransmitter+Connection can use full128.
extension CBUUID {
    /// The full 128-bit UUID as lower-case text, so short (16-bit) and long forms compare equal.
    var full128: String {
        let s = uuidString.lowercased()
        switch s.count {
        case 4: return "0000\(s)-0000-1000-8000-00805f9b34fb"
        case 8: return "\(s)-0000-1000-8000-00805f9b34fb"
        default: return s
        }
    }
}
