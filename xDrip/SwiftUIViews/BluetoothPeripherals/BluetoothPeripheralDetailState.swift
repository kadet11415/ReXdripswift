//
//  BluetoothPeripheralDetailState.swift
//  xdrip
//
//  Created by Paul Plant on 19/6/26.
//  Copyright © 2026 Johan Degraeve. All rights reserved.
//

import AVFoundation
import CoreBluetooth
import CoreData
import SwiftUI
import UIKit
import UserNotifications
import os

/// Presentation and action state for one Bluetooth peripheral detail screen.
///
/// This class retains the established transmitter-specific logic while publishing value-based
/// sections and rows for SwiftUI. It also remains the delegate boundary for scan and connection
/// callbacks, which is why it inherits from `NSObject`.
final class BluetoothPeripheralDetailState: NSObject, ObservableObject {
    // MARK: - Published State

    @Published private(set) var sections: [BluetoothPeripheralDetailSection] = []
    /// Red banner under the connection status; set when the server reports the
    /// Ottai sensor's produce-time (warranty) window has passed.
    @Published private(set) var warrantyBanner: String? = nil
    @Published private(set) var connectButtonTitle = Texts_BluetoothPeripheralView.connect
    @Published private(set) var connectButtonIsEnabled = true
    @Published private(set) var connectButtonIsStopAction = false
    @Published private(set) var connectButtonTintColor = BluetoothPeripheralConnectButtonTintColor.green
    @Published private(set) var statusFooterText: String?
    @Published private(set) var statusFooterSystemImage: String?
    // Allows the status footer to show a warning without changing the banner status text.
    @Published private(set) var statusFooterIsWarning = false
    @Published private(set) var connectionStatus = BluetoothPeripheralDisplayStatus.notScanning
    @Published private(set) var bluetoothAuthorization = CBManager.authorization
    @Published private(set) var connectionWaitStartedAt: Date?
    @Published private(set) var category = BluetoothPeripheralCategory.CGM
    @Published private(set) var canDeletePeripheral = false
    @Published var pendingAlert: BluetoothPeripheralDetailAlert?
    /// Discovered Aidex sensors awaiting user selection — set by aidexDidFinishScanning.
    @Published var discoveredAidexDevices: [DiscoveredAidexSensor]? = nil
    /// The Ottai materials file to share after export (standard iOS share sheet).
    @Published var ottaiShareItem: MaterialsShareItem?
    /// Presents the file importer for the Ottai materials JSON (import).
    @Published var ottaiImportPresented = false
    /// The AiDEX pairing material file to share after export (standard iOS share sheet).
    @Published var aidexShareItem: MaterialsShareItem?
    /// Presents the file importer for the AiDEX pairing material JSON (import).
    @Published var aidexImportPresented = false
    /// WS-6 (в): presents the applicator QR scanner (Ottai only; always active, even during scanning).
    @Published var showApplicatorScanner = false

    // MARK: - Dependencies

    private var bluetoothPeripheral: BluetoothPeripheral?
    private let expectedBluetoothPeripheralType: BluetoothPeripheralType
    /// WS-6 (в): the applicator QR scan button is Ottai-only.
    var isOttaiType: Bool { expectedBluetoothPeripheralType == .OttaiType }
    private let dexcomAddConfiguration: DexcomAddConfiguration?
    private let coreDataManager: CoreDataManager
    private weak var bluetoothPeripheralManager: BluetoothPeripheralManaging?
    private weak var sensorProvider: ActiveSensorProviding?
    private let bgReadingsAccessor: BgReadingsAccessor
    private let closeDetailView: () -> Void
    private let presentLibre3Setup: () -> Void
    private let presentTextEntryView: (BluetoothPeripheralTextEntry) -> Void
    private let presentSelectionListView: (BluetoothPeripheralSelectionList) -> Void
    private let presentReadSuccessView: (TransmitterReadSuccessDisplay, String) -> Void
    private let presentSignalStrengthView: (BluetoothPeripheral) -> Void
    private let presentBatteryHistoryView: (NSManagedObjectID) -> Void

    func directWatchSetup(using watchManager: WatchManager?) -> DirectWatchDetailSetup? {
        DirectWatchDetailSetup.resolve(for: bluetoothPeripheral, manager: bluetoothPeripheralManager,
                                       deviceName: screenTitle, watchManager: watchManager)
    }

    var onlineHelpTopic: OnlineHelpTopic {
        expectedBluetoothPeripheralType.onlineHelpTopic
    }

    // MARK: - Working State

    private var transmitterIdTempValue: String?
    // Keep the selected UUID if the user retries this scan from the detail screen.
    private var selectedHeartbeatPeripheralID: UUID?
    private var dexcomG6BluetoothSlot: DexcomG6BluetoothSlot
    private var dexcomG7BluetoothSlot: DexcomG7BluetoothSlot
    private var isScanning = false
    private var gs1Code = ""
    private var gs1MAC = ""
    private var gs1Scanner: GS1PeripheralScanner?
    private var gs1ChoosingDevice = false
    private var gs1Selected: GS1PeripheralScanner.Candidate?
    private var gs1SetupStatus = "Enter the 8-character code from the sensor box"
    private var nfcScanNeeded = false
    private var nfcScanSuccessful = false
    // Takes priority over saved connection history when this screen starts a fresh wait.
    private var explicitlyStartedScanAt: Date?
    private var previousScanningResult: BluetoothTransmitter.startScanningResult?
    private var cachedTransmitterReadSuccessDisplay: TransmitterReadSuccessDisplay?
    private var cachedTransmitterReadSuccessSummaryText: String?
    private var cachedTransmitterReadSuccessSummaryIndicatorColor: Color?
    private var transmitterReadSuccessTimer: Timer?
    private var signalStrengthTimer: Timer?
    private var signalStrengthVisible = false
    private var didAddObservers = false
    private var libre3Observer: NSObjectProtocol?
    private var receiverIDCopiedAt: Date?
    private var didStart = false
    private let librePairing: LibreSetupPairing?

    private var libre2Pairing: Libre2NFCSetupPairing? {
        guard case .libre2(let pairing) = librePairing else { return nil }
        return pairing
    }

    /// Shown as the detail of the Ottai row that is waiting for the cloud, so the screen gives
    /// feedback while a sign-in or a fetch is running.
    fileprivate var ottaiBusyMessage: String?
    fileprivate let ottaiCloudQueue = DispatchQueue(label: "OttaiCloud.work")
    fileprivate let ottaiNFCWake = OttaiNFCWake()
    fileprivate var ottaiNFCWakeMessage: String?
    private var ottaiNFCWakeScreenID = UUID()

    private var webOOPSettingsSectionIsShown = false
    private var nonFixedSettingsSectionIsShown = false
    private var webOOPAndNonFixedSlopeVisibilityIsKnown = false

    private let log = OSLog(subsystem: ConstantsLog.subSystem, category: ConstantsLog.categoryBluetoothPeripheralViewController)
    private let m5StackRotationStrings = ["0", "90", "180", "270"]
    private let m5StackBrightnessStrings = ["0", "10", "20", "30", "40", "50", "60", "70", "80", "90", "100"]

    var bluetoothAccessIsBlocked: Bool {
        bluetoothAuthorization == .denied || bluetoothAuthorization == .restricted
    }

    var bluetoothAccessInstructions: String {
        if bluetoothAuthorization == .restricted {
            return Texts_BluetoothPeripheralView.bluetoothAccessRestrictedInstructions
        }
        return String(format: Texts_BluetoothPeripheralView.bluetoothAccessInstructions, ConstantsHomeView.applicationName)
    }

    init(
        bluetoothPeripheral: BluetoothPeripheral?,
        expectedBluetoothPeripheralType: BluetoothPeripheralType,
        dexcomConfiguration: DexcomAddConfiguration? = nil,
        librePairing: LibreSetupPairing? = nil,
        coreDataManager: CoreDataManager,
        bluetoothPeripheralManager: BluetoothPeripheralManaging,
        sensorProvider: ActiveSensorProviding?,
        closeDetailView: @escaping () -> Void,
        presentTextEntryView: @escaping (BluetoothPeripheralTextEntry) -> Void,
        presentSelectionListView: @escaping (BluetoothPeripheralSelectionList) -> Void,
        presentReadSuccessView: @escaping (TransmitterReadSuccessDisplay, String) -> Void,
        presentBatteryHistoryView: @escaping (NSManagedObjectID) -> Void,
        presentSignalStrengthView: @escaping (BluetoothPeripheral) -> Void,
        presentLibre3Setup: @escaping () -> Void = {}
    ) {
        self.bluetoothPeripheral = bluetoothPeripheral
        self.expectedBluetoothPeripheralType = expectedBluetoothPeripheralType
        self.dexcomAddConfiguration = dexcomConfiguration
        self.librePairing = librePairing
        self.coreDataManager = coreDataManager
        self.bluetoothPeripheralManager = bluetoothPeripheralManager
        self.sensorProvider = sensorProvider
        self.bgReadingsAccessor = BgReadingsAccessor(coreDataManager: coreDataManager)
        self.closeDetailView = closeDetailView
        self.presentTextEntryView = presentTextEntryView
        self.presentSelectionListView = presentSelectionListView
        self.presentReadSuccessView = presentReadSuccessView
        self.presentBatteryHistoryView = presentBatteryHistoryView
        self.presentSignalStrengthView = presentSignalStrengthView
        self.presentLibre3Setup = presentLibre3Setup
        // New Dexcom devices already have their identifier from the setup screen.
        self.transmitterIdTempValue = bluetoothPeripheral?.blePeripheral.transmitterId ?? dexcomConfiguration?.transmitterID
        self.dexcomG6BluetoothSlot = (bluetoothPeripheral as? DexcomG5)?
            .resolvedDexcomG6BluetoothSlot() ?? dexcomConfiguration?.g6BluetoothSlot ?? .defaultSlot
        self.dexcomG7BluetoothSlot = (bluetoothPeripheral as? DexcomG7)?
            .resolvedDexcomG7BluetoothSlot() ?? dexcomConfiguration?.g7BluetoothSlot ?? .defaultSlot

        super.init()

        if expectedBluetoothPeripheralType == .AidexType {
            NotificationCenter.default.addObserver(
                self,
                selector: #selector(handleAidexScanResults(_:)),
                name: .aidexDidFinishScanning,
                object: nil
            )
        }

        configureTransmitterDelegates()
        refresh()
    }

    deinit {
        gs1Scanner?.stop()
        stop()
        reassignTransmitterDelegatesToBluetoothPeripheralManager()
    }

    var screenTitle: String {
        switch expectedBluetoothPeripheralType {
        case .M5StackType:
            return Texts_M5StackView.m5StackViewscreenTitle
        case .M5StickCType:
            return Texts_M5StackView.m5StickCViewscreenTitle
        case .DexcomType, .DexcomG7Type:
            return dexcomTitle
        case .Libre3Type:
            return (bluetoothPeripheral as? Libre3)?.productName ?? expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle
        case .Libre2Type, .Libre2Gen2Type:
            return (bluetoothPeripheral as? Libre2)?.productName ?? expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle
        default:
            return expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle
        }
    }

    /// Uses the saved identifier or discovered Bluetooth name to replace the family-wide setup
    /// title with the real Dexcom product name once enough information is available.
    var dexcomTitle: String {
        switch expectedBluetoothPeripheralType {
        case .DexcomType:
            return DexcomProductNameResolver.title(
                transmitterType: .dexcom,
                transmitterID: bluetoothPeripheral?.blePeripheral.transmitterId,
                bluetoothName: bluetoothPeripheral?.blePeripheral.name,
                isAnubis: (bluetoothPeripheral as? DexcomG5)?.isAnubis == true
            ) ?? expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle

        case .DexcomG7Type:
            return DexcomProductNameResolver.title(
                transmitterType: .dexcomG7,
                transmitterID: bluetoothPeripheral?.blePeripheral.transmitterId,
                bluetoothName: bluetoothPeripheral?.blePeripheral.name
            ) ?? expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle

        default:
            return expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle
        }
    }

    var displayTitle: String {
        if let alias = bluetoothPeripheral?.blePeripheral.alias, !alias.isEmpty {
            return alias
        }

        return bluetoothPeripheral?.blePeripheral.name ?? screenTitle
    }

    var statusFooterSymbolColor: Color {
        guard let useOtherApp = dexcomUseOtherAppForStatusFooter() else {
            return ConstantsUI.listSectionFooterTextColor
        }
        return DexcomConnectionMode(useOtherApp: useOtherApp).color
    }

    func start() {
        // Match the EmaLink/OrangeLink device screens in RileyLinkKit by requesting one fresh
        // battery value whenever this detail screen appears. There is deliberately no polling
        // timer because the battery changes slowly and unsupported heartbeat devices stay silent.
        updateGenericHeartbeatBatteryLevel()

        guard !didStart else {
            refresh()
            return
        }

        didStart = true
        addObserversIfNeeded()
        updateTransmitterReadSuccess()
        startTransmitterReadSuccessTimer()

        if bluetoothPeripheral == nil, expectedBluetoothPeripheralType.needsTransmitterId(), transmitterIdTempValue == nil {
            DispatchQueue.main.async { [weak self] in
                self?.requestTransmitterId()
            }
        }

        if case .libre3 = librePairing {
            // Start after navigation has dismissed NFC setup and stopped the previous detail view.
            // Like Libre 2's NFC completion, this proceeds directly to BLE without another tap.
            DispatchQueue.main.async { [weak self] in
                guard let self, let manager = self.bluetoothPeripheralManager else { return }
                // Recovery belongs to the saved sensor, even if its old connection is still active.
                if let record = try? Libre3CredentialStore().pending(),
                   let existing = manager.getBluetoothPeripherals().first(where: {
                       $0.bluetoothPeripheralType() == .Libre3Type &&
                           $0.blePeripheral.sensorSerialNumber == record.serial
                   }) {
                    self.bluetoothPeripheral = existing
                }
                guard CBManager.authorization != .denied,
                      CBManager.authorization != .restricted,
                      self.canActivateCurrentPeripheral() else {
                    self.refresh()
                    return
                }
                self.explicitlyStartedScanAt = Date()
                if let existing = self.bluetoothPeripheral {
                    // NFC refreshed the PIN and session key. Recreate the transmitter with those
                    // credentials while retaining the same Core Data peripheral and sensor entry.
                    manager.setBluetoothTransmitterToNil(forBluetoothPeripheral: existing)
                    manager.setConnectionEnabled(true, for: existing)
                    if let transmitter = manager.getBluetoothTransmitter(for: existing, createANewOneIfNecesssary: true) {
                        transmitter.bluetoothTransmitterDelegate = self
                        self.configureSpecificDelegate(for: transmitter)
                        transmitter.connect()
                    }
                    self.refresh()
                } else {
                    self.scanForBluetoothPeripheral(type: .Libre3Type)
                }
            }
        }

        if let pairing = libre2Pairing {
            // Complete the Bluetooth handoff after the NFC setup view has closed.
            DispatchQueue.main.async { [weak self] in
                guard let self, let manager = self.bluetoothPeripheralManager,
                      CBManager.authorization != .denied, CBManager.authorization != .restricted,
                      self.canActivateCurrentPeripheral() else { return }
                self.explicitlyStartedScanAt = Date()
                if let existing = self.bluetoothPeripheral {
                    manager.setBluetoothTransmitterToNil(forBluetoothPeripheral: existing)
                    manager.setConnectionEnabled(true, for: existing)
                    if let transmitter = manager.getBluetoothTransmitter(for: existing, createANewOneIfNecesssary: true) as? CGMLibre2Transmitter {
                        transmitter.bluetoothTransmitterDelegate = self
                        self.configureSpecificDelegate(for: transmitter)
                        transmitter.prepareForBLEConnection(pairing: pairing)
                        transmitter.connect()
                    }
                    self.refresh()
                } else {
                    self.scanForBluetoothPeripheral(type: self.expectedBluetoothPeripheralType)
                }
            }
        }

        refresh()
    }

    func stop() {
        ottaiNFCWakeScreenID = UUID()
        ottaiNFCWake.cancel()
        // The selection list is a pushed route: retain its finished, read-only scanner
        // so an explicit row choice can perform Device Information discovery.
        if !gs1ChoosingDevice { gs1Scanner?.stop(); gs1Scanner = nil; isScanning = false }
        setSignalStrengthVisible(false)
        stopTransmitterReadSuccessTimer()
        removeObserversIfNeeded()
        bluetoothPeripheralManager?.stopScanningForNewDevice()
        UIApplication.shared.isIdleTimerDisabled = false
    }

    func refresh() {
        // NFC success does not mean Bluetooth access is enabled. Check permission before
        // showing the connection state, including when returning from iOS Settings.
        bluetoothAuthorization = CBManager.authorization
        let connectButtonState = makeConnectButtonState()
        let newConnectionStatus = makeConnectionDisplayStatus()

        connectButtonTitle = connectButtonState.title
        connectButtonIsEnabled = connectButtonState.isEnabled
        connectButtonIsStopAction = connectButtonState.isStopAction
        connectButtonTintColor = connectButtonState.tintColor
        let activationBlockedMessage = activationBlockedFooterMessageForCurrentPeripheral()
        // Permission instructions replace the usual footer while Bluetooth access is blocked.
        statusFooterText = bluetoothAccessIsBlocked ? bluetoothAccessInstructions : makeStatusFooterText(activationBlockedMessage: activationBlockedMessage)
        statusFooterSystemImage = bluetoothAccessIsBlocked ? nil : makeStatusFooterSystemImage(activationBlockedMessage: activationBlockedMessage)
        statusFooterIsWarning = !bluetoothAccessIsBlocked && activationBlockedMessage != nil
        updateConnectionWaitStartedAt(for: newConnectionStatus)
        connectionStatus = newConnectionStatus
        category = expectedBluetoothPeripheralType.category()
        canDeletePeripheral = bluetoothPeripheral != nil
        sections = makeSections()
    }

    func connectButtonTapped() {
        connectButtonHandler()
        refresh()
    }

    func deleteButtonTapped() {
        guard let bluetoothPeripheral = bluetoothPeripheral else { return }
        if (bluetoothPeripheral is Libre2 || bluetoothPeripheral is Libre3),
           DirectWatchSettings.requiresLibreReturnBeforePhoneConnection {
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: TextsDirectWatch.title,
                message: TextsDirectWatch.switchBackBeforeConnecting
            )
            return
        }
        guard !(bluetoothPeripheral is Ottai) || ottaiBusyMessage == nil else { return }

        let bluetoothPeripheralName = bluetoothPeripheral.blePeripheral.alias.map {
            Texts_BluetoothPeripheralView.bluetoothPeripheralAlias + " " + $0
        } ?? bluetoothPeripheral.blePeripheral.name

        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_Common.delete,
            message: bluetoothPeripheral is Ottai
                ? "Remove this sensor from xDrip? Readings will stop here. The sensor will keep running and its cloud binding will stay in place. You can add the same sensor ID again."
                : Texts_BluetoothPeripheralView.confirmDeletionBluetoothPeripheral + " " + bluetoothPeripheralName + "?",
            primaryButtonTitle: Texts_Common.delete,
            primaryAction: { [weak self] in
                self?.delete(bluetoothPeripheral: bluetoothPeripheral)
            },
            secondaryButtonTitle: Texts_Common.Cancel
        )
    }

    func presentTextEntry(_ textEntry: BluetoothPeripheralTextEntry) {
        presentTextEntryView(textEntry)
    }

    func select(row: BluetoothPeripheralDetailRow) {
        guard row.isEnabled else { return }
        row.action?()
    }

    func setToggle(row: BluetoothPeripheralDetailRow, isOn: Bool) {
        guard row.isEnabled else { return }
        row.toggle?.setValue(isOn)
    }

    private func makeSections() -> [BluetoothPeripheralDetailSection] {
        var sections = [BluetoothPeripheralDetailSection]()

        sections.append(BluetoothPeripheralDetailSection(
            id: "bluetooth",
            title: Texts_SettingsView.m5StackSectionTitleBluetooth,
            rows: makeBluetoothRows()
        ))

        guard bluetoothPeripheral != nil else {
            if expectedBluetoothPeripheralType == .SibionicsCNType {
                sections.append(contentsOf: makeGS1Sections())
            }
            if let dexcomG6BluetoothSlotSection = makeDexcomG6BluetoothSlotSection() {
                sections.append(dexcomG6BluetoothSlotSection)
            }
            if expectedBluetoothPeripheralType == .DexcomG7Type,
               let dexcomAddConfiguration,
               !dexcomAddConfiguration.useOtherApp {
                sections.append(makeDexcomG7BluetoothSlotSection(dexcomG7: nil))
            }
            return sections
        }

        if let webOOPSection = makeWebOOPSection() {
            sections.append(webOOPSection)
        }

        if let nonFixedCalibrationSection = makeNonFixedCalibrationSection() {
            sections.append(nonFixedCalibrationSection)
        }

        sections.append(contentsOf: makePeripheralSpecificSections())

        return sections
    }

    private func makeBluetoothRows() -> [BluetoothPeripheralDetailRow] {
        var rows = [BluetoothPeripheralDetailRow]()

        rows.append(row(
            id: "name",
            title: Texts_Common.name,
            detail: bluetoothPeripheral?.blePeripheral.name
        ))

        rows.append(row(
            id: "alias",
            title: Texts_BluetoothPeripheralView.bluetoothPeripheralAlias,
            detail: bluetoothPeripheral?.blePeripheral.alias,
            showsDisclosure: bluetoothPeripheral != nil,
            isEnabled: bluetoothPeripheral != nil,
            action: { [weak self] in
                self?.requestAlias()
            }
        ))

        rows.append(row(
            id: "connection-date",
            title: connectionTimestampTitle(),
            detail: bluetoothPeripheral?.blePeripheral.lastConnectionStatusChangeTimeStamp?.toStringInUserLocale(timeStyle: .short, dateStyle: .short) ?? ""
        ))

        rows.append(signalStrengthRow())

        if expectedBluetoothPeripheralType.needsTransmitterId() {
            rows.append(row(
                id: "transmitter-id",
                title: Texts_SettingsView.labelTransmitterId,
                detail: transmitterIdDisplayText(),
                showsDisclosure: transmitterIdTempValue == nil,
                isEnabled: true,
                action: transmitterIdTempValue == nil ? { [weak self] in
                    self?.requestTransmitterId()
                } : nil
            ))
        }

        // Read success only has meaning for the transmitter currently selected for use.
        if expectedBluetoothPeripheralType.canShowTransmitterReadSuccess(),
           sensorProvider?.activeSensor != nil,
           bluetoothPeripheral?.blePeripheral.shouldconnect == true {
            rows.append(row(
                id: "read-success",
                title: Texts_BluetoothPeripheralView.readSuccess,
                detail: cachedTransmitterReadSuccessSummaryText ?? "",
                detailIndicator: transmitterReadSuccessDetailIndicator(),
                showsDisclosure: cachedTransmitterReadSuccessDisplay != nil,
                isEnabled: cachedTransmitterReadSuccessDisplay != nil,
                action: { [weak self] in
                    self?.showReadSuccessView()
                }
            ))
        }


        return rows
    }

    func setSignalStrengthVisible(_ visible: Bool) {
        signalStrengthVisible = visible
        updateSignalStrengthPolling(active: visible && UIApplication.shared.applicationState == .active)
    }

    func updateSignalStrengthPolling(active: Bool) {
        signalStrengthTimer?.invalidate()
        signalStrengthTimer = nil
        guard signalStrengthVisible, active else { return }
        refreshSignalStrength()
        signalStrengthTimer = Timer(timeInterval: 5, repeats: true) { [weak self] _ in
            self?.refreshSignalStrength()
        }
        if let signalStrengthTimer { RunLoop.main.add(signalStrengthTimer, forMode: .common) }
    }

    private func signalStrengthTransmitter() -> BluetoothTransmitter? {
        guard let bluetoothPeripheral else { return nil }
        return bluetoothPeripheralManager?.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false)
    }

    private func refreshSignalStrength() {
        guard UIApplication.shared.applicationState == .active else { return }
        signalStrengthTransmitter()?.readSignalStrength()
        refresh()
    }

    private func signalStrengthRow() -> BluetoothPeripheralDetailRow {
        var detail = Texts_BluetoothPeripheralView.waiting
        var color = Color.gray
        if let sample = signalStrengthTransmitter()?.signalStrength {
            detail = "\(sample.rssi) dBm"
            if sample.isCurrent() {
                color = sample.band.color
            }
        }
        return row(id: "signal-strength", title: Texts_BluetoothPeripheralView.signalStrength,
                   detail: detail, detailIndicator: SettingsIndicator(color: color), detailLineLimit: 1,
                   showsDisclosure: bluetoothPeripheral != nil, isEnabled: bluetoothPeripheral != nil,
                   action: { [weak self] in
                       guard let self, let peripheral = self.bluetoothPeripheral else { return }
                       self.presentSignalStrengthView(peripheral)
                   })
    }

    private func genericHeartbeatBatteryLevel() -> Int? {
        return genericHeartbeatTransmitter()?.batteryLevel
    }

    /// Builds the navigation action used by the existing battery-value row. Keeping history behind
    /// the value itself avoids a second row that repeats the meaning of the battery section.
    private func batteryHistoryAction(requireExistingHistory: Bool) -> (() -> Void)? {
        guard let peripheral = bluetoothPeripheral?.blePeripheral,
              !peripheral.objectID.isTemporaryID else { return nil }

        if requireExistingHistory,
           !BatteryHistoryManager(coreDataManager: coreDataManager)
            .hasHistory(peripheralObjectID: peripheral.objectID) {
            return nil
        }

        return { [weak self] in self?.presentBatteryHistoryView(peripheral.objectID) }
    }

    private func makeHeartbeatBatterySections() -> [BluetoothPeripheralDetailSection] {
        guard let batteryLevel = genericHeartbeatBatteryLevel(),
              let detail = BluetoothBatteryLevelPresentation.detail(for: batteryLevel),
              let historyAction = batteryHistoryAction(requireExistingHistory: false) else { return [] }

        return [BluetoothPeripheralDetailSection(
            id: "heartbeat-battery",
            title: Texts_BluetoothPeripheralView.battery,
            rows: [
                row(
                    id: "battery-level",
                    title: Texts_BluetoothPeripheralsView.batteryLevel,
                    detail: detail,
                    detailSymbol: batterySymbol(percent: batteryLevel),
                    showsDisclosure: true,
                    action: historyAction
                )
            ]
        )]
    }

    private func updateGenericHeartbeatBatteryLevel() {
        genericHeartbeatTransmitter()?.updateBatteryLevel()
    }

    private func genericHeartbeatTransmitter() -> StandardBatteryLevelProviding? {
        // Resolve the already-active transmitter only. The detail screen must never create a
        // heartbeat connection merely to discover whether an EmaLink or OrangeLink has a battery.
        guard [.Libre3HeartBeatType, .DexcomG7HeartBeatType].contains(expectedBluetoothPeripheralType),
              let bluetoothPeripheral,
              let transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(
                  for: bluetoothPeripheral,
                  createANewOneIfNecesssary: false
              ) as? StandardBatteryLevelProviding
        else {
            return nil
        }

        return transmitter
    }

    private func makeWebOOPSection() -> BluetoothPeripheralDetailSection? {
        guard let bluetoothPeripheral, bluetoothPeripheral.bluetoothPeripheralType().canWebOOP() else {
            return nil
        }

        webOOPSettingsSectionIsShown = true

        let detail = bluetoothPeripheral.blePeripheral.webOOPEnabled ? Texts_BluetoothPeripheralView.nativeAlgorithm : Texts_BluetoothPeripheralView.xDripAlgorithm
        let algorithmChangeBlocked = algorithmChangeRequiresLibreReturn(for: bluetoothPeripheral)

        return BluetoothPeripheralDetailSection(
            id: "web-oop",
            title: Texts_SettingsView.labelWebOOP,
            footer: algorithmChangeBlocked ? TextsDirectWatch.switchBackBeforeChangingAlgorithm : nil,
            rows: [
                row(
                    id: "web-oop-enabled",
                    title: Texts_SettingsView.labelAlgorithmType,
                    detail: detail,
                    showsDisclosure: !algorithmChangeBlocked,
                    isEnabled: !algorithmChangeBlocked,
                    action: { [weak self] in
                        self?.requestAlgorithmType()
                    }
                )
            ]
        )
    }

    private func makeNonFixedCalibrationSection() -> BluetoothPeripheralDetailSection? {
        guard let bluetoothPeripheral, bluetoothPeripheral.bluetoothPeripheralType().canUseNonFixedSlope() else {
            return nil
        }

        nonFixedSettingsSectionIsShown = true

        let detail = bluetoothPeripheral.blePeripheral.webOOPEnabled
            ? Texts_Common.notRequired
            : (bluetoothPeripheral.blePeripheral.nonFixedSlopeEnabled ? Texts_Calibrations.multiPointCalibration : Texts_Calibrations.singlePointCalibration)

        return BluetoothPeripheralDetailSection(
            id: "non-fixed-calibration",
            title: Texts_SettingsView.labelCalibrationType,
            rows: [
                row(
                    id: "non-fixed-calibration-enabled",
                    title: Texts_SettingsView.labelCalibrationType,
                    detail: detail,
                    showsDisclosure: !bluetoothPeripheral.blePeripheral.webOOPEnabled,
                    isEnabled: !bluetoothPeripheral.blePeripheral.webOOPEnabled,
                    action: { [weak self] in
                        self?.requestCalibrationType()
                    }
                )
            ]
        )
    }

    private func makePeripheralSpecificSections() -> [BluetoothPeripheralDetailSection] {
        if expectedBluetoothPeripheralType == .SibionicsCNType { return makeGS1Sections() }
        guard let bluetoothPeripheral = bluetoothPeripheral else { return [] }

        switch expectedBluetoothPeripheralType {
        case .DexcomType:
            return makeDexcomG5Sections(bluetoothPeripheral: bluetoothPeripheral)
        case .DexcomG7Type:
            return makeDexcomG7Sections(bluetoothPeripheral: bluetoothPeripheral)
        case .Libre3Type:
            guard let libre3 = bluetoothPeripheral as? Libre3 else { return [] }
            let serial = libre3.blePeripheral.sensorSerialNumber ?? ""
            let saved = try? Libre3CredentialStore().load(serial: serial)
            let transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false) as? CGMLibre3Transmitter
            let sensorStatus = transmitter != nil ? transmitter?.sensorStatus : libre3.status.flatMap { Libre3SensorStatus(storedValue: $0) }
            var statusDetail = transmitter?.connectionDescription ?? libre3.status.map { TextsLibre3.localized(sensorStatus?.rawValue ?? $0) }
            if sensorStatus == .warmingUp,
               let startedAt = libre3.startedAt, libre3.warmupMinutes > 0 {
                let readyDate = startedAt.addingTimeInterval(Double(libre3.warmupMinutes) * 60)
                if readyDate > Date() {
                    statusDetail = Texts_BluetoothPeripheralView.warmingUpUntil + " " + readyDate.toStringInUserLocale(timeStyle: .short, dateStyle: .none)
                }
            }
            return [BluetoothPeripheralDetailSection(id: "libre-3", title: libre3.productName, rows: [
                row(id: "libre3-start", title: Texts_HomeView.sensorStart, detail: libre3.startedAt?.formatted()),
                row(id: "libre3-expiry", title: TextsLibre3.localized("Sensor Expiry"), detail: libre3.startedAt?.addingTimeInterval(Double(libre3.wearMinutes) * 60).formatted()),
                row(id: "libre3-status", title: Texts_Common.sensorStatus, detail: statusDetail,
                    detailIndicator: libre3.blePeripheral.shouldconnect && statusDetail != nil ? libre3SensorStatusDetailIndicator(for: sensorStatus) : nil),
                row(id: "libre3-serial", title: Texts_BluetoothPeripheralView.sensorSerialNumber, detail: serial),
                row(id: "libre3-firmware", title: TextsLibre3.localized("Firmware"), detail: libre3.firmware),
                row(id: "libre3-receiver", title: TextsLibre3.localized("Receiver ID"),
                    detail: receiverIDCopiedAt != nil ? TextsLibre3.localized("Copied!") : saved.map { Libre3ReceiverID($0.receiverID).littleEndianHex },
                    detailSymbol: BluetoothPeripheralDetailSymbol(systemName: "doc.on.doc", color: .yellow, isTrailing: true),
                    isEnabled: saved != nil,
                    action: { [weak self] in
                        guard let self, let saved else { return }
                        UIPasteboard.general.string = Libre3ReceiverID(saved.receiverID).littleEndianHex
                        UINotificationFeedbackGenerator().notificationOccurred(.success)
                        let copiedAt = Date()
                        self.receiverIDCopiedAt = copiedAt
                        self.refresh()
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                            // A second tap gets its own full two-second confirmation.
                            guard let self, self.receiverIDCopiedAt == copiedAt else { return }
                            self.receiverIDCopiedAt = nil
                            self.refresh()
                        }
                    })
            ])]
        case .Libre2Type, .Libre2Gen2Type:
            return makeLibre2Sections(bluetoothPeripheral: bluetoothPeripheral)
        case .MiaoMiaoType:
            return makeMiaoMiaoSections(bluetoothPeripheral: bluetoothPeripheral)
        case .BubbleType:
            return makeBubbleSections(bluetoothPeripheral: bluetoothPeripheral)
        case .OttaiType:
            return makeOttaiSections(bluetoothPeripheral: bluetoothPeripheral)
        case .MedtrumTouchCareNanoType:
            return makeMedtrumTouchCareNanoSections(bluetoothPeripheral: bluetoothPeripheral)
        case .AidexType:
            let aidexTx = bluetoothPeripheralManager?.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false) as? CGMAidexTransmitter
            return makeAidexSections(bluetoothPeripheral: bluetoothPeripheral, aidexTransmitter: aidexTx)
        case .M5StackType:
            return makeM5StackSections(bluetoothPeripheral: bluetoothPeripheral, includesSpecificM5StackSection: true)
        case .M5StickCType:
            return makeM5StackSections(bluetoothPeripheral: bluetoothPeripheral, includesSpecificM5StackSection: false)
        case .Libre3HeartBeatType:
            return makeHeartbeatBatterySections() + makeGenericHeartbeatSettingsSections()
        case .DexcomG7HeartBeatType:
            return makeHeartbeatBatterySections()
        case .OmniPodHeartBeatType, .SibionicsCNType, .SibionicsGS3CNType:
            return []
        }
    }

    /// Keep the device choice simple; subscription details remain available in the trace.
    private func makeGenericHeartbeatSettingsSections() -> [BluetoothPeripheralDetailSection] {
        guard let address = bluetoothPeripheral?.blePeripheral.address else { return [] }
        let settings = GenericHeartbeatSettings.load(address)
        let modes = GenericHeartbeatSettings.Mode.allCases
        let rows = [row(id: "heartbeat-mode", title: heartbeatText("mode"), detail: settings.mode.title, showsDisclosure: true, action: { [weak self] in
            self?.presentSelectionListView(BluetoothPeripheralSelectionList(title: heartbeatText("mode"), explanation: heartbeatText("simpleFooter"), data: modes.map(\.title), selectedRow: modes.firstIndex(of: settings.mode)) { [weak self] index in
                var updated = GenericHeartbeatSettings.load(address)
                updated.mode = modes[index]
                self?.saveHeartbeatSettings(updated, address: address)
            })
        })]
        return [BluetoothPeripheralDetailSection(id: "heartbeat-subscriptions", title: heartbeatText("title"), footer: settings.mode.explanation, rows: rows)]
    }

    /// Saving does not disturb the live Bluetooth session. The next connection reads the new mode.
    private func saveHeartbeatSettings(_ settings: GenericHeartbeatSettings, address: String) {
        let previous = GenericHeartbeatSettings.load(address)
        guard settings != previous else { return }
        settings.save(address)
        // Record the saved choice in both support logs. The transmitter logs the applied mode
        // separately when the next connection begins; saving here never triggers a reconnect.
        trace("Generic heartbeat settings changed: %{public}@ -> %{public}@", log: log, category: ConstantsLog.categoryBluetoothPeripheralManager, type: .info, troubleshooting: .standard(.configuration(.heartbeatSubscriptionsChanged(previous: previous.mode.logDescription, updated: settings.mode.logDescription))), previous.mode.logDescription, settings.mode.logDescription)
        refresh()
    }

    private func row(
        id: String,
        title: String,
        detail: String? = nil,
        detailIndicator: SettingsIndicator? = nil,
        detailSymbol: BluetoothPeripheralDetailSymbol? = nil,
        detailLineLimit: Int = 2,
        showsDisclosure: Bool = false,
        isEnabled: Bool = true,
        action: (() -> Void)? = nil
    ) -> BluetoothPeripheralDetailRow {
        BluetoothPeripheralDetailRow(
            id: id,
            title: title,
            detail: detail,
            detailIndicator: detailIndicator,
            detailSymbol: detailSymbol,
            detailLineLimit: detailLineLimit,
            showsDisclosure: showsDisclosure,
            isEnabled: isEnabled,
            toggle: nil,
            action: action
        )
    }

    private func toggleRow(
        id: String,
        title: String,
        isOn: Bool,
        isEnabled: Bool = true,
        detailSymbol: BluetoothPeripheralDetailSymbol? = nil,
        setValue: @escaping (Bool) -> Void
    ) -> BluetoothPeripheralDetailRow {
        BluetoothPeripheralDetailRow(
            id: id,
            title: title,
            detail: nil,
            detailIndicator: nil,
            detailSymbol: detailSymbol,
            detailLineLimit: 2,
            showsDisclosure: false,
            isEnabled: isEnabled,
            toggle: BluetoothPeripheralDetailToggle(isOn: isOn, setValue: setValue),
            action: nil
        )
    }

    override func observeValue(forKeyPath keyPath: String?, of object: Any?, change: [NSKeyValueChangeKey: Any]?, context: UnsafeMutableRawPointer?) {
        guard let keyPath = keyPath, let keyPathEnum = UserDefaults.Key(rawValue: keyPath) else { return }

        DispatchQueue.main.async { [weak self] in
            self?.handleObserved(userDefaultsKey: keyPathEnum)
        }
    }
    /// WS-6 (в): result of the applicator QR scan — soft pre-filter on the active
    /// Ottai transmitter. While the filter is armed, only discoveries carrying the
    /// scanned MAC proceed; if none does within the timeout, the filter disarms and
    /// the user is told the applicator was not found (falls back to the full scan).
    func applyScannedApplicatorMAC(_ mac: String) {
        showApplicatorScanner = false
        guard let manager = bluetoothPeripheralManager else { return }
        // On the add screen the scanned code carries the sensor's Cloud ID, so create the
        // Ottai sensor card right away: the full command list opens without waiting for
        // Bluetooth discovery, and Connect later scans and adopts the discovered device.
        if bluetoothPeripheral == nil, expectedBluetoothPeripheralType == .OttaiType {
            let canonical = OttaiConstants.canonicalSensorId(mac)
            guard OttaiConstants.looksLikeMac(canonical) else {
                pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_BluetoothPeripheralsView.invalidSensorId,
                    message: Texts_BluetoothPeripheralsView.invalidSensorIdMsg,
                    primaryButtonTitle: Texts_Common.Ok,
                    primaryAction: nil
                )
                return
            }
            if manager.getBluetoothPeripherals().contains(where: { ($0 as? Ottai)?.ottaiSensorId == canonical }) {
                pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_BluetoothPeripheralsView.ottaiSensorAlreadyAdded,
                    message: Texts_BluetoothPeripheralsView.ottaiSensorAlreadyAddedMsg,
                    primaryButtonTitle: Texts_Common.Ok,
                    primaryAction: nil
                )
                return
            }
            guard let registered = (manager as? BluetoothPeripheralManager)?.registerOttai(sensorId: canonical) else { return }
            manager.stopScanningForNewDevice()
            isScanning = false
            UIApplication.shared.isIdleTimerDisabled = false
            bluetoothPeripheral = registered
            refresh()
            return
        }
        let ottai: CGMOttaiTransmitter?
        if let temp = manager.tempBlueToothTransmitterWhileScanningForNewBluetoothPeripheral as? CGMOttaiTransmitter {
            ottai = temp
        } else if let peripheral = bluetoothPeripheral {
            ottai = manager.getBluetoothTransmitter(for: peripheral, createANewOneIfNecesssary: true) as? CGMOttaiTransmitter
        } else {
            ottai = nil
        }
        guard let transmitter = ottai else { return }
        transmitter.setApplicatorFilter(mac: mac) { [weak self] in
            self?.pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_BluetoothPeripheralsView.applicatorNotFound,
                message: "",
                primaryButtonTitle: Texts_Common.Ok,
                primaryAction: nil
            )
        }
    }

    /// An Ottai card created from a scanned sensor code knows the sensor MAC (= the Cloud ID)
    /// but not the CoreBluetooth address yet, so its transmitter connects by scanning. Arm
    /// the soft advertisement filter so the scan prefers that physical sensor; it disarms
    /// itself after the timeout when no advertisement carries the MAC.
    private func armOttaiScannedSensorFilterIfNeeded(for peripheral: BluetoothPeripheral, transmitter: BluetoothTransmitter) {
        guard let ottai = peripheral as? Ottai,
              let transmitter = transmitter as? CGMOttaiTransmitter,
              ottai.blePeripheral.address.isEmpty else { return }
        let sensorId = ottaiCloudId(for: ottai)
        guard OttaiConstants.looksLikeMac(sensorId) else { return }
        transmitter.setApplicatorFilter(mac: sensorId)
    }
}

// MARK: - Common Actions

private extension BluetoothPeripheralDetailState {
    func makeConnectButtonState() -> BluetoothPeripheralConnectButtonState {
        guard (bluetoothPeripheralManager as? BluetoothPeripheralManager) != nil else {
            return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.connect, isEnabled: false, tintColor: .disabledGray)
        }

        if let bluetoothPeripheral = bluetoothPeripheral {
            if bluetoothPeripheral.blePeripheral.shouldconnect {
                // Keep this as a stop action while the device is active.
                // Dexcom can rapidly move between scanning and connected during each reading cycle.
                if nfcScanNeeded {
                    return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.donotconnect, isEnabled: true, isStopAction: true, tintColor: .red)
                }

                return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.donotconnect, isEnabled: true, isStopAction: true, tintColor: .red)
            }

            if activationIsBlockedForCurrentPeripheral() {
                return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.connect, isEnabled: false, tintColor: .disabledGray)
            }

            return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.connect, isEnabled: true)
        }

        if expectedBluetoothPeripheralType == .SibionicsCNType {
            return isScanning
                ? BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralsView.stopScanning, isEnabled: true, isStopAction: true, tintColor: .red)
                : BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.scan, isEnabled: true)
        }

        if expectedBluetoothPeripheralType.needsTransmitterId(), transmitterIdTempValue == nil {
            return BluetoothPeripheralConnectButtonState(title: Texts_SettingsView.labelTransmitterIdTextForButton, isEnabled: true, tintColor: .blue)
        }

        if nfcScanNeeded {
            return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.scanning, isEnabled: true, tintColor: .neutral)
        }

        if nfcScanSuccessful {
            return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.donotconnect, isEnabled: false, isStopAction: true, tintColor: .disabledGray)
        }

        if activationIsBlockedForCurrentPeripheral() {
            return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.scan, isEnabled: false, tintColor: .disabledGray)
        }

        if !isScanning {
            return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.scan, isEnabled: true)
        }

        return BluetoothPeripheralConnectButtonState(title: Texts_BluetoothPeripheralView.scanning, isEnabled: false, tintColor: .disabledGray)
    }

    func makeConnectionDisplayStatus() -> BluetoothPeripheralDisplayStatus {
        let bluetoothTransmitter: BluetoothTransmitter?

        if let bluetoothPeripheral = bluetoothPeripheral {
            bluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false)
        } else {
            bluetoothTransmitter = nil
        }

        return BluetoothPeripheralDisplayStatus(
            bluetoothTransmitter: bluetoothTransmitter,
            bluetoothPeripheral: bluetoothPeripheral,
            isDiscoveringNewPeripheral: bluetoothPeripheral == nil && (
                isScanning || bluetoothPeripheralManager?.isScanning() == true || nfcScanSuccessful
            )
        )
    }

    /// Uses an explicit scan start when this screen initiated the wait, including after Libre NFC.
    /// Otherwise, connecting, reconnecting, and healthy Dexcom waiting are anchored to the
    /// device's last Bluetooth state change so the timer survives ordinary UI refreshes.
    func updateConnectionWaitStartedAt(for connectionStatus: BluetoothPeripheralDisplayStatus) {
        guard !bluetoothAccessIsBlocked, connectionStatus.showsElapsedTime else {
            connectionWaitStartedAt = nil
            explicitlyStartedScanAt = nil
            return
        }

        if let explicitlyStartedScanAt {
            connectionWaitStartedAt = explicitlyStartedScanAt
        } else if let lastConnectionStatusChange = bluetoothPeripheral?.blePeripheral.lastConnectionStatusChangeTimeStamp {
            connectionWaitStartedAt = lastConnectionStatusChange
        } else if connectionWaitStartedAt == nil {
            connectionWaitStartedAt = Date()
        }
    }

    // Used by the disabled button state. The alert text is not needed here
    // because the detail footer explains the reason before the user taps.
    func activationIsBlockedForCurrentPeripheral() -> Bool {
        guard expectedBluetoothPeripheralType.category() == .CGM else { return false }

        return DirectWatchSettings.requiresLibreReturnBeforePhoneConnection
            || otherCGMTransmitterHasShouldConnectTrue() || !UserDefaults.standard.isMaster
    }

    // Keep the footer short so the Status section remains readable.
    // The full alert text is still used by canActivateCurrentPeripheral().
    func activationBlockedFooterMessageForCurrentPeripheral() -> String? {
        guard expectedBluetoothPeripheralType.category() == .CGM else { return nil }

        if DirectWatchSettings.requiresLibreReturnBeforePhoneConnection { return TextsDirectWatch.switchBackBeforeConnecting }

        if otherCGMTransmitterHasShouldConnectTrue() {
            return Texts_BluetoothPeripheralsView.noMultipleActiveCGMsAllowedFooter
        }

        if !UserDefaults.standard.isMaster {
            return Texts_BluetoothPeripheralView.cannotActiveCGMInFollowerMode
        }

        return nil
    }

    // Warning text has priority over the normal Dexcom mode footer because it
    // explains why the action button is disabled.
    func makeStatusFooterText(activationBlockedMessage: String?) -> String? {
        if let activationBlockedMessage = activationBlockedMessage {
            return "⚠️ " + activationBlockedMessage
        }

        // Gen2 (Speck) Libre 2 status: show the provisioning/login state so the
        // user can see the enable-streaming and BLE-login progress.
        if let bluetoothPeripheral = bluetoothPeripheral,
           let transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false) as? CGMLibre2Transmitter,
           !transmitter.gen2StatusText.isEmpty {
            return transmitter.gen2StatusText
        }

        if let useOtherApp = dexcomUseOtherAppForStatusFooter() {
            return useOtherApp
                ? Texts_BluetoothPeripheralView.runningInCoexistenceMode
                : Texts_BluetoothPeripheralView.runningInPrimaryMode
        }

        return nil
    }

    // Primary and co-existence labels are localized text, but the leading symbol
    // is a fixed visual cue and should not be part of the localized string.
    func makeStatusFooterSystemImage(activationBlockedMessage: String?) -> String? {
        guard activationBlockedMessage == nil,
              let useOtherApp = dexcomUseOtherAppForStatusFooter() else {
            return nil
        }

        return dexcomModeSystemImage(useOtherApp: useOtherApp)
    }

    func dexcomUseOtherAppForStatusFooter() -> Bool? {
        switch expectedBluetoothPeripheralType {
        case .DexcomType:
            return (bluetoothPeripheral as? DexcomG5)?.useOtherApp
                ?? dexcomAddConfiguration?.useOtherApp
        case .DexcomG7Type:
            return (bluetoothPeripheral as? DexcomG7)?.useOtherApp
                ?? dexcomAddConfiguration?.useOtherApp
        default:
            return nil
        }
    }

    // The Dexcom mode symbol is a fixed UI marker.
    // It should change with the switch state but not be localized.
    func dexcomModeSystemImage(useOtherApp: Bool) -> String {
        DexcomConnectionMode(useOtherApp: useOtherApp).systemImage
    }

    func connectionTimestampTitle() -> String {
        guard let bluetoothPeripheral = bluetoothPeripheral,
              let bluetoothPeripheralManager = bluetoothPeripheralManager as? BluetoothPeripheralManager,
              bluetoothPeripheral.blePeripheral.lastConnectionStatusChangeTimeStamp != nil
        else {
            return Texts_BluetoothPeripheralView.connectedAt
        }

        return bluetoothPeripheralIsConnected(bluetoothPeripheral: bluetoothPeripheral, bluetoothPeripheralManager: bluetoothPeripheralManager)
            ? Texts_BluetoothPeripheralView.connectedAt
            : Texts_BluetoothPeripheralView.disConnectedAt
    }

    func transmitterIdDisplayText() -> String? {
        if transmitterIdTempValue == ConstantsBluetoothPairing.dummyDexcomG7TypeTransmitterId || transmitterIdTempValue == "DX" {
            return "Automatic"
        }

        return transmitterIdTempValue
    }

    func batterySymbol(percent: Int) -> BluetoothPeripheralDetailSymbol? {
        // Zero is a valid BLE Battery Level reported by devices such as EmaLink and OrangeLink,
        // so it must use the existing empty red symbol rather than being treated as unavailable.
        // Values outside the percentage range remain hidden instead of implying a battery state.
        guard BluetoothBatteryLevelPresentation.validRange.contains(percent) else { return nil }

        if percent <= BluetoothBatteryLevelPresentation.urgentUpperBound {
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 0), color: Color(.systemRed))
        }
        if percent <= BluetoothBatteryLevelPresentation.warningUpperBound {
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 25), color: Color(.systemYellow))
        }

        switch percent {
        case ...65:
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 50), color: .green)
        case 66...90:
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 75), color: .green)
        default:
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 100), color: .green)
        }
    }

    func batterySymbol(voltageB: Int32, family: DexcomBatteryFamily) -> BluetoothPeripheralDetailSymbol? {
        // The symbol is only a presentation of the family-aware Voltage B assessment. It does not
        // replace the independent status byte or sensor algorithm state reported by Dexcom.
        switch DexcomBatteryStatus(voltageB: Int(voltageB), family: family) {
        case .unknown:
            return nil
        case .red:
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 0), color: Color(.systemRed))
        case .yellow:
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 25), color: Color(.systemYellow))
        case .green:
            return BluetoothPeripheralDetailSymbol(systemName: batterySystemName(percent: 100), color: .green)
        }
    }

    func batterySystemName(percent: Int) -> String {
        if #available(iOS 17.0, *) {
            return "battery.\(percent)percent"
        }

        switch percent {
        case 0:
            return "minus.plus.batteryblock.slash"
        case 25, 50:
            return "minus.plus.batteryblock"
        default:
            return "minus.plus.batteryblock.fill"
        }
    }

    func connectButtonHandler() {
        // Keep first-use scanning available so iOS can ask for Bluetooth permission.
        // Block denied/restricted access here too, in case an NFC retry calls this directly.
        guard CBManager.authorization != .denied && CBManager.authorization != .restricted else {
            refresh()
            return
        }
        if expectedBluetoothPeripheralType == .SibionicsCNType, isScanning {
            gs1Scanner?.stop(); gs1Scanner = nil; isScanning = false; refresh(); return
        }
        if let device = bluetoothPeripheral as? SibionicsCN, !device.blePeripheral.shouldconnect, !device.startAuthorized {
            guard canActivateCurrentPeripheral() else { return }
            guard (try? GS1CNIdentity(sensorCode: device.sensorCode ?? "", mac: GS1MAC(device.declaredMAC ?? ""))) != nil,
                  UUID(uuidString: device.blePeripheral.address) != nil else {
                pendingAlert = BluetoothPeripheralDetailAlert(title: "GS1 setup incomplete", message: "A valid box code, MAC and selected Bluetooth device are required.")
                return
            }
            pendingAlert = BluetoothPeripheralDetailAlert(title: Texts_BluetoothPeripheralsView.connectFactory14dayGS1CN,
                message: "Confirm that this is the Chinese factory 14-day GS1. The first connection may start an unused sensor. Warm-up is 60 minutes from the original start. EU, GS1-7, GS1-10, SIB2 and V120 are not supported by this integration. The original sensor start is preserved.",
                primaryButtonTitle: "Connect", primaryAction: { [weak self, weak device] in
                    guard let self, let device else { return }
                    device.startAuthorized = true
                    self.coreDataManager.saveChanges()
                    self.connectButtonHandler()
                    self.refresh()
                }, secondaryButtonTitle: Texts_Common.Cancel)
            return
        }
        guard let bluetoothPeripheralManager = bluetoothPeripheralManager else { return }

        checkIfNFCScanIsNeeded()

        if let bluetoothPeripheral = bluetoothPeripheral {
            if bluetoothPeripheral.blePeripheral.shouldconnect {
                setShouldConnectToFalse(for: bluetoothPeripheral, askUser: true)
            } else {
                guard canActivateCurrentPeripheral() else { return }

                if !nfcScanNeeded {
                    explicitlyStartedScanAt = Date()
                }

                bluetoothPeripheralManager.setConnectionEnabled(true, for: bluetoothPeripheral)

                // This row records the user's deliberate Connect action, not the transmitter's
                // automatic scan/retry loop. The store will pair it with the next successful generic
                // Bluetooth connection and expose exactly one useful completion row.
                if let source = TroubleshootingLogSource(
                    bluetoothPeripheralType: bluetoothPeripheral.bluetoothPeripheralType(),
                    transmitterID: bluetoothPeripheral.blePeripheral.transmitterId
                ) {
                    trace(
                        "user requested a connection to %{public}@",
                        log: log,
                        category: ConstantsLog.categoryBluetoothPeripheralViewController,
                        type: .info,
                        troubleshooting: .standard(.cgm(source: source, activity: .connectionRequested)),
                        source.name
                    )
                } else if let namedDevice = TroubleshootingBluetoothDeviceName(bluetoothPeripheral.blePeripheral.name) {
                    trace(
                        "user requested a connection to Bluetooth device %{public}@",
                        log: log,
                        category: ConstantsLog.categoryBluetoothPeripheralViewController,
                        type: .info,
                        troubleshooting: .standard(.bluetoothDevice(
                            name: namedDevice,
                            activity: .connectionRequested
                        )),
                        namedDevice.value
                    )
                }

                if let bluetoothTransmitter = bluetoothPeripheralManager.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: true) {
                    bluetoothTransmitter.bluetoothTransmitterDelegate = self
                    configureSpecificDelegate(for: bluetoothTransmitter)

                    if bluetoothPeripheral.bluetoothPeripheralType().needsNFCScanToConnect() {
                        handleScanningResult(startScanningResult: bluetoothTransmitter.startScanning())
                    } else {
                        armOttaiScannedSensorFilterIfNeeded(for: bluetoothPeripheral, transmitter: bluetoothTransmitter)
                        bluetoothTransmitter.connect()
                    }
                }
            }
        } else if expectedBluetoothPeripheralType.needsTransmitterId(), transmitterIdTempValue == nil {
            requestTransmitterId()
        } else {
            requestScanForBluetoothPeripheral(type: expectedBluetoothPeripheralType)
        }

        refresh()
    }

    func canActivateCurrentPeripheral() -> Bool {
        guard expectedBluetoothPeripheralType.category() == .CGM else { return true }

        if DirectWatchSettings.requiresLibreReturnBeforePhoneConnection {
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: TextsDirectWatch.title,
                message: TextsDirectWatch.switchBackBeforeConnecting
            )
            return false
        }

        if otherCGMTransmitterHasShouldConnectTrue() {
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_Common.warning,
                message: Texts_BluetoothPeripheralsView.noMultipleActiveCGMsAllowed
            )
            return false
        }

        if !UserDefaults.standard.isMaster {
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_Common.warning,
                message: Texts_BluetoothPeripheralView.cannotActiveCGMInFollowerMode
            )
            return false
        }

        return true
    }

    func otherCGMTransmitterHasShouldConnectTrue() -> Bool {
        guard let bluetoothPeripheralManager = bluetoothPeripheralManager else { return false }

        return bluetoothPeripheralManager.getBluetoothPeripherals().contains { bluetoothPeripheral in
            bluetoothPeripheral.bluetoothPeripheralType().category() == .CGM &&
                bluetoothPeripheral.blePeripheral.shouldconnect &&
                bluetoothPeripheral.blePeripheral.address != self.bluetoothPeripheral?.blePeripheral.address
        }
    }

    func setShouldConnectToFalse(for bluetoothPeripheral: BluetoothPeripheral, askUser: Bool) {
        if askUser {
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_BluetoothPeripheralView.confirmDisconnectTitle,
                message: bluetoothPeripheral is Ottai
                    ? "Pause readings from this sensor? The sensor will keep running, including during warmup. Connect again to resume readings. Do not start it again."
                    : Texts_BluetoothPeripheralView.confirmDisconnectMessage,
                primaryButtonTitle: Texts_BluetoothPeripheralView.disconnect,
                primaryAction: { [weak self] in
                    self?.disconnect(bluetoothPeripheral: bluetoothPeripheral, userInitiated: true)
                },
                secondaryButtonTitle: Texts_Common.Cancel
            )
        } else {
            disconnect(bluetoothPeripheral: bluetoothPeripheral, userInitiated: false)
        }
    }

    func disconnect(bluetoothPeripheral: BluetoothPeripheral, userInitiated: Bool) {
        guard let bluetoothPeripheralManager = bluetoothPeripheralManager else { return }
        let troubleshootingSource = TroubleshootingLogSource(
            bluetoothPeripheralType: bluetoothPeripheral.bluetoothPeripheralType(),
            transmitterID: bluetoothPeripheral.blePeripheral.transmitterId
        )
        let namedDevice = TroubleshootingBluetoothDeviceName(bluetoothPeripheral.blePeripheral.name)

        bluetoothPeripheralManager.setConnectionEnabled(false, for: bluetoothPeripheral)

        // Log only after the user's persisted `shouldconnect` choice has been saved, and only when
        // the user confirmed Disconnect. NFC/authentication failure cleanup also reaches this helper
        // but must not be presented as something the user did.
        if userInitiated, let troubleshootingSource {
            trace(
                "user disconnected %{public}@",
                log: log,
                category: ConstantsLog.categoryBluetoothPeripheralViewController,
                type: .info,
                troubleshooting: .standard(.cgm(source: troubleshootingSource, activity: .disconnected)),
                troubleshootingSource.name
            )
        } else if userInitiated, let namedDevice {
            trace(
                "user disconnected Bluetooth device %{public}@",
                log: log,
                category: ConstantsLog.categoryBluetoothPeripheralViewController,
                type: .info,
                troubleshooting: .standard(.bluetoothDevice(name: namedDevice, activity: .disconnected)),
                namedDevice.value
            )
        }

        if let bluetoothTransmitter = bluetoothPeripheralManager.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false), bluetoothTransmitter is CGMTransmitter {
            UserDefaults.standard.libre1DerivedAlgorithmParameters = nil
            UserDefaults.standard.stopActiveSensor = true
        }

        bluetoothPeripheralManager.setBluetoothTransmitterToNil(forBluetoothPeripheral: bluetoothPeripheral)
        refresh()
    }

    func delete(bluetoothPeripheral: BluetoothPeripheral) {
        guard let bluetoothPeripheralManager = bluetoothPeripheralManager else { return }
        if let ottai = bluetoothPeripheral as? Ottai {
            guard ottaiBusyMessage == nil else { return }
            OttaiRegistry.setActivationAttempted(ottaiCloudId(for: ottai), false)
        }
        let troubleshootingSource = TroubleshootingLogSource(
            bluetoothPeripheralType: bluetoothPeripheral.bluetoothPeripheralType(),
            transmitterID: bluetoothPeripheral.blePeripheral.transmitterId
        )
        let namedDevice = TroubleshootingBluetoothDeviceName(bluetoothPeripheral.blePeripheral.name)

        if let bluetoothTransmitter = bluetoothPeripheralManager.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false), bluetoothTransmitter is CGMTransmitter {
            UserDefaults.standard.libre1DerivedAlgorithmParameters = nil
            UserDefaults.standard.stopActiveSensor = true
        }

        bluetoothPeripheralManager.deleteBluetoothPeripheral(bluetoothPeripheral: bluetoothPeripheral)

        // Deleting a configured CGM is a distinct user action from merely disconnecting it. CGMs use
        // the controlled family name. Other supported devices use the bounded display name requested
        // for the user-facing log. Addresses, aliases, and transmitter IDs remain developer-only.
        if let troubleshootingSource {
            trace(
                "user removed %{public}@",
                log: log,
                category: ConstantsLog.categoryBluetoothPeripheralViewController,
                type: .info,
                troubleshooting: .standard(.cgm(source: troubleshootingSource, activity: .removed)),
                troubleshootingSource.name
            )
        } else if let namedDevice {
            trace(
                "user removed Bluetooth device %{public}@",
                log: log,
                category: ConstantsLog.categoryBluetoothPeripheralViewController,
                type: .info,
                troubleshooting: .standard(.bluetoothDevice(name: namedDevice, activity: .removed)),
                namedDevice.value
            )
        }
        self.bluetoothPeripheral = nil
        closeDetailView()
    }

    func bluetoothPeripheralIsConnected(bluetoothPeripheral: BluetoothPeripheral, bluetoothPeripheralManager: BluetoothPeripheralManager) -> Bool {
        bluetoothPeripheralManager.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false)?.getConnectionStatus() == .connected
    }

    func requestAlias() {
        guard let bluetoothPeripheral = bluetoothPeripheral else { return }

        presentTextEntryView(BluetoothPeripheralTextEntry(
            title: Texts_BluetoothPeripheralView.bluetoothPeripheralAlias,
            message: Texts_BluetoothPeripheralView.selectAliasText,
            keyboardType: .default,
            text: bluetoothPeripheral.blePeripheral.alias,
            placeholder: nil,
            actionTitle: Texts_Common.Ok,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] text in
                self?.setAlias(text, for: bluetoothPeripheral)
            },
            actionIsEnabled: nil,
            inputValidator: nil
        ))
    }

    func setAlias(_ aliasText: String, for bluetoothPeripheral: BluetoothPeripheral) {
        let newAlias = aliasText.toNilIfLength0()

        if let newAlias = newAlias, let bluetoothPeripheralManager = bluetoothPeripheralManager {
            let aliasAlreadyExists = bluetoothPeripheralManager.getBluetoothPeripherals().contains { otherBluetoothPeripheral in
                otherBluetoothPeripheral.blePeripheral.address != bluetoothPeripheral.blePeripheral.address &&
                    otherBluetoothPeripheral.blePeripheral.alias == newAlias
            }

            if aliasAlreadyExists {
                pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_Common.warning,
                    message: Texts_BluetoothPeripheralView.aliasAlreadyExists
                )
                return
            }
        }

        bluetoothPeripheral.blePeripheral.alias = newAlias
        coreDataManager.saveChanges()
        refresh()
    }

    func showReadSuccessView() {
        guard let cachedTransmitterReadSuccessDisplay else { return }

        // Keep the footer tied to this transmitter, including saved inactive devices.
        let transmitterTitle = (bluetoothPeripheral as? DexcomG5)?.isAnubis == true
            ? DexcomProductNameResolver.anubisTitle
            : expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle
        presentReadSuccessView(cachedTransmitterReadSuccessDisplay, transmitterTitle)
    }

    func transmitterReadSuccessDetailIndicator() -> SettingsIndicator? {
        cachedTransmitterReadSuccessSummaryIndicatorColor.map { SettingsIndicator(color: $0) }
    }

    func libre3SensorStatusDetailIndicator(for status: Libre3SensorStatus?) -> SettingsIndicator {
        let indicatorColor: Color
        switch status?.severity {
        case .okay: indicatorColor = .green
        case .warmup: indicatorColor = Color(.systemYellow)
        case .warning, nil: indicatorColor = Color(.systemOrange)
        case .error: indicatorColor = Color(.systemRed)
        case .waiting: indicatorColor = Color(.systemGray)
        }
        return SettingsIndicator(color: indicatorColor)
    }

    func sensorStatusDetailIndicator(for sensorStatus: String?) -> SettingsIndicator? {
        guard let sensorStatus = sensorStatus, !sensorStatus.isEmpty else {
            return nil
        }

        // Sensor status is stored as display text, so match the known Dexcom descriptions exactly.
        if let indicatorColor = DexcomAlgorithmState.indicatorColor(forDescription: sensorStatus) {
            return SettingsIndicator(color: color(for: indicatorColor))
        }

        if let indicatorColor = DexcomSessionStartResponse.indicatorColor(forDescription: sensorStatus) {
            return SettingsIndicator(color: color(for: indicatorColor))
        }

        return SettingsIndicator(color: color(for: .red))
    }

    func color(for sensorStatusIndicatorColor: DexcomSensorStatusIndicatorColor) -> Color {
        switch sensorStatusIndicatorColor {
        case .green:
            return .green
        case .yellow:
            return Color(.systemYellow)
        case .orange:
            return Color(.systemOrange)
        case .red:
            return Color(.systemRed)
        }
    }
}

private extension DexcomG6BluetoothSlot {
    var title: String {
        switch self {
        case .mobileApp:
            return Texts_BluetoothPeripheralView.dexcomG6MobileAppSlot
        case .medicalDevice:
            return Texts_BluetoothPeripheralView.dexcomG6MedicalDeviceSlot
        case .anubisExperimental:
            return Texts_BluetoothPeripheralView.dexcomG6AnubisSlot
        }
    }

    var shortTitle: String {
        switch self {
        case .mobileApp:
            return Texts_BluetoothPeripheralView.dexcomG6MobileAppSlotShort
        case .medicalDevice:
            return Texts_BluetoothPeripheralView.dexcomG6MedicalDeviceSlotShort
        case .anubisExperimental:
            return Texts_BluetoothPeripheralView.dexcomG6AnubisSlotShort
        }
    }

    var footer: String {
        switch self {
        case .mobileApp:
            return Texts_BluetoothPeripheralView.dexcomG6MobileAppSlotFooter
        case .medicalDevice:
            return Texts_BluetoothPeripheralView.dexcomG6MedicalDeviceSlotFooter
        case .anubisExperimental:
            return Texts_BluetoothPeripheralView.dexcomG6AnubisSlotFooter
        }
    }
}

private extension DexcomG7BluetoothSlot {
    var title: String {
        switch self {
        case .mobileApp: return Texts_BluetoothPeripheralView.dexcomG7MobileAppSlot
        case .medicalDevice: return Texts_BluetoothPeripheralView.dexcomG7MedicalDeviceSlot
        case .smartWatch: return Texts_BluetoothPeripheralView.dexcomG7SmartWatchSlot
        }
    }

    var shortTitle: String {
        switch self {
        case .mobileApp: return Texts_BluetoothPeripheralView.dexcomG7MobileAppSlotShort
        case .medicalDevice: return Texts_BluetoothPeripheralView.dexcomG7MedicalDeviceSlotShort
        case .smartWatch: return Texts_BluetoothPeripheralView.dexcomG7SmartWatchSlotShort
        }
    }

    var footer: String {
        switch self {
        case .mobileApp: return Texts_BluetoothPeripheralView.dexcomG7MobileAppSlotFooter
        case .medicalDevice: return Texts_BluetoothPeripheralView.dexcomG7MedicalDeviceSlotFooter
        case .smartWatch: return Texts_BluetoothPeripheralView.dexcomG7SmartWatchSlotFooter
        }
    }
}

// MARK: - Scanning and NFC

private extension BluetoothPeripheralDetailState {
    func requestScanForBluetoothPeripheral(type: BluetoothPeripheralType) {
        if type == .SibionicsCNType { scanGS1Candidates(); return }
        guard libre2Pairing == nil, let notice = type.scanPreparationNotice else {
            scanForBluetoothPeripheral(type: type)
            return
        }

        pendingAlert = BluetoothPeripheralDetailAlert(
            title: notice.title,
            message: notice.message,
            primaryButtonTitle: Texts_BluetoothPeripheralView.scan,
            primaryAction: { [weak self] in
                // Let the confirmation alert dismiss before scanning can publish its result alert.
                DispatchQueue.main.async {
                    self?.scanForBluetoothPeripheral(type: type)
                }
            },
            secondaryButtonTitle: Texts_Common.Cancel
        )
    }

    func scanForBluetoothPeripheral(type: BluetoothPeripheralType) {
        guard bluetoothPeripheral == nil, let bluetoothPeripheralManager = bluetoothPeripheralManager else { return }
        guard !type.needsTransmitterId() || transmitterIdTempValue != nil else { return }

        if librePairing != nil {
            guard !isScanning else { return }
            // CoreBluetooth can initially return unknown before retrieving a saved sensor.
            // Show the pending handoff immediately and prevent duplicate transmitter creation.
            isScanning = true
            explicitlyStartedScanAt = Date()
            UIApplication.shared.isIdleTimerDisabled = true
            refresh()
        }
        previousScanningResult = nil

        // The button tap is the meaningful start of Add CGM. Lower-level scanning callbacks can fire
        // repeatedly as Bluetooth state changes, so they stay in developer tracing and are filtered
        // from the Activity Log. No entered transmitter identifier crosses this typed boundary.
        if let source = TroubleshootingLogSource(
            bluetoothPeripheralType: type,
            transmitterID: transmitterIdTempValue
        ) {
            trace(
                "user started adding %{public}@",
                log: log,
                category: ConstantsLog.categoryBluetoothPeripheralViewController,
                type: .info,
                troubleshooting: .standard(.cgm(source: source, activity: .addingStarted)),
                source.name
            )
        }

        var currentDexcomConfiguration = dexcomAddConfiguration
        currentDexcomConfiguration?.g6BluetoothSlot = dexcomG6BluetoothSlot
        currentDexcomConfiguration?.g7BluetoothSlot = dexcomG7BluetoothSlot

        bluetoothPeripheralManager.startScanningForNewDevice(
            type: type,
            transmitterId: transmitterIdTempValue,
            selectedPeripheralID: selectedHeartbeatPeripheralID,
            dexcomG6BluetoothSlot: dexcomG6BluetoothSlot,
            dexcomConfiguration: currentDexcomConfiguration,
            libre2Pairing: libre2Pairing,
            bluetoothTransmitterDelegate: self,
            callBackForScanningResult: { [weak self] startScanningResult in
                self?.handleScanningResult(startScanningResult: startScanningResult)
            },
            callback: { [weak self] bluetoothPeripheral in
                self?.handleFound(bluetoothPeripheral: bluetoothPeripheral)
            }
        )
    }

    func handleFound(bluetoothPeripheral: BluetoothPeripheral) {
        trace("in BluetoothPeripheralDetailState, callback. bluetoothPeripheral address = %{public}@, name = %{public}@", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info, bluetoothPeripheral.blePeripheral.address, bluetoothPeripheral.blePeripheral.name)

        isScanning = false
        UIApplication.shared.isIdleTimerDisabled = false

        self.bluetoothPeripheral = bluetoothPeripheral
        bluetoothPeripheral.blePeripheral.transmitterId = transmitterIdTempValue

        if let dexcomG5 = bluetoothPeripheral as? DexcomG5 {
            dexcomG5.setBluetoothSlot(dexcomG6BluetoothSlot)
            if let dexcomAddConfiguration {
                dexcomG5.useOtherApp = dexcomAddConfiguration.useOtherApp
            }
            coreDataManager.saveChanges()
        }

        if let dexcomG7 = bluetoothPeripheral as? DexcomG7, var dexcomAddConfiguration {
            dexcomAddConfiguration.g7BluetoothSlot = dexcomG7BluetoothSlot
            dexcomG7.useOtherApp = dexcomAddConfiguration.useOtherApp
            dexcomG7.setBluetoothSlot(dexcomAddConfiguration.g7BluetoothSlot)
            dexcomG7.apply(sensorLabel: dexcomAddConfiguration.sensorLabel)
            coreDataManager.saveChanges()
        }

        if let bluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false) {
            bluetoothTransmitter.bluetoothTransmitterDelegate = self
            configureSpecificDelegate(for: bluetoothTransmitter)
        }

        refresh()
    }

    func handleScanningResult(startScanningResult: BluetoothTransmitter.startScanningResult) {
        guard startScanningResult != previousScanningResult else { return }

        previousScanningResult = startScanningResult

        if librePairing != nil {
            switch startScanningResult {
            case .poweredOff, .unauthorized, .other:
                isScanning = false
                UIApplication.shared.isIdleTimerDisabled = false
            default: break
            }
        }

        switch startScanningResult {
        case .success:
            isScanning = true
            explicitlyStartedScanAt = explicitlyStartedScanAt ?? Date()
            UIApplication.shared.isIdleTimerDisabled = true

            if !expectedBluetoothPeripheralType.needsNFCScanToConnect() && librePairing == nil {
                pendingAlert = BluetoothPeripheralDetailAlert(title: Texts_HomeView.info, message: Texts_HomeView.startScanningInfo)
            }

        case .alreadyScanning, .alreadyConnected, .connecting:
            trace("in handleScanningResult, scanning not started. Scanning result = %{public}@", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error, startScanningResult.description())
            // A recovered Libre 3 can retrieve its known peripheral and begin connecting before
            // startScanning returns. Keep the handoff visible until handleFound adopts that device.
            isScanning = librePairing != nil && bluetoothPeripheral == nil
            if isScanning {
                explicitlyStartedScanAt = explicitlyStartedScanAt ?? Date()
                UIApplication.shared.isIdleTimerDisabled = true
            }

        case .poweredOff:
            trace("in handleScanningResult, scanning not started. Bluetooth is not on", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error)
            pendingAlert = BluetoothPeripheralDetailAlert(title: Texts_Common.warning, message: Texts_HomeView.bluetoothIsNotOn)

        case .other(let reason):
            trace("in handleScanningResult, scanning not started. Scanning result = %{public}@", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error, reason)

        case .unauthorized:
            trace("in handleScanningResult, scanning not started. Scanning result = unauthorized", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error)
            pendingAlert = BluetoothPeripheralDetailAlert(title: Texts_Common.warning, message: Texts_HomeView.bluetoothIsNotAuthorized)

        case .unknown:
            trace("in handleScanningResult, scanning not started. This always happens when a BluetoothTransmitter starts scanning. We should now see a new call to handleScanningResult", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info)

        case .nfcScanNeeded:
            trace("in handleScanningResult, an NFC scan is required before BLE scanning will be started. Scanning result = nfcScanNeeded", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error)
        }

        refresh()
    }

    func checkIfNFCScanIsNeeded() {
        nfcScanNeeded = false
        nfcScanSuccessful = false

        if bluetoothPeripheral?.bluetoothPeripheralType().needsNFCScanToConnect() == true {
            nfcScanNeeded = true
        }

        if expectedBluetoothPeripheralType.needsNFCScanToConnect() {
            nfcScanNeeded = true
        }

        UserDefaults.standard.nfcScanSuccessful = false
        UserDefaults.standard.nfcScanFailed = false
    }

    func nfcScanFailed(for bluetoothPeripheral: BluetoothPeripheral?) {
        if let bluetoothPeripheral = bluetoothPeripheral {
            setShouldConnectToFalse(for: bluetoothPeripheral, askUser: false)
        } else {
            refresh()
        }

        pendingAlert = BluetoothPeripheralDetailAlert(
            title: TextsLibreNFC.nfcScanFailedTitle,
            message: TextsLibreNFC.nfcScanFailedMessage,
            primaryButtonTitle: TextsLibreNFC.nfcScanFailedScanAgainButton,
            primaryAction: { [weak self] in
                AudioServicesPlaySystemSound(1102)
                self?.checkIfNFCScanIsNeeded()
                self?.connectButtonHandler()
            },
            secondaryButtonTitle: Texts_Common.Cancel,
            secondaryAction: { [weak self] in
                if bluetoothPeripheral == nil {
                    self?.closeDetailView()
                } else {
                    self?.checkIfNFCScanIsNeeded()
                    self?.refresh()
                }
            }
        )
    }

    func addObserversIfNeeded() {
        guard !didAddObservers else { return }

        UserDefaults.standard.addObserver(self, forKeyPath: UserDefaults.Key.nfcScanFailed.rawValue, options: .new, context: nil)
        UserDefaults.standard.addObserver(self, forKeyPath: UserDefaults.Key.nfcScanSuccessful.rawValue, options: .new, context: nil)
        libre3Observer = NotificationCenter.default.addObserver(forName: .libre3StateChanged, object: nil, queue: .main) { [weak self] _ in
            self?.refresh()
        }
        didAddObservers = true
    }

    func removeObserversIfNeeded() {
        guard didAddObservers else { return }

        UserDefaults.standard.removeObserver(self, forKeyPath: UserDefaults.Key.nfcScanFailed.rawValue)
        UserDefaults.standard.removeObserver(self, forKeyPath: UserDefaults.Key.nfcScanSuccessful.rawValue)
        if let libre3Observer { NotificationCenter.default.removeObserver(libre3Observer) }
        libre3Observer = nil
        didAddObservers = false
    }

    func handleObserved(userDefaultsKey: UserDefaults.Key) {
        switch userDefaultsKey {
        case .nfcScanFailed:
            guard UserDefaults.standard.nfcScanFailed else { return }

            nfcScanSuccessful = false
            nfcScanNeeded = false

            trace("in observeValue, nfcScanFailed has been set to true so will disconnect and offer to scan again", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error)
            nfcScanFailed(for: bluetoothPeripheral)

        case .nfcScanSuccessful:
            guard UserDefaults.standard.nfcScanSuccessful else { return }

            nfcScanSuccessful = true
            nfcScanNeeded = false
            explicitlyStartedScanAt = Date()

            trace("in observeValue, nfcScanSuccessful has been set to true so will inform the user and try and update the connection status to Scanning", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error)
            pendingAlert = BluetoothPeripheralDetailAlert(title: TextsLibreNFC.nfcScanSuccessfulTitle, message: TextsLibreNFC.nfcScanSuccessfulMessage)
            refresh()

        default:
            break
        }
    }
}

// MARK: - Transmitter ID

private extension BluetoothPeripheralDetailState {
    func requestTransmitterId() {
        let isGenericHeartbeat = expectedBluetoothPeripheralType == .Libre3HeartBeatType
        var transmitterIdTitleText = Texts_SettingsView.labelTransmitterId
        var transmitterIdMessageText = Texts_SettingsView.labelGiveTransmitterId
        var placeholder = "00000"
        var actionIsEnabled: ((String) -> Bool)?
        var textInputAutocapitalization = TextInputAutocapitalization.words

        switch expectedBluetoothPeripheralType {
        case .Libre3HeartBeatType:
            transmitterIdTitleText = Texts_BluetoothPeripheralView.addHeartbeat
            transmitterIdMessageText = Texts_BluetoothPeripheralView.heartbeatPreparation
            placeholder = Texts_BluetoothPeripheralView.heartbeatManualPlaceholder
            textInputAutocapitalization = .never
            actionIsEnabled = { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        case .DexcomType:
            textInputAutocapitalization = .characters
            actionIsEnabled = { $0.count == 6 }
        case .DexcomG7Type, .DexcomG7HeartBeatType:
            transmitterIdMessageText = Texts_SettingsView.dexcomG7Message
            placeholder = "DX0000"
        default:
            break
        }

        var textEntry = BluetoothPeripheralTextEntry(
            title: transmitterIdTitleText,
            message: transmitterIdMessageText,
            keyboardType: .alphabet,
            textInputAutocapitalization: textInputAutocapitalization,
            text: transmitterIdTempValue,
            placeholder: placeholder,
            actionTitle: isGenericHeartbeat ? Texts_BluetoothPeripheralView.connect : Texts_Common.Ok,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] transmitterId in
                guard let self else { return }
                if isGenericHeartbeat {
                    self.connectHeartbeat(name: transmitterId.trimmingCharacters(in: .whitespacesAndNewlines), identifier: nil)
                } else {
                    self.setTransmitterId(transmitterId)
                }
            },
            actionIsEnabled: actionIsEnabled,
            inputValidator: { [weak self] transmitterId in
                self?.expectedBluetoothPeripheralType.validateTransmitterId(transmitterId: transmitterId)
            }
        )
        if isGenericHeartbeat {
            // Saved devices can be reconnected from their existing detail screens.
            let savedPeripherals = bluetoothPeripheralManager?.getBluetoothPeripherals() ?? []
            let excludedIDs = Set(savedPeripherals.compactMap { UUID(uuidString: $0.blePeripheral.address) })
            textEntry.nearbyDevicePicker = (excludedIDs, { [weak self] device in
                self?.connectHeartbeat(name: device.name, identifier: device.id)
            })
        }
        presentTextEntryView(textEntry)
    }

    func connectHeartbeat(name: String, identifier: UUID?) {
        selectedHeartbeatPeripheralID = identifier
        setTransmitterId(name)
        // Let the name screen dismiss before a scan result presents an alert.
        DispatchQueue.main.async { [weak self] in
            self?.requestScanForBluetoothPeripheral(type: .Libre3HeartBeatType)
        }
    }

    func setTransmitterId(_ transmitterId: String) {
        // Only G5/G6 transmitter IDs must be uppercase. Other Bluetooth names can use mixed case.
        let transmitterIdValue = expectedBluetoothPeripheralType == .DexcomType ? transmitterId.uppercased() : transmitterId

        transmitterIdTempValue = transmitterIdValue.toNilIfLength0() ?? ConstantsBluetoothPairing.dummyDexcomG7TypeTransmitterId

        refresh()
    }

    func requestDexcomG6BluetoothSlot() {
        let isAnubis = (bluetoothPeripheral as? DexcomG5)?.isAnubis == true
        let slots = DexcomG6BluetoothSlot.allCases
            .filter { slot in
                slot != .anubisExperimental || isAnubis
            }
            .sorted { $0.rawValue < $1.rawValue }

        presentSelectionListView(BluetoothPeripheralSelectionList(
            title: Texts_BluetoothPeripheralView.dexcomG6BluetoothSlot,
            explanation: Texts_BluetoothPeripheralView.dexcomBluetoothChannelSelectionExplanation,
            data: slots.map(\.title),
            selectedRow: slots.firstIndex(of: dexcomG6BluetoothSlot),
            emphasizesParenthesizedSuffix: true,
            actionHandler: { [weak self] index in
                guard slots.indices.contains(index) else { return }
                self?.selectDexcomG6BluetoothSlot(slots[index])
            }
        ))
    }

    func selectDexcomG6BluetoothSlot(_ slot: DexcomG6BluetoothSlot) {
        guard slot != dexcomG6BluetoothSlot else { return }

        if slot == .medicalDevice || slot == .anubisExperimental {
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_Common.warning,
                message: slot == .medicalDevice
                    ? Texts_BluetoothPeripheralView.dexcomG6MedicalDeviceSlotWarning
                    : Texts_BluetoothPeripheralView.dexcomG6AnubisSlotWarning,
                primaryButtonTitle: Texts_Common.yes,
                primaryAction: { [weak self] in
                    self?.setDexcomG6BluetoothSlot(slot)
                },
                secondaryButtonTitle: Texts_Common.Cancel
            )
        } else {
            setDexcomG6BluetoothSlot(slot)
        }
    }

    func phoneBluetoothSlotIsAvailable(_ slot: UInt8, family: DirectWatchTransmitterFamily) -> Bool {
        let transmitterID = family == .g7
            ? bluetoothPeripheral.flatMap { DirectWatchDexcomPhone.transmitterID(for: $0.blePeripheral) }
            : transmitterIdTempValue
        guard DirectWatchDexcomPhone.hasPhoneSlotConflict(
            slot, transmitterID: transmitterID ?? transmitterIdTempValue, family: family
        ) else { return true }
        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_Common.warning,
            message: TextsDirectWatch.slotConflict
        )
        return false
    }

    func setDexcomG6BluetoothSlot(_ slot: DexcomG6BluetoothSlot) {
        guard phoneBluetoothSlotIsAvailable(slot.rawValue, family: .g6) else { return }
        guard slot != .anubisExperimental || (bluetoothPeripheral as? DexcomG5)?.isAnubis == true else { return }

        let previousSlot = dexcomG6BluetoothSlot
        guard slot != previousSlot else { return }

        dexcomG6BluetoothSlot = slot

        if let dexcomG5 = bluetoothPeripheral as? DexcomG5 {
            dexcomG5.setBluetoothSlot(slot)
            coreDataManager.saveChanges()
        }

        if let bluetoothPeripheral,
           let transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(
               for: bluetoothPeripheral,
               createANewOneIfNecesssary: false
           ) as? CGMG5Transmitter {
            transmitter.bluetoothSlot = slot
        }

        trace(
            "Dexcom Bluetooth channel was changed from '%{public}@' (0x%{public}@) to '%{public}@' (0x%{public}@)",
            log: log,
            category: ConstantsLog.categoryBluetoothPeripheralViewController,
            type: .info,
            troubleshooting: .standard(.configuration(.dexcomBluetoothChannelChanged(TroubleshootingDexcomBluetoothChannel(slot)))),
            TroubleshootingDexcomBluetoothChannel(previousSlot).name,
            String(format: "%02X", previousSlot.rawValue),
            TroubleshootingDexcomBluetoothChannel(slot).name,
            String(format: "%02X", slot.rawValue)
        )

        refresh()
    }

    func requestDexcomG7BluetoothSlot(dexcomG7: DexcomG7?) {
        let slots = DexcomG7BluetoothSlot.allCases.sorted { $0.rawValue < $1.rawValue }
        presentSelectionListView(BluetoothPeripheralSelectionList(
            title: Texts_BluetoothPeripheralView.dexcomG7BluetoothSlot,
            explanation: Texts_BluetoothPeripheralView.dexcomBluetoothChannelSelectionExplanation,
            data: slots.map(\.title),
            selectedRow: slots.firstIndex(of: dexcomG7BluetoothSlot),
            emphasizesParenthesizedSuffix: true,
            actionHandler: { [weak self] index in
                guard slots.indices.contains(index) else { return }
                self?.selectDexcomG7BluetoothSlot(slots[index], dexcomG7: dexcomG7)
            }
        ))
    }

    func selectDexcomG7BluetoothSlot(_ slot: DexcomG7BluetoothSlot, dexcomG7: DexcomG7?) {
        guard slot != dexcomG7BluetoothSlot else { return }
        setDexcomG7BluetoothSlot(slot, dexcomG7: dexcomG7)
    }

    func setDexcomG7BluetoothSlot(_ slot: DexcomG7BluetoothSlot, dexcomG7: DexcomG7?) {
        guard phoneBluetoothSlotIsAvailable(slot.rawValue, family: .g7) else { return }
        let previousSlot = dexcomG7BluetoothSlot
        guard slot != previousSlot else { return }

        dexcomG7BluetoothSlot = slot
        if let dexcomG7 {
            dexcomG7.setBluetoothSlot(slot)
            coreDataManager.saveChanges()
        }

        if let dexcomG7,
           let transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(
            for: dexcomG7,
            createANewOneIfNecesssary: false
        ) as? CGMG7Transmitter {
            transmitter.transitionToBluetoothSlot(slot)
        }

        trace(
            "Dexcom G7 Bluetooth channel was changed from '%{public}@' (0x%{public}@) to '%{public}@' (0x%{public}@)",
            log: log,
            category: ConstantsLog.categoryBluetoothPeripheralViewController,
            type: .info,
            troubleshooting: .standard(.configuration(.dexcomBluetoothChannelChanged(TroubleshootingDexcomBluetoothChannel(slot)))),
            TroubleshootingDexcomBluetoothChannel(previousSlot).name,
            String(format: "%02X", previousSlot.rawValue),
            TroubleshootingDexcomBluetoothChannel(slot).name,
            String(format: "%02X", slot.rawValue)
        )

        refresh()
    }
}

// MARK: - Algorithm and Calibration

private extension BluetoothPeripheralDetailState {
    func algorithmChangeRequiresLibreReturn(for peripheral: BluetoothPeripheral) -> Bool {
        // A sensor saved in xDrip Algorithm mode by an earlier build can still be restored to Native to allow Return.
        guard let libre2 = peripheral as? Libre2, libre2.blePeripheral.webOOPEnabled else { return false }
        return DirectWatchSettings.requiresLibreReturnBeforeChangingAlgorithm(for: libre2.objectID)
    }

    func requestAlgorithmType() {
        guard let bluetoothPeripheral, !algorithmChangeRequiresLibreReturn(for: bluetoothPeripheral) else { return }

        let currentAlgorithmType = bluetoothPeripheral.blePeripheral.webOOPEnabled ? AlgorithmType.nativeAlgorithm : AlgorithmType.xDripAlgorithm
        let data = AlgorithmType.allCases.map { $0.description }
        let selectedRow = AlgorithmType.allCases.firstIndex(of: currentAlgorithmType)

        presentSelectionListView(BluetoothPeripheralSelectionList(
            title: Texts_SettingsView.labelAlgorithmType,
            data: data,
            selectedRow: selectedRow,
            actionHandler: { [weak self] index in
                self?.confirmAlgorithmChange(index: index, selectedRow: selectedRow, oldAlgorithmType: currentAlgorithmType, bluetoothPeripheral: bluetoothPeripheral)
            }
        ))
    }

    func confirmAlgorithmChange(index: Int, selectedRow: Int?, oldAlgorithmType: AlgorithmType, bluetoothPeripheral: BluetoothPeripheral) {
        guard index != selectedRow else { return }

        let newAlgorithmType = AlgorithmType(rawValue: index) ?? .nativeAlgorithm

        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_SettingsView.labelAlgorithmType,
            message: newAlgorithmType == .nativeAlgorithm ? Texts_BluetoothPeripheralView.confirmAlgorithmChangeToTransmitterMessage : Texts_BluetoothPeripheralView.confirmAlgorithmChangeToxDripMessage,
            primaryButtonTitle: Texts_BluetoothPeripheralView.confirm,
            primaryAction: { [weak self] in
                self?.setAlgorithmType(newAlgorithmType, oldAlgorithmType: oldAlgorithmType, bluetoothPeripheral: bluetoothPeripheral)
            },
            secondaryButtonTitle: Texts_Common.Cancel
        )
    }

    func setAlgorithmType(_ newAlgorithmType: AlgorithmType, oldAlgorithmType: AlgorithmType, bluetoothPeripheral: BluetoothPeripheral) {
        // A handoff can start from the Watch while the confirmation alert is open.
        guard let bluetoothPeripheralManager, !algorithmChangeRequiresLibreReturn(for: bluetoothPeripheral) else {
            refresh()
            return
        }

        bluetoothPeripheral.blePeripheral.webOOPEnabled = newAlgorithmType == .nativeAlgorithm
        bluetoothPeripheralManager.receivedNewValue(webOOPEnabled: newAlgorithmType == .nativeAlgorithm, for: bluetoothPeripheral)

        if newAlgorithmType == .nativeAlgorithm {
            bluetoothPeripheral.blePeripheral.nonFixedSlopeEnabled = false
            bluetoothPeripheralManager.receivedNewValue(nonFixedSlopeEnabled: false, for: bluetoothPeripheral)
        }

        coreDataManager.saveChanges()
        webOOPAndNonFixedSlopeVisibilityIsKnown = false

        trace("Algorithm type was changed from '%{public}@' to '%{public}@'", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info, oldAlgorithmType.description, newAlgorithmType.description)
        refresh()
    }

    func requestCalibrationType() {
        guard let bluetoothPeripheral = bluetoothPeripheral, !bluetoothPeripheral.blePeripheral.webOOPEnabled else { return }

        let currentCalibrationType = bluetoothPeripheral.blePeripheral.nonFixedSlopeEnabled ? CalibrationType.multiPoint : CalibrationType.singlePoint
        let data = CalibrationType.allCases.map { $0.description }
        let selectedRow = CalibrationType.allCases.firstIndex(of: currentCalibrationType)

        presentSelectionListView(BluetoothPeripheralSelectionList(
            title: Texts_SettingsView.labelCalibrationType,
            data: data,
            selectedRow: selectedRow,
            actionHandler: { [weak self] index in
                self?.confirmCalibrationChange(index: index, selectedRow: selectedRow, oldCalibrationType: currentCalibrationType, bluetoothPeripheral: bluetoothPeripheral)
            }
        ))
    }

    func confirmCalibrationChange(index: Int, selectedRow: Int?, oldCalibrationType: CalibrationType, bluetoothPeripheral: BluetoothPeripheral) {
        guard index != selectedRow else { return }

        let newCalibrationType = CalibrationType(rawValue: index) ?? .singlePoint

        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_SettingsView.labelCalibrationType,
            message: newCalibrationType == .singlePoint ? Texts_BluetoothPeripheralView.confirmCalibrationChangeToSinglePointMessage : Texts_BluetoothPeripheralView.confirmCalibrationChangeToMultiPointMessage,
            primaryButtonTitle: Texts_BluetoothPeripheralView.confirm,
            primaryAction: { [weak self] in
                self?.setCalibrationType(newCalibrationType, oldCalibrationType: oldCalibrationType, bluetoothPeripheral: bluetoothPeripheral)
            },
            secondaryButtonTitle: Texts_Common.Cancel
        )
    }

    func setCalibrationType(_ newCalibrationType: CalibrationType, oldCalibrationType: CalibrationType, bluetoothPeripheral: BluetoothPeripheral) {
        guard let bluetoothPeripheralManager = bluetoothPeripheralManager else { return }

        bluetoothPeripheral.blePeripheral.nonFixedSlopeEnabled = newCalibrationType == .multiPoint
        bluetoothPeripheralManager.receivedNewValue(nonFixedSlopeEnabled: newCalibrationType == .multiPoint, for: bluetoothPeripheral)
        coreDataManager.saveChanges()

        trace("Calibration activity type was changed from '%{public}@' to '%{public}@'", log: log, category: ConstantsLog.categoryBlueToothTransmitter, type: .info, oldCalibrationType.description, newCalibrationType.description)
        refresh()
    }
}

// MARK: - Read Success

private extension BluetoothPeripheralDetailState {
    func startTransmitterReadSuccessTimer() {
        transmitterReadSuccessTimer?.invalidate()
        transmitterReadSuccessTimer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            self?.updateTransmitterReadSuccess()
        }

        if let transmitterReadSuccessTimer = transmitterReadSuccessTimer {
            RunLoop.main.add(transmitterReadSuccessTimer, forMode: .common)
        }
    }

    func stopTransmitterReadSuccessTimer() {
        transmitterReadSuccessTimer?.invalidate()
        transmitterReadSuccessTimer = nil
    }

    func updateTransmitterReadSuccess() {
        guard expectedBluetoothPeripheralType.canShowTransmitterReadSuccess(),
              let bluetoothPeripheral = bluetoothPeripheral,
              bluetoothPeripheral.blePeripheral.shouldconnect == true,
              let activeSensor = sensorProvider?.activeSensor
        else {
            cachedTransmitterReadSuccessSummaryText = "Waiting..."
            cachedTransmitterReadSuccessSummaryIndicatorColor = nil
            cachedTransmitterReadSuccessDisplay = nil
            refresh()
            return
        }

        let display = TransmitterReadSuccessManager(bgReadingsAccessor: bgReadingsAccessor).getReadSuccess(forSensor: activeSensor, now: nil, notBefore: nil)

        let okSuccessPercentage = display.nominalGapInSeconds > 180 ? 95.0 : 80.0
        let warningSuccessPercentage = display.nominalGapInSeconds > 180 ? 90.0 : 70.0

        func indicatorColor(for successPercentage: Double) -> Color {
            if successPercentage >= okSuccessPercentage {
                return .green
            } else if successPercentage >= warningSuccessPercentage {
                return Color(.systemYellow)
            } else {
                return Color(.systemRed)
            }
        }

        if display.expected24h == 0 {
            cachedTransmitterReadSuccessSummaryText = "Waiting..."
            cachedTransmitterReadSuccessSummaryIndicatorColor = nil
            cachedTransmitterReadSuccessDisplay = nil
            refresh()
            return
        }

        cachedTransmitterReadSuccessSummaryText = "\(String(format: "%0.0f", display.success24h))%"
        cachedTransmitterReadSuccessSummaryIndicatorColor = indicatorColor(for: display.success24h)
        cachedTransmitterReadSuccessDisplay = display

        refresh()
    }
}

// MARK: - Models

/// One grouped detail section and its current rows.
struct BluetoothPeripheralDetailSection: Identifiable {
    let id: String
    let title: String?
    let headerDetail: String?
    let headerSymbol: BluetoothPeripheralDetailSymbol?
    let footer: String?
    let footerLines: [BluetoothPeripheralDetailFooterLine]
    let rows: [BluetoothPeripheralDetailRow]

    init(
        id: String,
        title: String?,
        headerDetail: String? = nil,
        headerSymbol: BluetoothPeripheralDetailSymbol? = nil,
        footer: String? = nil,
        footerLines: [BluetoothPeripheralDetailFooterLine] = [],
        rows: [BluetoothPeripheralDetailRow]
    ) {
        self.id = id
        self.title = title
        self.headerDetail = headerDetail
        self.headerSymbol = headerSymbol
        self.footer = footer
        self.footerLines = footerLines
        self.rows = rows
    }

    init(
        index: Int,
        title: String?,
        headerDetail: String? = nil,
        headerSymbol: BluetoothPeripheralDetailSymbol? = nil,
        footer: String? = nil,
        footerLines: [BluetoothPeripheralDetailFooterLine] = [],
        rows: [BluetoothPeripheralDetailRow]
    ) {
        self.id = String(index)
        self.title = title
        self.headerDetail = headerDetail
        self.headerSymbol = headerSymbol
        self.footer = footer
        self.footerLines = footerLines
        self.rows = rows
    }
}

/// One styled line in a section footer.
struct BluetoothPeripheralDetailFooterLine: Identifiable {
    let id = UUID()
    let systemImage: String
    let symbolColor: Color
    let text: String
    // Used to mute the mode description that does not match the current switch state.
    let isActive: Bool
}

/// Value model for one configurable peripheral row.
struct BluetoothPeripheralDetailRow: Identifiable {
    var showsPhoneConnectionDiagnostic: Bool { id == "connection-date" || id == "signal-strength" }

    let id: String
    let title: String
    let detail: String?
    let detailIndicator: SettingsIndicator?
    let detailSymbol: BluetoothPeripheralDetailSymbol?
    let detailLineLimit: Int
    let showsDisclosure: Bool
    let isEnabled: Bool
    let toggle: BluetoothPeripheralDetailToggle?
    let action: (() -> Void)?

    init(
        id: String,
        title: String,
        detail: String?,
        detailIndicator: SettingsIndicator?,
        detailSymbol: BluetoothPeripheralDetailSymbol?,
        detailLineLimit: Int,
        showsDisclosure: Bool,
        isEnabled: Bool,
        toggle: BluetoothPeripheralDetailToggle?,
        action: (() -> Void)?
    ) {
        self.id = id
        self.title = title
        self.detail = detail
        self.detailIndicator = detailIndicator
        self.detailSymbol = detailSymbol
        self.detailLineLimit = detailLineLimit
        self.showsDisclosure = showsDisclosure
        self.isEnabled = isEnabled
        self.toggle = toggle
        self.action = action
    }

}

/// Binding actions used by a Boolean detail row.
struct BluetoothPeripheralDetailToggle {
    let isOn: Bool
    let setValue: (Bool) -> Void
}

/// Optional symbol and color displayed with a detail value.
struct BluetoothPeripheralDetailSymbol {
    let systemName: String
    let color: Color
    var isTrailing = false
}

/// Complete presentation state for the connect or stop button.
struct BluetoothPeripheralConnectButtonState {
    let title: String
    let isEnabled: Bool
    let isStopAction: Bool
    let tintColor: BluetoothPeripheralConnectButtonTintColor

    init(title: String, isEnabled: Bool, isStopAction: Bool = false, tintColor: BluetoothPeripheralConnectButtonTintColor = .green) {
        self.title = title
        self.isEnabled = isEnabled
        self.isStopAction = isStopAction
        self.tintColor = tintColor
    }
}

/// Semantic tint used by the native connect button.
enum BluetoothPeripheralConnectButtonTintColor {
    case disabledGray
    case neutral
    case green
    case blue
    case red
}

/// Alert requested by transmitter validation or connection actions.
struct BluetoothPeripheralDetailAlert: Identifiable {
    let id = UUID()
    let title: String
    let message: String
    let primaryButtonTitle: String?
    let primaryAction: (() -> Void)?
    let secondaryButtonTitle: String?
    let secondaryAction: (() -> Void)?

    init(
        title: String,
        message: String,
        primaryButtonTitle: String? = nil,
        primaryAction: (() -> Void)? = nil,
        secondaryButtonTitle: String? = nil,
        secondaryAction: (() -> Void)? = nil
    ) {
        self.title = title
        self.message = message
        self.primaryButtonTitle = primaryButtonTitle
        self.primaryAction = primaryAction
        self.secondaryButtonTitle = secondaryButtonTitle
        self.secondaryAction = secondaryAction
    }
}

/// A materials file presented in the export share sheet (Ottai and AiDEX).
struct MaterialsShareItem: Identifiable {
    let url: URL
    var id: URL { url }
}

/// Text-entry route supplied by transmitter-specific configuration logic.
struct BluetoothPeripheralTextEntry: Identifiable {
    // Setup opens the next screen instead of closing the entry screen.
    var dismissAfterSubmit = true
    // Only the generic heartbeat route can pick a nearby device.
    var nearbyDevicePicker: (excludedIDs: Set<UUID>, onPick: (NearbyBluetoothDevices.Device) -> Void)?
    /// Offer the sensor-box barcode scanner next to the text field (Ottai Cloud ID entry).
    var showsBoxScanner = false
    let id = UUID()
    let title: String?
    let message: String?
    let keyboardType: UIKeyboardType
    let textInputAutocapitalization: TextInputAutocapitalization?
    let text: String?
    let placeholder: String?
    let actionTitle: String
    let cancelTitle: String
    let actionHandler: (String) -> Void
    let actionIsEnabled: ((String) -> Bool)?
    let inputValidator: ((String) -> String?)?
    /// Render the field as a SecureField (passwords).
    let isSecureTextEntry: Bool

    init(
        title: String?,
        message: String?,
        keyboardType: UIKeyboardType,
        textInputAutocapitalization: TextInputAutocapitalization? = .words,
        text: String?,
        placeholder: String?,
        actionTitle: String,
        cancelTitle: String,
        actionHandler: @escaping (String) -> Void,
        actionIsEnabled: ((String) -> Bool)?,
        inputValidator: ((String) -> String?)?,
        isSecureTextEntry: Bool = false
    ) {
        self.title = title
        self.message = message
        self.keyboardType = keyboardType
        self.textInputAutocapitalization = textInputAutocapitalization
        self.text = text
        self.placeholder = placeholder
        self.actionTitle = actionTitle
        self.cancelTitle = cancelTitle
        self.actionHandler = actionHandler
        self.actionIsEnabled = actionIsEnabled
        self.inputValidator = inputValidator
        self.isSecureTextEntry = isSecureTextEntry
    }
}

/// Selection-list route supplied by transmitter-specific configuration logic.
struct BluetoothPeripheralSelectionList: Identifiable {
    let id = UUID()
    let title: String
    let explanation: String?
    let data: [String]
    let selectedRow: Int?
    let emphasizesParenthesizedSuffix: Bool
    let actionHandler: (Int) -> Void

    init(
        title: String,
        explanation: String? = nil,
        data: [String],
        selectedRow: Int?,
        emphasizesParenthesizedSuffix: Bool = false,
        actionHandler: @escaping (Int) -> Void
    ) {
        self.title = title
        self.explanation = explanation
        self.data = data
        self.selectedRow = selectedRow
        self.emphasizesParenthesizedSuffix = emphasizesParenthesizedSuffix
        self.actionHandler = actionHandler
    }
}

// MARK: - Dexcom G5/G6/ONE

private extension BluetoothPeripheralDetailState {
    func makeDexcomG5Sections(bluetoothPeripheral: BluetoothPeripheral) -> [BluetoothPeripheralDetailSection] {
        guard let dexcomG5 = bluetoothPeripheral as? DexcomG5 else { return [] }

        var sections = [
            BluetoothPeripheralDetailSection(
                id: "dexcom-g5",
                title: DexcomProductNameResolver.title(
                    transmitterType: .dexcom,
                    transmitterID: dexcomG5.blePeripheral.transmitterId,
                    bluetoothName: dexcomG5.blePeripheral.name
                ) ?? expectedBluetoothPeripheralType.bluetoothPeripheralDisplayTitle,
                headerDetail: dexcomG5.isAnubis ? "Anubis" : nil,
                headerSymbol: dexcomG5.isAnubis ? BluetoothPeripheralDetailSymbol(systemName: "checkmark.circle.fill", color: .green) : nil,
                rows: makeDexcomG5CommonRows(dexcomG5: dexcomG5)
            )
        ]

        if let dexcomG6BluetoothSlotSection = makeDexcomG6BluetoothSlotSection() {
            sections.append(dexcomG6BluetoothSlotSection)
        }

        sections.append(BluetoothPeripheralDetailSection(
            id: "dexcom-g5-coexistence",
            title: nil,
            footerLines: dexcomG5ConnectionModeFooterLines(dexcomG5: dexcomG5),
            rows: makeDexcomG5ConnectionModeRows(dexcomG5: dexcomG5)
        ))

        sections.append(makeDexcomBatterySection(
            id: "dexcom-g5-battery",
            rowIDPrefix: "dexcom-g5",
            voltageA: dexcomG5.voltageA,
            voltageB: dexcomG5.voltageB,
            family: .g5
        ))

        if dexcomG5.isAnubis {
            sections.append(BluetoothPeripheralDetailSection(
                id: "dexcom-g5-anubis",
                title: Texts_SettingsView.labelResetTransmitter,
                rows: makeDexcomG5AnubisRows(dexcomG5: dexcomG5)
            ))
        }

        return sections
    }

    func makeDexcomG6BluetoothSlotSection() -> BluetoothPeripheralDetailSection? {
        guard expectedBluetoothPeripheralType == .DexcomType,
              transmitterIdTempValue?.isFireFly() == true
        else { return nil }

        let coexistenceModeIsEnabled = (bluetoothPeripheral as? DexcomG5)?.useOtherApp
            ?? dexcomAddConfiguration?.useOtherApp
            ?? false

        return BluetoothPeripheralDetailSection(
            id: "dexcom-g6-bluetooth-slot",
            title: Texts_SettingsView.developerSettings,
            footer: coexistenceModeIsEnabled
                ? Texts_BluetoothPeripheralView.dexcomG6BluetoothSlotUnavailableInCoexistenceMode
                : dexcomG6BluetoothSlot.footer,
            rows: [
                row(
                    id: "dexcom-g6-bluetooth-slot-selection",
                    title: Texts_BluetoothPeripheralView.dexcomG6BluetoothSlot,
                    detail: coexistenceModeIsEnabled ? Texts_Common.disabled : dexcomG6BluetoothSlot.shortTitle,
                    showsDisclosure: true,
                    isEnabled: !coexistenceModeIsEnabled,
                    action: { [weak self] in
                        self?.requestDexcomG6BluetoothSlot()
                    }
                )
            ]
        )
    }

    func makeDexcomG5CommonRows(dexcomG5: DexcomG5) -> [BluetoothPeripheralDetailRow] {
        // G6 (including Anubis) keeps its transmitter start date in the expiry popup.
        // Other products sharing this Core Data type retain their existing rows.
        let isG6 = dexcomG5.isAnubis || dexcomG5.blePeripheral.transmitterId?.hasPrefix("8") == true
        let transmitterExpiryDate = dexcomG5TransmitterExpiryDate(dexcomG5: dexcomG5)
        let expiryIndicator: SettingsIndicator? = isG6 ? transmitterExpiryDate.map { expiryDate in
            let remaining = expiryDate.timeIntervalSinceNow
            return SettingsIndicator(color: remaining <= 0 ? .red : remaining <= TimeInterval(days: 10) ? .yellow : .green)
        } : nil

        var rows = [
            row(
                id: "dexcom-g5-sensor-start-date",
                title: Texts_BluetoothPeripheralView.sensorStartDate,
                detail: dexcomG5SensorStartDateText(dexcomG5: dexcomG5),
                detailLineLimit: 1,
                showsDisclosure: shouldShowDexcomG5SensorStartDate(dexcomG5: dexcomG5),
                isEnabled: shouldShowDexcomG5SensorStartDate(dexcomG5: dexcomG5),
                action: { [weak self] in
                    self?.showDexcomG5SensorStartDateInfo(dexcomG5: dexcomG5)
                }
            ),
            row(
                id: "dexcom-g5-transmitter-start-date",
                title: Texts_BluetoothPeripheralView.transmittterStartDate,
                detail: dexcomG5.transmitterStartDate?.toStringInUserLocale(timeStyle: .none, dateStyle: .short) ?? "",
                showsDisclosure: dexcomG5.transmitterStartDate != nil,
                isEnabled: dexcomG5.transmitterStartDate != nil,
                action: { [weak self] in
                    self?.showDexcomG5TransmitterStartDateInfo(dexcomG5: dexcomG5)
                }
            ),
            row(
                id: "dexcom-g5-transmitter-expiry-date",
                title: Texts_BluetoothPeripheralView.transmittterExpiryDate,
                detail: transmitterExpiryDate?.toStringInUserLocale(timeStyle: .none, dateStyle: .short) ?? "-",
                detailIndicator: expiryIndicator,
                showsDisclosure: transmitterExpiryDate != nil,
                isEnabled: transmitterExpiryDate != nil,
                action: { [weak self] in
                    self?.showDexcomG5TransmitterExpiryDateInfo(dexcomG5: dexcomG5)
                }
            ),
            row(
                id: "dexcom-g5-firmware",
                title: Texts_Common.firmware,
                detail: dexcomG5.firmwareVersion
            ),
            row(
                id: "dexcom-g5-sensor-status",
                title: Texts_Common.sensorStatus,
                detail: dexcomG5.sensorStatus,
                // Only the active transmitter should show a health indicator.
                // Stored inactive devices may have stale sensor status values.
                detailIndicator: dexcomG5.blePeripheral.shouldconnect ? sensorStatusDetailIndicator(for: dexcomG5.sensorStatus) : nil,
                detailLineLimit: 1,
                showsDisclosure: dexcomG5.sensorStatus != nil,
                isEnabled: dexcomG5.sensorStatus != nil,
                action: { [weak self] in
                    self?.showInfo(title: Texts_Common.sensorStatus, message: dexcomG5.sensorStatus.map { "\n" + $0 })
                }
            )
        ]
        if isG6 {
            // Group transmitter dates first, followed by sensor details and firmware.
            rows.swapAt(3, 4)
            rows.insert(rows.remove(at: 0), at: 2)
            if transmitterExpiryDate != nil {
                rows.removeAll { $0.id == "dexcom-g5-transmitter-start-date" }
            }
        }
        return rows
    }

    func makeDexcomG5ConnectionModeRows(dexcomG5: DexcomG5) -> [BluetoothPeripheralDetailRow] {
        [
            row(
                id: "dexcom-g5-use-other-app",
                title: Texts_BluetoothPeripheralView.connectionMode,
                detail: dexcomG5.useOtherApp
                    ? Texts_BluetoothPeripheralView.coexistenceMode
                    : Texts_BluetoothPeripheralView.primaryMode,
                showsDisclosure: true,
                action: { [weak self] in
                    self?.requestDexcomG5ConnectionMode(dexcomG5: dexcomG5)
                }
            )
        ]
    }

    func dexcomG5ConnectionModeFooterLines(dexcomG5: DexcomG5) -> [BluetoothPeripheralDetailFooterLine] {
        [BluetoothPeripheralDetailFooterLine(
            systemImage: dexcomModeSystemImage(useOtherApp: dexcomG5.useOtherApp),
            symbolColor: DexcomConnectionMode(useOtherApp: dexcomG5.useOtherApp).color,
            text: dexcomG5.useOtherApp
                ? Texts_BluetoothPeripheralView.dexcomG6CoexistenceModeFooter
                : Texts_BluetoothPeripheralView.dexcomG6PrimaryModeFooter,
            isActive: true
        )]
    }

    /// Builds the identical voltage presentation for G5, G6, and G7-family records. Callers supply
    /// stable row identifiers so this common builder does not alter the established G6 view state.
    func makeDexcomBatterySection(
        id: String,
        rowIDPrefix: String,
        voltageA: Int32,
        voltageB: Int32,
        family: DexcomBatteryFamily
    ) -> BluetoothPeripheralDetailSection {
        BluetoothPeripheralDetailSection(
            id: id,
            title: Texts_BluetoothPeripheralView.battery,
            rows: makeDexcomBatteryRows(rowIDPrefix: rowIDPrefix, voltageA: voltageA, voltageB: voltageB, family: family)
        )
    }

    /// Shows both raw Dexcom voltage channels. A zero value means that no valid battery packet has
    /// been saved yet, which is different from a real zero-millivolt battery measurement.
    func makeDexcomBatteryRows(rowIDPrefix: String, voltageA: Int32, voltageB: Int32, family: DexcomBatteryFamily) -> [BluetoothPeripheralDetailRow] {
        // Voltage B is the dominant Dexcom battery reading used by the history chart. It is
        // therefore the single navigation row for G5/G6 and G7-family battery sections.
        // Attach the family-specific battery status to this value rather than the section header.
        let historyAction = batteryHistoryAction(requireExistingHistory: false)

        return [
            row(
                id: "\(rowIDPrefix)-voltage-a",
                title: Texts_BluetoothPeripheralView.voltageA,
                detail: dexcomVoltageText(voltageA)
            ),
            row(
                id: "\(rowIDPrefix)-voltage-b",
                title: Texts_BluetoothPeripheralView.voltageB,
                detail: dexcomVoltageText(voltageB),
                detailSymbol: batterySymbol(voltageB: voltageB, family: family),
                showsDisclosure: historyAction != nil,
                action: historyAction
            )
        ]
    }

    func makeDexcomG5AnubisRows(dexcomG5: DexcomG5) -> [BluetoothPeripheralDetailRow] {
        [
            toggleRow(
                id: "dexcom-g5-reset-required",
                title: Texts_BluetoothPeripheralView.resetRequired,
                isOn: dexcomG5.resetRequired,
                setValue: { [weak self] isOn in
                    self?.setDexcomG5ResetRequired(isOn, dexcomG5: dexcomG5)
                }
            ),
            row(
                id: "dexcom-g5-last-reset-time",
                title: Texts_BluetoothPeripheralView.lastResetTimeStamp,
                detail: dexcomG5.lastResetTimeStamp?.toStringInUserLocale(timeStyle: .short, dateStyle: .short) ?? "-"
            ),
            row(
                id: "dexcom-g5-override-sensor-max-days",
                title: Texts_BluetoothPeripheralView.maxSensorAgeInDaysOverridenAnubis,
                detail: dexcomG5OverrideSensorMaxDaysText(),
                showsDisclosure: true,
                action: { [weak self] in
                    self?.requestDexcomG5OverrideSensorMaxDays()
                }
            )
        ]
    }

    func shouldShowDexcomG5SensorStartDate(dexcomG5: DexcomG5) -> Bool {
        dexcomG5.sensorStatus != DexcomAlgorithmState.SessionStopped.description
    }

    func dexcomG5SensorStartDateText(dexcomG5: DexcomG5) -> String {
        guard let startDate = dexcomG5.sensorStartDate, shouldShowDexcomG5SensorStartDate(dexcomG5: dexcomG5) else {
            return Texts_HomeView.notStarted
        }

        let sensorTimeInMinutes = -Int(startDate.timeIntervalSinceNow / 60)
        let minimumSensorWarmUpRequiredInMinutes = dexcomG5.isAnubis ? ConstantsMaster.minimumSensorWarmUpRequiredInMinutesDexcomG6Anubis : ConstantsMaster.minimumSensorWarmUpRequiredInMinutesDexcomG5G6

        if sensorTimeInMinutes < Int(minimumSensorWarmUpRequiredInMinutes) {
            let sensorReadyDateTime = startDate.addingTimeInterval(minimumSensorWarmUpRequiredInMinutes * 60)
            return Texts_BluetoothPeripheralView.warmingUpUntil + " " + sensorReadyDateTime.toStringInUserLocale(timeStyle: .short, dateStyle: .none)
        }

        return startDate.toStringInUserLocale(timeStyle: .none, dateStyle: .short)
    }

    func dexcomG5TransmitterExpiryDate(dexcomG5: DexcomG5) -> Date? {
        dexcomG5.transmitterStartDate?.addingTimeInterval(60 * 60 * 24 * (dexcomG5.isAnubis ? ConstantsMaster.transmitterExpiryDaysDexcomG6Anubis : ConstantsMaster.transmitterExpiryDaysDexcomG5G6))
    }

    func dexcomVoltageText(_ voltage: Int32) -> String {
        guard voltage != 0 else { return Texts_BluetoothPeripheralView.waitingForData }

        // Dexcom stores these values in 10 mV units. Converting here keeps Core Data and the
        // existing Nightscout battery representation unchanged while the UI states the real unit.
        return DexcomBatteryStatus.millivolts(fromRawVoltage: Int(voltage)).description + " mV"
    }

    func dexcomG5OverrideSensorMaxDaysText() -> String {
        if let maxSensorAgeInDaysOverridenAnubis = UserDefaults.standard.activeSensorMaxSensorAgeInDaysOverridenAnubis, maxSensorAgeInDaysOverridenAnubis > 0 {
            return "\(maxSensorAgeInDaysOverridenAnubis.stringWithoutTrailingZeroes) \(Texts_Common.days)"
        }

        return "(\(Texts_Common.default0) \(ConstantsDexcomG5.maxSensorAgeInDays.stringWithoutTrailingZeroes) \(Texts_Common.days))"
    }

    func showDexcomG5SensorStartDateInfo(dexcomG5: DexcomG5) {
        guard let startDate = dexcomG5.sensorStartDate, shouldShowDexcomG5SensorStartDate(dexcomG5: dexcomG5) else { return }

        let startDateString = startDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short)
        let elapsed = startDate.daysAndHoursAgo() + " " + Texts_HomeView.ago
        if dexcomG5.isAnubis || dexcomG5.blePeripheral.transmitterId?.hasPrefix("8") == true {
            showInfo(
                title: Texts_BluetoothPeripheralView.sensorStartDate,
                message: Texts_HomeView.sensorManagementStarted + ": " + startDateString + "\n" + elapsed
            )
        } else {
            showInfo(title: Texts_BluetoothPeripheralView.sensorStartDate, message: "\n" + startDateString + "\n\n" + elapsed)
        }
    }

    func showDexcomG5TransmitterStartDateInfo(dexcomG5: DexcomG5) {
        guard let startDate = dexcomG5.transmitterStartDate else { return }

        var startDateString = startDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short)
        startDateString += "\n\n" + startDate.daysAndHoursAgo() + " " + Texts_HomeView.ago
        showInfo(title: Texts_BluetoothPeripheralView.transmittterStartDate, message: "\n" + startDateString)
    }

    func showDexcomG5TransmitterExpiryDateInfo(dexcomG5: DexcomG5) {
        guard let transmitterExpiryDate = dexcomG5TransmitterExpiryDate(dexcomG5: dexcomG5) else { return }

        let expiryDays = dexcomG5.isAnubis ? ConstantsMaster.transmitterExpiryDaysDexcomG6Anubis : ConstantsMaster.transmitterExpiryDaysDexcomG5G6
        let expiryDateString = transmitterExpiryDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short)
        let remaining = transmitterExpiryDate.daysAndHoursRemaining(showOnlyDays: true)
        let lifetime = expiryDays.stringWithoutTrailingZeroes + Texts_Common.dayshort

        if dexcomG5.isAnubis || dexcomG5.blePeripheral.transmitterId?.hasPrefix("8") == true,
           let startDate = dexcomG5.transmitterStartDate {
            let message = [
                Texts_HomeView.sensorManagementStarted + ": " + startDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short),
                Texts_BluetoothPeripheralView.transmitterExpiresLabel + ": " + expiryDateString,
                remaining + "/" + lifetime + " " + Texts_HomeView.remaining
            ].joined(separator: "\n")
            showInfo(title: Texts_BluetoothPeripheralView.transmittterExpiryDate, message: message)
        } else {
            showInfo(
                title: Texts_BluetoothPeripheralView.transmittterExpiryDate,
                message: "\n" + expiryDateString + "\n\n" + remaining + " / " + lifetime + " " + Texts_HomeView.remaining
            )
        }
    }

    func setDexcomG5UseOtherApp(_ useOtherApp: Bool, dexcomG5: DexcomG5) {
        let previousValue = dexcomG5.useOtherApp
        guard useOtherApp != previousValue else { return }

        dexcomG5.useOtherApp = useOtherApp
        coreDataManager.saveChanges()

        if let cGMG5Transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: dexcomG5, createANewOneIfNecesssary: false) as? CGMG5Transmitter {
            cGMG5Transmitter.useOtherApp = useOtherApp
        }

        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_BluetoothPeripheralView.connectionMode,
            message: useOtherApp
                ? Texts_BluetoothPeripheralView.dexcomG6CoexistenceModeSelectionMessage
                : Texts_BluetoothPeripheralView.dexcomG6PrimaryModeSelectionMessage
        )

        let previousMode = TroubleshootingDexcomConnectionMode(useOtherApp: previousValue)
        let mode = TroubleshootingDexcomConnectionMode(useOtherApp: useOtherApp)
        trace(
            "Dexcom connection mode was changed from '%{public}@' to '%{public}@'",
            log: log,
            category: ConstantsLog.categoryBluetoothPeripheralViewController,
            type: .info,
            troubleshooting: .standard(.configuration(.dexcomConnectionModeChanged(mode))),
            previousMode.name,
            mode.name
        )

        refresh()
    }

    func requestDexcomG5ConnectionMode(dexcomG5: DexcomG5) {
        let modes = [DexcomConnectionMode.primary, .coexistence]

        presentSelectionListView(BluetoothPeripheralSelectionList(
            title: Texts_BluetoothPeripheralView.connectionMode,
            explanation: Texts_BluetoothPeripheralView.dexcomConnectionModeSelectionExplanation,
            data: modes.map { mode in
                mode == .primary
                    ? Texts_BluetoothPeripheralView.primaryModePickerOption
                    : Texts_BluetoothPeripheralView.coexistenceModePickerOption
            },
            selectedRow: modes.firstIndex(of: DexcomConnectionMode(useOtherApp: dexcomG5.useOtherApp)),
            actionHandler: { [weak self] index in
                guard modes.indices.contains(index) else { return }
                self?.setDexcomG5UseOtherApp(modes[index] == .coexistence, dexcomG5: dexcomG5)
            }
        ))
    }

    func setDexcomG5ResetRequired(_ isOn: Bool, dexcomG5: DexcomG5) {
        dexcomG5.resetRequired = isOn

        if let cGMG5Transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: dexcomG5, createANewOneIfNecesssary: false) as? CGMG5Transmitter {
            cGMG5Transmitter.reset(requested: isOn)

            if isOn {
                pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_BluetoothPeripheralView.resetRequired,
                    message: Texts_SettingsView.resetDexcomTransmitterMessage
                )
            }
        }

        refresh()
    }

    func requestDexcomG5OverrideSensorMaxDays() {
        presentTextEntryView(BluetoothPeripheralTextEntry(
            title: Texts_BluetoothPeripheralView.maxSensorAgeInDaysOverridenAnubis,
            message: Texts_BluetoothPeripheralView.maxSensorAgeInDaysOverridenAnubisMessage,
            keyboardType: .numberPad,
            text: (UserDefaults.standard.activeSensorMaxSensorAgeInDaysOverridenAnubis ?? ConstantsDexcomG5.maxSensorAgeInDays).stringWithoutTrailingZeroes,
            placeholder: nil,
            actionTitle: Texts_Common.Ok,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] value in
                self?.setDexcomG5OverrideSensorMaxDays(value)
            },
            actionIsEnabled: nil,
            inputValidator: nil
        ))
    }

    func setDexcomG5OverrideSensorMaxDays(_ value: String) {
        if let maxSensorAgeInDaysOverridenAnubis = Double(value),
           maxSensorAgeInDaysOverridenAnubis >= 0,
           maxSensorAgeInDaysOverridenAnubis <= ConstantsDexcomG5.maxSensorAgeInDaysOverridenAnubisMaximum {
            UserDefaults.standard.activeSensorMaxSensorAgeInDaysOverridenAnubis = maxSensorAgeInDaysOverridenAnubis
        }

        refresh()
    }
}

// MARK: - Dexcom G7/ONE+/Stelo

private extension BluetoothPeripheralDetailState {
    func makeDexcomG7Sections(bluetoothPeripheral: BluetoothPeripheral) -> [BluetoothPeripheralDetailSection] {
        guard let dexcomG7 = bluetoothPeripheral as? DexcomG7 else { return [] }

        var sections = [
            BluetoothPeripheralDetailSection(
                id: "dexcom-g7",
                title: dexcomTitle,
                rows: makeDexcomG7CommonRows(dexcomG7: dexcomG7)
            )
        ]

        // Battery diagnostics apply to both ownership modes. Place the shared section before the
        // primary-only Bluetooth channel settings so the sensor information remains grouped.
        sections.append(makeDexcomBatterySection(
            id: "dexcom-g7-battery",
            rowIDPrefix: "dexcom-g7",
            voltageA: dexcomG7.voltageA,
            voltageB: dexcomG7.voltageB,
            family: .g7
        ))

        if !dexcomG7.useOtherApp {
            sections.append(makeDexcomG7BluetoothSlotSection(dexcomG7: dexcomG7))
        }

        return sections
    }

    /// G7 keeps the selected connection role for the life of this saved sensor. Primary mode shows
    /// the scanned code used for authentication. Coexistence does not need or expose that code.
    func makeDexcomG7CommonRows(dexcomG7: DexcomG7) -> [BluetoothPeripheralDetailRow] {
        var rows = [row(
            id: "dexcom-g7-sensor-start-date",
            title: Texts_BluetoothPeripheralView.sensorStartDate,
            detail: dexcomG7.sensorStartDate?.toStringInUserLocale(timeStyle: .none, dateStyle: .short) ?? "",
            detailLineLimit: 1
        )]

        if !dexcomG7.useOtherApp {
            rows.append(row(
                id: "dexcom-g7-pairing-code",
                title: Texts_BluetoothPeripheralView.sensorCode,
                detail: dexcomG7.sensorCode ?? "-"
            ))
        }

        // Full firmware is requested over several post-glucose wakes. Nil details intentionally
        // leave these rows empty until a complete `0x4A` response has been saved.
        rows.append(row(
            id: "dexcom-g7-firmware",
            title: Texts_Common.firmware,
            detail: dexcomG7.firmwareVersion
        ))
        rows.append(row(
            id: "dexcom-g7-version-code",
            title: Texts_BluetoothPeripheralView.versionCode,
            detail: dexcomG7.firmwareVersionCode?.stringValue
        ))

        let reportedSensorStatus = dexcomG7.sensorStatus
        let algorithmState = reportedSensorStatus.flatMap { status in
            DexcomAlgorithmState.allCases.first { $0.description == status }
        }
        let isWaitingForAutomaticStart = dexcomG7.blePeripheral.shouldconnect
            && sensorProvider?.activeSensor == nil
            && (algorithmState == nil || algorithmState == .None || algorithmState == .SessionStopped)
        let displayedSensorStatus = isWaitingForAutomaticStart
            ? Texts_HomeView.sensorManagementWaitingForSensorStart
            : algorithmState == .SensorWarmup
                ? Texts_HomeView.sensorManagementStatusWarmingUp
                : reportedSensorStatus

        rows.append(row(
            id: "dexcom-g7-sensor-status",
            title: Texts_Common.sensorStatus,
            detail: displayedSensorStatus,
            // Only the active transmitter should show a health indicator.
            // Stored inactive devices may have stale sensor status values.
            // Before the first usable glucose, a newly inserted G7 can still report
            // `SessionStopped`. This is an expected automatic-start interval rather than a sensor
            // failure, so present it neutrally and do not attach a misleading detail alert.
            detailIndicator: dexcomG7.blePeripheral.shouldconnect
                ? isWaitingForAutomaticStart
                    ? SettingsIndicator(color: Color(.systemGray))
                    : sensorStatusDetailIndicator(for: reportedSensorStatus)
                : nil,
            detailLineLimit: 1,
            showsDisclosure: !isWaitingForAutomaticStart && reportedSensorStatus != nil,
            isEnabled: !isWaitingForAutomaticStart && reportedSensorStatus != nil,
            action: { [weak self] in
                self?.showInfo(title: Texts_Common.sensorStatus, message: reportedSensorStatus.map { "\n" + $0 })
            }
        ))

        return rows
    }

    func makeDexcomG7BluetoothSlotSection(dexcomG7: DexcomG7?) -> BluetoothPeripheralDetailSection {
        BluetoothPeripheralDetailSection(
            id: "dexcom-g7-bluetooth-slot",
            title: Texts_SettingsView.developerSettings,
            footer: dexcomG7BluetoothSlot.footer,
            rows: [
                row(
                    id: "dexcom-g7-bluetooth-slot-selection",
                    title: Texts_BluetoothPeripheralView.dexcomG7BluetoothSlot,
                    detail: dexcomG7BluetoothSlot.shortTitle,
                    showsDisclosure: true,
                    action: { [weak self] in
                        self?.requestDexcomG7BluetoothSlot(dexcomG7: dexcomG7)
                    }
                )
            ]
        )
    }
}

// MARK: - Libre / Bubble / MiaoMiao

private extension BluetoothPeripheralDetailState {
    func makeLibre2Sections(bluetoothPeripheral: BluetoothPeripheral) -> [BluetoothPeripheralDetailSection] {
        guard let libre2 = bluetoothPeripheral as? Libre2 else { return [] }

        return [
            BluetoothPeripheralDetailSection(
                id: "libre-2",
                title: libre2.productName,
                rows: [
                    row(
                        id: "libre-2-sensor-serial-number",
                        title: Texts_BluetoothPeripheralView.sensorSerialNumber,
                        detail: libre2.blePeripheral.sensorSerialNumber,
                        showsDisclosure: libre2.blePeripheral.sensorSerialNumber != nil,
                        isEnabled: libre2.blePeripheral.sensorSerialNumber != nil,
                        action: { [weak self] in
                            self?.showInfo(title: Texts_BluetoothPeripheralView.sensorSerialNumber, message: libre2.blePeripheral.sensorSerialNumber.map { "\n" + $0 })
                        }
                    ),
                    row(
                        id: "libre-2-sensor-start-time",
                        title: Texts_HomeView.sensorStart,
                        detail: libre2SensorStartText(libre2: libre2),
                        showsDisclosure: libre2.sensorTimeInMinutes != nil,
                        isEnabled: libre2.sensorTimeInMinutes != nil,
                        action: { [weak self] in
                            self?.showLibre2SensorStartTimeInfo(libre2: libre2)
                        }
                    )
                ] + libre2IdentificationRows(libre2)
            )
        ]
    }

    func libre2IdentificationRows(_ libre2: Libre2) -> [BluetoothPeripheralDetailRow] {
        var rows = [
            row(id: "libre-2-generation", title: String(localized: "Security generation"),
                detail: String(libre2.usesGen2 ? 2 : 1))
        ]
        if let region = libre2.detectedSensor?.regionDescription {
            rows.append(row(id: "libre-2-region", title: String(localized: "Sensor region"), detail: region))
        }
        return rows
    }

    func libre2SensorStartText(libre2: Libre2) -> String {
        let now = Date()
        let startDate = libre2.sensorTimeInMinutes.map { now.addingTimeInterval(-Double($0 * 60)) }
            ?? libre2Pairing?.legacySensorStartDate
        guard let startDate else { return Texts_BluetoothPeripheralView.notConnected }

        let sensorReadyDateTime = startDate.addingTimeInterval(TimeInterval(minutes: Double(ConstantsLibre.libre2WarmupMinutes)))
        if now < sensorReadyDateTime {
            return Texts_BluetoothPeripheralView.warmingUpUntil + " " + sensorReadyDateTime.toStringInUserLocale(timeStyle: .short, dateStyle: .none)
        }

        return startDate.toStringInUserLocale(timeStyle: .none, dateStyle: .short)
    }

    func showLibre2SensorStartTimeInfo(libre2: Libre2) {
        guard let sensorTimeInMinutes = libre2.sensorTimeInMinutes else { return }

        let startDate = Date(timeIntervalSinceNow: -Double(sensorTimeInMinutes * 60))
        var sensorStartTimeText = startDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short)
        sensorStartTimeText += "\n\n" + startDate.daysAndHoursAgo() + " " + Texts_HomeView.ago
        showInfo(title: Texts_BluetoothPeripheralView.sensorStartDate, message: "\n" + sensorStartTimeText)
    }

    func makeMiaoMiaoSections(bluetoothPeripheral: BluetoothPeripheral) -> [BluetoothPeripheralDetailSection] {
        guard let miaoMiao = bluetoothPeripheral as? MiaoMiao else { return [] }

        return [
            BluetoothPeripheralDetailSection(
                id: "miaomiao",
                title: BluetoothPeripheralType.MiaoMiaoType.rawValue,
                rows: makeLibreBridgeRows(
                    idPrefix: "miaomiao",
                    sensorType: miaoMiao.blePeripheral.libreSensorType?.description,
                    sensorSerialNumber: miaoMiao.blePeripheral.sensorSerialNumber,
                    sensorState: miaoMiao.sensorState.translatedDescription,
                    batteryLevel: miaoMiao.batteryLevel,
                    firmware: miaoMiao.firmware,
                    hardware: miaoMiao.hardware
                )
            )
        ]
    }

    func makeBubbleSections(bluetoothPeripheral: BluetoothPeripheral) -> [BluetoothPeripheralDetailSection] {
        guard let bubble = bluetoothPeripheral as? Bubble else { return [] }

        return [
            BluetoothPeripheralDetailSection(
                id: "bubble",
                title: BluetoothPeripheralType.BubbleType.bluetoothPeripheralDisplayTitle,
                rows: makeLibreBridgeRows(
                    idPrefix: "bubble",
                    sensorType: bubble.blePeripheral.libreSensorType?.description,
                    sensorSerialNumber: bubble.blePeripheral.sensorSerialNumber ?? Texts_Common.unknown,
                    sensorState: bubble.sensorState.translatedDescription,
                    batteryLevel: bubble.batteryLevel,
                    firmware: bubble.firmware,
                    hardware: bubble.hardware
                )
            )
        ]
    }

    func makeMedtrumTouchCareNanoSections(bluetoothPeripheral: BluetoothPeripheral) -> [BluetoothPeripheralDetailSection] {
        guard let medtrumNano = bluetoothPeripheral as? MedtrumTouchCareNano else { return [] }

        return [
            BluetoothPeripheralDetailSection(
                id: "medtrum-touchcare-nano",
                title: BluetoothPeripheralType.MedtrumTouchCareNanoType.bluetoothPeripheralDisplayTitle,
                rows: [
                    row(
                        id: "medtrum-touchcare-nano-firmware",
                        title: Texts_Common.firmware,
                        detail: medtrumNano.firmware
                    )
                ]
            )
        ]
    }

    func makeLibreBridgeRows(
        idPrefix: String,
        sensorType: String?,
        sensorSerialNumber: String?,
        sensorState: String?,
        batteryLevel: Int,
        firmware: String?,
        hardware: String?
    ) -> [BluetoothPeripheralDetailRow] {
        let historyAction = batteryHistoryAction(requireExistingHistory: true)

        var rows = [
            row(id: "\(idPrefix)-sensor-type", title: Texts_BluetoothPeripheralView.sensorType, detail: sensorType),
            row(
                id: "\(idPrefix)-sensor-serial-number",
                title: Texts_BluetoothPeripheralView.sensorSerialNumber,
                detail: sensorSerialNumber,
                showsDisclosure: sensorSerialNumber != nil && sensorSerialNumber != Texts_Common.unknown,
                isEnabled: sensorSerialNumber != nil && sensorSerialNumber != Texts_Common.unknown,
                action: { [weak self] in
                    self?.showInfo(title: Texts_HomeView.info, message: sensorSerialNumber.map { Texts_BluetoothPeripheralView.sensorSerialNumber + " " + $0 })
                }
            ),
            row(id: "\(idPrefix)-sensor-state", title: Texts_Common.sensorStatus, detail: sensorState),
            row(
                id: "\(idPrefix)-battery-level",
                title: Texts_BluetoothPeripheralsView.batteryLevel,
                detail: batteryLevel > 0 ? batteryLevel.description + " %" : "",
                detailSymbol: batterySymbol(percent: batteryLevel),
                showsDisclosure: historyAction != nil,
                action: historyAction
            )
        ]

        rows.append(contentsOf: [
            row(
                id: "\(idPrefix)-firmware",
                title: Texts_Common.firmware,
                detail: firmware,
                showsDisclosure: firmware != nil,
                isEnabled: firmware != nil,
                action: { [weak self] in
                    self?.showInfo(title: Texts_HomeView.info, message: firmware.map { Texts_Common.firmware + ": " + $0 })
                }
            ),
            row(
                id: "\(idPrefix)-hardware",
                title: Texts_Common.hardware,
                detail: hardware,
                showsDisclosure: hardware != nil,
                isEnabled: hardware != nil,
                action: { [weak self] in
                    self?.showInfo(title: Texts_HomeView.info, message: hardware.map { Texts_Common.hardware + ": " + $0 })
                }
            )
        ])
        return rows
    }

    func makeAidexSections(bluetoothPeripheral: BluetoothPeripheral, aidexTransmitter: CGMAidexTransmitter?) -> [BluetoothPeripheralDetailSection] {
        guard let aidex = bluetoothPeripheral as? Aidex else { return [] }

        var infoRows: [BluetoothPeripheralDetailRow] = []

        if let fw = aidex.firmwareVersion, !fw.isEmpty {
            infoRows.append(row(id: "aidex-firmware", title: Texts_Common.firmware, detail: fw))
        }
        if let model = aidex.modelName, !model.isEmpty {
            infoRows.append(row(id: "aidex-model", title: Texts_Common.model, detail: model))
        }

        // Battery level (from transmitter)
        if let tx = aidexTransmitter, tx.batteryMillivolts > 0 {
            let volts = String(format: "%.2f", Double(tx.batteryMillivolts) / 1000.0)
            infoRows.append(row(id: "aidex-battery", title: Texts_BluetoothPeripheralsView.battery, detail: "\(volts) V"))
        }

        // Sensor age / remaining (from transmitter)
        if let tx = aidexTransmitter {
            let ageHours = tx.sensorAgeHours
            let remainingHours = tx.sensorRemainingHours
            if ageHours > 0 {
                infoRows.append(row(id: "aidex-age", title: Texts_BluetoothPeripheralsView.sensorAge, detail: "\(ageHours)h"))
            }
            if remainingHours > 0 {
                infoRows.append(row(id: "aidex-remaining", title: Texts_BluetoothPeripheralsView.sensorRemaining, detail: "\(remainingHours)h"))
            }
        }

        let isConnected = bluetoothPeripheral.blePeripheral.shouldconnect
        var actionRows: [BluetoothPeripheralDetailRow] = []

        // Reset Sensor (factory reset) — available when connected
        actionRows.append(row(
            id: "aidex-reset",
            title: Texts_BluetoothPeripheralsView.resetSensor,
            detail: "Factory reset (CLEAR_STORAGE + unpair). Use before transferring to another phone.",
            isEnabled: isConnected,
            action: { [weak self] in
                self?.pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_BluetoothPeripheralsView.resetSensor,
                    message: "This will factory-reset the sensor (CLEAR_STORAGE + unpair bond). Use this before transferring to another phone. Continue?",
                    primaryButtonTitle: "Reset",
                    primaryAction: { [weak self] in
                        self?.bluetoothPeripheralManager?.aidexResetSensor()
                        self?.refresh()
                    },
                    secondaryButtonTitle: Texts_Common.Cancel
                )
            }
        ))

        // Unpair Sensor — available when connected
        actionRows.append(row(
            id: "aidex-unpair",
            title: Texts_BluetoothPeripheralsView.unpairSensor,
            detail: "Remove SMP bond at OS level + clear stored keys.",
            isEnabled: isConnected,
            action: { [weak self] in
                self?.pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_BluetoothPeripheralsView.unpairSensor,
                    message: "This will remove the SMP bond and clear stored keys. The sensor will need re-pairing to reconnect. Continue?",
                    primaryButtonTitle: "Unpair",
                    primaryAction: { [weak self] in
                        self?.bluetoothPeripheralManager?.aidexUnpairSensor()
                        self?.refresh()
                    },
                    secondaryButtonTitle: Texts_Common.Cancel
                )
            }
        ))

        // Pairing material export — only when this sensor's material is stored locally
        let aidexSerial = AidexProvisioningStore.normalizeSerial(bluetoothPeripheral.blePeripheral.name ?? "")
        if let aidexSerial, AidexProvisioningStore.shared.loadSaved(aidexSerial) != nil {
            actionRows.append(row(
                id: "aidex-export-material",
                title: Texts_BluetoothPeripheralsView.exportMaterials,
                detail: "A portable file with the sensor's pairing keys; another device can import it without a server",
                detailLineLimit: 3, showsDisclosure: true,
                action: { [weak self] in self?.requestAidexExportMaterial() }
            ))
        }
        // Pairing material import — the file carries its own serial, so always available
        actionRows.append(row(
            id: "aidex-import-material",
            title: Texts_BluetoothPeripheralsView.importMaterials,
            detail: "Choose a pairing material file exported from another device; no server or login is needed here",
            detailLineLimit: 3, showsDisclosure: true,
            action: { [weak self] in self?.requestAidexImportMaterial() }
        ))

        // BloodControl API (RU-сервис ключей): явный запрос ключей сенсора.
        // Ответ сервера показывается понятным текстом (успех/ошибка — alert).
        if AidexProvisioningStore.normalizeSerial(bluetoothPeripheral.blePeripheral.name ?? "") != nil {
            actionRows.append(row(
                id: "aidex-bc-request",
                title: Texts_BluetoothPeripheralsView.bloodControlRequest,
                detail: Texts_BluetoothPeripheralsView.bloodControlRequestDetail,
                detailLineLimit: 3, showsDisclosure: true,
                action: { [weak self] in self?.requestBloodControlKeys() }
            ))
        }

        // CN cloud (getSnConfig): session state
        if AidexProvisioningStore.shared.hasSession() {
            actionRows.append(row(
                id: "aidex-cn-account",
                title: Texts_BluetoothPeripheralsView.account,
                detail: AidexProvisioningStore.shared.accountLabel()
            ))
            actionRows.append(row(
                id: "aidex-cn-fetch-keys",
                title: Texts_BluetoothPeripheralsView.cnFetchKeys,
                detail: Texts_BluetoothPeripheralsView.cnFetchKeysDetail,
                detailLineLimit: 3, showsDisclosure: true,
                action: { [weak self] in self?.requestCnProvisionedKeys() }
            ))
            actionRows.append(row(
                id: "aidex-cn-sign-out",
                title: Texts_BluetoothPeripheralsView.signOut,
                detail: Texts_BluetoothPeripheralsView.cnSignOutDetail,
                detailLineLimit: 3, showsDisclosure: true,
                action: { [weak self] in self?.requestCnSignOut() }
            ))
        } else {
            actionRows.append(row(
                id: "aidex-cn-sign-in",
                title: Texts_BluetoothPeripheralsView.cnSignIn,
                detail: Texts_BluetoothPeripheralsView.cnSignInDetail,
                detailLineLimit: 3, showsDisclosure: true,
                action: { [weak self] in self?.requestCnSignIn() }
            ))
        }

        var sections: [BluetoothPeripheralDetailSection] = []

        if !infoRows.isEmpty {
            sections.append(BluetoothPeripheralDetailSection(
                id: "aidex-info",
                title: BluetoothPeripheralType.AidexType.bluetoothPeripheralDisplayTitle,
                rows: infoRows
            ))
        }

        if !actionRows.isEmpty {
            sections.append(BluetoothPeripheralDetailSection(
                id: "aidex-actions",
                title: Texts_BluetoothPeripheralsView.actions,
                rows: actionRows
            ))
        }

        return sections
    }
}

// MARK: - Ottai / Syai

// The cloud-region model (china/global/syai) is the single source of truth in
// Ottai/Core/OttaiRegion.swift (WS-2): bases, web bases, the SMS flag and the
// Syai wire identity live there. This file only consumes them.

/// A fresh Global sensor needs its explicit preparation path when read-only Fetch
/// cannot return keyA yet. Fetch itself must never start that preparation.
enum OttaiNewSensorPreparationPolicy {
    static func shouldOffer(apiBase: String, signedIn: Bool, hasKeys: Bool,
                            bootstrapPending: Bool, step: OttaiSetupStep) -> Bool {
        apiBase == OttaiConstants.apiBaseGlobal && signedIn && !hasKeys
            && !bootstrapPending && step == .fetch
    }
}

private extension BluetoothPeripheralDetailState {
    /// Show the sensor state and the next setup step.
    func makeOttaiSections(bluetoothPeripheral: BluetoothPeripheral) -> [BluetoothPeripheralDetailSection] {
        guard let ottai = bluetoothPeripheral as? Ottai else { return [] }

        let sensorId = ottaiCloudId(for: ottai)
        let signedIn = ottaiIsSignedIn
        let materials = OttaiRegistry.loadMaterials(sensorId: sensorId)
        let step = ottaiSetupStep(for: ottai)
        let busy = ottaiBusyMessage != nil
        let changingAccountAllowed = !busy && step != .starting
        let uploadEnabled = OttaiRegistry.loadCloudUploadEnabled()
        let uploadStatus = OttaiRegistry.loadCloudUploadStatus()

        let accountDetail: String
        if let busy = ottaiBusyMessage {
            accountDetail = busy
        } else if signedIn {
            let login = OttaiRegistry.loadAccountLogin()
            accountDetail = login.isEmpty ? "Signed in — tap to sign out" : "\(login) — tap to sign out"
        } else {
            accountDetail = "Tap to sign in"
        }

        // The sensor's command byte is the truth about its state (-1 = not read yet).
        let commandStatus = ottaiTransmitter(for: ottai)?.sensorCommandStatus ?? -1

        // After activation, show when the sensor started and until when it is valid.
        // The start is the confirmed activation time, or the provisional one (marked ~).
        var sensorInfoRows: [BluetoothPeripheralDetailRow] = []
        let startMs = materials.activeTimeMs > 0 ? materials.activeTimeMs : OttaiRegistry.loadProvisionalActiveTime(sensorId)
        if startMs > 0 {
            let startDate = Date(timeIntervalSince1970: Double(startMs) / 1000.0)
            let lifetimeMs = OttaiConstants.expectedLifetimeMs(
                cloudActiveExpireMs: materials.activeExpireTimeMs,
                acceptedMaxActiveMs: OttaiRegistry.loadAcceptedMaxActive(sensorId)
            )
            let endDate = startDate.addingTimeInterval(Double(lifetimeMs) / 1000.0)
            let approximate = materials.activeTimeMs <= 0 ? "~ " : ""

            let activatedDetail = approximate + startDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short)
                + " (" + startDate.daysAndHoursAgo() + " " + Texts_HomeView.ago + ")"

            let validDetail: String
            if commandStatus >= 4 {
                validDetail = "Sensor has ended"
            } else if endDate <= Date() {
                validDetail = "Expired " + endDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short)
            } else {
                let minutesLeft = endDate.timeIntervalSinceNow / 60.0
                validDetail = endDate.toStringInUserLocale(timeStyle: .short, dateStyle: .short)
                    + " (" + minutesLeft.minutesToDaysAndHours() + " left)"
            }

            sensorInfoRows = [
                row(
                    id: "ottai-sensor-activated",
                    title: Texts_BluetoothPeripheralsView.activated,
                    detail: activatedDetail,
                    showsDisclosure: true,
                    action: { [weak self] in self?.showOttaiSensorInfo(for: ottai) }
                ),
                row(
                    id: "ottai-sensor-valid-until",
                    title: Texts_BluetoothPeripheralsView.expectedEnd,
                    detail: validDetail,
                    showsDisclosure: true,
                    action: { [weak self] in self?.showOttaiSensorInfo(for: ottai) }
                )
            ]
        }

        let nfcWakeRows: [BluetoothPeripheralDetailRow] = OttaiNFCWake.requiresWake(apiBase: OttaiRegistry.loadApiBase()) ? [
            row(id: "ottai-nfc-wake", title: Texts_BluetoothPeripheralsView.wakeSensorWithNFC,
                detail: ottaiNFCWakeMessage ?? (OttaiNFCWake.enabledInThisBuild
                    ? "Apply the NFC field, then check Bluetooth and activate"
                    : "Requires NFC-enabled signing — tap for details"),
                showsDisclosure: true,
                action: { [weak self] in self?.requestOttaiNFCWake(for: ottai) })
        ] : []

        var sensorRows = [
            row(id: "ottai-sensor-id", title: Texts_BluetoothPeripheralsView.sensorID, detail: sensorId.isEmpty ? "Not set" : sensorId),
            row(id: "ottai-next-step", title: step.title, detail: ottaiBusyMessage ?? step.detail,
                detailLineLimit: 3, showsDisclosure: step.hasAction && !busy, isEnabled: !busy,
                action: step.hasAction ? { [weak self] in self?.performOttaiSetupStep(for: ottai) } : nil)
        ]
        if canPrepareNewOttaiGlobalSensor(for: ottai) {
            sensorRows.append(row(
                id: "ottai-prepare-new-global", title: Texts_BluetoothPeripheralsView.prepareNewSensor,
                detail: "For a new unused Global sensor; activation is confirmed separately",
                detailLineLimit: 3, showsDisclosure: true, isEnabled: !busy,
                action: { [weak self] in self?.requestOttaiNewSensorPreparation(for: ottai) }
            ))
        }
        sensorRows += sensorInfoRows + nfcWakeRows
        // When the duration parameter already reads back at the 30-day maximum, asking again
        // would write the same value; keep the row only while a saved request awaits its read-back.
        let lifetimeAtMaximum = OttaiRegistry.lifetimeEvidence(sensorId) == .sensorReadback
            && OttaiRegistry.loadAcceptedMaxActive(sensorId) >= OttaiConstants.extendedLifetimeMs
        if !lifetimeAtMaximum || OttaiRegistry.hasLifetimeIntent(sensorId) {
            sensorRows.append(row(
                id: "ottai-extend-lifetime",
                title: OttaiRegistry.hasLifetimeIntent(sensorId) ? "Read lifetime request result" : "Request 30 days total",
                detail: OttaiRegistry.lifetimeStatus(sensorId) ?? "30 days total from the original start; sensor support is unverified",
                showsDisclosure: true, isEnabled: commandStatus == 3 && !busy,
                action: { [weak self] in self?.requestOttaiLifetimeExtension(for: ottai) }
            ))
        }
        if !sensorId.isEmpty {
            sensorRows.append(row(id: "ottai-change-sensor", title: Texts_BluetoothPeripheralsView.changeSensor,
                detail: "Use another sensor ID", showsDisclosure: true, isEnabled: !busy,
                action: { [weak self] in self?.requestOttaiCloudId(for: ottai) }))
        }
        let storedMaterials = OttaiRegistry.loadMaterials(sensorId: sensorId)
        if storedMaterials.hasAll {
            sensorRows.append(row(
                id: "ottai-export-materials",
                title: Texts_BluetoothPeripheralsView.exportMaterials,
                detail: "A portable file with the sensor's Bluetooth keys; another device can import it without a server",
                detailLineLimit: 3, showsDisclosure: true, isEnabled: !busy,
                action: { [weak self] in self?.requestOttaiExportMaterials(for: ottai) }
            ))
        }
        sensorRows.append(row(
            id: "ottai-import-materials",
            title: Texts_BluetoothPeripheralsView.importMaterials,
            detail: "Choose a materials file exported from another device; no server or login is needed here",
            detailLineLimit: 3, showsDisclosure: true, isEnabled: !busy,
            action: { [weak self] in self?.requestOttaiImportMaterials(for: ottai) }
        ))
        let sensorSection = BluetoothPeripheralDetailSection(
            id: "ottai-sensor", title: Texts_BluetoothPeripheralsView.sensor, rows: sensorRows
        )
        var accountRows: [BluetoothPeripheralDetailRow] = [
                row(id: "ottai-region", title: Texts_BluetoothPeripheralsView.region,
                    detail: OttaiRegion.from(apiBase: OttaiRegistry.loadApiBase()).qualifiedDisplayName,
                    showsDisclosure: true, isEnabled: changingAccountAllowed,
                    action: { [weak self] in self?.requestOttaiRegion() }),
                row(id: "ottai-account", title: Texts_BluetoothPeripheralsView.account, detail: accountDetail,
                    showsDisclosure: true, isEnabled: changingAccountAllowed,
                    action: { [weak self] in self?.requestOttaiAccount() }),
                row(id: "ottai-account-sensors", title: Texts_BluetoothPeripheralsView.chooseSensorFromAccount,
                    detail: signedIn ? "Select an existing sensor" : "Sign in first",
                    showsDisclosure: true, isEnabled: signedIn && changingAccountAllowed,
                    action: { [weak self] in self?.requestOttaiAccountSensor(for: ottai) })
        ]
        if OttaiRegistry.loadApiBase() == OttaiConstants.apiBaseGlobal {
            accountRows.append(row(
                id: "ottai-unlink-previous-global", title: Texts_BluetoothPeripheralsView.unlinkPreviousCloudSensor,
                detail: "Review the sensor currently linked to Global. Unlink only after it is no longer in use.",
                detailLineLimit: 3, showsDisclosure: true, isEnabled: signedIn && changingAccountAllowed,
                action: { [weak self] in self?.requestOttaiReleaseCurrentBinding(for: ottai) }
            ))
        }
        let accountSection = BluetoothPeripheralDetailSection(
            id: "ottai-account-section", title: Texts_BluetoothPeripheralsView.cloudAccount, rows: accountRows
        )

        var uploadRows: [BluetoothPeripheralDetailRow] = [
            toggleRow(
                id: "ottai-cloud-upload",
                title: Texts_BluetoothPeripheralsView.uploadReadingsToSyaiCloud,
                isOn: uploadEnabled,
                setValue: { [weak self] isOn in
                    OttaiRegistry.saveCloudUploadEnabled(isOn)
                    OttaiRegistry.saveCloudUploadStatus(nil)
                    self?.refresh()
                }
            ),
            row(
                id: "ottai-cloud-upload-status",
                title: Texts_BluetoothPeripheralsView.lastUpload,
                detail: OttaiCloudUploader.unavailableReason()
                    ?? (uploadStatus.isEmpty ? "Waiting for the next reading" : uploadStatus),
                showsDisclosure: true,
                action: { [weak self] in self?.showOttaiUploadStatus() }
            )
        ]

        if !uploadEnabled {
            uploadRows = [uploadRows[0]]
        }

        warrantyBanner = OttaiRegistry.isWarrantyExpired(sensorId)
            ? Texts_HomeView.sensorManagementStatusWarrantyExpired : nil

        return [
            sensorSection,
            accountSection,
            BluetoothPeripheralDetailSection(
                id: "ottai-cloud-upload-section",
                title: Texts_BluetoothPeripheralsView.syaiCloud,
                rows: uploadRows
            )
        ]
    }

    // MARK: Ottai helpers

    var ottaiIsSignedIn: Bool { OttaiCloudClient.isSignedIn }

    /// The cloud id of the sensor (12 hex characters). On iOS the Bluetooth address is not the MAC,
    /// so the user must type the id from the sensor box or QR code.
    func ottaiCloudId(for ottai: Ottai) -> String {
        ottai.ottaiSensorId ?? ""
    }

    func ottaiTransmitter(for ottai: Ottai) -> CGMOttaiTransmitter? {
        bluetoothPeripheralManager?.getBluetoothTransmitter(for: ottai, createANewOneIfNecesssary: false) as? CGMOttaiTransmitter
    }

    /// What the Activate row says. The sensor's command byte wins over the saved "activation
    /// requested" flag: after a successful start the row has to say "active", not "requested".
    /// A row that kept saying "requested" made a user tap Activate a second time, which ended
    /// the running sensor.
    func ottaiActivationRowDetail(commandStatus: Int, sensorId: String) -> String? {
        if commandStatus == 3 { return OttaiRegistry.loadPendingBind(sensorId) > 0 ? "Active — account linking pending" : "Sensor is active ✓" }
        if commandStatus >= 4 { return "Sensor has ended" }
        if (OttaiRegistry.loadActivationCheckpoint(sensorId)?.commandSentAtMs ?? 0) > 0 { return "Checking previous activation — do not start again" }
        if let status = OttaiRegistry.activationStatus(sensorId) { return status }
        return OttaiRegistry.loadActivationAttempted(sensorId) ? "Activation requested" : nil
    }

    func ottaiSetupStep(for ottai: Ottai) -> OttaiSetupStep {
        let id = ottaiCloudId(for: ottai)
        let materials = OttaiRegistry.loadMaterials(sensorId: id)
        let provisionalStart = OttaiRegistry.loadProvisionalActiveTime(id)
        if let checkpoint = OttaiRegistry.loadActivationCheckpoint(id),
           checkpoint.commandSentAtMs > 0, !checkpoint.confirmed,
           (ottaiTransmitter(for: ottai)?.sensorCommandStatus ?? -1) < 3 {
            return .starting
        }
        return OttaiSetupStep.resolve(
            sensorID: id, signedIn: ottaiIsSignedIn, hasKeys: materials.authKeys != nil,
            bootstrapPending: OttaiRegistry.isV3CredentialBootstrapPending(id),
            pendingBind: OttaiRegistry.loadPendingBind(id) > 0,
            activationRequested: OttaiRegistry.loadActivationAttempted(id),
            activationStarted: OttaiRegistry.activationStarted(id) || provisionalStart > 0,
            commandStatus: ottaiTransmitter(for: ottai)?.sensorCommandStatus ?? -1,
            savedCommandStatus: OttaiRegistry.sensorStatus(id),
            startMs: materials.activeTimeMs > 0 ? materials.activeTimeMs : provisionalStart,
            nowMs: Int64(Date().timeIntervalSince1970 * 1000), preheatPeriodMs: materials.preheatPeriodMs
        )
    }

    func performOttaiSetupStep(for ottai: Ottai) {
        guard ottaiBusyMessage == nil else { return }
        switch ottaiSetupStep(for: ottai) {
        case .enterID: requestOttaiCloudId(for: ottai)
        case .signIn: requestOttaiAccount()
        case .fetch, .finishingSetup: requestOttaiFetchMaterials(for: ottai)
        case .connect:
            guard canActivateCurrentPeripheral() else { return }
            bluetoothPeripheralManager?.setConnectionEnabled(true, for: ottai)
            if let transmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: ottai, createANewOneIfNecesssary: true) {
                armOttaiScannedSensorFilterIfNeeded(for: ottai, transmitter: transmitter)
            }
            bluetoothPeripheralManager?.connect(to: ottai)
            refresh()
        case .activate: requestOttaiActivation(for: ottai)
        default: break
        }
    }

    /// Full sensor detail — start, expiry, lifetime, firmware and state — shown when the
    /// user taps the Activated / Expected end rows.
    func showOttaiSensorInfo(for ottai: Ottai) {
        let sensorId = ottaiCloudId(for: ottai)
        let materials = OttaiRegistry.loadMaterials(sensorId: sensorId)
        let startMs = materials.activeTimeMs > 0 ? materials.activeTimeMs : OttaiRegistry.loadProvisionalActiveTime(sensorId)
        guard startMs > 0 else { return }

        let startDate = Date(timeIntervalSince1970: Double(startMs) / 1000.0)
        let acceptedMs = OttaiRegistry.loadAcceptedMaxActive(sensorId)
        let lifetimeMs = OttaiConstants.expectedLifetimeMs(cloudActiveExpireMs: materials.activeExpireTimeMs, acceptedMaxActiveMs: acceptedMs)
        let endDate = startDate.addingTimeInterval(Double(lifetimeMs) / 1000.0)

        var lines: [String] = []
        lines.append("Activated: " + startDate.toStringInUserLocale(timeStyle: .short, dateStyle: .medium))
        if materials.activeTimeMs <= 0 { lines.append("(start time not confirmed yet — taken from the activation moment)") }
        lines.append("Expected end: " + endDate.toStringInUserLocale(timeStyle: .short, dateStyle: .medium))
        let evidence = OttaiConstants.sanitizeActiveExpireMs(acceptedMs) > 0 ? OttaiRegistry.lifetimeEvidence(sensorId).detail : "from the cloud"
        lines.append("Duration parameter: \(Int(lifetimeMs / 86_400_000)) days (\(evidence))")
        lines.append("This parameter does not confirm sensor operation or accuracy beyond its labelled wear time. Read-back confirms the stored lifetime parameter. Continued measurement beyond the original expiry remains unverified.")
        if !materials.deviceVersion.isEmpty { lines.append("Firmware: " + materials.deviceVersion) }
        if let status = ottaiTransmitter(for: ottai)?.sensorCommandStatus, status >= 0 {
            let text = status == 3 ? "active" : (status >= 4 ? "ended" : "not activated yet")
            lines.append("Sensor state: \(text) (command \(status))")
        }
        showInfo(title: Texts_BluetoothPeripheralsView.sensor, message: lines.joined(separator: "\n"))
    }

    // MARK: Ottai row actions

    /// Two-step cloud picker: family first (Ottai / Syai), then the server
    /// region inside that family. Chained the same way as email → password.
    func requestOttaiRegion() {
        guard ottaiBusyMessage == nil else { return }
        let families = OttaiFamily.allCases
        let current = OttaiRegion.from(apiBase: OttaiRegistry.loadApiBase())
        let context = ottaiAccountContext

        presentSelectionListView(BluetoothPeripheralSelectionList(
            title: Texts_BluetoothPeripheralsView.region,
            data: families.map(\.displayName),
            selectedRow: families.firstIndex(of: current.family),
            actionHandler: { [weak self] index in
                guard let self, self.ottaiBusyMessage == nil, self.ottaiAccountContext == context,
                      families.indices.contains(index) else { return }
                // The family screen pops right before this handler fires; wait for
                // the pop before pushing the region list (same pattern as e-mail).
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
                    self.requestOttaiServerRegion(family: families[index], context: context)
                }
            }
        ))
    }

    private func requestOttaiServerRegion(family: OttaiFamily, context: OttaiAccountContext) {
        guard ottaiBusyMessage == nil, ottaiAccountContext == context else { return }
        let regions = OttaiRegion.regions(in: family)
        let current = OttaiRegion.from(apiBase: OttaiRegistry.loadApiBase())

        presentSelectionListView(BluetoothPeripheralSelectionList(
            title: family.displayName,
            data: regions.map(\.displayName),
            selectedRow: regions.firstIndex(of: current),
            actionHandler: { [weak self] index in
                guard let self, self.ottaiBusyMessage == nil, self.ottaiAccountContext == context,
                      regions.indices.contains(index), regions[index] != current else { return }
                // Any region change invalidates the previous cloud session.
                OttaiRegistry.clearAccountSession()
                OttaiRegistry.saveApiBase(regions[index].apiBase)
                self.refresh()
            }
        ))
    }

    func requestOttaiAccount() {
        guard ottaiBusyMessage == nil else { return }
        guard !ottaiIsSignedIn else {
            let context = ottaiAccountContext
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_BluetoothPeripheralsView.signOut,
                message: "Sign out of the Ottai/Syai cloud?",
                primaryButtonTitle: Texts_BluetoothPeripheralsView.signOut,
                primaryAction: { [weak self] in
                    guard let self, self.ottaiAccountContext == context else { return }
                    self.ottaiCloudQueue.async {
                        guard OttaiRegistry.isCurrent(context) else { return }
                        _ = OttaiCloudClient.perform { OttaiCloudClient.logout() }
                        DispatchQueue.main.async { self.refresh() }
                    }
                },
                secondaryButtonTitle: Texts_Common.Cancel
            )
            return
        }

        let region = OttaiRegion.from(apiBase: OttaiRegistry.loadApiBase())
        if region.usesSms {
            requestOttaiPhoneNumber()
        } else {
            requestOttaiEmail(region: region)
        }
    }

    /// Email sign-in, asked in two steps because the shared text-entry route holds one field.
    func requestOttaiEmail(region: OttaiRegion) {
        guard let webBase = region.webBase else { return }

        presentTextEntryView(BluetoothPeripheralTextEntry(
            title: String(format: Texts_BluetoothPeripheralsView.signInToRegion, region.qualifiedDisplayName),
            message: "Enter your account email.",
            keyboardType: .emailAddress,
            textInputAutocapitalization: .never,
            text: OttaiRegistry.loadAccountLogin().isEmpty ? nil : OttaiRegistry.loadAccountLogin(),
            placeholder: "Email",
            actionTitle: Texts_Common.Ok,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] email in
                // The email screen is popped right before this handler. Pushing the password screen
                // in the same update leaves it half-built (no placeholder, field takes no input),
                // so push it after the pop animation.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
                    self?.requestOttaiPassword(email: email, webBase: webBase)
                }
            },
            actionIsEnabled: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty },
            inputValidator: nil
        ))
    }

    func requestOttaiPassword(email: String, webBase: String) {
        presentTextEntryView(BluetoothPeripheralTextEntry(
            title: Texts_BluetoothPeripheralsView.signIn,
            message: "Enter the password for \(email).",
            keyboardType: .default,
            textInputAutocapitalization: .never,
            text: nil,
            placeholder: "Password",
            actionTitle: Texts_Common.Ok,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] password in
                // Global commits the email and native session together after own-account validation.
                if webBase != OttaiConstants.webBaseOttai { OttaiRegistry.saveAccountLogin(email) }
                self?.runOttaiSignIn { OttaiCloudClient.mailLogin(email: email, password: password, webBase: webBase)?.ok == true }
            },
            actionIsEnabled: { !$0.isEmpty },
            inputValidator: nil,
            isSecureTextEntry: true
        ))
    }

    func requestOttaiPhoneNumber() {
        presentTextEntryView(BluetoothPeripheralTextEntry(
            title: "Sign in to China",
            message: "Enter your mobile number (China +86).",
            keyboardType: .phonePad,
            textInputAutocapitalization: .never,
            text: OttaiRegistry.loadAccountLogin().isEmpty ? nil : OttaiRegistry.loadAccountLogin(),
            placeholder: "Phone number",
            actionTitle: "Send code",
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] phone in
                self?.sendOttaiSmsCode(phone: phone)
            },
            actionIsEnabled: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty },
            inputValidator: nil
        ))
    }

    func sendOttaiSmsCode(phone: String) {
        setOttaiBusy("Sending code…")

        ottaiCloudQueue.async { [weak self] in
            let result = OttaiCloudClient.perform { OttaiCloudClient.requestSmsCode(phone: phone) }
            let requestId = result.value

            DispatchQueue.main.async {
                guard let self = self else { return }
                self.setOttaiBusy(nil)

                guard let requestId = requestId else {
                    self.showInfo(
                        title: Texts_BluetoothPeripheralsView.couldNotSendCode,
                        message: result.errorText.isEmpty ? "The server did not accept the number." : result.errorText
                    )
                    return
                }

                self.requestOttaiSmsCode(phone: phone, requestId: requestId)
            }
        }
    }

    func requestOttaiSmsCode(phone: String, requestId: String) {
        presentTextEntryView(BluetoothPeripheralTextEntry(
            title: Texts_BluetoothPeripheralsView.enterSMSCode,
            message: "Enter the verification code sent to \(phone).",
            keyboardType: .numberPad,
            textInputAutocapitalization: .never,
            text: nil,
            placeholder: "Code",
            actionTitle: Texts_Common.Ok,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] code in
                OttaiRegistry.saveAccountLogin(phone)
                self?.runOttaiSignIn { OttaiCloudClient.smsLogin(phone: phone, code: code, requestId: requestId)?.ok == true }
            },
            actionIsEnabled: { !$0.isEmpty },
            inputValidator: nil
        ))
    }

    /// Run the sign-in in the background, show the result, and rebuild the rows.
    func runOttaiSignIn(_ work: @escaping () -> Bool) {
        guard ottaiBusyMessage == nil else { return }
        setOttaiBusy("Signing in…")

        ottaiCloudQueue.async { [weak self] in
            let result = OttaiCloudClient.perform(work)
            let ok = result.value

            DispatchQueue.main.async {
                guard let self = self else { return }
                self.setOttaiBusy(nil)

                if !ok {
                    self.showInfo(
                        title: "Sign-in failed",
                        message: result.errorText.isEmpty ? "Check your credentials and region." : result.errorText
                    )
                }
            }
        }
    }

    var ottaiAccountContext: OttaiAccountContext {
        OttaiAccountContext(apiBase: OttaiRegistry.loadApiBase(), userId: OttaiRegistry.loadUserId(), login: OttaiRegistry.loadAccountLogin(), generation: OttaiRegistry.loadSessionGeneration())
    }


    /// The choice in account history is read-only. Always re-read the CURRENT cloud
    /// binding before offering a destructive action: a history row can be stale.
    func requestOttaiReleaseCurrentBinding(for ottai: Ottai) {
        guard ottaiBusyMessage == nil, ottaiIsSignedIn,
              OttaiRegistry.loadApiBase() == OttaiConstants.apiBaseGlobal,
              !ottai.isDeleted, (bluetoothPeripheral as? Ottai) === ottai else { return }
        let newID = ottaiCloudId(for: ottai)
        guard OttaiConstants.looksLikeMac(newID) else {
            showInfo(title: Texts_BluetoothPeripheralsView.newSensorIdRequired, message: Texts_BluetoothPeripheralsView.newSensorIdRequiredMsg)
            return
        }
        let context = ottaiAccountContext
        setOttaiBusy("Checking currently linked sensor…")
        ottaiCloudQueue.async { [weak self, weak ottai] in
            let result = OttaiCloudClient.perform {
                OttaiCloudClient.currentGlobalBinding(requestedContext: context)
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.setOttaiBusy(nil)
                guard let ottai, !ottai.isDeleted, (self.bluetoothPeripheral as? Ottai) === ottai,
                      self.ottaiAccountContext == context, self.ottaiCloudId(for: ottai) == newID else { return }
                switch result.value {
                case .failed:
                    self.showInfo(title: "Could not check cloud binding",
                                  message: result.errorText.isEmpty ? "The server did not verify the currently linked sensor. Nothing was unlinked." : result.errorText)
                case .unbound:
                    self.showInfo(title: Texts_BluetoothPeripheralsView.noSensorLinked, message: Texts_BluetoothPeripheralsView.noSensorLinkedMsg)
                case .bound(let previousID):
                    guard previousID != newID else {
                        self.showInfo(title: Texts_BluetoothPeripheralsView.thisSensorAlreadyLinked, message: String(format: Texts_BluetoothPeripheralsView.thisSensorIsAlreadyLinkedMsg, newID))
                        return
                    }
                    self.pendingAlert = BluetoothPeripheralDetailAlert(
                        title: Texts_BluetoothPeripheralsView.unlinkPreviousSensorQ,
                        message: "Ottai Global currently links \(previousID). New sensor: \(newID).\n\nUnlink ONLY if \(previousID) is no longer in use. The server may permanently mark it ended, prevent future pairing, and stop its cloud sharing. This action is not reversible here. xDrip will not send a Bluetooth stop command, delete saved keys, or activate \(newID).",
                        primaryButtonTitle: "Unlink \(previousID)",
                        primaryAction: { [weak self, weak ottai] in
                            guard let self, let ottai else { return }
                            self.confirmOttaiReleaseCurrentBinding(previousID: previousID, newID: newID,
                                                                   context: context, for: ottai)
                        },
                        secondaryButtonTitle: Texts_Common.Cancel
                    )
                }
            }
        }
    }

    private func confirmOttaiReleaseCurrentBinding(previousID: String, newID: String,
                                                   context: OttaiAccountContext, for ottai: Ottai) {
        guard ottaiBusyMessage == nil, !ottai.isDeleted,
              (bluetoothPeripheral as? Ottai) === ottai,
              ottaiAccountContext == context, ottaiCloudId(for: ottai) == newID,
              previousID != newID else { return }
        setOttaiBusy("Unlinking previous cloud sensor…")
        ottaiCloudQueue.async { [weak self, weak ottai] in
            let result = OttaiCloudClient.perform {
                OttaiCloudClient.releasePreviousGlobalBinding(
                    oldMac: previousID, newMac: newID, requestedContext: context)
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.setOttaiBusy(nil)
                guard let ottai, !ottai.isDeleted, (self.bluetoothPeripheral as? Ottai) === ottai,
                      self.ottaiAccountContext == context, self.ottaiCloudId(for: ottai) == newID else { return }
                switch result.value {
                case .released, .alreadyUnbound:
                    self.showInfo(title: Texts_BluetoothPeripheralsView.previousSensorUnlinked, message: String(format: Texts_BluetoothPeripheralsView.previousSensorUnlinkedMsg, previousID, newID))
                case .currentSensor:
                    self.showInfo(title: Texts_BluetoothPeripheralsView.cannotUnlinkCurrentSensor, message: Texts_BluetoothPeripheralsView.cannotUnlinkCurrentSensorMsg)
                case .bindingChanged(let current):
                    self.showInfo(title: Texts_BluetoothPeripheralsView.cloudBindingChanged, message: String(format: Texts_BluetoothPeripheralsView.cloudBindingChangedMsg, current))
                case .stillBound:
                    self.showInfo(title: "Sensor still linked",
                                  message: result.errorText.isEmpty
                                      ? "Ottai Global still reports \(previousID) as linked. No other unlink reason was tried and no additional request was sent."
                                      : result.errorText + "\n\nNo other unlink reason was tried. The cloud binding remains in place.")
                case .unverified:
                    self.showInfo(title: Texts_BluetoothPeripheralsView.unlinkNotVerified, message: Texts_BluetoothPeripheralsView.unlinkNotVerifiedMsg)
                case .failed:
                    self.showInfo(title: "Unlink failed",
                                  message: result.errorText.isEmpty ? "The current account binding could not be verified. No unlink request was sent." : result.errorText)
                }
                self.refresh()
            }
        }
    }

    func requestOttaiAccountSensor(for ottai: Ottai) {
        guard ottaiIsSignedIn, ottaiBusyMessage == nil else { return }
        let context = ottaiAccountContext
        setOttaiBusy("Loading sensors…")
        ottaiCloudQueue.async { [weak self] in
            let result = OttaiCloudClient.accountSensors()
            DispatchQueue.main.async {
                guard let self else { return }
                self.setOttaiBusy(nil)
                guard self.ottaiIsSignedIn, context == self.ottaiAccountContext else {
                    self.showInfo(title: Texts_BluetoothPeripheralsView.accountChanged, message: Texts_BluetoothPeripheralsView.accountChangedMsg)
                    return
                }
                switch result {
                case .failure(let error):
                    if (error as? OttaiAccountSensorsError)?.requiresSignIn == true {
                        // Local account credentials only; cached BLE materials and sensor bindings stay intact.
                        OttaiRegistry.clearAccountSession()
                        self.refresh()
                        self.pendingAlert = BluetoothPeripheralDetailAlert(
                            title: Texts_BluetoothPeripheralsView.signInAgain,
                            message: "The server no longer accepts this account session. Sign in again for the selected region. Your sensor and its Bluetooth keys are unchanged.",
                            primaryButtonTitle: Texts_BluetoothPeripheralsView.signInAgain,
                            primaryAction: { [weak self] in
                                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { self?.requestOttaiAccount() }
                            },
                            secondaryButtonTitle: Texts_Common.Cancel
                        )
                    } else {
                        self.showInfo(title: "Could not load sensors", message: error.localizedDescription)
                    }
                case .success(let snapshot):
                    guard !snapshot.sensors.isEmpty else {
                        self.showInfo(title: "No sensors in account", message: snapshot.note + " You can still enter the Cloud ID manually.")
                        return
                    }
                    let selected = snapshot.sensors.firstIndex { $0.mac == OttaiAccountSensors.canonicalMAC(self.ottaiCloudId(for: ottai)) }
                    self.presentSelectionListView(BluetoothPeripheralSelectionList(
                        title: Texts_BluetoothPeripheralsView.chooseSensorFromAccount, explanation: snapshot.note,
                        data: snapshot.sensors.map(\.title), selectedRow: selected ?? -1
                    ) { [weak self] index in
                        guard let self, snapshot.sensors.indices.contains(index), self.ottaiIsSignedIn else { return }
                        self.saveOttaiSensorID(snapshot.sensors[index].mac, for: ottai, context: context)
                    })
                }
            }
        }
    }

    /// Choosing an ID changes only this card; cloud binding and activation stay intact.
    func saveOttaiSensorID(_ proposed: String, for ottai: Ottai, context: OttaiAccountContext) {
        guard !ottai.isDeleted, ottaiBusyMessage == nil,
              (bluetoothPeripheral as? Ottai) === ottai else { return }
        do {
            let oldID = ottaiCloudId(for: ottai)
            guard let newID = try OttaiAccountSensors.selectedMAC(proposed, old: oldID,
                    requested: context, current: ottaiAccountContext,
                    connectionEnabled: ottai.blePeripheral.shouldconnect) else { return }
            if OttaiConstants.looksLikeMac(oldID) {
                pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_BluetoothPeripheralsView.changeSensorQ,
                    message: "Switch from \(oldID) to \(newID)? The current sensor will keep running. Its cloud binding and saved activation state will stay in place.",
                    primaryButtonTitle: Texts_BluetoothPeripheralsView.changeSensor,
                    primaryAction: { [weak self, weak ottai] in
                        guard let self, let ottai else { return }
                        self.changeOttaiSensor(from: oldID, to: newID, for: ottai, context: context)
                    },
                    secondaryButtonTitle: Texts_Common.Cancel
                )
            } else {
                changeOttaiSensor(from: oldID, to: newID, for: ottai, context: context)
            }
        } catch {
            showInfo(title: "Could not select sensor", message: error.localizedDescription)
        }
    }

    func requestOttaiCloudId(for ottai: Ottai) {
        guard ottaiBusyMessage == nil else { return }
        let oldID = ottaiCloudId(for: ottai)
        let context = ottaiAccountContext
        var entry = BluetoothPeripheralTextEntry(
            title: oldID.isEmpty ? "Add sensor" : Texts_BluetoothPeripheralsView.changeSensor,
            message: "Enter the 12-character sensor ID from the box. You can also paste its QR code text or scan the box code.",
            keyboardType: .asciiCapable,
            textInputAutocapitalization: .never,
            text: nil,
            placeholder: "e.g. 6CA04230E260",
            actionTitle: "Continue",
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self, weak ottai] entered in
                guard let self, let ottai, self.ottaiBusyMessage == nil,
                      self.ottaiAccountContext == context,
                      self.ottaiCloudId(for: ottai) == oldID else { return }
                let newID = OttaiConstants.sensorIdFromBox(entered)
                    ?? OttaiConstants.extractMacFromQr(entered)
                    ?? OttaiConstants.canonicalSensorId(entered)
                guard OttaiConstants.looksLikeMac(newID) else {
                    self.showInfo(title: Texts_BluetoothPeripheralsView.invalidSensorId, message: Texts_BluetoothPeripheralsView.invalidSensorIdMsg)
                    return
                }
                self.saveOttaiSensorID(newID, for: ottai, context: context)
            },
            actionIsEnabled: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty },
            inputValidator: nil
        )
        entry.showsBoxScanner = true
        presentTextEntryView(entry)
    }

    private func changeOttaiSensor(from oldID: String, to newID: String, for ottai: Ottai,
                                   context: OttaiAccountContext) {
        guard ottaiBusyMessage == nil, !ottai.isDeleted,
              (bluetoothPeripheral as? Ottai) === ottai, ottaiCloudId(for: ottai) == oldID else { return }
        do {
            guard let selected = try OttaiAccountSensors.selectedMAC(newID, old: oldID,
                    requested: context, current: ottaiAccountContext,
                    connectionEnabled: ottai.blePeripheral.shouldconnect) else { return }
            // A freshly scanned card already identifies its physical sensor. Preserve
            // that selection when entering its first ID; discard it only on replacement.
            if OttaiConstants.looksLikeMac(oldID) { forgetOttaiBleAddress(for: ottai) }
            ottai.ottaiSensorId = selected
            coreDataManager.saveChanges()
            refresh()
        } catch {
            showInfo(title: "Could not select sensor", message: error.localizedDescription)
        }
    }

    func requestOttaiFetchMaterials(for ottai: Ottai) {
        guard ottaiBusyMessage == nil else { return }
        if ottaiTransmitter(for: ottai)?.isPreparingOrActivating == true {
            showInfo(title: Texts_BluetoothPeripheralsView.sensorSetupInProgress, message: Texts_BluetoothPeripheralsView.sensorSetupIsInProgressMsg); return
        }
        let sensorId = ottaiCloudId(for: ottai)

        guard !sensorId.isEmpty else {
            showInfo(title: Texts_BluetoothPeripheralsView.cloudIdNeeded, message: Texts_BluetoothPeripheralsView.cloudIdNeededMsg)
            return
        }

        guard ottaiIsSignedIn else {
            showInfo(title: Texts_BluetoothPeripheralsView.notSignedIn, message: Texts_BluetoothPeripheralsView.notSignedInMsg)
            return
        }
        guard OttaiRegistry.loadApiBase() != OttaiConstants.apiBaseGlobal || OttaiRegistry.loadSessionProfile() == .globalPhone else {
            showInfo(title: Texts_BluetoothPeripheralsView.globalSignInRequired, message: Texts_BluetoothPeripheralsView.globalSignInRequiredMsg)
            return
        }

        fetchOttaiMaterials(sensorId: sensorId, for: ottai)
    }

    /// Fetches and saves the sensor's cloud keys. The Syai cloud allows only one bound
    /// sensor per account: if another one is still bound, this offers to release it and
    /// try again, instead of just showing Texts_BluetoothPeripheralsView.fetchFailed.
    private func fetchOttaiMaterials(sensorId: String, for ottai: Ottai, busyMessage: String = "Fetching sensor…") {
        setOttaiBusy(busyMessage)
        let context = ottaiAccountContext

        ottaiCloudQueue.async { [weak self] in
            let result = OttaiCloudClient.perform { OttaiCloudClient.fetchAndSaveMaterials(cloudId: sensorId, requestedContext: context) }
            let outcome = result.value
            let failureCode = result.failure?.code ?? ""
            let failureText = result.errorText

            DispatchQueue.main.async {
                guard let self = self else { return }
                self.setOttaiBusy(nil)
                guard context == self.ottaiAccountContext, !ottai.isDeleted,
                      self.bluetoothPeripheral?.blePeripheral.objectID == ottai.blePeripheral.objectID,
                      OttaiConstants.canonicalSensorId(ottai.ottaiSensorId) == sensorId else { return }

                guard !ottai.isDeleted, self.ottaiCloudId(for: ottai) == sensorId else { return }
                if outcome == .saved || outcome == .readyForServerActivation {
                    self.recreateOttaiTransmitterIfMaterialsReady(for: ottai)
                } else if failureCode.caseInsensitiveCompare(OttaiCloudClient.bizAlreadyBinding) == .orderedSame {
                    self.offerToUnbindPreviousSensor(newCloudId: sensorId, for: ottai)
                } else {
                    self.showInfo(
                        title: Texts_BluetoothPeripheralsView.fetchFailed,
                        message: failureText.isEmpty ? "No materials for this Cloud ID on this account." : failureText
                    )
                }

                self.refresh()
            }
        }
    }

    /// The account already has a different sensor bound (server error AppUser_AlreadyBinding).
    /// Finds which one that is and asks the user before releasing it — unbinding is not
    /// reversible from here.
    private func offerToUnbindPreviousSensor(newCloudId: String, for ottai: Ottai) {
        setOttaiBusy("Checking the account…")
        let context = ottaiAccountContext
        ottaiCloudQueue.async { [weak self] in
            guard OttaiRegistry.isCurrent(context) else { return }
            let bound = OttaiCloudClient.perform { OttaiCloudClient.getBindDevice() }.value

            DispatchQueue.main.async {
                guard let self = self else { return }
                self.setOttaiBusy(nil)
                guard context == self.ottaiAccountContext, !ottai.isDeleted,
                      OttaiConstants.canonicalSensorId(ottai.ottaiSensorId) == newCloudId else { return }

                guard let bound = bound, !bound.mac.isEmpty else {
                    self.showInfo(title: Texts_BluetoothPeripheralsView.sensorAlreadyBound, message: Texts_BluetoothPeripheralsView.sensorAlreadyBoundMsg)
                    return
                }

                guard !ottai.isDeleted, self.ottaiCloudId(for: ottai) == newCloudId else { return }
                let boundId = OttaiConstants.canonicalSensorId(bound.mac)
                guard boundId != newCloudId else {
                    self.showInfo(title: Texts_BluetoothPeripheralsView.sensorSetupIncomplete, message: Texts_BluetoothPeripheralsView.sensorSetupIncompleteMsg)
                    return
                }
                self.pendingAlert = BluetoothPeripheralDetailAlert(
                    title: "Sensor already bound",
                    message: "The cloud account is linked to \(boundId). Release it to set up \(newCloudId)? Only continue if you have finished using \(boundId). Cloud sharing for it may stop. This cannot be undone here.",
                    primaryButtonTitle: "Unbind and retry",
                    primaryAction: { [weak self] in
                        guard let self, self.ottaiAccountContext == context else { return }
                        self.unbindPreviousSensorAndRetryFetch(oldMac: boundId, newCloudId: newCloudId, for: ottai)
                    },
                    secondaryButtonTitle: Texts_Common.Cancel
                )
            }
        }
    }

    private func unbindPreviousSensorAndRetryFetch(oldMac: String, newCloudId: String, for ottai: Ottai) {
        guard ottaiBusyMessage == nil, !ottai.isDeleted, ottaiCloudId(for: ottai) == newCloudId,
              oldMac != newCloudId else { return }
        setOttaiBusy("Unbinding \(oldMac)…")
        let context = ottaiAccountContext
        ottaiCloudQueue.async { [weak self] in
            guard OttaiRegistry.isCurrent(context) else { return }
            let result = OttaiCloudClient.perform { () -> Bool in
                guard case .thisSensor? = OttaiCloudClient.bindState(mac: oldMac),
                      OttaiRegistry.isCurrent(context) else { return false }
                return OttaiCloudClient.unbind(mac: oldMac)
            }
            let unbound = result.value
            // Give the server a moment to release the old binding before the next fetch.
            if unbound { usleep(1_000_000) }

            DispatchQueue.main.async {
                guard let self = self else { return }
                guard context == self.ottaiAccountContext, !ottai.isDeleted,
                      OttaiConstants.canonicalSensorId(ottai.ottaiSensorId) == newCloudId else {
                    self.setOttaiBusy(nil)
                    return
                }
                if unbound {
                    self.fetchOttaiMaterials(sensorId: newCloudId, for: ottai)
                } else {
                    self.setOttaiBusy(nil)
                    self.showInfo(
                        title: Texts_BluetoothPeripheralsView.unbindFailed,
                        message: result.errorText.isEmpty ? "Could not unbind \(oldMac). Try again, or unbind it in the Syai app." : result.errorText
                    )
                    self.refresh()
                }
            }
        }
    }

    func requestOttaiNFCWake(for ottai: Ottai) {
        let context = ottaiAccountContext
        let sensorID = ottaiCloudId(for: ottai), bluetoothID = ottai.blePeripheral.address
        let screenID = ottaiNFCWakeScreenID
        ottaiNFCWakeMessage = "Opening the NFC field session…"
        ottaiNFCWake.start(apiBase: context.apiBase, isOwnerCurrent: { [weak self, weak ottai] in
            guard let self, let ottai else { return false }
            return self.ottaiNFCWakeScreenID == screenID && !ottai.isDeleted && (self.bluetoothPeripheral as? Ottai) === ottai
                && self.ottaiAccountContext == context && self.ottaiCloudId(for: ottai) == sensorID
                && ottai.blePeripheral.address == bluetoothID
        }, onReaderReady: { [weak self, weak ottai] in
            guard let self, let ottai, self.ottaiNFCWakeScreenID == screenID,
                  !ottai.isDeleted, (self.bluetoothPeripheral as? Ottai) === ottai, self.ottaiAccountContext == context,
                  self.ottaiCloudId(for: ottai) == sensorID, ottai.blePeripheral.address == bluetoothID else { return }
            self.ottaiNFCWakeMessage = "NFC reader ready. Hold iPhone near the sensor; its wake and identity are not verified."
            self.refresh()
        }, completion: { [weak self, weak ottai] outcome in
            guard let self, let ottai, self.ottaiNFCWakeScreenID == screenID,
                  !ottai.isDeleted, (self.bluetoothPeripheral as? Ottai) === ottai, self.ottaiAccountContext == context,
                  self.ottaiCloudId(for: ottai) == sensorID, ottai.blePeripheral.address == bluetoothID else { return }
            self.ottaiNFCWakeMessage = outcome.message
            self.refresh()
            self.showInfo(title: "NFC wake", message: outcome.message)
        })
        refresh()
    }

    func canPrepareNewOttaiGlobalSensor(for ottai: Ottai) -> Bool {
        let id = ottaiCloudId(for: ottai)
        return OttaiNewSensorPreparationPolicy.shouldOffer(
            apiBase: OttaiRegistry.loadApiBase(), signedIn: ottaiIsSignedIn,
            hasKeys: OttaiRegistry.loadMaterials(sensorId: id).authKeys != nil,
            bootstrapPending: OttaiRegistry.isV3CredentialBootstrapPending(id),
            step: ottaiSetupStep(for: ottai)
        )
    }

    func requestOttaiNewSensorPreparation(for ottai: Ottai) {
        guard ottaiBusyMessage == nil, !ottai.isDeleted,
              (bluetoothPeripheral as? Ottai) === ottai,
              canPrepareNewOttaiGlobalSensor(for: ottai) else { return }
        guard OttaiRegistry.loadSessionProfile() == .globalPhone else {
            showInfo(title: Texts_BluetoothPeripheralsView.globalSignInRequired, message: Texts_BluetoothPeripheralsView.globalSignInRequiredMsg2)
            return
        }
        let context = ottaiAccountContext
        let sensorID = ottaiCloudId(for: ottai)
        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_BluetoothPeripheralsView.prepareNewSensorQ,
            message: "Check new sensor \(sensorID) with your Global account? Use this for a new unused sensor. This check does not activate it or release another sensor. You will connect to the sensor and confirm activation separately.",
            primaryButtonTitle: "Prepare sensor",
            primaryAction: { [weak self, weak ottai] in
                guard let self, let ottai, !ottai.isDeleted,
                      (self.bluetoothPeripheral as? Ottai) === ottai,
                      self.ottaiBusyMessage == nil, self.ottaiAccountContext == context,
                      self.ottaiCloudId(for: ottai) == sensorID,
                      self.canPrepareNewOttaiGlobalSensor(for: ottai) else { return }
                self.checkOttaiActivationBootstrap(for: ottai, sensorID: sensorID, continueToActivation: false)
            },
            secondaryButtonTitle: Texts_Common.Cancel
        )
    }

    private func checkOttaiActivationBootstrap(for ottai: Ottai, sensorID: String,
                                               continueToActivation: Bool = true) {
        guard [OttaiConstants.apiBase, OttaiConstants.apiBaseGlobal].contains(OttaiRegistry.loadApiBase()) else {
            showInfo(title: Texts_BluetoothPeripheralsView.bluetoothMaterialsRequired, message: Texts_BluetoothPeripheralsView.bluetoothMaterialsRequiredMsg); return
        }
        let context = ottaiAccountContext
        setOttaiBusy("Checking the new sensor…")
        ottaiCloudQueue.async { [weak self, weak ottai] in
            let result = OttaiCloudClient.perform { OttaiCloudClient.checkActivationBootstrap(mac: sensorID, requestedContext: context) }
            let checked = result.value
            let failure = result.errorText
            DispatchQueue.main.async {
                guard let self else { return }
                self.setOttaiBusy(nil)
                guard let ottai, !ottai.isDeleted, self.ottaiAccountContext == context,
                      self.ottaiCloudId(for: ottai) == sensorID else { return }
                guard checked else {
                    if result.failure?.code.caseInsensitiveCompare(OttaiCloudClient.bizAlreadyBinding) == .orderedSame
                        && context.apiBase == OttaiConstants.apiBaseGlobal {
                        self.pendingAlert = BluetoothPeripheralDetailAlert(
                            title: Texts_BluetoothPeripheralsView.anotherCloudSensorIsLinked,
                            message: "Ottai Global reports another sensor still linked to this account (AppUser_AlreadyBinding). Review its ID before releasing it. No new sensor activation or unbinding has occurred.",
                            primaryButtonTitle: "Review linked sensor",
                            primaryAction: { [weak self, weak ottai] in
                                guard let self, let ottai, self.ottaiAccountContext == context,
                                      self.ottaiCloudId(for: ottai) == sensorID else { return }
                                self.requestOttaiReleaseCurrentBinding(for: ottai)
                            },
                            secondaryButtonTitle: Texts_Common.Cancel
                        )
                    } else {
                        self.showInfo(title: "New sensor check failed", message: failure.isEmpty ? "The server did not provide verified preparation metadata. No sensor commands were sent." : failure)
                    }
                    return
                }
                self.recreateOttaiTransmitterIfMaterialsReady(for: ottai)
                if continueToActivation {
                    self.requestOttaiActivation(for: ottai)
                } else {
                    self.showInfo(title: Texts_BluetoothPeripheralsView.newSensorChecked, message: Texts_BluetoothPeripheralsView.newSensorCheckedMsg)
                    self.refresh()
                }
            }
        }
    }

    func requestOttaiLifetimeExtension(for ottai: Ottai) {
        guard let transmitter = ottaiTransmitter(for: ottai), transmitter.sensorCommandStatus == 3,
              ottai.blePeripheral.shouldconnect else {
            showInfo(title: Texts_BluetoothPeripheralsView.connectToActiveSensor, message: Texts_BluetoothPeripheralsView.connectToTheActiveSensorMsg); return
        }
        let sensorID = ottaiCloudId(for: ottai)
        let account = ottaiAccountContext
        let pending = OttaiRegistry.hasLifetimeIntent(sensorID)
        pendingAlert = BluetoothPeripheralDetailAlert(
            title: pending ? "Read lifetime request result" : "Request 30 days total",
            message: pending
                ? "Read the previous lifetime request result without sending another write."
                : "Request a total lifetime of 30 days from this sensor's original activation. This does not add 30 more days. The app will read the parameter back and check that the sensor remains active. Actual measurement beyond the original expiry is unverified. No activation or clock reset is sent.",
            primaryButtonTitle: pending ? "Read result" : "Request and verify",
            primaryAction: { [weak self] in
                guard let self, self.ottaiAccountContext == account, !ottai.isDeleted,
                      self.ottaiCloudId(for: ottai) == sensorID, self.ottaiTransmitter(for: ottai) === transmitter else { return }
                transmitter.extendActiveSensorLifetime()
                self.refresh()
            },
            secondaryButtonTitle: Texts_Common.Cancel)
    }

    func requestOttaiActivation(for ottai: Ottai) {
        guard ottaiBusyMessage == nil, canActivateCurrentPeripheral() else { return }
        // Like Android's Advanced "Activate", this sends the activation on request. A running
        // or ended sensor never gets one; the transmitter refuses those too.
        let status = ottaiTransmitter(for: ottai)?.sensorCommandStatus ?? -1

        // A repeated activation ended two working sensors: the RTC was rewritten, the lifetime
        // write came back "invalid handle", and the sensor reported "ended" on the next
        // connection. A warning with a countdown was still tapped through, so there is no
        // "force" any more, only this explanation.
        if status == 3 {
            showInfo(title: Texts_BluetoothPeripheralsView.sensorIsActive, message: Texts_BluetoothPeripheralsView.sensorIsAlreadyActiveMsg)
            return
        }
        // An ended sensor cannot be started again: the sensor refused every try in the logs
        // we have. Showing the button would only invite more useless tries.
        if status >= 4 {
            showInfo(title: Texts_BluetoothPeripheralsView.sensorHasEnded, message: Texts_BluetoothPeripheralsView.sensorHasEndedMsg)
            return
        }

        let sensorID = ottaiCloudId(for: ottai)
        guard OttaiConstants.looksLikeMac(sensorID) else {
            showInfo(title: Texts_BluetoothPeripheralsView.cloudIdNeeded, message: Texts_BluetoothPeripheralsView.cloudIdNeededMsg2)
            return
        }
        guard ottaiIsSignedIn else {
            showInfo(title: Texts_BluetoothPeripheralsView.signInRequired, message: Texts_BluetoothPeripheralsView.signInRequiredMsg)
            return
        }
        guard OttaiRegistry.loadApiBase() != OttaiConstants.apiBaseGlobal || OttaiRegistry.loadSessionProfile() == .globalPhone else {
            showInfo(title: Texts_BluetoothPeripheralsView.globalSignInRequired, message: Texts_BluetoothPeripheralsView.globalSignInRequiredMsg3)
            return
        }
        guard OttaiRegistry.loadMaterials(sensorId: sensorID).authKeys != nil
                || OttaiRegistry.isV3CredentialBootstrapPending(sensorID) else {
            checkOttaiActivationBootstrap(for: ottai, sensorID: sensorID)
            return
        }
        guard ottai.blePeripheral.shouldconnect, UUID(uuidString: ottai.blePeripheral.address) != nil,
              let transmitter = ottaiTransmitter(for: ottai) else {
            showInfo(title: Texts_BluetoothPeripheralsView.connectFirst, message: Texts_BluetoothPeripheralsView.connectFirstMsg)
            return
        }
        guard ottaiSetupStep(for: ottai) == .activate else { return }
        let context = ottaiAccountContext

        let syaiOpaque = OttaiRegion.isSyaiFamily(context.apiBase)
            && OttaiRegistry.loadMaterials(sensorId: sensorID).authKeys == nil
        let lifetimeDetail = syaiOpaque
            ? "The Syai server defines this sensor's lifetime. This compatibility flow does not request 30 days or verify that duration by read-back."
            : "The app requests up to 30 days total and requires a matching lifetime read-back before activation. A rejected request may use a shorter supported duration."
        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_BluetoothPeripheralsView.activateSensor,
            message: "Start sensor \(sensorID)?\nBluetooth: \(ottai.blePeripheral.name)\n\(ottai.blePeripheral.address)\n\nCheck this is the new sensor and put it on before continuing. Activation starts its lifetime and cannot be undone. \(lifetimeDetail) Warmup is at least \(Int((max(OttaiConstants.warmupSuppressMs, OttaiRegistry.loadMaterials(sensorId: sensorID).preheatPeriodMs) + 59_999) / 60_000)) minutes.",
            primaryButtonTitle: "Activate",
            primaryAction: { [weak self] in
                guard let self = self else { return }
                guard self.ottaiAccountContext == context, !ottai.isDeleted,
                      self.ottaiBusyMessage == nil, self.canActivateCurrentPeripheral(),
                      self.ottaiSetupStep(for: ottai) == .activate,
                      self.ottaiCloudId(for: ottai) == sensorID,
                      self.ottaiTransmitter(for: ottai) === transmitter else { return }
                transmitter.startSensor(sensorCode: nil, startDate: Date())
                self.refresh()
            },
            secondaryButtonTitle: Texts_Common.Cancel
        )
    }

    func showOttaiUploadStatus() {
        let status = OttaiRegistry.loadCloudUploadStatus()
        let message = OttaiCloudUploader.unavailableReason()
            ?? (status.isEmpty ? "Nothing uploaded yet. Readings are sent a few seconds after the sensor delivers them." : status)

        showInfo(title: Texts_BluetoothPeripheralsView.uploadToSyaiCloud, message: message)
    }

    /// The transmitter reads the cloud id and the keys only when it is created. A running one never
    /// sees keys entered later; it just stays connected and does nothing. So we replace it: the
    /// manager disconnects and drops the old one (its slot is cleared a moment later), then we
    /// connect again and the new one logs in with the new keys.
    func recreateOttaiTransmitterIfMaterialsReady(for ottai: Ottai) {
        guard let manager = bluetoothPeripheralManager else { return }

        let sensorId = ottaiCloudId(for: ottai)
        let waitsForServer = OttaiRegistry.isV3CredentialBootstrapPending(sensorId) || OttaiRegistry.loadPendingBind(sensorId) > 0
        guard !sensorId.isEmpty, OttaiRegistry.loadMaterials(sensorId: sensorId).authKeys != nil || waitsForServer else { return }

        manager.setBluetoothTransmitterToNil(forBluetoothPeripheral: ottai)

        guard ottai.blePeripheral.shouldconnect else { return }

        let context = ottaiAccountContext
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self, weak ottai] in
            guard let self, let ottai, !ottai.isDeleted,
                  (self.bluetoothPeripheral as? Ottai) === ottai,
                  self.ottaiAccountContext == context,
                  self.ottaiCloudId(for: ottai) == sensorId,
                  ottai.blePeripheral.shouldconnect else { return }
            self.bluetoothPeripheralManager?.connect(to: ottai)
        }
    }

    /// The stored BLE address belongs to the physical sensor, not to the cloud id. After
    /// a Cloud ID change it would still point to the old sensor, and the app would keep
    /// connecting there with the new keys (login fails with a bad device signature). So
    /// forget it: drop the transmitter, clear the address, and let the next connect scan
    /// for the sensor that matches the new keys.
    func forgetOttaiBleAddress(for ottai: Ottai) {
        guard let manager = bluetoothPeripheralManager else { return }
        trace("Ottai cloud id changed — forgetting stored BLE address %{public}@ so the app scans for the new sensor", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info, ottai.blePeripheral.address)
        manager.getBluetoothTransmitter(for: ottai, createANewOneIfNecesssary: false)?.disconnectAndForget()
        manager.setBluetoothTransmitterToNil(forBluetoothPeripheral: ottai)
        ottai.blePeripheral.address = ""
        coreDataManager.saveChanges()
    }

    func setOttaiBusy(_ message: String?) {
        ottaiBusyMessage = message
        refresh()
    }
}

private struct BluetoothPeripheralScanPreparationNotice {
    let title: String
    let message: String
}

private extension BluetoothPeripheralType {
    var scanPreparationNotice: BluetoothPeripheralScanPreparationNotice? {
        switch self {
        case .Libre2Type, .Libre2Gen2Type:
            return BluetoothPeripheralScanPreparationNotice(
                title: Texts_BluetoothPeripheralView.libre2ScanNoticeTitle,
                message: Texts_BluetoothPeripheralView.libre2ScanNoticeMessage
            )

        case .MedtrumTouchCareNanoType:
            return BluetoothPeripheralScanPreparationNotice(
                title: Texts_BluetoothPeripheralView.medtrumNanoPumpScanNoticeTitle,
                message: Texts_BluetoothPeripheralView.medtrumNanoPumpScanNoticeMessage
            )

        default:
            return nil
        }
    }
}

// MARK: - M5Stack / M5StickC

private extension BluetoothPeripheralDetailState {
    func makeM5StackSections(bluetoothPeripheral: BluetoothPeripheral, includesSpecificM5StackSection: Bool) -> [BluetoothPeripheralDetailSection] {
        guard let m5Stack = bluetoothPeripheral as? M5Stack else { return [] }

        var sections = [
            BluetoothPeripheralDetailSection(
                id: "m5-common",
                title: "M5",
                rows: makeM5CommonRows(m5Stack: m5Stack, isM5StickC: !includesSpecificM5StackSection)
            )
        ]

        if includesSpecificM5StackSection {
            sections.append(BluetoothPeripheralDetailSection(
                id: "m5-stack-specific",
                title: "M5Stack",
                rows: makeM5StackSpecificRows(m5Stack: m5Stack)
            ))
        }

        return sections
    }

    func makeM5CommonRows(m5Stack: M5Stack, isM5StickC: Bool) -> [BluetoothPeripheralDetailRow] {
        [
            row(
                id: "m5-help",
                title: isM5StickC ? Texts_M5StackView.m5StickCSoftWhereHelpCellText : Texts_M5StackView.m5StackSoftWhereHelpCellText,
                showsDisclosure: true,
                action: { [weak self] in
                    let url = isM5StickC ? ConstantsM5Stack.githubURLM5StickC : ConstantsM5Stack.githubURLM5Stack
                    self?.showInfo(title: Texts_HomeView.info, message: Texts_M5StackView.m5StackSoftWareHelpText + " " + url)
                }
            ),
            row(id: "m5-password", title: Texts_Common.password, detail: m5Stack.blepassword),
            row(
                id: "m5-text-color",
                title: Texts_SettingsView.m5StackTextColor,
                detail: m5TextColorText(m5Stack: m5Stack),
                showsDisclosure: true,
                action: { [weak self] in
                    self?.requestM5TextColor(m5Stack: m5Stack)
                }
            ),
            row(
                id: "m5-background-color",
                title: Texts_SettingsView.m5StackbackGroundColor,
                detail: m5BackgroundColorText(m5Stack: m5Stack),
                showsDisclosure: true,
                action: { [weak self] in
                    self?.requestM5BackgroundColor(m5Stack: m5Stack)
                }
            ),
            row(
                id: "m5-rotation",
                title: Texts_SettingsView.m5StackRotation,
                detail: m5StackRotationStrings[Int(m5Stack.rotation)],
                showsDisclosure: true,
                action: { [weak self] in
                    self?.requestM5Rotation(m5Stack: m5Stack)
                }
            )
        ]
    }

    func makeM5StackSpecificRows(m5Stack: M5Stack) -> [BluetoothPeripheralDetailRow] {
        let historyAction = batteryHistoryAction(requireExistingHistory: true)

        var rows = [
            row(
                id: "m5-battery-level",
                title: Texts_BluetoothPeripheralsView.batteryLevel,
                detail: m5Stack.batteryLevel > 0 ? m5Stack.batteryLevel.description + " %" : "",
                detailSymbol: batterySymbol(percent: m5Stack.batteryLevel),
                showsDisclosure: historyAction != nil,
                action: historyAction
            )
        ]

        rows.append(contentsOf: [
            row(
                id: "m5-brightness",
                title: Texts_SettingsView.m5StackBrightness,
                detail: m5StackBrightnessStrings[Int(m5Stack.brightness / 10)],
                showsDisclosure: true,
                action: { [weak self] in
                    self?.requestM5Brightness(m5Stack: m5Stack)
                }
            ),
            row(
                id: "m5-power-off",
                title: Texts_M5StackView.powerOff,
                showsDisclosure: true,
                action: { [weak self] in
                    self?.requestM5PowerOff(m5Stack: m5Stack)
                }
            )
        ])
        return rows
    }

    func m5TextColorText(m5Stack: M5Stack) -> String {
        if let textColor = M5StackColor(forUInt16: UInt16(m5Stack.textcolor)) {
            return textColor.description
        }

        return UserDefaults.standard.m5StackTextColor?.description ?? ConstantsM5Stack.defaultTextColor.description
    }

    func m5BackgroundColorText(m5Stack: M5Stack) -> String {
        M5StackColor(forUInt16: UInt16(m5Stack.backGroundColor))?.description ?? ConstantsM5Stack.defaultBackGroundColor.description
    }

    func requestM5TextColor(m5Stack: M5Stack) {
        let colors = M5StackColor.allCases
        let data = colors.map { $0.description }
        let selectedRow = M5StackColor(forUInt16: UInt16(m5Stack.textcolor)).flatMap { data.firstIndex(of: $0.description) } ?? UserDefaults.standard.m5StackTextColor.flatMap { data.firstIndex(of: $0.description) }

        presentSelectionListView(BluetoothPeripheralSelectionList(title: Texts_SettingsView.m5StackTextColor, data: data, selectedRow: selectedRow) { [weak self] index in
            self?.setM5TextColor(colors[index], selectedRow: selectedRow, selectedIndex: index, m5Stack: m5Stack)
        })
    }

    func requestM5BackgroundColor(m5Stack: M5Stack) {
        let colors = M5StackColor.allCases
        let data = colors.map { $0.description }
        let selectedRow = M5StackColor(forUInt16: UInt16(m5Stack.backGroundColor)).flatMap { data.firstIndex(of: $0.description) } ?? data.firstIndex(of: ConstantsM5Stack.defaultBackGroundColor.description)

        presentSelectionListView(BluetoothPeripheralSelectionList(title: Texts_SettingsView.m5StackbackGroundColor, data: data, selectedRow: selectedRow) { [weak self] index in
            self?.setM5BackgroundColor(colors[index], selectedRow: selectedRow, selectedIndex: index, m5Stack: m5Stack)
        })
    }

    func requestM5Rotation(m5Stack: M5Stack) {
        let selectedRow = Int(m5Stack.rotation)

        presentSelectionListView(BluetoothPeripheralSelectionList(title: Texts_SettingsView.m5StackRotation, data: m5StackRotationStrings, selectedRow: selectedRow) { [weak self] index in
            self?.setM5Rotation(index, selectedRow: selectedRow, m5Stack: m5Stack)
        })
    }

    func requestM5Brightness(m5Stack: M5Stack) {
        let selectedRow = Int(m5Stack.brightness / 10)

        presentSelectionListView(BluetoothPeripheralSelectionList(title: Texts_SettingsView.m5StackBrightness, data: m5StackBrightnessStrings, selectedRow: selectedRow) { [weak self] index in
            self?.setM5Brightness(index, selectedRow: selectedRow, m5Stack: m5Stack)
        })
    }

    func requestM5PowerOff(m5Stack: M5Stack) {
        guard let m5StackBluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: m5Stack, createANewOneIfNecesssary: false) as? M5StackBluetoothTransmitter,
              m5StackBluetoothTransmitter.getConnectionStatus() == .connected
        else {
            pendingAlert = BluetoothPeripheralDetailAlert(title: Texts_Common.warning, message: Texts_M5StackView.deviceMustBeConnectedToPowerOff)
            return
        }

        pendingAlert = BluetoothPeripheralDetailAlert(
            title: Texts_M5StackView.powerOffConfirm,
            message: "",
            primaryButtonTitle: Texts_Common.Ok,
            primaryAction: {
                _ = m5StackBluetoothTransmitter.powerOff()
            },
            secondaryButtonTitle: Texts_Common.Cancel
        )
    }

    func setM5TextColor(_ color: M5StackColor, selectedRow: Int?, selectedIndex: Int, m5Stack: M5Stack) {
        guard selectedIndex != selectedRow else { return }

        m5Stack.textcolor = Int32(color.rawValue)

        if let m5StackBluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: m5Stack, createANewOneIfNecesssary: false) as? M5StackBluetoothTransmitter,
           m5StackBluetoothTransmitter.writeTextColor(textColor: color) {
            refresh()
        } else {
            m5Stack.blePeripheral.parameterUpdateNeededAtNextConnect = true
            refresh()
        }
    }

    func setM5BackgroundColor(_ color: M5StackColor, selectedRow: Int?, selectedIndex: Int, m5Stack: M5Stack) {
        guard selectedIndex != selectedRow else { return }

        m5Stack.backGroundColor = Int32(color.rawValue)

        if let m5StackBluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: m5Stack, createANewOneIfNecesssary: false) as? M5StackBluetoothTransmitter,
           m5StackBluetoothTransmitter.writeBackGroundColor(backGroundColor: color) {
            refresh()
        } else {
            m5Stack.blePeripheral.parameterUpdateNeededAtNextConnect = true
            refresh()
        }
    }

    func setM5Rotation(_ rotation: Int, selectedRow: Int?, m5Stack: M5Stack) {
        guard rotation != selectedRow else { return }

        m5Stack.rotation = Int32(UInt16(rotation))

        if let m5StackBluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: m5Stack, createANewOneIfNecesssary: false) as? M5StackBluetoothTransmitter,
           m5StackBluetoothTransmitter.writeRotation(rotation: rotation) {
            refresh()
        } else {
            m5Stack.blePeripheral.parameterUpdateNeededAtNextConnect = true
            refresh()
        }
    }

    func setM5Brightness(_ brightnessIndex: Int, selectedRow: Int?, m5Stack: M5Stack) {
        guard brightnessIndex != selectedRow else { return }

        m5Stack.brightness = Int16(brightnessIndex * 10)

        if let m5StackBluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: m5Stack, createANewOneIfNecesssary: false) as? M5StackBluetoothTransmitter,
           m5StackBluetoothTransmitter.writeBrightness(brightness: brightnessIndex * 10) {
            refresh()
        } else {
            m5Stack.blePeripheral.parameterUpdateNeededAtNextConnect = true
            refresh()
        }
    }

}

// MARK: - Delegate Wiring

private extension BluetoothPeripheralDetailState {
    func configureTransmitterDelegates() {
        guard let bluetoothPeripheral = bluetoothPeripheral,
              let bluetoothTransmitter = bluetoothPeripheralManager?.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false)
        else {
            return
        }

        bluetoothTransmitter.bluetoothTransmitterDelegate = self
        configureSpecificDelegate(for: bluetoothTransmitter)
    }

    func configureSpecificDelegate(for bluetoothTransmitter: BluetoothTransmitter) {
        if let m5StackBluetoothTransmitter = bluetoothTransmitter as? M5StackBluetoothTransmitter {
            m5StackBluetoothTransmitter.m5StackBluetoothTransmitterDelegate = self
            _ = m5StackBluetoothTransmitter.readBatteryLevel()
        } else if let cGMG5Transmitter = bluetoothTransmitter as? CGMG5Transmitter {
            cGMG5Transmitter.cGMG5TransmitterDelegate = self
        } else if let cGMG7Transmitter = bluetoothTransmitter as? CGMG7Transmitter {
            cGMG7Transmitter.cGMG7TransmitterDelegate = self
        } else if let cGMLibre2Transmitter = bluetoothTransmitter as? CGMLibre2Transmitter {
            cGMLibre2Transmitter.cGMLibre2TransmitterDelegate = self
        } else if let cGMMiaoMiaoTransmitter = bluetoothTransmitter as? CGMMiaoMiaoTransmitter {
            cGMMiaoMiaoTransmitter.cGMMiaoMiaoTransmitterDelegate = self
        } else if let cGMBubbleTransmitter = bluetoothTransmitter as? CGMBubbleTransmitter {
            cGMBubbleTransmitter.cGMBubbleTransmitterDelegate = self
        } else if let cGMAidexTransmitter = bluetoothTransmitter as? CGMAidexTransmitter {
            cGMAidexTransmitter.cGMAidexTransmitterDelegate = self
        }
    }

    func reassignTransmitterDelegatesToBluetoothPeripheralManager() {
        guard let bluetoothPeripheralManager = bluetoothPeripheralManager,
              let bluetoothPeripheral = bluetoothPeripheral,
              let bluetoothTransmitter = bluetoothPeripheralManager.getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false)
        else {
            return
        }

        bluetoothTransmitter.bluetoothTransmitterDelegate = bluetoothPeripheralManager

        if let m5StackBluetoothTransmitter = bluetoothTransmitter as? M5StackBluetoothTransmitter {
            m5StackBluetoothTransmitter.m5StackBluetoothTransmitterDelegate = bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate
        } else if let cGMG5Transmitter = bluetoothTransmitter as? CGMG5Transmitter {
            cGMG5Transmitter.cGMG5TransmitterDelegate = bluetoothPeripheralManager as? CGMG5TransmitterDelegate
        } else if let cGMG7Transmitter = bluetoothTransmitter as? CGMG7Transmitter {
            cGMG7Transmitter.cGMG7TransmitterDelegate = bluetoothPeripheralManager as? CGMG7TransmitterDelegate
        } else if let cGMLibre2Transmitter = bluetoothTransmitter as? CGMLibre2Transmitter {
            cGMLibre2Transmitter.cGMLibre2TransmitterDelegate = bluetoothPeripheralManager as? CGMLibre2TransmitterDelegate
        } else if let cGMMiaoMiaoTransmitter = bluetoothTransmitter as? CGMMiaoMiaoTransmitter {
            cGMMiaoMiaoTransmitter.cGMMiaoMiaoTransmitterDelegate = bluetoothPeripheralManager as? CGMMiaoMiaoTransmitterDelegate
        } else if let cGMBubbleTransmitter = bluetoothTransmitter as? CGMBubbleTransmitter {
            cGMBubbleTransmitter.cGMBubbleTransmitterDelegate = bluetoothPeripheralManager as? CGMBubbleTransmitterDelegate
        } else if let cGMAidexTransmitter = bluetoothTransmitter as? CGMAidexTransmitter {
            cGMAidexTransmitter.cGMAidexTransmitterDelegate = bluetoothPeripheralManager as? CGMAidexTransmitterDelegate
        }
    }

    func refreshOnMain() {
        DispatchQueue.main.async { [weak self] in
            self?.refresh()
        }
    }

    func showInfo(title: String, message: String?) {
        guard let message = message else { return }

        pendingAlert = BluetoothPeripheralDetailAlert(title: title, message: message)
    }
}

// MARK: - Generic Bluetooth Delegate

extension BluetoothPeripheralDetailState: BluetoothTransmitterDelegate {
    // The transmitter delivers RSSI callbacks on main, including discovery samples.
    func didUpdateSignalStrength(bluetoothTransmitter: BluetoothTransmitter) {
        guard signalStrengthVisible else { return }
        refreshOnMain()
    }

    func didUpdateBatteryLevel(_ batteryLevel: Int, bluetoothTransmitter: BluetoothTransmitter) {
        bluetoothPeripheralManager?.didUpdateBatteryLevel(batteryLevel, bluetoothTransmitter: bluetoothTransmitter)
        // The manager persists the genuine reading against this peripheral. Then rebuild the rows so
        // the optional Battery section appears as soon as a supported device returns a value.
        refreshOnMain()
    }

    func didConnectTo(bluetoothTransmitter: BluetoothTransmitter) {
        bluetoothPeripheralManager?.didConnectTo(bluetoothTransmitter: bluetoothTransmitter)
        refreshOnMain()
    }

    func didDisconnectFrom(bluetoothTransmitter: BluetoothTransmitter) {
        bluetoothPeripheralManager?.didDisconnectFrom(bluetoothTransmitter: bluetoothTransmitter)
        refreshOnMain()
    }

    func deviceDidUpdateBluetoothState(state: CBManagerState, bluetoothTransmitter: BluetoothTransmitter) {
        bluetoothPeripheralManager?.deviceDidUpdateBluetoothState(state: state, bluetoothTransmitter: bluetoothTransmitter)
        refreshOnMain()
    }

    func transmitterNeedsPairing(bluetoothTransmitter: BluetoothTransmitter) {
        bluetoothPeripheralManager?.transmitterNeedsPairing(bluetoothTransmitter: bluetoothTransmitter)
    }

    func successfullyPaired() {
        bluetoothPeripheralManager?.successfullyPaired()
    }

    func pairingFailed() {
        bluetoothPeripheralManager?.pairingFailed()
    }

    func error(message: String) {
        bluetoothPeripheralManager?.error(message: message)

        DispatchQueue.main.async { [weak self] in
            self?.pendingAlert = BluetoothPeripheralDetailAlert(title: Texts_Common.warning, message: message)
        }
    }

    func heartBeat() {
        bluetoothPeripheralManager?.heartBeat()
    }
}

enum BluetoothBatteryLevelPresentation {
    // These boundaries drive both the percentage battery symbol and history-chart bands.
    static let urgentUpperBound = 10
    static let warningUpperBound = 25
    static let validRange = 0 ... 100
    static let chartThresholds = [urgentUpperBound, warningUpperBound]

    static func detail(for batteryLevel: Int?) -> String? {
        // A missing or invalid value means the optional EmaLink/OrangeLink row stays completely
        // invisible. A genuine 0% remains displayable and is not confused with missing data.
        guard let batteryLevel, validRange.contains(batteryLevel) else { return nil }

        return batteryLevel.description + " %"
    }
}

// MARK: - Specific Transmitter Delegates

extension BluetoothPeripheralDetailState: M5StackBluetoothTransmitterDelegate {
    func receivedBattery(level: Int, m5StackBluetoothTransmitter: M5StackBluetoothTransmitter) {
        (bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate)?.receivedBattery(level: level, m5StackBluetoothTransmitter: m5StackBluetoothTransmitter)
        refreshOnMain()
    }

    func isAskingForAllParameters(m5StackBluetoothTransmitter: M5StackBluetoothTransmitter) {
        (bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate)?.isAskingForAllParameters(m5StackBluetoothTransmitter: m5StackBluetoothTransmitter)
    }

    func isReadyToReceiveData(m5StackBluetoothTransmitter: M5StackBluetoothTransmitter) {
        (bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate)?.isReadyToReceiveData(m5StackBluetoothTransmitter: m5StackBluetoothTransmitter)
    }

    func newBlePassWord(newBlePassword: String, m5StackBluetoothTransmitter: M5StackBluetoothTransmitter) {
        (bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate)?.newBlePassWord(newBlePassword: newBlePassword, m5StackBluetoothTransmitter: m5StackBluetoothTransmitter)

        if let m5StackPeripheral = bluetoothPeripheralManager?.getBluetoothPeripheral(for: m5StackBluetoothTransmitter) as? M5Stack {
            m5StackPeripheral.blepassword = newBlePassword
        }

        refreshOnMain()
    }

    func authentication(success: Bool, m5StackBluetoothTransmitter: M5StackBluetoothTransmitter) {
        (bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate)?.authentication(success: success, m5StackBluetoothTransmitter: m5StackBluetoothTransmitter)

        guard !success, let m5StackPeripheral = bluetoothPeripheralManager?.getBluetoothPeripheral(for: m5StackBluetoothTransmitter) as? M5Stack else { return }

        DispatchQueue.main.async { [weak self] in
            self?.pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_Common.warning,
                message: Texts_M5StackView.authenticationFailureWarning + " " + Texts_BluetoothPeripheralView.connect,
                primaryAction: {
                    self?.setShouldConnectToFalse(for: m5StackPeripheral, askUser: false)
                }
            )
        }
    }

    func blePasswordMissing(m5StackBluetoothTransmitter: M5StackBluetoothTransmitter) {
        (bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate)?.blePasswordMissing(m5StackBluetoothTransmitter: m5StackBluetoothTransmitter)
        showM5AuthenticationWarning(for: m5StackBluetoothTransmitter, message: Texts_M5StackView.authenticationFailureWarning + " " + Texts_BluetoothPeripheralView.connect)
    }

    func m5StackResetRequired(m5StackBluetoothTransmitter: M5StackBluetoothTransmitter) {
        (bluetoothPeripheralManager as? M5StackBluetoothTransmitterDelegate)?.m5StackResetRequired(m5StackBluetoothTransmitter: m5StackBluetoothTransmitter)
        showM5AuthenticationWarning(for: m5StackBluetoothTransmitter, message: Texts_M5StackView.m5StackResetRequiredWarning + " " + Texts_BluetoothPeripheralView.connect)
    }

    private func showM5AuthenticationWarning(for m5StackBluetoothTransmitter: M5StackBluetoothTransmitter, message: String) {
        guard let m5StackPeripheral = bluetoothPeripheralManager?.getBluetoothPeripheral(for: m5StackBluetoothTransmitter) as? M5Stack else { return }

        DispatchQueue.main.async { [weak self] in
            self?.pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_Common.warning,
                message: message,
                primaryAction: {
                    self?.setShouldConnectToFalse(for: m5StackPeripheral, askUser: false)
                }
            )
        }
    }
}

extension BluetoothPeripheralDetailState: CGMG5TransmitterDelegate {
    func reset(for cGMG5Transmitter: CGMG5Transmitter, successful: Bool) {
        (bluetoothPeripheralManager as? CGMG5TransmitterDelegate)?.reset(for: cGMG5Transmitter, successful: successful)

        let notificationContent = UNMutableNotificationContent()
        notificationContent.title = successful ? Texts_HomeView.info : Texts_Common.warning
        notificationContent.body = Texts_BluetoothPeripheralView.transmitterResetResult + " : " + (successful ? Texts_HomeView.success : Texts_HomeView.failed)
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: ConstantsNotifications.NotificationIdentifierForResetResult.transmitterResetResult, content: notificationContent, trigger: nil))

        refreshOnMain()
    }

    func received(transmitterBatteryInfo: TransmitterBatteryInfo, cGMG5Transmitter: CGMG5Transmitter) {
        (bluetoothPeripheralManager as? CGMG5TransmitterDelegate)?.received(transmitterBatteryInfo: transmitterBatteryInfo, cGMG5Transmitter: cGMG5Transmitter)
        refreshOnMain()
    }

    func received(firmware: String, cGMG5Transmitter: CGMG5Transmitter) {
        (bluetoothPeripheralManager as? CGMG5TransmitterDelegate)?.received(firmware: firmware, cGMG5Transmitter: cGMG5Transmitter)
        refreshOnMain()
    }

    func received(transmitterStartDate: Date, cGMG5Transmitter: CGMG5Transmitter) {
        (bluetoothPeripheralManager as? CGMG5TransmitterDelegate)?.received(transmitterStartDate: transmitterStartDate, cGMG5Transmitter: cGMG5Transmitter)
        refreshOnMain()
    }

    func received(sensorStartDate: Date?, cGMG5Transmitter: CGMG5Transmitter) {
        (bluetoothPeripheralManager as? CGMG5TransmitterDelegate)?.received(sensorStartDate: sensorStartDate, cGMG5Transmitter: cGMG5Transmitter)
        refreshOnMain()
    }

    func received(sensorStatus: String?, cGMG5Transmitter: CGMG5Transmitter) {
        (bluetoothPeripheralManager as? CGMG5TransmitterDelegate)?.received(sensorStatus: sensorStatus, cGMG5Transmitter: cGMG5Transmitter)
        refreshOnMain()
    }

    func received(isAnubis: Bool, cGMG5Transmitter: CGMG5Transmitter) {
        (bluetoothPeripheralManager as? CGMG5TransmitterDelegate)?.received(isAnubis: isAnubis, cGMG5Transmitter: cGMG5Transmitter)
        refreshOnMain()
    }
}

extension BluetoothPeripheralDetailState: CGMG7TransmitterDelegate {
    func received(sensorStartDate: Date?, cGMG7Transmitter: CGMG7Transmitter) {
        (bluetoothPeripheralManager as? CGMG7TransmitterDelegate)?.received(sensorStartDate: sensorStartDate, cGMG7Transmitter: cGMG7Transmitter)
        refreshOnMain()
    }

    func received(sensorStatus: String?, cGMG7Transmitter: CGMG7Transmitter) {
        (bluetoothPeripheralManager as? CGMG7TransmitterDelegate)?.received(sensorStatus: sensorStatus, cGMG7Transmitter: cGMG7Transmitter)
        refreshOnMain()
    }

    func received(sensorSessionLength: TimeInterval, cGMG7Transmitter: CGMG7Transmitter) {
        (bluetoothPeripheralManager as? CGMG7TransmitterDelegate)?.received(sensorSessionLength: sensorSessionLength, cGMG7Transmitter: cGMG7Transmitter)
        refreshOnMain()
    }

    func received(version: DexcomG7VersionMessage, cGMG7Transmitter: CGMG7Transmitter) {
        (bluetoothPeripheralManager as? CGMG7TransmitterDelegate)?.received(version: version, cGMG7Transmitter: cGMG7Transmitter)
        refreshOnMain()
    }

    func received(
        battery: DexcomG7BatteryStatusMessage,
        readAt: Date,
        isFirstReading: Bool,
        cGMG7Transmitter: CGMG7Transmitter
    ) {
        (bluetoothPeripheralManager as? CGMG7TransmitterDelegate)?.received(
            battery: battery,
            readAt: readAt,
            isFirstReading: isFirstReading,
            cGMG7Transmitter: cGMG7Transmitter
        )
        refreshOnMain()
    }
}

extension BluetoothPeripheralDetailState: CGMLibre2TransmitterDelegate {
    func received(sensorTimeInMinutes: Int, from cGMLibre2Transmitter: CGMLibre2Transmitter) {
        (bluetoothPeripheralManager as? CGMLibre2TransmitterDelegate)?.received(sensorTimeInMinutes: sensorTimeInMinutes, from: cGMLibre2Transmitter)
        refreshOnMain()
    }

    func received(serialNumber: String, from cGMLibre2Transmitter: CGMLibre2Transmitter) {
        (bluetoothPeripheralManager as? CGMLibre2TransmitterDelegate)?.received(serialNumber: serialNumber, from: cGMLibre2Transmitter)
        refreshOnMain()
    }
}

extension BluetoothPeripheralDetailState: CGMMiaoMiaoTransmitterDelegate {
    func received(libreSensorType: LibreSensorType, from cGMMiaoMiaoTransmitter: CGMMiaoMiaoTransmitter) {
        (bluetoothPeripheralManager as? CGMMiaoMiaoTransmitterDelegate)?.received(libreSensorType: libreSensorType, from: cGMMiaoMiaoTransmitter)
        refreshOnMain()
    }

    func received(serialNumber: String, from cGMMiaoMiaoTransmitter: CGMMiaoMiaoTransmitter) {
        (bluetoothPeripheralManager as? CGMMiaoMiaoTransmitterDelegate)?.received(serialNumber: serialNumber, from: cGMMiaoMiaoTransmitter)
        refreshOnMain()
    }

    func received(batteryLevel: Int, from cGMMiaoMiaoTransmitter: CGMMiaoMiaoTransmitter) {
        (bluetoothPeripheralManager as? CGMMiaoMiaoTransmitterDelegate)?.received(batteryLevel: batteryLevel, from: cGMMiaoMiaoTransmitter)
        refreshOnMain()
    }

    func received(sensorStatus: LibreSensorState, from cGMMiaoMiaoTransmitter: CGMMiaoMiaoTransmitter) {
        (bluetoothPeripheralManager as? CGMMiaoMiaoTransmitterDelegate)?.received(sensorStatus: sensorStatus, from: cGMMiaoMiaoTransmitter)
        refreshOnMain()
    }

    func received(firmware: String, from cGMMiaoMiaoTransmitter: CGMMiaoMiaoTransmitter) {
        (bluetoothPeripheralManager as? CGMMiaoMiaoTransmitterDelegate)?.received(firmware: firmware, from: cGMMiaoMiaoTransmitter)
        refreshOnMain()
    }

    func received(hardware: String, from cGMMiaoMiaoTransmitter: CGMMiaoMiaoTransmitter) {
        (bluetoothPeripheralManager as? CGMMiaoMiaoTransmitterDelegate)?.received(hardware: hardware, from: cGMMiaoMiaoTransmitter)
        refreshOnMain()
    }
}

extension BluetoothPeripheralDetailState: CGMBubbleTransmitterDelegate {
    func received(batteryLevel: Int, from cGMBubbleTransmitter: CGMBubbleTransmitter) {
        (bluetoothPeripheralManager as? CGMBubbleTransmitterDelegate)?.received(batteryLevel: batteryLevel, from: cGMBubbleTransmitter)
        refreshOnMain()
    }

    func received(sensorStatus: LibreSensorState, from cGMBubbleTransmitter: CGMBubbleTransmitter) {
        (bluetoothPeripheralManager as? CGMBubbleTransmitterDelegate)?.received(sensorStatus: sensorStatus, from: cGMBubbleTransmitter)
        refreshOnMain()
    }

    func received(serialNumber: String, from cGMBubbleTransmitter: CGMBubbleTransmitter) {
        (bluetoothPeripheralManager as? CGMBubbleTransmitterDelegate)?.received(serialNumber: serialNumber, from: cGMBubbleTransmitter)
        refreshOnMain()
    }

    func received(firmware: String, from cGMBubbleTransmitter: CGMBubbleTransmitter) {
        (bluetoothPeripheralManager as? CGMBubbleTransmitterDelegate)?.received(firmware: firmware, from: cGMBubbleTransmitter)
        refreshOnMain()
    }

    func received(hardware: String, from cGMBubbleTransmitter: CGMBubbleTransmitter) {
        (bluetoothPeripheralManager as? CGMBubbleTransmitterDelegate)?.received(hardware: hardware, from: cGMBubbleTransmitter)
        refreshOnMain()
    }

    func received(libreSensorType: LibreSensorType, from cGMBubbleTransmitter: CGMBubbleTransmitter) {
        (bluetoothPeripheralManager as? CGMBubbleTransmitterDelegate)?.received(libreSensorType: libreSensorType, from: cGMBubbleTransmitter)
        refreshOnMain()
    }
}

// MARK: - CGMAidexTransmitterDelegate

extension BluetoothPeripheralDetailState: CGMAidexTransmitterDelegate {

    func received(serialNumber: String, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.received(serialNumber: serialNumber, from: cGMAidexTransmitter)
    }

    func received(sensorStartTimeMs: Int64, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.received(sensorStartTimeMs: sensorStartTimeMs, from: cGMAidexTransmitter)
    }

    func received(wearDays: Int, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.received(wearDays: wearDays, from: cGMAidexTransmitter)
    }

    func received(batteryMillivolts: Int, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.received(batteryMillivolts: batteryMillivolts, from: cGMAidexTransmitter)
    }

    func aidexNeedsPairing(from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.aidexNeedsPairing(from: cGMAidexTransmitter)
    }

    func received(firmwareVersion: String, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.received(firmwareVersion: firmwareVersion, from: cGMAidexTransmitter)
        refreshOnMain()
    }

    func received(modelName: String, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.received(modelName: modelName, from: cGMAidexTransmitter)
        refreshOnMain()
    }

    func aidexDidFinishScanning(devices: [DiscoveredAidexSensor], from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.aidexDidFinishScanning(devices: devices, from: cGMAidexTransmitter)
        discoveredAidexDevices = devices
    }

    func selectAidexDevice(_ discovered: DiscoveredAidexSensor) {
        discoveredAidexDevices = nil
        if let bluetoothPeripheral,
           let transmitter = bluetoothPeripheralManager?
            .getBluetoothTransmitter(for: bluetoothPeripheral, createANewOneIfNecesssary: false)
                as? CGMAidexTransmitter {
            transmitter.connectToDiscoveredDevice(discovered)
        } else {
            // For new device scan: use the temp transmitter stored in BluetoothPeripheralManager
            (bluetoothPeripheralManager as? BluetoothPeripheralManager)?
                .tempBlueToothTransmitterWhileScanningForNewBluetoothPeripheral
                .flatMap { ($0 as? CGMAidexTransmitter)?.connectToDiscoveredDevice(discovered) }
        }
    }

    func aidexDidConnect(_ sensor: AidexSensor, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.aidexDidConnect(sensor, from: cGMAidexTransmitter)
    }

    func aidexDidDisconnect(_ sensor: AidexSensor, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.aidexDidDisconnect(sensor, from: cGMAidexTransmitter)
    }

    func received(snapShot: SensorSnapshot?, from cGMAidexTransmitter: CGMAidexTransmitter) {
        (bluetoothPeripheralManager as? CGMAidexTransmitterDelegate)?.received(snapShot: snapShot, from: cGMAidexTransmitter)
    }

    // MARK: - Notification handler

    @objc private func handleAidexScanResults(_ notification: Notification) {
        trace("AidexUI: handleAidexScanResults fired", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info)

        guard let userInfo = notification.userInfo,
              let devices = userInfo["devices"] as? [DiscoveredAidexSensor] else {
            trace("AidexUI: handleAidexScanResults — failed to extract devices from userInfo", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .error)
            return
        }

        trace("AidexUI: handleAidexScanResults — received %{public}d device(s)", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info, devices.count)

        guard devices.count > 0 else {
            trace("AidexUI: no Aidex sensors found, showing alert", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info)
            pendingAlert = BluetoothPeripheralDetailAlert(
                title: Texts_BluetoothPeripheralsView.noSensorsFound,
                message: "No Aidex sensors were found nearby. Make sure the sensor is active and within range."
            )
            refresh()
            return
        }

        trace("AidexUI: setting discoveredAidexDevices = %{public}d devices", log: log, category: ConstantsLog.categoryBluetoothPeripheralViewController, type: .info, devices.count)
        discoveredAidexDevices = devices
    }

}

// MARK: - Explicit factory GS1 CN setup
private extension BluetoothPeripheralDetailState {
    func makeGS1Sections() -> [BluetoothPeripheralDetailSection] {
        let device = bluetoothPeripheral as? SibionicsCN
        let transmitter = device.flatMap { bluetoothPeripheralManager?.getBluetoothTransmitter(for: $0, createANewOneIfNecesssary: false) as? CGMSibionicsTransmitter }
        var rows = [
            row(id: "gs1-code", title: Texts_BluetoothPeripheralsView.boxCode8, detail: device?.sensorCode ?? gs1Code, isEnabled: device == nil && !isScanning, action: { [weak self] in self?.editGS1Value(isCode: true) }),
            row(id: "gs1-mac", title: Texts_BluetoothPeripheralsView.sensorMAC, detail: device?.declaredMAC ?? gs1MAC, isEnabled: device == nil && !isScanning, action: { [weak self] in self?.editGS1Value(isCode: false) }),
            row(id: "gs1-selected", title: Texts_BluetoothPeripheralsView.selectedBluetoothDevice, detail: device?.blePeripheral.name ?? gs1Selected?.name ?? "Not selected"),
            row(id: "gs1-status", title: "Status", detail: transmitter?.statusText ?? (device == nil ? gs1SetupStatus : "Saved; tap Connect when ready"), detailLineLimit: 5)
        ]
        if device != nil {
            let detected = transmitter?.readOnlyDetectedMAC
            let detail = detected.map { $0.string + ($0.string == device?.declaredMAC ? " ✓" : " (differs from saved MAC)") } ?? "Waiting for Device Information"
            rows.append(row(id: "gs1-hardware-mac", title: "MAC read from sensor", detail: detail))
        }
        if let device, let identity = gs1CheckpointIdentity(for: device) {
            let enabled = GS1ExtendedReadingConsent.isEnabled(identity)
            rows.append(row(id: "gs1-extended", title: Texts_BluetoothPeripheralsView.extendSensorSessionTesting,
                detail: enabled ? "On — main graph, alerts and Trio" : "Off", action: { [weak self, weak device] in
                    guard let self, let device else { return }
                    self.requestGS1ExtendedReading(for: device)
                }))

        }
        if device == nil, gs1Selected != nil {
            rows.append(row(id: "gs1-save", title: Texts_BluetoothPeripheralsView.useSelectedDevice, detail: "Save the code, MAC and selected iPhone Bluetooth identity", isEnabled: !isScanning, action: { [weak self] in self?.saveGS1Selection() }))
        }
        return [BluetoothPeripheralDetailSection(id: "gs1-cn", title: Texts_BluetoothPeripheralsView.factory14dayGS1CN, footer: "Experimental: verify readings and reception with the screen locked before using this test collector. Select the Chinese 14-day model explicitly. Names identify candidates only. iOS normally hides the MAC; enter the actual sensor MAC or use a strict MAC returned by Device Information. Scanning and saving do not start the sensor. Final readings are available after 60 minutes and complete history; V120 revisions stop with an error.", rows: rows)]
    }

    func gs1CheckpointIdentity(for device: SibionicsCN) -> String? {
        guard let uuid = UUID(uuidString: device.blePeripheral.address),
              let identity = try? GS1CNIdentity(sensorCode: device.sensorCode ?? "", mac: GS1MAC(device.declaredMAC ?? "")) else { return nil }
        return identity.checkpointIdentity(peripheralID: uuid)
    }

    func requestGS1ExtendedReading(for device: SibionicsCN) {
        guard let identity = gs1CheckpointIdentity(for: device) else { return }
        let apply: (Bool) -> Void = { [weak self, weak device] enabled in
            guard let self, let device, self.gs1CheckpointIdentity(for: device) == identity else { return }
            if let transmitter = self.bluetoothPeripheralManager?.getBluetoothTransmitter(for: device, createANewOneIfNecesssary: false) as? CGMSibionicsTransmitter {
                transmitter.setExtendedReadingEnabled(enabled)
            } else { GS1ExtendedReadingConsent.setEnabled(enabled, identity: identity) }
            self.refresh()
        }
        if GS1ExtendedReadingConsent.isEnabled(identity) { apply(false); return }
        pendingAlert = BluetoothPeripheralDetailAlert(title: Texts_BluetoothPeripheralsView.enableSensorExtensionQ,
            message: "Extension is in testing. Fresh calculated readings after 14 days will be used in the main graph, alerts and Trio. The original start and history are preserved. Turning this off stops new extended readings; saved history stays.",
            primaryButtonTitle: "Enable extension", primaryAction: { apply(true) }, secondaryButtonTitle: Texts_Common.Cancel)
    }

    func editGS1Value(isCode: Bool) {
        guard bluetoothPeripheral == nil else { return }
        presentTextEntryView(BluetoothPeripheralTextEntry(title: isCode ? "Box code" : Texts_BluetoothPeripheralsView.sensorMAC,
            message: isCode ? "Enter the 8-character factory code from the Chinese GS1 box." : "Enter the actual 6-byte sensor MAC (AA:BB:CC:DD:EE:FF). An iPhone Bluetooth UUID is not a MAC.",
            keyboardType: .asciiCapable, textInputAutocapitalization: .characters,
            text: isCode ? gs1Code : gs1MAC, placeholder: nil, actionTitle: Texts_Common.save, cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] value in
                guard let self else { return }
                if isCode {
                    self.gs1Code = GS1Setup.normalizedCode(value) ?? ""
                    self.gs1Selected = nil; self.gs1Scanner?.stop(); self.gs1Scanner = nil
                } else { self.gs1MAC = (try? GS1MAC(value).string) ?? "" }
                self.refresh()
            }, actionIsEnabled: nil, inputValidator: { value in
                if isCode { return GS1Setup.normalizedCode(value) == nil ? "A supported 8-character factory GS1 code is required" : nil }
                return (try? GS1MAC(value)) == nil ? "Enter a valid 6-byte MAC" : nil
            }))
    }

    func scanGS1Candidates() {
        guard bluetoothPeripheral == nil else { return }
        guard let code = GS1Setup.normalizedCode(gs1Code) else { editGS1Value(isCode: true); return }
        gs1Scanner?.stop(); gs1ChoosingDevice = false; gs1Selected = nil
        isScanning = true; explicitlyStartedScanAt = Date(); gs1SetupStatus = "Scanning for matching names (12 seconds)"; refresh()
        gs1Scanner = GS1PeripheralScanner(code: code) { [weak self] devices, error in
            guard let self, self.gs1Code == code else { return }
            self.isScanning = false
            self.gs1SetupStatus = error ?? (devices.isEmpty ? "No matching sensor found" : "Choose your sensor")
            self.refresh()
            guard !devices.isEmpty else {
                self.pendingAlert = BluetoothPeripheralDetailAlert(title: "GS1 search", message: error ?? "No matching name was found. Check the box code and keep the sensor near the phone.")
                return
            }
            self.gs1ChoosingDevice = true
            self.presentSelectionListView(BluetoothPeripheralSelectionList(title: Texts_BluetoothPeripheralsView.chooseGS1BluetoothDevice, explanation: "Tap your sensor, then OK. Matching names are candidates, not proof of the MAC or regional model.", data: devices.map { "\($0.name) · \($0.rssi) dBm · \($0.id.uuidString.suffix(8))" }, selectedRow: -1) { [weak self] index in
                guard let self, devices.indices.contains(index), self.gs1Code == code else { return }
                self.gs1ChoosingDevice = false
                let candidate = devices[index]
                self.gs1Selected = candidate; self.gs1SetupStatus = "Reading optional Device Information MAC…"; self.isScanning = true; self.refresh()
                self.gs1Scanner?.readMAC(from: candidate) { [weak self] mac in
                    guard let self, self.gs1Code == code, self.gs1Selected?.id == candidate.id else { return }
                    self.isScanning = false
                    if let mac {
                        if self.gs1MAC.isEmpty { self.gs1MAC = mac.string; self.gs1SetupStatus = "MAC read from Device Information. Check the details, then tap Use selected device." }
                        else if (try? GS1MAC(self.gs1MAC)) == mac { self.gs1SetupStatus = "Device Information MAC matches the entered MAC. Tap Use selected device." }
                        else { self.gs1Selected = nil; self.gs1SetupStatus = "Device MAC differs from the entered MAC. Check the code and MAC before selecting again." }
                    } else { self.gs1SetupStatus = "No MAC was provided by Device Information. Enter the actual sensor MAC, then tap Use selected device." }
                    self.refresh()
                }
            })
        }
    }

    func saveGS1Selection() {
        guard bluetoothPeripheral == nil, let selected = gs1Selected, let manager = bluetoothPeripheralManager as? BluetoothPeripheralManager else { return }
        guard let code = GS1Setup.normalizedCode(gs1Code), let mac = try? GS1MAC(gs1MAC), GS1Setup.matches(name: selected.name, code: code) else {
            pendingAlert = BluetoothPeripheralDetailAlert(title: "GS1 setup incomplete", message: "Enter the factory code and actual sensor MAC before saving.")
            return
        }
        do {
            bluetoothPeripheral = try manager.registerSibionicsCN(address: selected.id, name: selected.name, code: code, mac: mac.string)
            gs1Scanner?.stop(); gs1Scanner = nil; gs1Selected = nil
            refresh()
        } catch {
            pendingAlert = BluetoothPeripheralDetailAlert(title: "Could not save GS1", message: "This Bluetooth device may already be configured. Open its existing card.")
        }
    }
}

// MARK: - Ottai materials import/export (offline, JugglucoNG mirror)

extension BluetoothPeripheralDetailState {

    func requestOttaiExportMaterials(for ottai: Ottai) {
        let sensorId = ottaiCloudId(for: ottai)
        guard !sensorId.isEmpty else {
            showInfo(title: Texts_BluetoothPeripheralsView.nothingToExport, message: Texts_BluetoothPeripheralsView.nothingToExportMsg)
            return
        }
        let record = OttaiRegistry.findRecord(sensorId)
        guard let json = OttaiRegistry.exportJson(
                sensorId: sensorId,
                bleAddress: record?.address ?? "",
                displayName: record?.displayName ?? ""
            ),
            let data = json.data(using: .utf8) else {
            showInfo(title: Texts_BluetoothPeripheralsView.nothingToExport, message: Texts_BluetoothPeripheralsView.nothingToExportMsg2)
            return
        }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ottai-\(sensorId).json")
        do {
            try data.write(to: url)
        } catch {
            showInfo(title: Texts_BluetoothPeripheralsView.exportFailed, message: String(format: Texts_BluetoothPeripheralsView.exportFailedMsg, error.localizedDescription))
            return
        }
        ottaiShareItem = MaterialsShareItem(url: url)
    }

    func finishSharingOttaiMaterials(completed: Bool, url: URL) {
        ottaiShareItem = nil
        guard completed else {
            try? FileManager.default.removeItem(at: url)
            return
        }
        // Keep the file for re-sharing; the next export overwrites it.
    }

    func requestOttaiImportMaterials(for ottai: Ottai) {
        guard ottaiBusyMessage == nil else { return }
        ottaiImportPresented = true
    }

    func ottaiImportFinished(_ result: Result<[URL], Error>) {
        guard case .success(let urls) = result, let url = urls.first else { return }
        let json: String
        do {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            json = try String(contentsOf: url, encoding: .utf8)
        } catch {
            showInfo(title: Texts_BluetoothPeripheralsView.importFailed, message: String(format: Texts_BluetoothPeripheralsView.importFailedMsg, error.localizedDescription))
            return
        }
        guard let importedId = OttaiRegistry.importJson(json) else {
            showInfo(title: Texts_BluetoothPeripheralsView.importFailed, message: Texts_BluetoothPeripheralsView.importFailedMsg2)
            return
        }
        if let receiver = (bluetoothPeripheral as? Ottai), (receiver.ottaiSensorId ?? "").isEmpty {
            receiver.ottaiSensorId = importedId
            coreDataManager.saveChanges()
        }
        showInfo(title: Texts_BluetoothPeripheralsView.materialsImported, message: String(format: Texts_BluetoothPeripheralsView.materialsImportedMsg, importedId))
        refresh()
    }
}

// MARK: - Aidex pairing material import/export (offline, JugglucoNG mirror)

extension BluetoothPeripheralDetailState {

    func requestAidexExportMaterial() {
        let serial = AidexProvisioningStore.normalizeSerial(bluetoothPeripheral?.blePeripheral.name ?? "")
        guard let serial, let material = AidexProvisioningStore.shared.loadSaved(serial) else {
            showInfo(title: Texts_BluetoothPeripheralsView.nothingToExport, message: Texts_BluetoothPeripheralsView.nothingToExportMsg2)
            return
        }
        guard let json = AidexProvisioningStore.encodeExport(serial, secret: material.secret, iv: material.iv),
              let data = json.data(using: .utf8) else {
            showInfo(title: Texts_BluetoothPeripheralsView.exportFailed, message: Texts_BluetoothPeripheralsView.nothingToExportMsg2)
            return
        }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("aidex-\(serial).json")
        do {
            try data.write(to: url)
        } catch {
            showInfo(title: Texts_BluetoothPeripheralsView.exportFailed, message: String(format: Texts_BluetoothPeripheralsView.exportFailedMsg, error.localizedDescription))
            return
        }
        aidexShareItem = MaterialsShareItem(url: url)
    }

    func finishSharingAidexMaterial(completed: Bool, url: URL) {
        aidexShareItem = nil
        guard completed else {
            try? FileManager.default.removeItem(at: url)
            return
        }
        // Keep the file for re-sharing; the next export overwrites it.
    }

    func requestAidexImportMaterial() {
        aidexImportPresented = true
    }

    func aidexImportFinished(_ result: Result<[URL], Error>) {
        guard case .success(let urls) = result, let url = urls.first else { return }
        let json: String
        do {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            json = try String(contentsOf: url, encoding: .utf8)
        } catch {
            showInfo(title: Texts_BluetoothPeripheralsView.importFailed, message: String(format: Texts_BluetoothPeripheralsView.importFailedMsg, error.localizedDescription))
            return
        }
        guard let imported = AidexProvisioningStore.decodeExport(json) else {
            showInfo(title: Texts_BluetoothPeripheralsView.importFailed, message: Texts_BluetoothPeripheralsView.aidexImportFailedMsg2)
            return
        }
        AidexProvisioningStore.shared.saveAndInstall(imported.serial, secret: imported.secret, iv: imported.iv)
        showInfo(title: Texts_BluetoothPeripheralsView.materialsImported, message: String(format: Texts_BluetoothPeripheralsView.materialsImportedMsg, imported.serial))
        refresh()
    }
}

// MARK: - AiDEX CN cloud sign-in (provisioned keys for F-series)

extension BluetoothPeripheralDetailState {

    /// Вход в CN-облак: номер телефона → SMS-код → сессия (token + label).
    /// Сессия включает автоматический getSnConfig для F-серии без материала.
    func requestCnSignIn() {
        presentTextEntry(BluetoothPeripheralTextEntry(
            title: Texts_BluetoothPeripheralsView.cnSignIn,
            message: Texts_BluetoothPeripheralsView.cnPhoneMsg,
            keyboardType: .phonePad,
            textInputAutocapitalization: .never,
            text: nil,
            placeholder: "+86…",
            actionTitle: Texts_BluetoothPeripheralsView.sendCode,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] phone in self?.sendCnLoginCode(phone) },
            actionIsEnabled: nil,
            inputValidator: { phone in
                AiDexCnCloudClient.normalizeCnPhone(raw: phone) == nil
                    ? Texts_BluetoothPeripheralsView.cnPhoneInvalid
                    : nil
            }
        ))
    }

    func requestCnSignOut() {
        AidexProvisioningStore.shared.clearSession()
        showInfo(title: Texts_BluetoothPeripheralsView.signOut, message: Texts_BluetoothPeripheralsView.cnSignedOutMsg)
        refresh()
    }

    /// Явный запрос provisioned-ключей F-сенсора из CN-облака (getSnConfig).
    /// Требует активной CN-сессии. Успех — материал сохранён в store; сенсор
    /// подхватит его при следующем key-exchange (переподключении). Ответ
    /// сервера — alert'ом. Completion CN-клиента — фоновая очередь → main.
    func requestCnProvisionedKeys() {
        guard let bluetoothPeripheral,
              let serial = AidexProvisioningStore.normalizeSerial(bluetoothPeripheral.blePeripheral.name ?? "") else {
            showInfo(title: Texts_BluetoothPeripheralsView.cnFetchKeys,
                     message: Texts_BluetoothPeripheralsView.cnFetchKeysDetail)
            return
        }
        let token = AidexProvisioningStore.shared.token()
        AiDexCnCloudClient().getProvisionedKeys(serial: serial, token: token) { [weak self] result in
            guard let self else { return }
            DispatchQueue.main.async {
                if let material = result.value?["material"] as? AidexPairingMaterial {
                    AidexProvisioningStore.shared.saveAndInstall(serial, secret: material.secret, iv: material.iv)
                    self.showInfo(
                        title: Texts_BluetoothPeripheralsView.cnKeysReceived,
                        message: String(format: Texts_BluetoothPeripheralsView.cnKeysReceivedMsg, serial)
                    )
                    self.refresh()
                } else {
                    self.pendingAlert = BluetoothPeripheralDetailAlert(
                        title: Texts_BluetoothPeripheralsView.cnFetchKeysFailed,
                        message: result.error,
                        primaryButtonTitle: "OK"
                    )
                }
            }
        }
    }

    /// SMS-код логина. Успех requestLoginCode — `error.isEmpty` (value=nil),
    /// поэтому isSuccess здесь не показатель.
    private func sendCnLoginCode(_ phone: String) {
        AiDexCnCloudClient().requestLoginCode(phone: phone) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                guard result.error.isEmpty else {
                    self.pendingAlert = BluetoothPeripheralDetailAlert(
                        title: Texts_BluetoothPeripheralsView.signInFailed,
                        message: result.error,
                        primaryButtonTitle: "OK"
                    )
                    return
                }
                self.presentCnCodeEntry(phone)
            }
        }
    }

    private func presentCnCodeEntry(_ phone: String) {
        presentTextEntry(BluetoothPeripheralTextEntry(
            title: Texts_BluetoothPeripheralsView.cnSignIn,
            message: String(format: Texts_BluetoothPeripheralsView.cnCodeMsg, "+86" + phone),
            keyboardType: .numberPad,
            textInputAutocapitalization: .never,
            text: nil,
            placeholder: Texts_BluetoothPeripheralsView.codePlaceholder,
            actionTitle: Texts_BluetoothPeripheralsView.signIn,
            cancelTitle: Texts_Common.Cancel,
            actionHandler: { [weak self] code in self?.submitCnLogin(phone: phone, code: code) },
            actionIsEnabled: nil,
            inputValidator: nil
        ))
    }

    private func submitCnLogin(phone: String, code: String) {
        AiDexCnCloudClient().loginWithCode(phone: phone, code: code) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                guard let token = result.value?["token"] as? String, !token.isEmpty else {
                    self.pendingAlert = BluetoothPeripheralDetailAlert(
                        title: Texts_BluetoothPeripheralsView.signInFailed,
                        message: result.error,
                        primaryButtonTitle: "OK"
                    )
                    return
                }
                AidexProvisioningStore.shared.saveSession(accountLabel: "+86" + phone, token: token)
                self.showInfo(title: Texts_BluetoothPeripheralsView.cnSignedIn, message: Texts_BluetoothPeripheralsView.cnSignedInMsg)
                self.refresh()
            }
        }
    }
}

// MARK: - AiDEX BloodControl API (provisioned keys for F-series)

extension BluetoothPeripheralDetailState {

    /// Явный запрос ключей сенсора из BloodControl API (RU-сервис).
    /// `reuseSaved: false` — явный запрос должен получить явный ответ
    /// сервера, а не «материал уже сохранён». Ответ сервера (успех или
    /// ошибка провайдера — понятным текстом) показывается alert'ом.
    /// Completion фасада уже на main queue.
    func requestBloodControlKeys() {
        guard let bluetoothPeripheral,
              let serial = AidexProvisioningStore.normalizeSerial(bluetoothPeripheral.blePeripheral.name ?? "") else {
            showInfo(title: Texts_BluetoothPeripheralsView.bloodControlRequest,
                     message: Texts_BluetoothPeripheralsView.bloodControlRequestDetail)
            return
        }
        BloodControlAidex.shared.requestAndInstall(serial: serial, reuseSaved: false) { [weak self] result in
            guard let self else { return }
            if result.keys != nil {
                self.showInfo(
                    title: Texts_BluetoothPeripheralsView.bloodControlKeysReceived,
                    message: String(format: Texts_BluetoothPeripheralsView.bloodControlKeysReceivedMsg, serial)
                )
                self.refresh()
            } else {
                self.pendingAlert = BluetoothPeripheralDetailAlert(
                    title: Texts_BluetoothPeripheralsView.bloodControlRequestFailed,
                    message: result.error,
                    primaryButtonTitle: "OK"
                )
            }
        }
    }
}
