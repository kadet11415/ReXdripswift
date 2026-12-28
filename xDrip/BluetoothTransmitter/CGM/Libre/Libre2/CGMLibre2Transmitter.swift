import CoreBluetooth
import Foundation
import os
import Security

#if canImport(CoreNFC)
import CoreNFC
#endif

@objcMembers
class CGMLibre2Transmitter: BluetoothTransmitter, CGMTransmitter {
    // MARK: - properties
    
    /// service to be discovered
    private let CBUUID_Service_Libre2: String = "FDE3"
    
    /// receive characteristic
    private let CBUUID_ReceiveCharacteristic_Libre2: String = "F002"
    
    /// write characteristic
    private let CBUUID_WriteCharacteristic_Libre2: String = "F001"
    
    /// will be used to pass back bluetooth and cgm related events
    private(set) weak var cgmTransmitterDelegate: CGMTransmitterDelegate?
    
    /// CGMLibre2TransmitterDelegate
    public weak var cGMLibre2TransmitterDelegate: CGMLibre2TransmitterDelegate?
    
    /// is nonFixed enabled for the transmitter or not
    private var nonFixedSlopeEnabled: Bool
    
    /// for trace
    private let log = OSLog(subsystem: ConstantsLog.subSystem, category: ConstantsLog.categoryCGMLibre2)
    
    /// Reassembles complete Libre frames and clears each completed frame immediately.
    private var frameAssembler = Libre2FrameAssembler()

    /// A monotonic clock is used only to detect an incomplete frame assembly timeout.
    private let frameAssemblyClock = ContinuousClock()

    /// Gen2 (Speck) BLE login for the current GATT link. One per connection
    /// attempt; closed when the link ends so a late notification from an earlier
    /// link has nothing to act on. nil when this is not a Gen2 sensor or the
    /// login has not started.
    #if os(iOS)
    private var gen2BleLogin: Libre2Gen2BleLogin?
    #endif
    /// Saved-key reconnect (JugglucoNG USE_SAVED_KEY): pending F002 BOND read.
    private var gen2BondReadPending = false
    private var gen2BondCandidates: [Data] = []
    private var gen2ReceiveCharacteristic: CBCharacteristic?

    /// The Gen2 login handshake state, advanced as the F001 (BLELogin)
    /// challenge/response exchange progresses.
    private enum Gen2LoginState { case expectingChallenge, expectingReply, authenticated }
    private var gen2LoginState: Gen2LoginState = .expectingChallenge

    /// Human-readable Gen2 (Speck) status for the UI. Empty when this is not a
    /// Gen2 sensor; otherwise describes the provisioning/login state.
    var gen2StatusText: String {
        guard isGen2() else { return "" }
        if gen2LoginState == .authenticated {
            return "Gen2: authenticated"
        }
        if UserDefaults.standard.libre2Gen2Provisioning != nil {
            return "Gen2: provisioning saved, awaiting login"
        }
        return "Gen2: NFC enable-streaming required"
    }

    /// is the transmitter oop web enabled or not
    private var webOOPEnabled: Bool
    
    /// current sensor serial number, if nil then it's not known yet
    private var sensorSerialNumber: String?
    
    /// temp storage of libreSensorSerialNumber, value will be stored after NFC scanning, but possible there's no transmitter created yet (if this is a first scan for a new transmitter), so we can't store the serial number yet in coredata. As soon as transmitter is connected,  and if tempSensorSerialNumber is not nil, it will be sent to the delegate
    private var tempSensorSerialNumber: LibreSensorSerialNumber?
    
    #if os(iOS)
    // Core NFC delivers its scan results on main, where this scan is created and cleared.
    private var libreNFC: LibreNFC?
    
    #endif
    /// sensor type
    private var libreSensorType: LibreSensorType?

    /// Bluetooth name selected from the NFC result. Newer 7F sensors advertise the returned
    /// MAC-derived name instead of the legacy "ABBOTT" + sensor serial number.
    private var expectedBluetoothNameFromNFC: String?

    // A new device resolves its protocol at NFC pairing. A saved device starts
    // with its known protocol even if its old record lacks patch metadata.
    private let savedUsesGen2: Bool?
    private var identification: Libre2SensorIdentification?
    private var legacyStreamingEnabled = false
    private var pendingLegacySensorStart: (serial: String, date: Date?)?

    var detectedSensor: Libre2SensorIdentification? { runOnCentralQueueSync { identification } }
    var usesGen2: Bool { runOnCentralQueueSync { identification?.usesGen2 ?? savedUsesGen2 ?? false } }

    #if os(iOS)
    // The Bluetooth queue owns the pairing and all state for the current connection.
    private var gen2Pairing: Libre2Gen2Pairing?
    private var gen2Connection: Libre2Gen2Connection?
    private var gen2AuthenticationCharacteristic: CBCharacteristic?
    private var gen2GlucoseCharacteristic: CBCharacteristic?
    private var gen2LastMinute: Int?
    private var gen2NeedsSensorRecord = false
    private var gen2ReportedExpiry = false
    private var gen2ReportedConnection = false
    private var gen2ConnectionAttempt: UUID?
    private var gen2CredentialTask: Task<Void, Never>?
    private var gen2WaitingForCredentials = false
    #endif
    private var isReleased = false

    // Main can discard callbacks already queued when the transmitter is removed.
    private var acceptsCallbacks = true
    
    // MARK: - Initialization

    /// - parameters:
    ///     - address: if already connected before, then give here the address that was received during previous connect, if not give nil
    ///     - name : if already connected before, then give here the name that was received during previous connect, if not give nil
    ///     - bluetoothTransmitterDelegate : a bluetoothTransmitterDelegate
    ///     - cGMLibre2TransmitterDelegate : a CGMLibre2TransmitterDelegate
    ///     - sensorSerialNumber : optional, sensor serial number, should be set if already known from previous session
    ///     - cGMTransmitterDelegate : a CGMTransmitterDelegate
    ///     - webOOPEnabled : enabled or not, if nil then default false
    init(address: String?, name: String?, bluetoothTransmitterDelegate: BluetoothTransmitterDelegate, cGMLibre2TransmitterDelegate: CGMLibre2TransmitterDelegate, sensorSerialNumber: String?, cGMTransmitterDelegate: CGMTransmitterDelegate, nonFixedSlopeEnabled: Bool?, webOOPEnabled: Bool?, usesGen2: Bool? = nil, patchInfo: Data? = nil, restorationIdentifier: String? = nil) {
        savedUsesGen2 = usesGen2
        #if os(iOS)
        if usesGen2 == true, let sensorSerialNumber {
            gen2Pairing = try? Libre2Gen2PairingStore.load(serial: sensorSerialNumber)
            gen2LastMinute = UserDefaults.standard.object(forKey: Self.gen2MinuteKey(sensorSerialNumber)) as? Int
            gen2NeedsSensorRecord = true
        }
        let savedPatch = gen2Pairing?.patchInfo ?? patchInfo
        #else
        let savedPatch = patchInfo
        #endif
        if let patch = savedPatch,
           let detected = Libre2SensorIdentification(patchInfo: patch), detected.usesGen2 == usesGen2 {
            identification = detected
            if !detected.usesGen2 {
                libreSensorType = detected.legacyRadioType
            }
        }
        // assign addressname and name or expected devicename
        // (actually this now isn't really necessary as for new devices, sensorSerialNumber will be nil and we'll update the superclass expectedName anyway after the NFC scan via the delegate)
        var newAddressAndName = BluetoothTransmitter.DeviceAddressAndName.notYetConnected(expectedName: "ABBOTT" + (sensorSerialNumber ?? ""))
        
        #if os(iOS)
        if let address, usesGen2 != true || gen2Pairing != nil {
            let deviceName = usesGen2 == true ? (name ?? gen2Pairing?.addressName ?? "") : "ABBOTT" + (sensorSerialNumber ?? "")
            newAddressAndName = BluetoothTransmitter.DeviceAddressAndName.alreadyConnectedBefore(address: address, name: deviceName)
        }
        
        #else
        if let address {
            newAddressAndName = .alreadyConnectedBefore(address: address, name: "ABBOTT" + (sensorSerialNumber ?? ""))
        }
        #endif

        // initialize sensorSerialNumber
        self.sensorSerialNumber = sensorSerialNumber

        // assign CGMTransmitterDelegate
        cgmTransmitterDelegate = cGMTransmitterDelegate
        
        // assign cGMLibre2TransmitterDelegate
        self.cGMLibre2TransmitterDelegate = cGMLibre2TransmitterDelegate
        
        // initialize nonFixedSlopeEnabled
        self.nonFixedSlopeEnabled = nonFixedSlopeEnabled ?? false
        
        // initialize webOOPEnabled
        self.webOOPEnabled = webOOPEnabled ?? false

        super.init(addressAndName: newAddressAndName, CBUUID_Advertisement: nil, servicesCBUUIDs: [CBUUID(string: CBUUID_Service_Libre2)], CBUUID_ReceiveCharacteristic: CBUUID_ReceiveCharacteristic_Libre2, CBUUID_WriteCharacteristic: CBUUID_WriteCharacteristic_Libre2, bluetoothTransmitterDelegate: bluetoothTransmitterDelegate, restorationIdentifier: restorationIdentifier)
    }

    #if os(iOS)
    @nonobjc func prepareForBLEConnection(pairing: Libre2NFCSetupPairing) {
        switch pairing {
        case .gen2(let gen2Pairing):
            received(gen2Pairing: gen2Pairing)
        case .legacy(let uid, let patchInfo, let decryptedFRAM, let serial, let macAddress, let sensorStartDate):
            receiveLegacyPairing(sensorUID: uid, patchInfo: patchInfo, fram: decryptedFRAM,
                                 fromSetup: true, sensorStartDate: sensorStartDate)
            nfcScanExpectedDevice(serialNumber: serial, macAddress: macAddress)
            runOnCentralQueue {
                guard !self.isReleased else { return }
                self.legacyStreamingEnabled = true
            }
        }
    }

    override func advertisementServiceUUID() -> String? {
        usesGen2 ? CBUUID_Service_Libre2 : nil
    }
    
    #endif
    // MARK: - overriden  BluetoothTransmitter functions
    
    override func startScanning() -> BluetoothTransmitter.startScanningResult {
        return runOnCentralQueueSync {
            guard !isReleased else { return .unknown }
            #if os(iOS)
            return gen2Pairing != nil || legacyStreamingEnabled ? super.startScanning() : startNFCScan()
            #else
            return .nfcScanNeeded
            #endif
        }
    }

    #if os(iOS)
    /// A Bluetooth state change can resume discovery after NFC has finished.
    func resumeBluetoothScanning() -> BluetoothTransmitter.startScanningResult? {
        runOnCentralQueueSync {
            guard !isReleased, gen2Pairing != nil || legacyStreamingEnabled else { return nil }
            return super.startScanning()
        }
    }

    private func startNFCScan() -> BluetoothTransmitter.startScanningResult {
        if NFCTagReaderSession.readingAvailable {
            DispatchQueue.main.async { [weak self] in
                // Rapid requests share the active Core NFC session on main.
                guard let self, self.libreNFC == nil, self.acceptsCallbacks else { return }
                let expectedSensor = self.runOnCentralQueueSync {
                    (self.identification?.usesGen2 ?? self.savedUsesGen2, self.sensorSerialNumber)
                }
                trace(
                    "starting Libre NFC sensor scan",
                    log: self.log,
                    category: ConstantsLog.categoryCGMLibre2,
                    type: .info,
                    troubleshooting: .standard(.cgm(source: self.usesGen2 ? .libre2Gen2 : .libre2, activity: .nfcScanStarted))
                )
                let scan = LibreNFC(libreNFCDelegate: self, expectedUsesGen2: expectedSensor.0,
                                    expectedSerial: expectedSensor.1)
                self.libreNFC = scan
                scan.startSession()
            }
            
        } else {
            trace(
                "Libre NFC sensor scanning is unavailable on this device",
                log: log,
                category: ConstantsLog.categoryCGMLibre2,
                type: .error,
                troubleshooting: .standard(.cgm(source: usesGen2 ? .libre2Gen2 : .libre2, activity: .nfcUnavailable))
            )

            // delegate may touch UI/Core Data → ensure main thread
            DispatchQueue.main.async { [weak self] in
                self?.bluetoothTransmitterDelegate?.error(message: TextsLibreNFC.deviceMustSupportNFC)
            }
        }
        
        // start the NFC scan (not BLE scanning)
        return .nfcScanNeeded
    }

    override func shouldSetNotifyValueInline() -> Bool {
        isGen2()
    }

    #endif
    override func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard !isReleased else { return }
        #if os(iOS)
        if usesGen2 {
            cancelConnectionTimer()
            let attempt = UUID()
            gen2ConnectionAttempt = attempt
            runOnCentralQueue(after: 12) { [weak self] in
                guard let self, self.gen2ConnectionAttempt == attempt, !self.gen2ReportedConnection else { return }
                trace("Libre 2 Gen 2 Bluetooth setup timed out", log: self.log, category: ConstantsLog.categoryCGMLibre2, type: .error)
                self.disconnect()
            }
            peripheral.discoverServices([CBUUID(string: CBUUID_Service_Libre2)])
            return
        }
        #endif
        super.centralManager(central, didConnect: peripheral)
        
        if let sensorSerialNumber = tempSensorSerialNumber {
            // we need to send the sensorSerialNumber here. Possibly this is a new transmitter being scanned for, in which case the call to cGMLibre2TransmitterDelegate?.received(sensorSerialNumber: ..) in NFCTagReaderSessionDelegate functions wouldn't have stored the status in coredata, because it' doesn't find the transmitter, so let's store it again, at each connect, if not nil
            DispatchQueue.main.async { [weak self] in
                guard let self, self.acceptsCallbacks else { return }
                self.cGMLibre2TransmitterDelegate?.received(serialNumber: sensorSerialNumber.serialNumber, from: self)
            }
            
            // set to nil so we don't send it again to the delegate when there's a new connect
            tempSensorSerialNumber = nil
            let pendingStart = pendingLegacySensorStart
            pendingLegacySensorStart = nil
            
            // Validate using the identity advertised by this sensor generation. Older Libre 2
            // sensors include their serial number in the Bluetooth name, while 7F sensors use
            // the MAC-derived name returned by the NFC enable-streaming command.
            if connectedDeviceMatchesScannedSensor(serialNumber: sensorSerialNumber) == false {
                DispatchQueue.main.async { [weak self] in
                    self?.bluetoothTransmitterDelegate?.error(message: TextsLibreNFC.connectedLibre2DoesNotMatchScannedLibre2)
                }
            } else if let pendingStart, pendingStart.serial == sensorSerialNumber.serialNumber {
                // The device manager adopts the transmitter before publishing the session on Home.
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.acceptsCallbacks else { return }
                    self.cgmTransmitterDelegate?.newSensorDetected(sensorStartDate: pendingStart.date)
                }
            }
        }
    }

    override func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        super.peripheral(peripheral, didUpdateNotificationStateFor: characteristic, error: error)
        #if os(iOS)
        if usesGen2, characteristic === gen2AuthenticationCharacteristic || characteristic === gen2GlucoseCharacteristic {
            if error == nil, characteristic.isNotifying {
                if characteristic === gen2AuthenticationCharacteristic, let request = gen2Connection?.didSubscribeToAuthentication() {
                    peripheral.writeValue(request, for: characteristic, type: .withResponse)
                } else if characteristic === gen2GlucoseCharacteristic, let pairing = gen2Pairing, !gen2ReportedConnection {
                    // Report the connection only when the authenticated stream is subscribed.
                    // The manager then owns the transmitter before the first reading arrives.
                    gen2ReportedConnection = true
                    handleDidConnectCommon(peripheral)
                    DispatchQueue.main.async { [weak self] in
                        guard let self, self.acceptsCallbacks else { return }
                        self.cGMLibre2TransmitterDelegate?.received(serialNumber: pairing.serial, from: self)
                    }
                }
            } else {
                disconnect()
            }
        }
        #endif
        guard peripheral === activePeripheralForCallback else { return }
        trace(
            "Libre 2 notification state: characteristic=%{public}@, isNotifying=%{public}@, errorDomain=%{public}@, errorCode=%{public}@",
            log: log,
            category: ConstantsLog.categoryCGMLibre2,
            type: error == nil && characteristic.isNotifying ? .info : .error,
            characteristic.uuid.uuidString,
            characteristic.isNotifying.description,
            (error as NSError?)?.domain ?? "none",
            String((error as NSError?)?.code ?? 0)
        )
    }

    override func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        guard peripheral === activePeripheralForCallback else { return }
        let nsError = error as NSError?
        trace(
            "Libre 2 BLE disconnected: state=%{public}@, errorDomain=%{public}@, errorCode=%{public}@, description=%{public}@",
            log: log,
            category: ConstantsLog.categoryCGMLibre2,
            type: error == nil ? .info : .error,
            String(peripheral.state.description()),
            nsError?.domain ?? "none",
            String(nsError?.code ?? 0),
            nsError?.localizedDescription ?? "none"
        )
        #if os(iOS)
        gen2BleLogin?.close()
        gen2BleLogin = nil
        #endif
        gen2LoginState = .expectingChallenge
        frameAssembler.reset()
        #if os(iOS)
        if usesGen2 {
            resetGen2Connection()
        }
        #endif
        super.centralManager(central, didDisconnectPeripheral: peripheral, error: error)
    }

    override func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        guard peripheral === activePeripheralForCallback else { return }
        guard !isReleased else { return }
        #if os(iOS)
        if usesGen2 {
            if error == nil, let value = characteristic.value {
                receiveGen2(value, peripheral: peripheral, characteristic: characteristic)
            }
            return
        }
        #endif
        super.peripheral(peripheral, didUpdateValueFor: characteristic, error: error)
        if let error {
            trace("Libre 2 value callback failed: characteristic=%{public}@, error=%{public}@ (domain=%{public}@, code=%{public}@)", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, characteristic.uuid.uuidString, error.localizedDescription, (error as NSError?)?.domain ?? "-", (error as NSError?)?.code.description ?? "-")
            return
        }
        guard let value = characteristic.value else {
            trace("Libre 2 value callback had nil data: characteristic=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, characteristic.uuid.uuidString)
            return
        }
        // Gen2 carries the challenge/reply on F001 and frames on F002.
        let isLogin = characteristic.uuid == CBUUID(string: CBUUID_WriteCharacteristic_Libre2)
        let isFrame = characteristic.uuid == CBUUID(string: CBUUID_ReceiveCharacteristic_Libre2)
        if isGen2() {
            #if os(iOS)
            if isLogin {
                processGen2LoginPart(Array(value))
            } else if isFrame {
                if gen2BondReadPending, value.count == 17 {
                    handleGen2BondReply(value)
                    return
                }
                trace("gen2 raw F002 fragment: bytes=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .debug, String(value.count))
                processValueGen2(value)
            }
            #endif
        } else if isFrame, let libreSensorUID = UserDefaults.standard.libreSensorUID {
            processValue(value: value, sensorUID: libreSensorUID)
        }
    }
    
    override func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        guard !isReleased else { return }
        #if os(iOS)
        if usesGen2 {
            guard service.uuid == CBUUID(string: CBUUID_Service_Libre2), let attempt = gen2ConnectionAttempt,
                  gen2Connection == nil, gen2CredentialTask == nil else { return }
            guard error == nil, let pairing = gen2Pairing,
                  let authentication = service.characteristics?.first(where: { $0.uuid == CBUUID(string: CBUUID_WriteCharacteristic_Libre2) }),
                  let glucose = service.characteristics?.first(where: { $0.uuid == CBUUID(string: CBUUID_ReceiveCharacteristic_Libre2) }) else {
                trace("Libre 2 Gen 2 pairing data or Bluetooth characteristics unavailable", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
                disconnect()
                return
            }
            // An existing pairing from an older build can fetch the roots without scanning the sensor again.
            gen2WaitingForCredentials = true
            gen2CredentialTask = Task { [weak self] in
                let result: Result<Libre2Gen2RootKeys, Error>
                do {
                    result = .success(try await Libre2Gen2CredentialStore.shared.ensureAvailable(for: .bluetooth))
                } catch {
                    result = .failure(error)
                }
                guard let self, !Task.isCancelled else { return }
                self.runOnCentralQueue {
                    guard !self.isReleased, self.gen2ConnectionAttempt == attempt, peripheral.state == .connected else { return }
                    self.gen2CredentialTask = nil
                    do {
                        guard let credential = try result.get().credential(rootSlot: pairing.rootSlot) else {
                            throw Libre2Gen2PairingError.unsupportedCredentials
                        }
                        self.gen2Connection = try Libre2Gen2Connection(pairing: pairing, credential: credential)
                        self.gen2WaitingForCredentials = false
                        self.gen2AuthenticationCharacteristic = authentication
                        self.gen2GlucoseCharacteristic = glucose
                        peripheral.setNotifyValue(true, for: authentication)
                    } catch {
                        trace("Libre 2 Gen 2 credentials unavailable or invalid", log: self.log, category: ConstantsLog.categoryCGMLibre2, type: .error)
                        self.disconnect()
                    }
                }
            }
            return
        }
        #endif
        super.peripheral(peripheral, didDiscoverCharacteristicsFor: service, error: error)

        guard peripheral === activePeripheralForCallback,
              error == nil,
              service.characteristics?.contains(where: { $0.uuid == CBUUID(string: CBUUID_WriteCharacteristic_Libre2) }) == true,
              service.characteristics?.contains(where: { $0.uuid == CBUUID(string: CBUUID_ReceiveCharacteristic_Libre2) }) == true
        else { return }
        
        // there should be already stored a value for libreSensorUID in the userdefaults at this moment, otherwise processing is not possible
        guard let libreSensorUID = UserDefaults.standard.libreSensorUID else {
            trace("in peripheral didDiscoverCharacteristicsFor but libreSensorUID is not known, no further processing", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
            
            return
        }
        
        // there should be already stored a value for librePatchInfo in the userdefaults at this moment, otherwise processing is not possible
        guard let librePatchInfo = UserDefaults.standard.librePatchInfo else {
            trace("in peripheral didDiscoverCharacteristicsFor but librePatchInfo is not known, no further processing", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
            
            return
        }

        // the unlock algorithm reads 6 bytes directly, so invalid restored sensor metadata must be rejected before creating the payload
        guard libreSensorUID.count >= 6, librePatchInfo.count >= 6 else {
            trace("in peripheral didDiscoverCharacteristicsFor but the stored sensor metadata is incomplete, no further processing", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)

            return
        }

        let defaults = UserDefaults.standard
        let current = defaults.libreActiveSensorUnlockCount
        guard current < UInt16.max, UInt32(current) + 1 <= UInt32.max - defaults.libreActiveSensorUnlockCode,
              reserveNextUnlockCounter(current + 1) else {
            disconnect()
            return
        }

        // The security generation is derived from the type byte of the stored
        // patch info (l2ru.md §2.3). Gen1 keeps the classic unlock payload;
        // Gen2 (Speck) runs a challenge/response login on F001 instead.
        let securityGeneration = LibreSensorType.securityGeneration(info: librePatchInfo)

        if securityGeneration == 2 {
            // Gen2 needs the BLELogin (F001) characteristic to exchange the
            // challenge and reply.
            let loginCharacteristic = service.characteristics?.first { $0.uuid == CBUUID(string: CBUUID_WriteCharacteristic_Libre2) }
            let receiveCharacteristic = service.characteristics?.first { $0.uuid == CBUUID(string: CBUUID_ReceiveCharacteristic_Libre2) }
            guard let loginCharacteristic, let receiveCharacteristic else {
                trace("gen2 login cannot start: F001 or F002 characteristic unavailable", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
                return
            }
            #if os(iOS)
            startGen2Login(loginCharacteristic: loginCharacteristic, receiveCharacteristic: receiveCharacteristic)
            attemptGen2SavedKeyRead(peripheral: peripheral, receiveCharacteristic: receiveCharacteristic)
            probeGen2ReadPermissions(peripheral: peripheral, service: service)
            #endif
        } else {
            UserDefaults.standard.libreActiveSensorUnlockCount += 1

            trace("sensorid as data =  %{public}@, patchinfo = %{public}@, unlockcode = %{public}@, unlockcount = %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, libreSensorUID.hexEncodedString(), librePatchInfo.hexEncodedString(), UserDefaults.standard.libreActiveSensorUnlockCode.description, UserDefaults.standard.libreActiveSensorUnlockCount.description)

            let unLockPayLoad = Data(Libre2BLEUtilities.streamingUnlockPayload(sensorUID: libreSensorUID, info: librePatchInfo, enableTime: UserDefaults.standard.libreActiveSensorUnlockCode, unlockCount: UserDefaults.standard.libreActiveSensorUnlockCount))

            // Queue the unlock directly after the notification subscription.
            // Waiting for CoreBluetooth's notification-state callback can delay it
            // long enough for Libre 2 to disconnect.
            trace("in peripheral didDiscoverCharacteristicsFor, writing streaming unlock payload: %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, unLockPayLoad.hexEncodedString())

            // user may have chosen to run xDrip4iOS in parallel with other apps, in this case suppress sending unlockpayload
            if !UserDefaults.standard.suppressUnLockPayLoad {
                _ = writeDataToPeripheral(data: unLockPayLoad, type: .withResponse)
            }
        }
    }
    
    func reserveNextUnlockCounter(_ counter: UInt16) -> Bool {
        UserDefaults.standard.libreActiveSensorUnlockCount = counter
        return true
    }


    #if os(iOS)
    override func matchesExpectedAdvertisement(_ peripheral: CBPeripheral, advertisementData: [String: Any], expectedName: String) -> Bool {
        if usesGen2 {
            guard let pairing = gen2Pairing else { return false }
            return [peripheral.name, advertisementData[CBAdvertisementDataLocalNameKey] as? String]
                .compactMap { $0 }.contains(where: pairing.matchesAdvertisement)
        }
        if identification?.needsFullLegacyCRC == true, let serial = tempSensorSerialNumber?.serialNumber ?? sensorSerialNumber {
            let names = [peripheral.name, advertisementData[CBAdvertisementDataLocalNameKey] as? String].compactMap { $0 }
            return names.contains { $0.caseInsensitiveCompare(expectedName) == .orderedSame
                || $0.caseInsensitiveCompare("ABBOTT" + serial) == .orderedSame }
        }
        return super.matchesExpectedAdvertisement(peripheral, advertisementData: advertisementData, expectedName: expectedName)
    }

    // A Core Bluetooth restoration can leave notifications enabled, but the
    // decryption session belongs to the old process. Reconnect for a fresh challenge.
    override func shouldReconnectRestoredPeripheral() -> Bool { usesGen2 }

    override func connectionDisplayName(for peripheral: CBPeripheral) -> String? {
        super.connectionDisplayName(for: peripheral) ?? gen2Pairing?.addressName
    }

    override func reconnectAfterDisconnect(_ central: CBCentralManager) {
        guard gen2WaitingForCredentials else {
            super.reconnectAfterDisconnect(central)
            return
        }

        // An offline phone can reject the download immediately. Give it time before reconnecting.
        runOnCentralQueue(after: 30) { [weak self, weak central] in
            guard let self, let central, !self.isReleased, self.gen2WaitingForCredentials,
                  self.gen2ConnectionAttempt == nil, self.getConnectionStatus() == .disconnected else { return }
            self.resumeConnectionAfterCredentialRetry(central)
        }
    }

    private func resumeConnectionAfterCredentialRetry(_ central: CBCentralManager) {
        super.reconnectAfterDisconnect(central)
    }

    private func resetGen2Connection() {
        gen2CredentialTask?.cancel()
        gen2CredentialTask = nil
        gen2Connection = nil
        gen2AuthenticationCharacteristic = nil
        gen2GlucoseCharacteristic = nil
        gen2ReportedConnection = false
        gen2ConnectionAttempt = nil
    }

    #if os(iOS)
    private func receiveGen2(_ data: Data, peripheral: CBPeripheral, characteristic: CBCharacteristic) {
        guard let connection = gen2Connection, let pairing = gen2Pairing else { return }
        let isAuthentication = characteristic === gen2AuthenticationCharacteristic
        do {
            let action: Libre2Gen2Connection.Action?
            if isAuthentication {
                action = try connection.receiveAuthentication(data)
            } else if characteristic === gen2GlucoseCharacteristic {
                action = try connection.receiveGlucose(data, at: frameAssemblyClock.now)
            } else {
                return
            }
            switch action {
            case .write(let request):
                peripheral.writeValue(request, for: characteristic, type: .withResponse)
            case .subscribeToGlucose:
                guard let gen2GlucoseCharacteristic else {
                    disconnect()
                    return
                }
                peripheral.setNotifyValue(true, for: gen2GlucoseCharacteristic)
                trace("Libre 2 Gen 2 Bluetooth session authenticated: %{public}@", log: log,
                      category: ConstantsLog.categoryCGMLibre2, type: .info,
                      identification?.logDescription ?? "patch identification unavailable")
            case .glucose(let payload):
                guard gen2ReportedConnection else { return }
                handleGen2Frame(payload, pairing: pairing, receivedAt: Date())
            case nil:
                break
            }
        } catch {
            trace("Libre 2 Gen 2 %{public}@ rejected: %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error,
                  isAuthentication ? "authentication" : "glucose frame", error.localizedDescription)
            if isAuthentication { disconnect() }
        }
    }

    private func handleGen2Frame(_ payload: Data, pairing: Libre2Gen2Pairing, receivedAt: Date) {
        guard let frame = Libre2Gen2GlucoseFrame(data: payload) else { return }
        if frame.age > pairing.wearMinutes {
            if !gen2ReportedExpiry {
                gen2ReportedExpiry = true
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.acceptsCallbacks else { return }
                    self.cgmTransmitterDelegate?.sensorStopDetected()
                }
            }
            return
        }
        let previousMinute = gen2LastMinute
        let readings = frame.readings(calibration: pairing.calibration, wearMinutes: pairing.wearMinutes,
                                      receivedAt: receivedAt, lastMinute: previousMinute)
        // An invalid reading must leave the previous minute available for backfill.
        if !readings.isEmpty { gen2LastMinute = frame.age }
        let sensorAge = TimeInterval(minutes: Double(frame.age))
        let firstFrame = gen2NeedsSensorRecord
        gen2NeedsSensorRecord = false
        let restoringReadings = firstFrame && savedUsesGen2 == true
            && (previousMinute.map { $0 >= ConstantsLibre.libre2WarmupMinutes && $0 <= frame.age } ?? false)
        if !readings.isEmpty {
            trace("Libre 2 Gen 2 frame accepted at sensor minute %{public}d, %{public}d readings",
                  log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, frame.age, readings.count)
            if let previousMinute, previousMinute >= 0, previousMinute < frame.age - 1 {
                trace("Libre 2 Gen 2 reading gap: previous sensor minute %{public}d, resumed at %{public}d, %{public}d backfill readings decoded",
                      log: log, category: ConstantsLog.categoryCGMLibre2, type: .info,
                      previousMinute, frame.age, readings.count - 1)
            }
        }
        DispatchQueue.main.async { [weak self] in
            guard let self, self.acceptsCallbacks else { return }
            if firstFrame {
                self.cgmTransmitterDelegate?.libre2Gen2SensorDetected(
                    serialNumber: pairing.serial, sensorStartDate: receivedAt.addingTimeInterval(-sensorAge),
                    restoringReadings: restoringReadings, from: self
                )
            }
            self.cGMLibre2TransmitterDelegate?.received(sensorTimeInMinutes: frame.age, from: self)
            var glucose = readings
            self.cgmTransmitterDelegate?.cgmTransmitterInfoReceived(glucoseData: &glucose, transmitterBatteryInfo: nil, sensorAge: sensorAge)
            if !readings.isEmpty {
                UserDefaults.standard.set(frame.age, forKey: Self.gen2MinuteKey(pairing.serial))
            }
        }
    }

    static let gen2MinuteKeyPrefix = "libre2gen2.lastMinute."

    private static func gen2MinuteKey(_ serial: String) -> String { gen2MinuteKeyPrefix + serial }

    #endif
    override func prepareForRelease() {
        runOnCentralQueue {
            // End protocol work on the queue that owns it. A disconnect queued during
            // teardown must not start another Libre session.
            self.isReleased = true
            #if os(iOS)
            self.resetGen2Connection()
            #endif
            self.frameAssembler.reset()
            self.tempSensorSerialNumber = nil
            self.pendingLegacySensorStart = nil
            self.libreSensorType = nil
            self.expectedBluetoothNameFromNFC = nil
            self.gen2BleLogin?.close()
            self.gen2BleLogin = nil
            self.gen2LoginState = .expectingChallenge
        }
        stopScanning()
        super.prepareForRelease()
        let tearDown = {
            self.acceptsCallbacks = false
            #if os(iOS)
            self.libreNFC?.cancelSession()
            self.libreNFC = nil
            #endif
        }
        if Thread.isMainThread {
            tearDown()
        } else {
            // Main can be waiting for a synchronous Bluetooth status query.
            DispatchQueue.main.async(execute: tearDown)
        }
    }

    #endif

    // MARK: - helpers

    #if os(iOS)
    /// Returns nil when the connected peripheral cannot be validated. A missing identifier must
    /// not be reported as a wrong sensor because connection and payload authentication still
    /// provide their own checks.
    private var usesLegacyMACAdvertisement: Bool {
        libreSensorType?.usesMacAddressAsBluetoothName == true || identification?.needsFullLegacyCRC == true
    }
    #else
    private var usesLegacyMACAdvertisement: Bool { false }
    #endif

    private func connectedDeviceMatchesScannedSensor(serialNumber: LibreSensorSerialNumber) -> Bool? {
        guard let deviceName = deviceName else { return nil }

        if usesLegacyMACAdvertisement {
            guard let expectedBluetoothNameFromNFC = expectedBluetoothNameFromNFC else { return nil }

            return deviceName.caseInsensitiveCompare(expectedBluetoothNameFromNFC) == .orderedSame
        }

        // Preserve the legacy comparison: historically the first decoded serial character was
        // unreliable, so only the final nine characters were used to identify ABBOTT-named sensors.
        return serialNumber.serialNumber.suffix(9).uppercased() == deviceName.suffix(9).uppercased()
    }
    
    /// process value received from transmitter (Gen1 classic path)
    public func processValue(value: Data, sensorUID: Data) {
        processFrameValue(value) { [weak self] encryptedFrame, frameArrivalDate, assemblyDuration in
            self?.processCompleteFrame(encryptedFrame, sensorUID: sensorUID, frameArrivalDate: frameArrivalDate, assemblyDuration: assemblyDuration)
        }
    }

    /// Reassembles the 46-byte Libre 2 frame from the MTU fragments and hands the
    /// completed frame to `onComplete`. Generation-agnostic: the caller decides how
    /// to decrypt the completed frame (Gen1 classic or Gen2 Speck).
    private func processFrameValue(_ value: Data, _ onComplete: (Data, Date, TimeInterval) -> Void) {
        let arrival = frameAssemblyClock.now
        let frameArrivalDate = Date()
        let appendResult = frameAssembler.append(value, arrival: arrival)

        if let timedOutPartialFrame = appendResult.timedOutPartialFrame {
            trace(
                "Libre 2 partial frame timed out: discardedBytes=%{public}@, assemblyElapsedSeconds=%{public}@, newFragmentBytes=%{public}@",
                log: log,
                category: ConstantsLog.categoryCGMLibre2,
                type: .error,
                timedOutPartialFrame.discardedByteCount.description,
                formatted(timedOutPartialFrame.assemblyDuration),
                value.count.description
            )
        }

        switch appendResult.frameResult {
        case .incomplete:
            return

        case let .oversized(receivedByteCount):
            trace("assembled Libre 2 frame contains %{public}@ bytes instead of 46, discarding it", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, receivedByteCount.description)

        case let .complete(encryptedFrame, assemblyDuration):
            onComplete(encryptedFrame, frameArrivalDate, assemblyDuration)
        }
    }

    /// Decrypts a complete frame before parsing it with the time at which CoreBluetooth delivered
    /// the final fragment. The Libre sensor-minute counter is an age counter, not a wall clock, and
    /// its real cadence is not exactly 60 seconds. It must therefore never be compared with elapsed
    /// wall-clock time to decide whether an otherwise valid frame should be accepted.
    private func processCompleteFrame(
        _ encryptedFrame: Data,
        sensorUID: Data,
        frameArrivalDate: Date,
        assemblyDuration: TimeInterval
    ) {
        do {
            let decryptedFrame = Data(try Libre2BLEUtilities.decryptBLE(sensorUID: sensorUID, data: encryptedFrame))

            // Keep parser history and its downstream delegates on the main queue. Capturing the
            // arrival date above prevents a scheduling delay here from giving the frame a later
            // timestamp, without guessing its age from the sensor-minute counter.
            DispatchQueue.main.async { [weak self] in
                guard let self, self.acceptsCallbacks else { return }

                self.processFrameOnMain(
                    decryptedFrame,
                    frameArrivalDate: frameArrivalDate,
                    assemblyDuration: assemblyDuration
                )
            }

            // TODO: add sensor start date -> userdefaults
        } catch {
            trace("in peripheral didUpdateValueFor, error while parsing/decrypting data = %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, error.localizedDescription)
        }
    }

    private func processFrameOnMain(
        _ decryptedFrame: Data,
        frameArrivalDate: Date,
        assemblyDuration: TimeInterval
    ) {
        dispatchPrecondition(condition: .onQueue(.main))

        let libre1DerivedAlgorithmParameters: Libre1DerivedAlgorithmParameters?
        if isWebOOPEnabled() {
            guard let storedParameters = UserDefaults.standard.libre1DerivedAlgorithmParameters,
                  storedParameters.serialNumber == runOnCentralQueueSync({ sensorSerialNumber }) else {
                trace("web oop enabled but libre1DerivedAlgorithmParameters is nil or libre1DerivedAlgorithmParameters.serialNumber != sensorSerialNumber, no further processing", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
                return
            }
            libre1DerivedAlgorithmParameters = storedParameters
        } else {
            libre1DerivedAlgorithmParameters = nil
        }

        let parsedBLEData = Libre2BLEUtilities.parseBLEData(
            decryptedFrame,
            libre1DerivedAlgorithmParameters: libre1DerivedAlgorithmParameters,
            newestReadingDate: frameArrivalDate
        )

        Libre2BLEUtilities.commitRawValueHistory(from: parsedBLEData)

        trace(
            "accepted Libre 2 frame: sensorTime=%{public}@, generatedReadingCount=%{public}@, newestGeneratedTimestampSecondsSince1970=%{public}@, assemblySeconds=%{public}@, appInForeground=%{public}@",
            log: log,
            category: ConstantsLog.categoryCGMLibre2,
            type: .info,
            parsedBLEData.sensorTimeInMinutes.description,
            parsedBLEData.bleGlucose.count.description,
            formatted(parsedBLEData.bleGlucose.first?.timeStamp.timeIntervalSince1970),
            formatted(assemblyDuration),
            UserDefaults.standard.appInForeGround.description
        )

        var copy = parsedBLEData.bleGlucose
        cgmTransmitterDelegate?.cgmTransmitterInfoReceived(glucoseData: &copy, transmitterBatteryInfo: nil, sensorAge: TimeInterval(minutes: Double(parsedBLEData.sensorTimeInMinutes)))
        cGMLibre2TransmitterDelegate?.received(sensorTimeInMinutes: Int(parsedBLEData.sensorTimeInMinutes), from: self)
    }

    // MARK: - Gen2 (Speck) login and frames

    /// True when the stored patch info identifies a Gen2 (Speck) sensor.
    /// The generation is derived from the patch-info type byte.
    private func isGen2() -> Bool {
        guard let info = UserDefaults.standard.librePatchInfo else { return false }
        return LibreSensorType.securityGeneration(info: info) == 2
    }

    #if os(iOS)
    private func restoreGen2NumericStateIfNeeded() {
        guard isGen2() else { return }
        let fram = UserDefaults.standard.libre2Gen2FRAM
        let info = UserDefaults.standard.librePatchInfo
        let built = Libre2Gen2Pipeline.restoreStateIfNeeded(
            fram: fram.map { Array($0) },
            info: info.map { Array($0) }
        )
        trace(
            "gen2 numeric state restore: %{public}@, savedFRAMBytes=%{public}@, patchInfoBytes=%{public}@",
            log: log,
            category: ConstantsLog.categoryCGMLibre2,
            type: built ? .info : .error,
            built ? "ok" : "FAILED",
            fram?.count.description ?? "nil",
            info?.count.description ?? "nil"
        )
    }

    /// Begins the Gen2 login for the current GATT link. Subscribes to the
    /// BLELogin (F001) notifications and asks the sensor for its 14-byte
    /// security challenge. The challenge/reply then arrive on F001 and are
    /// handled in `processGen2LoginPart`; once authenticated, the 46-byte frames
    /// stream on F002 and are handled in `processValueGen2`.
    private func startGen2Login(loginCharacteristic: CBCharacteristic, receiveCharacteristic: CBCharacteristic) {
        gen2ReceiveCharacteristic = receiveCharacteristic
        guard let uid = UserDefaults.standard.libreSensorUID, let record = UserDefaults.standard.libre2Gen2Provisioning else {
            trace("gen2 login cannot start: no stored ident or provisioning record (run the Gen2 NFC enable-streaming first)", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }

        // One login per GATT link; a fresh challenge resets the previous session
        // (answerChallenge closes the prior exchange).
        gen2BleLogin = Libre2Gen2BleLogin(random: { Self.random7() })
        gen2LoginState = .expectingChallenge

        // Subscribe to the BLELogin (F001) notifications: the sensor answers the
        // read-challenge command below with a 14-byte challenge, and later the
        // 25-byte login reply, both on F001.
        setNotifyValue(true, for: loginCharacteristic)

        // Ask the sensor to send its security challenge (read-challenge command).
        _ = writeDataToPeripheral(data: Data([Libre2Gen2Protocol.cmdReadChallenge]), type: .withResponse)

        // Experiment: JugglucoNG's F001 model writes the serial-derived 16-byte secret
        // instead of a read-challenge command. Send it too and watch what the sensor answers.
        if let serial = sensorSerialNumber, !serial.isEmpty {
            let secret = SerialCrypto.deriveSecret(SerialCrypto.stripPrefix(serial))
            trace("gen2 NG-model F001 write: snSecret=%{public}%", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, Data(secret).hexEncodedString())
            _ = writeDataToPeripheral(data: Data(secret), type: .withResponse)
        }

        trace("gen2 login started: uid=%{public}@, record=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, uid.hexEncodedString(), record.hexEncodedString())
        scheduleGen2ChallengeRetry()
    }

    /// Diagnostic probe: attempt an ATT read on every characteristic of the
    /// discovered service and log the refusal (domain/code). Tells us whether
    /// F002's "Reading is not permitted" is a CoreBluetooth client-side
    /// properties veto (never sent on the wire) or a server-side ATT refusal,
    /// i.e. whether JugglucoNG's saved-key F002 read can ever work on iOS.
    private func probeGen2ReadPermissions(peripheral: CBPeripheral, service: CBService) {
        guard let characteristics = service.characteristics else { return }
        for characteristic in characteristics {
            trace("gen2 read probe: requesting read of %{public}@ (properties=0x%{public}@)", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, characteristic.uuid.uuidString, String(characteristic.properties.rawValue, radix: 16))
            peripheral.readValue(for: characteristic)
        }
        // Control: a spec-readable characteristic (Device Information 0x180A/0x2A29)
        // on the same peripheral. If the control succeeds while F00x refuse, the
        // veto is per-characteristic; if even the control refuses, something is
        // wrong with the whole read path on iOS.
        if let infoService = peripheral.services?.first(where: { $0.uuid == CBUUID(string: "180A") }),
           let control = infoService.characteristics?.first {
            trace("gen2 read probe: requesting read of control %{public}@ (properties=0x%{public}@)", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, control.uuid.uuidString, String(control.properties.rawValue, radix: 16))
            peripheral.readValue(for: control)
        }
    }

    /// JugglucoNG USE_SAVED_KEY reconnect: the sensor answers a plain read of F002
    /// with the 17-byte BOND vector; a CRC-8-valid decrypt yields the session key
    /// with no F001 exchange, so a cold start reconnects without an NFC wake.
    private func attemptGen2SavedKeyRead(peripheral: CBPeripheral, receiveCharacteristic: CBCharacteristic) {
        trace("gen2 saved-key flow: attempting; serial=%{public}@, provisioning=%{public}@, readPending=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, sensorSerialNumber ?? "<nil>", UserDefaults.standard.libre2Gen2Provisioning?.hexEncodedString() ?? "<nil>", gen2BondReadPending.description)
        guard let serial = sensorSerialNumber, !serial.isEmpty else {
            trace("gen2 saved-key flow: skipped, no serial known", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
            return
        }
        guard let provisioning = Libre2Gen2Provisioning.parse(UserDefaults.standard.libre2Gen2Provisioning.map { Array($0) }) else {
            trace("gen2 saved-key flow: skipped, provisioning record unparseable", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
            return
        }
        guard let rootSlot = provisioning.rootSlot else {
            trace("gen2 saved-key flow: skipped, provisioning has no usable root slot", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
            return
        }
        var candidates: [Data] = []
        if let persisted = UserDefaults.standard.libre2Gen2PairKey, persisted.count == 16 {
            candidates.append(persisted)
        }
        candidates.append(Data(SerialCrypto.deriveSecret(SerialCrypto.stripPrefix(serial))))
        gen2BondCandidates = candidates
        gen2BondReadPending = true
        trace("gen2 saved-key flow: reading F002 BOND vector (%{public}@ candidate key(s))", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, candidates.count.description)
        peripheral.readValue(for: receiveCharacteristic)
    }

    private func handleGen2BondReply(_ value: Data) {
        gen2BondReadPending = false
        trace("gen2 saved-key flow: F002 reply arrived, %{public}@ bytes", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, value.hexEncodedString())
        guard let serial = sensorSerialNumber, !serial.isEmpty,
              let provisioning = Libre2Gen2Provisioning.parse(UserDefaults.standard.libre2Gen2Provisioning.map { Array($0) }),
              let rootSlot = provisioning.rootSlot,
              let uid = UserDefaults.standard.libreSensorUID,
              let login = gen2BleLogin else {
            trace("gen2 saved-key flow: BOND reply arrived but stored ident/patch info incomplete; staying on F001 login", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
        let iv = SerialCrypto.deriveIV(SerialCrypto.stripPrefix(serial))
        for candidate in gen2BondCandidates {
            if let sessionKey = AESCFB.decryptBondData(value, pairKey: candidate, iv: iv) {
                guard login.adoptSavedSessionKey(key: Array(sessionKey), streamPrefix: provisioning.streamPrefix, rootSlot: rootSlot, uid: Array(uid)) else {
                    trace("gen2 saved-key flow: adopted exchange failed", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
                    return
                }
                UserDefaults.standard.libre2Gen2PairKey = candidate
                trace("gen2 saved-key flow: BOND vector decrypted, session key adopted; F001 login not required", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
                return
            }
        }
        trace("gen2 saved-key flow: BOND reply failed CRC for %{public}@ candidates; staying on F001 login", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, gen2BondCandidates.count.description)
    }

    /// Cold-start race: on a restored GATT link the F001 notify registration can
    /// confirm seconds after the challenge request was written, so the sensor's
    /// first challenge notification lands while nothing is subscribed and is
    /// lost. Re-ask for the challenge until the first F001 notification lands.
    private var gen2ChallengeRetries = 0
    private var gen2ChallengeRetryTimer: DispatchSourceTimer?

    private func scheduleGen2ChallengeRetry() {
        gen2ChallengeRetryTimer?.cancel()
        gen2ChallengeRetries += 1
        guard gen2ChallengeRetries <= 5 else { return }
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.main)
        timer.schedule(deadline: .now() + 2.0)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.gen2ChallengeRetryTimer?.cancel()
            self.gen2ChallengeRetryTimer = nil
            guard case .expectingChallenge = self.gen2LoginState else { return }
            trace("gen2 challenge retry %{public}d (no F001 notification yet)", log: self.log, category: ConstantsLog.categoryCGMLibre2, type: .info, self.gen2ChallengeRetries.description)
            _ = self.writeDataToPeripheral(data: Data([Libre2Gen2Protocol.cmdReadChallenge]), type: .withResponse)
            self.scheduleGen2ChallengeRetry()
        }
        timer.resume()
        gen2ChallengeRetryTimer = timer
    }

    private func cancelGen2ChallengeRetry() {
        gen2ChallengeRetryTimer?.cancel()
        gen2ChallengeRetryTimer = nil
        gen2ChallengeRetries = 0
    }

    /// Handles one BLELogin (F001) notification during the Gen2 login: the
    /// 14-byte challenge (answered with the 19-byte response) or the 25-byte
    /// reply (in 7- and 18-byte halves).
    private func processGen2LoginPart(_ value: [UInt8]) {
        guard let login = gen2BleLogin else {
            trace("gen2 login part received but no login object, discarding", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
        cancelGen2ChallengeRetry()
        trace("gen2 F001 notification received: %{public}d bytes", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, value.count.description)
        switch gen2LoginState {
        case .expectingChallenge:
            guard value.count == Libre2Gen2Protocol.bleChallengeBytes else {
                trace("gen2 challenge wrong length %{public}d, discarding", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, value.count)
                return
            }
            guard let uid = UserDefaults.standard.libreSensorUID, let record = UserDefaults.standard.libre2Gen2Provisioning, let answer = login.answerChallenge(uid: Array(uid), record: Array(record), challenge: value) else {
                trace("gen2 answerChallenge failed: %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, login.failure ?? "?")
                closeGen2Login()
                return
            }
            _ = writeDataToPeripheral(data: Data(answer), type: .withResponse)
            gen2LoginState = .expectingReply
        case .expectingReply:
            switch login.onReplyPart(value) {
            case .needMore:
                return
            case .accepted:
                gen2LoginState = .authenticated
                trace("gen2 login accepted", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
                if let receiveCharacteristic = gen2ReceiveCharacteristic {
                    trace("gen2 login accepted: enabling CompositeRawData notifications", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
                    setNotifyValue(true, for: receiveCharacteristic)
                } else {
                    trace("gen2 login accepted but F002 characteristic unavailable", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
                }
            case .rejected:
                trace("gen2 login rejected: %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, login.failure ?? "?")
                closeGen2Login()
            }
        case .authenticated:
            // A late F001 notification after login: the frames arrive on F002.
            return
        }
    }

    /// Handles one CompositeRawData (F002) notification for a Gen2 sensor:
    /// reassembles the 46-byte frame and decrypts it with the Gen2 session.
    private func processValueGen2(_ value: Data) {
        processFrameValue(value) { [weak self] encryptedFrame, frameArrivalDate, assemblyDuration in
            self?.processGen2Frame(encryptedFrame, assemblyDuration: assemblyDuration)
        }
    }

    /// Decrypts a completed Gen2 frame with the login session and passes the
    /// plaintext to the numeric-pipeline seam.
    private func processGen2Frame(_ encryptedFrame: Data, assemblyDuration: TimeInterval) {
        guard let login = gen2BleLogin, login.authenticated else {
            trace("gen2 frame received but not authenticated, discarding", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
        guard let decrypted = login.decryptFrame(Array(encryptedFrame)) else {
            trace("gen2 frame decryption failed (frame size or session)", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
        processGen2DecryptedFrame(Data(decrypted), assemblyDuration: assemblyDuration)
    }

    /// Seam for the Gen2 numeric pipeline. `frame` is a decrypted 46-byte Gen2
    /// frame (2-byte sequence in clear + 44-byte plaintext). The pipeline that
    /// turns it into a glucose reading (l2ru.md §9 frame layout → §11 raw →
    /// mg/dL) plugs in here. Until then, the decrypted frame is traced only.
    private func processGen2DecryptedFrame(_ frame: Data, assemblyDuration: TimeInterval) {
        trace("gen2 decrypted frame (pipeline seam): %{public}@, assemblySeconds=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, frame.hexEncodedString(), formatted(assemblyDuration))
        guard let info = UserDefaults.standard.librePatchInfo else {
            trace("gen2 frame but no stored patch info, discarding", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
        guard let state = UserDefaults.standard.libre2Gen2State else {
            let fram = UserDefaults.standard.libre2Gen2FRAM
            trace("gen2 frame rejected: processing state missing; savedFRAMBytes=%{public}@, patchInfoBytes=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, fram?.count.description ?? "nil", info.count.description)
            return
        }
        guard state.count == Libre2Gen2Pipeline.stateSize else {
            trace("gen2 frame rejected: invalid persisted state size=%{public}@ expected=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, String(state.count), String(Libre2Gen2Pipeline.stateSize))
            return
        }
        guard let reading = Libre2Gen2Pipeline.processFrame(frame: Array(frame), info: Array(info)) else {
            trace("gen2 frame rejected by numeric pipeline: persisted state invalid/incompatible or native frame processing failed", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
        trace("gen2 numeric result: glucose=%{public}@ mg/dL, minute=%{public}@, assemblySeconds=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, reading.glucose.description, reading.minute.description, formatted(assemblyDuration))
        // F002 notifications arrive on the CoreBluetooth queue; the transmitter delegate
        // inserts into CoreData on its caller thread, so hand off to main exactly like
        // the Gen1 path does in processFrameOnMain (otherwise CoreData's
        // _PFAssertSafeMultiThreadedAccess trap stops the app).
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            dispatchPrecondition(condition: .onQueue(.main))
            let glucoseData = [GlucoseData(timeStamp: Date(), glucoseLevelRaw: Double(reading.glucose))]
            var copy = glucoseData
            self.cgmTransmitterDelegate?.cgmTransmitterInfoReceived(glucoseData: &copy, transmitterBatteryInfo: nil, sensorAge: TimeInterval(minutes: Double(reading.minute)))
            self.cGMLibre2TransmitterDelegate?.received(sensorTimeInMinutes: Int(reading.minute), from: self)
        }
    }

    /// Closes the Gen2 login session and wipes its key material.
    private func closeGen2Login() {
        gen2BleLogin?.close()
        gen2BleLogin = nil
        gen2LoginState = .expectingChallenge
    }

    /// Seven cryptographically-secure random bytes for the Gen2 login.
    private static func random7() -> [UInt8]? {
        let count = Libre2Gen2Protocol.randomBytes
        var random = [UInt8](repeating: 0, count: count)
        let status = random.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!)
        }
        return status == errSecSuccess ? random : nil
    }
    #endif

    private func formatted(_ value: TimeInterval?) -> String {
        guard let value else { return "n/a" }
        return String(format: "%.3f", value)
    }

    // MARK: - CGMTransmitter protocol functions
    
    func setNonFixedSlopeEnabled(enabled: Bool) {
        runOnCentralQueue { self.nonFixedSlopeEnabled = enabled }
    }
    
    /// set webOOPEnabled value
    func setWebOOPEnabled(enabled: Bool) {
        runOnCentralQueue { self.webOOPEnabled = enabled }
    }
    
    func cgmTransmitterType() -> CGMTransmitterType {
        return usesGen2 ? .Libre2Gen2 : .Libre2
    }
    
    func isWebOOPEnabled() -> Bool {
        // Existing calibration checks use this flag for already-calibrated values.
        // Gen 2 calculates glucose locally from the sensor's factory calibration.
        return runOnCentralQueueSync { usesGen2 || webOOPEnabled }
    }
    
    func isNonFixedSlopeEnabled() -> Bool {
        return runOnCentralQueueSync { nonFixedSlopeEnabled }
    }

    func sensorWarmupDurationInMinutes() -> Double? {
        Double(ConstantsLibre.libre2WarmupMinutes)
    }
    
    func maxSensorAgeInDays() -> Double? {
        return runOnCentralQueueSync {
            #if os(iOS)
            if usesGen2 { return gen2Pairing.map { Double($0.wearMinutes) / 1440 } }
            #endif
            return libreSensorType?.maxSensorAgeInDays()
        }
    }
    
    func getCBUUID_Service() -> String {
        return CBUUID_Service_Libre2
    }
    
    func getCBUUID_Receive() -> String {
        return CBUUID_ReceiveCharacteristic_Libre2
    }
}

// MARK: - LibreNFCDelegate functions

extension CGMLibre2Transmitter: LibreNFCDelegate {
    func received(fram: Data) {
        trace("received fram :  %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, fram.hexEncodedString())
        
        // Gen2 (Speck) FRAM arrives already decrypted (read with the Speck auth
        // session during the NFC scan); store it for the numeric pipeline. Gen1
        // FRAM arrives encrypted and is decrypted below.
        #if os(iOS)
        if isGen2() {
            restoreGen2NumericStateIfNeeded()
            UserDefaults.standard.libre2Gen2FRAM = fram
            if let info = UserDefaults.standard.librePatchInfo {
                let built = Libre2Gen2Pipeline.buildState(fram: Array(fram), info: Array(info))
                trace("gen2 numeric state build from NFC FRAM: %{public}@ (framBytes=%{public}@, patchInfoBytes=%{public}@)", log: log, category: ConstantsLog.categoryCGMLibre2, type: built ? .info : .error, built ? "ok" : "FAILED", fram.count.description, info.count.description)
                // Gen2 frames carry the same patch-info first byte the Gen1 branch keys
                // off; mirror libreSensorType here so maxSensorAgeInDays(), sensor-type
                // labels and the Home warmup row resolve for Gen2 as well.
                self.libreSensorType = LibreSensorType.type(patchInfo: info.hexEncodedString().uppercased())
                if !built {
                    trace("gen2 numeric state build rejected FRAM: native validation failed (checksum/pointers/state construction); sensor UID=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error, UserDefaults.standard.libreSensorUID?.hexEncodedString() ?? "missing")
                }
            } else {
                trace("gen2 fram received but no stored patch info, state not built", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            }
            return
        }
        #endif

        // if we already know the patchinfo (which we should because normally received(sensorUID: Data, patchInfo: Data) gets called before received(fram: Data), then patchInfo should not be nil
        // same for sensorUID
        if let patchInfo = UserDefaults.standard.librePatchInfo, let sensorUID = UserDefaults.standard.libreSensorUID, let libreSensorType = LibreSensorType.type(patchInfo: patchInfo.hexEncodedString().uppercased()), let serialNumber = sensorSerialNumber {
            self.libreSensorType = libreSensorType
            
            var framCopy = fram
            
            if libreSensorType.decryptIfPossibleAndNeeded(rxBuffer: &framCopy, headerLength: 0, log: log, patchInfo: patchInfo.hexEncodedString().uppercased(), uid: Array(sensorUID)) {
                // we have all date to create libre1DerivedAlgorithmParameters
                UserDefaults.standard.libre1DerivedAlgorithmParameters = Libre1DerivedAlgorithmParameters(bytes: framCopy, serialNumber: serialNumber, libreSensorType: libreSensorType)
            }
        }
    }
    
    func received(sensorUID: Data, patchInfo: Data) {
        // store sensorUID as data in UserDefaults
        UserDefaults.standard.libreSensorUID = sensorUID
        
        // store the sensorUID as tempSensorSerialNumber (as LibreSensorSerialNumber)
        let receivedSensorSerialNumber = LibreSensorSerialNumber(withUID: sensorUID, with: LibreSensorType.type(patchInfo: patchInfo.hexEncodedString()))
        let receivedSensorSerialNumberAsString = receivedSensorSerialNumber?.serialNumber
        let isNewSensor = receivedSensorSerialNumberAsString.map { sensorSerialNumber != $0 } ?? false
        
        if let receivedSensorSerialNumber = receivedSensorSerialNumber {
            tempSensorSerialNumber = receivedSensorSerialNumber
        }
        
        if let receivedSensorSerialNumberAsString {
            if sensorSerialNumber != receivedSensorSerialNumberAsString {
                trace("new sensor detected :  %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, receivedSensorSerialNumberAsString)
                
                sensorSerialNumber = receivedSensorSerialNumberAsString
                
                // assign sensorStartDate, for this type of transmitter the sensorAge is passed in another call to cgmTransmitterDelegate
                DispatchQueue.main.async { [weak self] in
                    guard let self = self else { return }
                    self.cgmTransmitterDelegate?.newSensorDetected(sensorStartDate: nil)
                    self.cGMLibre2TransmitterDelegate?.received(serialNumber: receivedSensorSerialNumberAsString, from: self)
                }
            }
        } else {
            trace("could not created sensor serial number from received sensorUID, sensorUID = %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, sensorUID.hexEncodedString())
        }
        
        trace("patchInfo received :  %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, patchInfo.hexEncodedString())
        
        UserDefaults.standard.librePatchInfo = patchInfo
        if isNewSensor {
            #if os(iOS)
            Libre2Gen2Pipeline.resetState()
            #endif
            UserDefaults.standard.libre2Gen2FRAM = nil
        }
    }
    #if os(iOS)
    func received(gen2Pairing: Libre2Gen2Pairing) {
        guard acceptsCallbacks else { return }
        // Publish the pairing before the NFC delegate queues Bluetooth discovery.
        runOnCentralQueue {
            guard !self.isReleased else { return }
            self.sensorSerialNumber = gen2Pairing.serial
            self.identification = Libre2SensorIdentification(patchInfo: gen2Pairing.patchInfo)
            self.gen2Pairing = gen2Pairing
            self.gen2LastMinute = UserDefaults.standard.object(forKey: Self.gen2MinuteKey(gen2Pairing.serial)) as? Int
            self.gen2NeedsSensorRecord = true
            self.gen2ReportedExpiry = false
        }
    }

    #endif
    func received(sensorUID: Data, patchInfo: Data, fram: Data) {
        receiveLegacyPairing(sensorUID: sensorUID, patchInfo: patchInfo, fram: fram, fromSetup: false, sensorStartDate: nil)
    }

    private func receiveLegacyPairing(sensorUID: Data, patchInfo: Data, fram: Data, fromSetup: Bool, sensorStartDate: Date?) {
        guard acceptsCallbacks else { return }
        runOnCentralQueue { [weak self] in
            guard let self, !self.isReleased,
                  let identification = Libre2SensorIdentification(patchInfo: patchInfo), !identification.usesGen2,
                  let serial = LibreSensorSerialNumber(withUID: sensorUID, with: identification.legacyRadioType) else { return }

            let sensorType = identification.legacyRadioType
            self.identification = identification
            self.libreSensorType = sensorType
            self.tempSensorSerialNumber = serial
            UserDefaults.standard.libreSensorUID = sensorUID
            UserDefaults.standard.librePatchInfo = patchInfo
            UserDefaults.standard.libreActiveSensorUnlockCount = 0

            var calibrationFRAM = fram
            if fromSetup || sensorType.decryptIfPossibleAndNeeded(rxBuffer: &calibrationFRAM, headerLength: 0, log: self.log,
                                                     patchInfo: patchInfo.hexEncodedString(), uid: Array(sensorUID)) {
                UserDefaults.standard.libre1DerivedAlgorithmParameters = Libre1DerivedAlgorithmParameters(
                    bytes: calibrationFRAM, serialNumber: serial.serialNumber, libreSensorType: sensorType
                )
            }

            guard self.sensorSerialNumber != serial.serialNumber else { return }
            self.sensorSerialNumber = serial.serialNumber
            if fromSetup {
                self.pendingLegacySensorStart = (serial.serialNumber, sensorStartDate)
                return
            }
            self.pendingLegacySensorStart = nil
            DispatchQueue.main.async { [weak self] in
                guard let self, self.acceptsCallbacks else { return }
                self.cgmTransmitterDelegate?.newSensorDetected(sensorStartDate: nil)
                self.cGMLibre2TransmitterDelegate?.received(serialNumber: serial.serialNumber, from: self)
            }
        }
    }

    func streamingEnabled(successful: Bool) {
        if successful {
            trace("received streaming enabled message from NFC with result successful, setting unlockCount to 0", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
            
            UserDefaults.standard.libreActiveSensorUnlockCount = 0

        } else {
            trace("received streaming enabled message from NFC with result unsuccessful", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
        }
    }
    
    func nfcScanResult(_ result: LibreNFCScanResult) {
        guard acceptsCallbacks else { return }
        // Keep the Core NFC error and sensor payload in the developer trace. Only this closed result
        // crosses into the shareable Activity Log, so cancellation and timeout remain distinct from
        // an actual scan failure without exposing a sensor serial number or raw NFC response.
        let activity: TroubleshootingCGMActivity
        let developerResult: String
        switch result {
        case .succeeded:
            activity = .nfcScanSucceeded
            developerResult = "successful"
        case .failed:
            activity = .nfcScanFailed
            developerResult = "failed"
        case .cancelled:
            activity = .nfcScanCancelled
            developerResult = "cancelled"
        case .timedOut:
            activity = .nfcScanTimedOut
            developerResult = "timed out"
        }

        trace(
            "received NFC scan result from NFC with result %{public}@",
            log: log,
            category: ConstantsLog.categoryCGMLibre2,
            type: result == .succeeded ? .info : .error,
            troubleshooting: .standard(.cgm(source: detectedSensor?.troubleshootingSource ?? (usesGen2 ? .libre2Gen2 : .libre2), activity: activity)),
            developerResult
        )

        #if os(iOS)
        libreNFC = nil
        #endif

        if result == .succeeded {
            // Avoid triggering the success observer more than once for the same scan.
            if !UserDefaults.standard.nfcScanSuccessful {
                UserDefaults.standard.nfcScanSuccessful = true
            }
        } else if !UserDefaults.standard.nfcScanFailed {
            // The current UI offers the same retry sheet for failure, cancellation and timeout. The
            // Activity Log has already retained the more accurate reason above.
            UserDefaults.standard.nfcScanFailed = true
        }
    }
    
    func startBLEScanning() {
        guard acceptsCallbacks else { return }
        runOnCentralQueue {
            guard !self.isReleased else { return }
            if !self.usesGen2 { self.legacyStreamingEnabled = true }
            _ = self.startScanning()
        }
    }
    
    func nfcScanExpectedDevice(serialNumber: String, macAddress: String) {
        guard acceptsCallbacks else { return }
        runOnCentralQueue {
            guard !self.isReleased, !self.usesGen2 else { return }
            let name = self.usesLegacyMACAdvertisement ? macAddress : "ABBOTT" + serialNumber
            self.expectedBluetoothNameFromNFC = name
            self.updateExpectedDeviceName(name: name)
        }
    }
}
