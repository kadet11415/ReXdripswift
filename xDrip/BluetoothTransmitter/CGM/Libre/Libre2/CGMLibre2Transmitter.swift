import CoreBluetooth
import Foundation
import os
import Security

#if canImport(CoreNFC)
import CoreNFC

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
    private var gen2BleLogin: Libre2Gen2BleLogin?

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
    
    // define libreNFC as NSObject, otherwise check on iOS14 wouuld need to be added.
    // it will be casted to LibreNFC when needed
    private var libreNFC: NSObject?
    
    /// sensor type
    private var libreSensorType: LibreSensorType?

    /// Bluetooth name selected from the NFC result. Newer 7F sensors advertise the returned
    /// MAC-derived name instead of the legacy "ABBOTT" + sensor serial number.
    private var expectedBluetoothNameFromNFC: String?
    
    // MARK: - Initialization

    /// - parameters:
    ///     - address: if already connected before, then give here the address that was received during previous connect, if not give nil
    ///     - name : if already connected before, then give here the name that was received during previous connect, if not give nil
    ///     - bluetoothTransmitterDelegate : a bluetoothTransmitterDelegate
    ///     - cGMLibre2TransmitterDelegate : a CGMLibre2TransmitterDelegate
    ///     - sensorSerialNumber : optional, sensor serial number, should be set if already known from previous session
    ///     - cGMTransmitterDelegate : a CGMTransmitterDelegate
    ///     - webOOPEnabled : enabled or not, if nil then default false
    init(address: String?, name: String?, bluetoothTransmitterDelegate: BluetoothTransmitterDelegate, cGMLibre2TransmitterDelegate: CGMLibre2TransmitterDelegate, sensorSerialNumber: String?, cGMTransmitterDelegate: CGMTransmitterDelegate, nonFixedSlopeEnabled: Bool?, webOOPEnabled: Bool?) {
        // assign addressname and name or expected devicename
        // (actually this now isn't really necessary as for new devices, sensorSerialNumber will be nil and we'll update the superclass expectedName anyway after the NFC scan via the delegate)
        var newAddressAndName = BluetoothTransmitter.DeviceAddressAndName.notYetConnected(expectedName: "ABBOTT" + (sensorSerialNumber ?? ""))
        
        if let address = address {
            newAddressAndName = BluetoothTransmitter.DeviceAddressAndName.alreadyConnectedBefore(address: address, name: "ABBOTT" + (sensorSerialNumber ?? ""))
        }
        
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

        super.init(addressAndName: newAddressAndName, CBUUID_Advertisement: nil, servicesCBUUIDs: [CBUUID(string: CBUUID_Service_Libre2)], CBUUID_ReceiveCharacteristic: CBUUID_ReceiveCharacteristic_Libre2, CBUUID_WriteCharacteristic: CBUUID_WriteCharacteristic_Libre2, bluetoothTransmitterDelegate: bluetoothTransmitterDelegate)
    }
    
    // MARK: - overriden  BluetoothTransmitter functions
    
    override func startScanning() -> BluetoothTransmitter.startScanningResult {
        // For Libre 2, a user-requested scan starts with NFC because the NFC read enables
        // Bluetooth streaming and refreshes the unlock state before BLE reconnects.
        
        // create libreNFC instance and start session
        if NFCTagReaderSession.readingAvailable {
            // startScanning is getting called several times, but we must restrict launch of nfc scan to one single time, therefore check if libreNFC == nil
            if libreNFC == nil {
                // One explicit Libre Connect/Add request creates one NFC session. Log that user-level
                // milestone here, where the session is actually created, rather than in the repeated
                // Bluetooth scanning callbacks that can occur while iOS changes radio state.
                trace(
                    "starting Libre NFC sensor scan",
                    log: log,
                    category: ConstantsLog.categoryCGMLibre2,
                    type: .info,
                    troubleshooting: .standard(.cgm(source: .libre2, activity: .nfcScanStarted))
                )

                // NFC session creation must be on main thread
                DispatchQueue.main.async { [weak self] in
                    guard let self = self else { return }
                    let libreNFC = LibreNFC(libreNFCDelegate: self)
                    self.libreNFC = libreNFC
                    libreNFC.startSession()
                }
            }
            
        } else {
            trace(
                "Libre NFC sensor scanning is unavailable on this device",
                log: log,
                category: ConstantsLog.categoryCGMLibre2,
                type: .error,
                troubleshooting: .standard(.cgm(source: .libre2, activity: .nfcUnavailable))
            )

            // delegate may touch UI/Core Data → ensure main thread
            DispatchQueue.main.async { [weak self] in
                self?.bluetoothTransmitterDelegate?.error(message: TextsLibreNFC.deviceMustSupportNFC)
            }
        }
        
        // start the NFC scan (not BLE scanning)
        return .nfcScanNeeded
    }

    override func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        super.centralManager(central, didConnect: peripheral)
        
        if let sensorSerialNumber = tempSensorSerialNumber {
            // we need to send the sensorSerialNumber here. Possibly this is a new transmitter being scanned for, in which case the call to cGMLibre2TransmitterDelegate?.received(sensorSerialNumber: ..) in NFCTagReaderSessionDelegate functions wouldn't have stored the status in coredata, because it' doesn't find the transmitter, so let's store it again, at each connect, if not nil
            DispatchQueue.main.async { [weak self] in
                guard let self = self else { return }
                self.cGMLibre2TransmitterDelegate?.received(serialNumber: sensorSerialNumber.serialNumber, from: self)
            }
            
            // set to nil so we don't send it again to the delegate when there's a new connect
            tempSensorSerialNumber = nil
            
            // Validate using the identity advertised by this sensor generation. Older Libre 2
            // sensors include their serial number in the Bluetooth name, while 7F sensors use
            // the MAC-derived name returned by the NFC enable-streaming command.
            if connectedDeviceMatchesScannedSensor(serialNumber: sensorSerialNumber) == false {
                DispatchQueue.main.async { [weak self] in
                    self?.bluetoothTransmitterDelegate?.error(message: TextsLibreNFC.connectedLibre2DoesNotMatchScannedLibre2)
                }
                
            } else {
                // user should be informed not to scan with the Libre app
                DispatchQueue.main.async { [weak self] in
                    self?.bluetoothTransmitterDelegate?.error(message: TextsLibreNFC.donotusethelibrelinkapp)
                }
            }
        }
    }

    override func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        super.peripheral(peripheral, didUpdateValueFor: characteristic, error: error)
        
        if let value = characteristic.value {
            // Gen2 carries the challenge/reply on F001 (BLELogin) and the 46-byte
            // frames on F002 (CompositeRawData); Gen1 only streams F002.
            let isLogin = characteristic.uuid == CBUUID(string: CBUUID_WriteCharacteristic_Libre2)
            let isFrame = characteristic.uuid == CBUUID(string: CBUUID_ReceiveCharacteristic_Libre2)
            
            if isGen2() {
                if isLogin {
                    processGen2LoginPart(Array(value))
                } else if isFrame {
                    processValueGen2(value)
                }
            } else {
                guard let libreSensorUID = UserDefaults.standard.libreSensorUID else {
                    trace("in peripheral didUpdateValueFor but libreSensorUID is not known, no further processing", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info)
                    return
                }
                processValue(value: value, sensorUID: libreSensorUID)
            }
        } else {
            trace("in peripheral didUpdateValueFor, value is nil, no further processing", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
        }
    }
    
    override func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        super.peripheral(peripheral, didDiscoverCharacteristicsFor: service, error: error)

        guard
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

        // The security generation is derived from the type byte of the stored
        // patch info (l2ru.md §2.3). Gen1 keeps the classic unlock payload;
        // Gen2 (Speck) runs a challenge/response login on F001 instead.
        let securityGeneration = LibreSensorType.securityGeneration(info: librePatchInfo)

        if securityGeneration == 2 {
            // Gen2 needs the BLELogin (F001) characteristic to exchange the
            // challenge and reply.
            let loginCharacteristic = service.characteristics?.first { $0.uuid == CBUUID(string: CBUUID_WriteCharacteristic_Libre2) }
            if let loginCharacteristic {
                startGen2Login(loginCharacteristic: loginCharacteristic)
            } else {
                trace("gen2 login cannot start: BLELogin (F001) characteristic not found", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            }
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
    
    override func prepareForRelease() {
        // Clear base CB delegates + unsubscribe common receiveCharacteristic synchronously on main
        super.prepareForRelease()
        // Libre2-specific transient state cleanup
        let tearDown = {
            self.frameAssembler.reset()
            self.tempSensorSerialNumber = nil
            self.libreNFC = nil
            self.libreSensorType = nil
            self.expectedBluetoothNameFromNFC = nil
            self.gen2BleLogin?.close()
            self.gen2BleLogin = nil
            self.gen2LoginState = .expectingChallenge
        }
        if Thread.isMainThread {
            tearDown()
        } else {
            DispatchQueue.main.sync(execute: tearDown)
        }
    }

    // MARK: - helpers

    /// Returns nil when the connected peripheral cannot be validated. A missing identifier must
    /// not be reported as a wrong sensor because connection and payload authentication still
    /// provide their own checks.
    private func connectedDeviceMatchesScannedSensor(serialNumber: LibreSensorSerialNumber) -> Bool? {
        guard let deviceName = deviceName else { return nil }

        if libreSensorType?.usesMacAddressAsBluetoothName == true {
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
                guard let self = self else { return }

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
                  storedParameters.serialNumber == sensorSerialNumber else {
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

    /// True when the stored patch info identifies a Gen2 (Speck) sensor. The
    /// generation is derived from the type byte of the 6-byte info (l2ru.md §2.3);
    /// it is stable for the life of the scanned sensor.
    private func isGen2() -> Bool {
        guard let info = UserDefaults.standard.librePatchInfo else { return false }
        return LibreSensorType.securityGeneration(info: info) == 2
    }

    /// Begins the Gen2 login for the current GATT link. Subscribes to the
    /// BLELogin (F001) notifications and asks the sensor for its 14-byte
    /// security challenge. The challenge/reply then arrive on F001 and are
    /// handled in `processGen2LoginPart`; once authenticated, the 46-byte frames
    /// stream on F002 and are handled in `processValueGen2`.
    private func startGen2Login(loginCharacteristic: CBCharacteristic) {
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

        trace("gen2 login started: uid=%{public}@, record=%{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, uid.hexEncodedString(), record.hexEncodedString())
    }

    /// Handles one BLELogin (F001) notification during the Gen2 login: the
    /// 14-byte challenge (answered with the 19-byte response) or the 25-byte
    /// reply (in 7- and 18-byte halves).
    private func processGen2LoginPart(_ value: [UInt8]) {
        guard let login = gen2BleLogin else {
            trace("gen2 login part received but no login object, discarding", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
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
        guard let reading = Libre2Gen2Pipeline.processFrame(frame: Array(frame), info: Array(info)) else {
            trace("gen2 frame rejected by numeric pipeline (no state or incompatible)", log: log, category: ConstantsLog.categoryCGMLibre2, type: .error)
            return
        }
        let glucoseData = [GlucoseData(timeStamp: Date(), glucoseLevelRaw: Double(reading.glucose))]
        var copy = glucoseData
        cgmTransmitterDelegate?.cgmTransmitterInfoReceived(glucoseData: &copy, transmitterBatteryInfo: nil, sensorAge: TimeInterval(minutes: Double(reading.minute)))
        cGMLibre2TransmitterDelegate?.received(sensorTimeInMinutes: Int(reading.minute), from: self)
    }

    /// Closes the Gen2 login session and wipes its key material.
    private func closeGen2Login() {
        gen2BleLogin?.close()
        gen2BleLogin = nil
        gen2LoginState = .expectingChallenge
    }

    /// Seven cryptographically-secure random bytes for the Gen2 login.
    private static func random7() -> [UInt8] {
        (0..<Libre2Gen2Protocol.randomBytes).map { _ in UInt8.random(in: 0...255) }
    }

    private func formatted(_ value: TimeInterval?) -> String {
        guard let value else { return "n/a" }
        return String(format: "%.3f", value)
    }

    // MARK: - CGMTransmitter protocol functions
    
    func setNonFixedSlopeEnabled(enabled: Bool) {
        if nonFixedSlopeEnabled != enabled {
            nonFixedSlopeEnabled = enabled
        }
    }
    
    /// set webOOPEnabled value
    func setWebOOPEnabled(enabled: Bool) {
        if webOOPEnabled != enabled {
            webOOPEnabled = enabled
        }
    }
    
    func cgmTransmitterType() -> CGMTransmitterType {
        return .Libre2
    }
    
    func isWebOOPEnabled() -> Bool {
        return webOOPEnabled
    }
    
    func isNonFixedSlopeEnabled() -> Bool {
        return nonFixedSlopeEnabled
    }
    
    func maxSensorAgeInDays() -> Double? {
        return libreSensorType?.maxSensorAgeInDays()
    }
    
    func getCBUUID_Service() -> String {
        return CBUUID_Service_Libre2
    }
    
    func getCBUUID_Receive() -> String {
        return CBUUID_ReceiveCharacteristic_Libre2
    }
}

#else

@objcMembers
class CGMLibre2Transmitter: BluetoothTransmitter, CGMTransmitter {}

#endif

// MARK: - LibreNFCDelegate functions

extension CGMLibre2Transmitter: LibreNFCDelegate {
    func received(fram: Data) {
        trace("received fram :  %{public}@", log: log, category: ConstantsLog.categoryCGMLibre2, type: .info, fram.hexEncodedString())
        
        // Gen2 (Speck) FRAM arrives already decrypted (read with the Speck auth
        // session during the NFC scan); store it for the numeric pipeline. Gen1
        // FRAM arrives encrypted and is decrypted below.
        if isGen2() {
            UserDefaults.standard.libre2Gen2FRAM = fram
            if let info = UserDefaults.standard.librePatchInfo {
                _ = Libre2Gen2Pipeline.buildState(fram: Array(fram), info: Array(info))
            }
            return
        }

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
        if let receivedSensorSerialNumber = receivedSensorSerialNumber {
            tempSensorSerialNumber = receivedSensorSerialNumber
        }
        
        // sensor serial number as String
        let receivedSensorSerialNumberAsString = receivedSensorSerialNumber?.serialNumber
        
        if let receivedSensorSerialNumberAsString = receivedSensorSerialNumberAsString {
            // is it a new value ?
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
            troubleshooting: .standard(.cgm(source: .libre2, activity: activity)),
            developerResult
        )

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
        _ = super.startScanning()
    }
    
    func nfcScanExpectedDevice(serialNumber: String, macAddress: String) {
        let expectedBluetoothName = libreSensorType?.usesMacAddressAsBluetoothName == true
            ? macAddress
            : "ABBOTT" + serialNumber

        expectedBluetoothNameFromNFC = expectedBluetoothName
        updateExpectedDeviceName(name: expectedBluetoothName)
    }
}
