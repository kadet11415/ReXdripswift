import Foundation
import CoreBluetooth

// MARK: - CBCentralManagerDelegate

extension AidexSensor: CBCentralManagerDelegate {

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        print("[AidexSensor] centralManagerDidUpdateState: \(central.state.rawValue), shouldReconnect=\(shouldReconnect), phase=\(connectionPhase), hasPeripheral=\(peripheral != nil)")
        if central.state == .poweredOn {
            if shouldReconnect {
                // If we already have a pending peripheral (from connectToDiscovered or
                // doConnectToIdentifier), connect directly. Otherwise start scanning.
                // Don't start scanning when the phase is already .connecting — that
                // conflicts with a pending doConnectToIdentifier() call.
                if let p = peripheral {
                    print("[AidexSensor] centralManagerDidUpdateState: pending peripheral, calling central.connect()")
                    central.connect(p, options: nil)
                } else if case .connecting = connectionPhase {
                    // doConnectToIdentifier is already polling for .poweredOn —
                    // don't start a competing scan.
                    print("[AidexSensor] centralManagerDidUpdateState: already connecting, waiting for doConnectToIdentifier")
                } else {
                    print("[AidexSensor] centralManagerDidUpdateState: starting scan")
                    startScan()
                }
            }
        } else {
            connectionPhase = .disconnected
            isStreaming = false
        }
    }

    public func centralManager(_ central: CBCentralManager,
                                didDiscover peripheral: CBPeripheral,
                                advertisementData: [String: Any],
                                rssi RSSI: NSNumber) {
        let name = peripheral.name ?? advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? ""
        let candidate = config.deviceName

        if config.scanOnly {
            // In scan-only mode, accept any device whose name matches
            // one of the known Aidex/Linx/Lumiflex prefixes.
            let matchesKnownPrefix = AidexUUID.knownNamePrefixes.contains { prefix in
                name.localizedCaseInsensitiveContains(prefix)
            }
            // ManufacturerData-фильтр (COMPANY_ID 0x0059, doc §24): device с
            // vendor-data, содержащим SIG company 0x0059 (LE: 0x59 0x00),
            // принимается даже при неизвестном имени.
            let manufacturerDict = (advertisementData[CBAdvertisementDataManufacturerDataKey] as? [Int: Data]) ?? [:]
            let hasVendorCompany = manufacturerDict.values.contains { data in
                data.count >= 2 && data[0] == 0x59 && data[1] == 0x00
            }
            guard matchesKnownPrefix || hasVendorCompany else {
                print("[AidexSensor] didDiscover: name=\(name) does NOT match any known Aidex prefix — skipping")
                return
            }
        } else {
            guard name.localizedCaseInsensitiveContains(AiDexSerialIdentity.bareSerial(candidate))
                  || candidate.localizedCaseInsensitiveContains(AiDexSerialIdentity.bareSerial(name))
            else {
                print("[AidexSensor] didDiscover: name=\(name) does NOT match candidate=\(candidate) — skipping")
                return
            }
        }

        print("[AidexSensor] didDiscover MATCH: name=\(name) rssi=\(RSSI.intValue) scanOnly=\(config.scanOnly)")

        // Scan-only mode: collect all discovered sensors, don't connect yet
        if config.scanOnly {
            let discovered = DiscoveredAidexSensor(
                peripheral: peripheral,
                name: name,
                rssi: RSSI.intValue,
                advertisementData: advertisementData
            )
            discoveredSensors[peripheral.identifier] = discovered
            return
        }

        self.peripheral = peripheral
        self.rssi = RSSI.intValue
        central.stopScan()

        // Post-reset: отключаем авто-переподключение чтобы iOS не использовала
        // кешированные bonding-ключи (сенсор уже сбросил свои через CLEAR_STORAGE).
        var connectOptions: [String: Any]? = nil
        if postResetRescanActive {
            if #available(iOS 17.0, macOS 14.0, *) {
                connectOptions = [CBConnectPeripheralOptionEnableAutoReconnect: false]
            }
        }

        central.connect(peripheral, options: connectOptions)
        connectionPhase = .connecting(peripheral.identifier.uuidString)
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        guard peripheral === self.peripheral else {
            print("[AidexSensor] didConnect: ignoring stale peripheral \(peripheral.identifier)")
            central.cancelPeripheralConnection(peripheral)
            return
        }
        print("[Aidex-DEBUG] ═══ DID_CONNECT: \(peripheral.name ?? "unnamed") id=\(peripheral.identifier.uuidString.prefix(8))...")
        print("[Aidex-DEBUG]   pendingResetReconnect=\(pendingResetReconnect) needsPostResetActivation=\(needsPostResetActivation) postResetRescanActive=\(postResetRescanActive)")
        peripheral.delegate = self
        print("[AidexSensor] didConnect: delegate set, calling onConnected()")
        onConnected()
        print("[AidexSensor] didConnect: onConnected() returned")
    }

    public func centralManager(_ central: CBCentralManager,
                                didDisconnectPeripheral peripheral: CBPeripheral,
                                error: Error?) {
        let reason = error?.localizedDescription ?? "normal"
        let errCode = (error as NSError?)?.code ?? 0
        print("[Aidex-DEBUG] ═══ DID_DISCONNECT: \(peripheral.name ?? "unnamed") reason=\(reason) errCode=\(errCode) pendingResetReconnect=\(pendingResetReconnect) shouldReconnect=\(shouldReconnect) clearStorageQuietWindowActive=\(clearStorageQuietWindowActive) pendingUnpair=\(pendingUnpairDisconnect) stop=\(stop)")
        connectionPhase = .disconnected
        isStreaming = false

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.delegate?.aidexDidDisconnect(self, reason: reason)
        }

        // ---- POST-PROCESSING DISCONNECT ----

        if pendingResetReconnect {
            print("[AidexSensor] didDisconnectPeripheral pendingResetReconnect=true → handlePostResetDisconnect")
            handlePostResetDisconnect(peripheral: peripheral)
            return
        }

        if pendingUnpairDisconnect {
            print("[AidexSensor] didDisconnectPeripheral pendingUnpairDisconnect=true → reset")
            pendingUnpairDisconnect = false
            keyExchange.reset()
            shouldReconnect = false
            statusMessage = "Unpaired"
            return
        }

        if shouldReconnect {
            print("[AidexSensor] didDisconnectPeripheral shouldReconnect=true → scheduleReconnect")
            scheduleReconnect(status: errCode)
        } else {
            print("[AidexSensor] didDisconnectPeripheral shouldReconnect=false → NO reconnect")
        }
    }

    public func centralManager(_ central: CBCentralManager,
                                didFailToConnect peripheral: CBPeripheral,
                                error: Error?) {
        let code = (error as NSError?)?.code ?? 0
        print("[AidexSensor] didFailToConnect: \(peripheral.name ?? "unnamed") (\(peripheral.identifier)) error=\(error?.localizedDescription ?? "nil") code=\(code)")
        connectionPhase = .disconnected

        // CBError.Code 14 = Peer removed pairing information.
        // CBError.Code 1  = invalid parameters — CoreBluetooth returns this when
        //                     the bond no longer matches (post-reset / Forget This
        //                     Device) and the peripheral rejects the stale LTK.
        // Both mean the same thing after CLEAR_STORAGE: the sensor has deleted its
        // bonding keys and iOS still holds the old pairing. The link needs a fresh
        // SMP pairing, which is handled by handlePostResetDisconnect → clean re-scan.
        if (code == 14 || code == 1), postResetRescanActive {
            print("[AidexSensor] didFailToConnect: code \(code) after reset — bond stale, requesting re-pair")
            postResetRescanActive = false
            postResetFailCount += 1

            // After CLEAR_STORAGE the sensor has deleted its LTK, but iOS still
            // holds the old bond. CoreBluetooth returns code 1 on connect() because
            // the peripheral rejects the stale encryption. We retry a few times with
            // a fresh scan (which gives iOS a chance to detect the mismatch and
            // present the pairing dialog), but if it keeps failing the bond is
            // irretrievably broken — the user MUST forget the device in iOS Settings.
            if postResetFailCount > Self.maxPostResetFailures {
                print("[AidexSensor] didFailToConnect: exceeded maxPostResetFailures (\(Self.maxPostResetFailures)) — giving up, user must forget device in iOS Settings")
                shouldReconnect = false
                stop = true
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.statusMessage = "Forget device in iOS Settings"
                    self.delegate?.aidexNeedsPairing(self)
                }
                return
            }

            if code == 14 {
                // iOS may still think it is paired when it returns code 14 only.
                // Keep the reconnect path single-sourced: hand off to the post-reset
                // handler which does a clean scan + connect without auto-reconnect.
                shouldReconnect = false
            }
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.statusMessage = "Pairing required — accept dialog"
                self.delegate?.aidexNeedsPairing(self)
            }
            // Re-arm a clean scan (no auto-reconnect) so iOS triggers a fresh SMP
            // security request from the sensor and presents the system dialog.
            let delay = Int(AidexTimeout.postResetReconnect)
            bleQueue.asyncAfter(deadline: .now() + .milliseconds(delay)) { [weak self] in
                guard let self else { return }
                self.postResetRescanActive = true
                self.shouldReconnect = true
                self.keyExchange.reset()
                self.stop = false
                self.startScan()
            }
            return
        }

        if shouldReconnect {
            print("[AidexSensor] didFailToConnect shouldReconnect=true → scheduleReconnect")
            scheduleReconnect(status: code)
        } else {
            print("[AidexSensor] didFailToConnect shouldReconnect=false → NO reconnect")
        }
    }
}

// MARK: - Post-Reset Disconnect Handler

extension AidexSensor {

    /// Обработка disconnect после CLEAR_STORAGE (0xF3).
    ///
    /// Сенсор уже очистил всю внутреннюю память включая ключи спаривания.
    /// Старый BLE-бонд на iOS невалиден. Чтобы iOS заново выполнила SMP pairing,
    /// НЕ используем авто-переподключение при следующем connect.
    ///
    /// При записи в CCCD F001 (защищённая характеристика) iOS обнаружит, что
    /// сенсор отвергает старый LTK, и покажет системный диалог спаривания.
    /// После принятия пароля пользователем — свежий key exchange → streaming.
    /// При обнаружении all-zeros в CGM Session Start Time (0x2AAA) драйвер
    /// автоматически отправит SET_NEW_SENSOR (0x20) и начнёт warmup.
    func handlePostResetDisconnect(peripheral: CBPeripheral) {
        pendingResetReconnect = false
        clearStorageQuietWindowActive = false
        keyExchange.reset()
        shouldReconnect = true
        postResetRescanActive = true

        print("[Aidex-DEBUG] POST_RESET_DISCONNECT: \(peripheral.identifier.uuidString.prefix(8))... → \(AidexTimeout.postResetReconnect)ms пауза → fresh scan")

        // Drop the stale bond at the OS level so the next connect performs a clean
        // SMP pairing instead of reusing an invalid LTK. Cancel the connection is
        // already called by the disconnect handler; here we force a fresh retrieve.
        if let p = self.peripheral, p.identifier == peripheral.identifier {
            self.peripheral = nil
        }

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.statusMessage = "Pairing required — accept dialog"
            self.delegate?.aidexNeedsPairing(self)
        }

        let delay = Int(AidexTimeout.postResetReconnect)
        bleQueue.asyncAfter(deadline: .now() + .milliseconds(delay)) { [weak self] in
            guard let self, self.shouldReconnect, self.postResetRescanActive else { return }
            self.stop = false
            self.startScan()
        }
    }
}

// MARK: - CBPeripheralDelegate

extension AidexSensor: CBPeripheralDelegate {

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        print("[AidexSensor] didDiscoverServices error=\(error?.localizedDescription ?? "nil") count=\(peripheral.services?.count ?? 0)")
        guard error == nil else { return }
        discoverCharacteristicsForServices()
    }

    public func peripheral(_ peripheral: CBPeripheral,
                            didDiscoverCharacteristicsFor service: CBService,
                            error: Error?) {
        print("[AidexSensor] didDiscoverCharacteristicsFor service=\(service.uuid.uuidString) error=\(error?.localizedDescription ?? "nil") chars=\(service.characteristics?.count ?? 0)")
        guard error == nil else { return }
        if service.uuid == CBUUID(string: AidexUUID.service) {
            print("[AidexSensor] didDiscoverCharacteristicsFor: calling onCharacteristicsDiscovered()")
            onCharacteristicsDiscovered()
        }
    }

    public func peripheral(_ peripheral: CBPeripheral,
                            didUpdateNotificationStateFor characteristic: CBCharacteristic,
                            error: Error?) {
        let charName = characteristic.uuid.uuidString
        if let err = error as NSError? {
            let cbError = CBATTError.Code(rawValue: err.code)
            print("[AidexSensor] didUpdateNotificationStateFor \(charName) ERROR=\(err.code) \(err.localizedDescription)")
            let requiresBond = cbError == .insufficientAuthentication
                || cbError == .insufficientEncryption
            if requiresBond {
                if characteristic.uuid == CBUUID(string: AidexUUID.charF001) {
                    keyExchangePendingBond = true
                    DispatchQueue.main.async { [weak self] in
                        guard let self else { return }
                        self.delegate?.aidexNeedsPairing(self)
                    }

                    bleQueue.asyncAfter(deadline: .now() + .milliseconds(Int(AidexTimeout.bondingSettle))) { [weak self] in
                        guard let self,
                              self.peripheral === peripheral,
                              peripheral.state == .connected,
                              self.centralManager.state == .poweredOn,
                              self.cccdIndex < self.pendingCCCD.count,
                              self.pendingCCCD[self.cccdIndex] == characteristic
                        else { return }
                        self.peripheral?.setNotifyValue(true, for: characteristic)
                    }
                    return
                }
                // For non-auth characteristics, let the timeout retry the subscription.
                return
            }

            // A CCCD write to F003/F002 failed with a non-auth error — most
            // commonly during post-bond re-registration. Retry only while this
            // connection and CCCD request are still current.
            if characteristic.uuid == CBUUID(string: AidexUUID.charF003)
                || characteristic.uuid == CBUUID(string: AidexUUID.charF002) {
                bleQueue.asyncAfter(deadline: .now() + .milliseconds(Int(AidexTimeout.bondingSettle))) { [weak self] in
                    guard let self,
                          self.peripheral === peripheral,
                          peripheral.state == .connected,
                          self.cccdIndex < self.pendingCCCD.count,
                          self.pendingCCCD[self.cccdIndex] == characteristic
                    else { return }
                    self.peripheral?.setNotifyValue(true, for: characteristic)
                }
                return
            }
            return
        }

        let expected = cccdIndex < pendingCCCD.count ? pendingCCCD[cccdIndex].uuid.uuidString : "none"
        print("[AidexSensor] didUpdateNotificationStateFor \(charName) SUCCESS cccdIndex=\(cccdIndex)/\(pendingCCCD.count) expected=\(expected)")
        guard cccdIndex < pendingCCCD.count,
              pendingCCCD[cccdIndex] == characteristic else { return }

        // CCCD confirmed for this characteristic — clear the retry budget and advance.
        cccdRetryCount = 0
        cccdIndex += 1
        startCCCDChain()
    }

    public func peripheral(_ peripheral: CBPeripheral,
                            didUpdateValueFor characteristic: CBCharacteristic,
                            error: Error?) {
        let charName = characteristic.uuid.uuidString
        let dataLength = characteristic.value?.count ?? 0
        let callbackError = error.map { String(describing: $0) } ?? "none"
        print("[Aidex-DEBUG] RX callback char=\(charName) bytes=\(dataLength) error=\(callbackError) state=\(peripheral.state.rawValue) phase=\(connectionPhase)")
        guard error == nil, let data = characteristic.value else {
            let reason = error == nil ? "missing-value" : "callback-error"
            print("[Aidex-DEBUG] RX dropped char=\(charName) reason=\(reason)")
            return
        }

        switch characteristic.uuid {
        case CBUUID(string: AidexUUID.charF003):
            handleF003(data: data)

        case CBUUID(string: AidexUUID.charF002):
            // Отличаем BOND data (17 байт во время key exchange, результат readValue)
            // от обычных F002-notify (ответы команд, стриминг).
            //
            // 17-байтный BOND прилетает как результат peripheral.readValue(for: f002),
            // который на iOS попадает в didUpdateValueFor (как notify). Отвечает
            // коротко (< 17B) — сенсор отказался давать BOND (unbonded-ридер):
            // один re-read разрешён, дальше — key-exchange failure
            // (Kotlin `decideShortBondReadAction`).
            if case .keyExchange = connectionPhase, !bondDataRead, !keyExchange.isComplete {
                if data.count == AidexRuntimePolicy.bondVectorLength {
                    bondDataRead = true
                    print("[AidexSensor] F002 BOND data (17 bytes, read response), decrypting...")
                    if keyExchange.decryptBond(data) {
                        // §19: fresh-pair ключи (non-saved) будут валидированы первым
                        // CRC-valid live-фреймом F003 (Kotlin: handleBondData —
                        // pairKeyAwaitingLiveValidation = !usingSavedPairKey).
                        pairKeyAwaitingLiveValidation = !usingSavedPairKey
                        onKeyExchangeComplete()
                    } else {
                        print("[AidexSensor] BOND decryption/CRC failed — key-exchange failure")
                        handleKeyExchangeFailure(reason: "f002-decrypt-or-crc")
                    }
                } else {
                    let action = AidexRuntimePolicy.decideShortBondReadAction(
                        replyLength: data.count, rereads: bondRereadCount, maxRereads: 1)
                    print("[AidexSensor] F002 BOND short reply bytes=\(data.count) action=\(action)")
                    switch action {
                    case .reread:
                        bondRereadCount += 1
                        guard let f2 = f002 else {
                            print("[AidexSensor] BOND characteristic missing — key-exchange failure")
                            handleKeyExchangeFailure(reason: "f002-unavailable")
                            break
                        }
                        bleQueue.asyncAfter(deadline: .now() + .milliseconds(AidexRuntimePolicy.bondRereadDelayMs)) { [weak self] in
                            guard let self, case .keyExchange = self.connectionPhase else { return }
                            print("[AidexSensor] BOND re-read (1/1 allowed)")
                            self.peripheral?.readValue(for: f2)
                        }
                    case .failKeyExchange, .accept:
                        handleKeyExchangeFailure(reason: "f002-bond-read-refused")
                    }
                }
            } else {
                handleF002(response: data)
            }

        case CBUUID(string: AidexUUID.charF001):
            // F001 notification delivers the 16-byte PAIR key (after challenge write).
            // Guard: challenge must be written, PAIR key not yet received, key exchange
            // not yet complete. Короткие ответы (< 16B) — сенсор не знает challenge
            // (новый сенсор, перевёрнутый ключ, чужое устройство на F001):
            // статус pairing-key-problem, как в Kotlin `handleF001Response`;
            // ключ не приходит — сработает key-exchange watchdog.
            guard !keyExchange.isComplete, challengeWritten, keyExchange.pairKey == nil else {
                print("[AidexSensor] F001 notify: wrong state — keComplete=\(keyExchange.isComplete) challengeWritten=\(challengeWritten) hasPairKey=\(keyExchange.pairKey != nil) len=\(data.count)")
                return
            }
            if data.count < 16 {
                if data.count == 1 && data[0] == 0x00 {
                    if keyExchange.usesProvisionedPairingMaterial {
                        statusMessage = "Pairing key material rejected by sensor"
                        print("[AidexSensor] F001 challenge refused (single 0x00) — provisioned material rejected")
                    } else {
                        // SN-challenge отклонён. Для F-серии это штатный кейс нового
                        // сенсора (Aidex.md §6) — эскалируем: добыть provisioned-
                        // материал (BloodControl → CN-облак) и повторить challenge
                        // (один раз за соединение). X-серия — остаётся как было.
                        print("[AidexSensor] F001 challenge refused (single 0x00) — escalating to provisioned keys")
                        if let f001 {
                            escalateRejectedPairChallenge(f001)
                        } else {
                            statusMessage = "New sensor — no pairing challenge accepted"
                            notifySensorStateChange()
                        }
                    }
                } else {
                    print("[AidexSensor] F001 response too short bytes=\(data.count)")
                }
                return
            }
            let pairKeyData = data.prefix(16)
            keyExchange.onPairKeyReceived(pairKeyData)
            print("[AidexSensor] PAIR key received (16 bytes)")

            // Read BOND data from F002 (17 bytes, encrypted). Force-unwrap is safe here
            // because onCharacteristicsDiscovered() must have run before we reach key exchange.
            guard let f2 = f002 else {
                print("[AidexSensor] F002 not discovered yet — cannot read BOND")
                return
            }
            peripheral.readValue(for: f2)

        case CBUUID(string: AidexUUID.charSessionStart):
            let isAllZeros = data.allSatisfy { $0 == 0x00 }
            guard let st = AidexParser.parseLocalStartTimePayload(data) else {
                print("[Aidex-DEBUG] 0x2AAA startup time parse failed bytes=\(data.count) allZeros=\(isAllZeros)")
                break
            }
            print("[Aidex-DEBUG] 0x2AAA startup time parsed bytes=\(data.count) allZeros=\(st.isAllZeros)")
            applySessionStartTime(st, source: "0x2AAA")

        case CBUUID(string: AidexUUID.charModelNumber):
            if let s = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .controlCharacters.union(.whitespaces)) {
                modelName = s
                // (Kotlin: applyWearProfileFromModel при известном имени модели DIS)
                applyWearProfileFromModel(s)
            }

        case CBUUID(string: AidexUUID.charSoftwareRev):
            if let s = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .controlCharacters.union(.whitespaces)) {
                firmwareVersion = s
            }

        case CBUUID(string: AidexUUID.charManufacturer):
            break

        default:
            break
        }
    }

    public func peripheral(_ peripheral: CBPeripheral, didReadRSSI RSSI: NSNumber, error: Error?) {
        guard error == nil else { return }
        rssi = RSSI.intValue
        delegate?.aidex(self, didReadRSSI: RSSI.intValue)
    }

    public func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        print("[Aidex-DEBUG] ═══ DID_WRITE: char=\(characteristic.uuid.uuidString) error=\(error?.localizedDescription ?? "nil") clearStorageQuietWindowActive=\(clearStorageQuietWindowActive)")
        if let err = error as NSError? {
            let cb = CBATTError.Code(rawValue: err.code)
            print("[Aidex-DEBUG]   CBATTError=\(String(describing: cb)) rawCode=\(err.code)")
            // Challenge write to F001 hit insufficient-authentication (pre-bond) —
            // same handling as CCCD: surface pairing, retry once encrypted.
            if characteristic.uuid == CBUUID(string: AidexUUID.charF001),
               cb == .insufficientAuthentication {
                keyExchangePendingBond = true
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    self.delegate?.aidexNeedsPairing(self)
                }
                // Clear the failed write flag; startKeyExchange will re-run once bonded.
                bleQueue.asyncAfter(deadline: .now() + .milliseconds(Int(AidexTimeout.bondingSettle))) { [weak self] in
                    guard let self, case .keyExchange = self.connectionPhase else { return }
                    self.challengeWritten = false
                    self.startKeyExchange()
                }
                return
            }
        }

        // Challenge successfully written to F001 — mark it.
        if characteristic.uuid == CBUUID(string: AidexUUID.charF001), case .keyExchange = connectionPhase {
            challengeWritten = true
        }
    }
}

// MARK: - Reset Logic

extension AidexSensor {

    /// Полный перезапуск сенсора через CLEAR_STORAGE (0xF3).
    ///
    /// **Сценарий:**
    /// ```
    /// 1. CLEAR_STORAGE (0xF3)  →  сенсор стирает память, калибровки, LTK
    /// 2. 12 с тишины            →  сенсор завершает внутреннюю очистку
    /// 3. disconnect             →  iOS теряет GATT, НО кеш bond остаётся
    /// 4. 5 с пауза              →  postResetRescanActive = true
    /// 5. fresh scan + connect   →  без авто-переподключения
    /// 6. CCCD F001 write        →  iOS видит reject → диалог спаривания
    /// 7. Пользователь accept    →  новый SMP обмен
    /// 8. key exchange            →  session key установлен
    /// 9. 0x2AAA = all-zeros     →  авто SET_NEW_SENSOR (0x20)
    /// 10. 7 мин warmup          →  первые показания
    /// ```
    func triggerReset() {
        guard !pendingResetReconnect, !pendingUnpairDisconnect, let peripheral, peripheral.state == .connected,
              let cmd = commandBuilder.clearStorage(), let f002 else { return }

        let now = Int64(Date().timeIntervalSince1970 * 1000)

        // Полный сброс локального состояния.
        historyRawNextIndex = 0
        historyBriefNextIndex = 0
        liveOffsetCutoff = 0
        calibratedGlucoseCache.removeAll()
        calibrations.removeAll()
        hasAuthoritativeSessionStart = false
        sensorStartTimeMs = 0
        sensorReportedWearDays = false
        wearDays = 0
        lastOffsetMinutes = 0
        lastGlucoseTime = nil
        lastGlucose = nil
        sensorExpired = false
        cancelAllTimers()
        historyDownloading = false

        // Флаги перезапуска.
        pendingResetReconnect = true
        clearStorageQuietWindowActive = true
        needsPostResetActivation = true
        postResetRequestedAtMs = now
        autoActivationAttempted = false
        postResetFailCount = 0

        statusMessage = "Clearing sensor..."
        print("[Aidex-DEBUG] ══════════════════════════════════════════════")
        print("[Aidex-DEBUG] TRIGGER_RESET: sending CLEAR_STORAGE (0xF3) \(cmd.count) bytes withResponse")
        print("[Aidex-DEBUG]   postResetRequestedAtMs=\(now) f002=\(f002 != nil ? "OK" : "NIL") peripheral=\(peripheral != nil ? "OK" : "NIL")")

        // CLEAR_STORAGE is sent withoutResponse — F002 does NOT support
        // write-with-response (returns "Writing is not permitted" / CBATTError 3).
        // All F002 command writes use .withoutResponse, and CLEAR_STORAGE must
        // follow the same contract.
        peripheral.writeValue(cmd, for: f002, type: .withoutResponse)

        // 12 секунд тишины → disconnect.
        bleQueue.asyncAfter(deadline: .now() + .milliseconds(Int(AidexTimeout.clearStorageQuietWindow))) { [weak self] in
            guard let self, self.pendingResetReconnect else { return }
            print("[AidexSensor] triggerReset: quiet window expired, disconnecting for post-reset reconnect")
            self.clearStorageQuietWindowActive = false
            if let p = self.peripheral {
                self.centralManager.cancelPeripheralConnection(p)
            }
        }
    }

    func triggerUnpair() {
        guard !pendingResetReconnect, !pendingUnpairDisconnect, let peripheral, peripheral.state == .connected,
              let cmd = commandBuilder.deleteBond(), let f002 else { return }
        pendingUnpairDisconnect = true
        shouldReconnect = false
        // F002 does NOT support write-with-response — the sensor does not ACK
        // command writes to F002 and returns "Writing is not permitted" for
        // .withResponse. Use .withoutResponse like every other F002 command.
        peripheral.writeValue(cmd, for: f002, type: .withoutResponse)
        statusMessage = "Unpairing..."
    }

    /// Активирует сенсор текущим временем (SET_NEW_SENSOR 0x20).
    /// Вызывается автоматически при all-zeros 0x2AAA после перезапуска,
    /// или вручную через `startNewSensor()`.
    func activateSensorNow() {
        autoActivationAttempted = true
        hasAuthoritativeSessionStart = false
        print("[Aidex-DEBUG] ACTIVATE_SENSOR_NOW: отправка SET_NEW_SENSOR (0x20) postResetRequestedAtMs=\(postResetRequestedAtMs)")

        let cal = Calendar.current
        let now = Date()
        let tz = cal.timeZone
        let qMs = 15 * 60 * 1000
        let tzQuarters = tz.secondsFromGMT() * 1000 / qMs
        let dstQuarters = tz.isDaylightSavingTime(for: now)
            ? (Int(tz.daylightSavingTimeOffset()) / qMs) : 0

        let c = cal.dateComponents([.year, .month, .day, .hour, .minute, .second], from: now)

        guard let cmd = commandBuilder.setNewSensor(
            year: c.year!, month: c.month!, day: c.day!,
            hour: c.hour!, minute: c.minute!, second: c.second!,
            tzQuarters: tzQuarters, dstQuarters: dstQuarters
        ), let f002 else { return }

        postResetRequestedAtMs = Int64(now.timeIntervalSince1970 * 1000)
        // SET_NEW_SENSOR must be written withoutResponse — same as other F002 commands.
        // The sensor does not ACK command writes to F002.
        peripheral?.writeValue(cmd, for: f002, type: .withoutResponse)
        statusMessage = "Warming up (7 min)..."
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.delegate?.aidex(self, didActivateSensorAtMs: postResetRequestedAtMs)
        }
    }

    /// DELETE_BOND (0xF2) acknowledged — sensor erased its vendor pairing keys.
    /// The BLE link will drop shortly. After disconnect, update status and inform
    /// the UI that the user should "Forget This Device" in iOS Settings to complete
    /// the unpair (remove SMP-bond at OS level).
    func handleDeleteBondAck(_ data: Data) {
        let status = data.count >= 2 ? Int(data[1]) : 0xFF
        let confirmed = AidexRuntimePolicy.shouldClearPersistedPairKey(
            deleteBondPending: pendingUnpairDisconnect, responseStatus: status)
        print("[AidexSensor] handleDeleteBondAck status=0x\(String(format: "%02X", status)) confirmed=\(confirmed)")
        keyExchange.reset()
        pendingUnpairDisconnect = confirmed
        shouldReconnect = false
        if confirmed {
            // §19: хранимый PAIR-ключ чистится только после подтверждённого
            // UNPAIR (DELETE_BOND 0x01) (Kotlin `handleDeleteBondResponse`).
            if !AiDexPairKeyVault.shared.clearAfterConfirmedUnpair(serial) {
                print("[AidexSensor] Confirmed unpair credential cleanup was not fully committed")
            }
            pairKeyResetPending = false
            savedKeyExhausted = false
            keyExchangeFailures = 0
        }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.statusMessage = "Unpaired — Forget in iOS Settings"
            self.delegate?.aidexNeedsPairing(self)
        }
    }

    /// CLEAR_STORAGE (0xF3) response. Подтверждение: ACK `[op, 0x01]`
    /// (длина 2..4, `isClearStorageConfirmed`); всё длиннее — не подтверждение
    /// (новое fw отвечает ключевым материалом, §24/§19).
    func handleClearStorageAck(_ data: Data) {
        let status = data.count >= 2 ? Int(data[1]) : 0xFF
        let confirmed = AidexRuntimePolicy.isClearStorageConfirmed(
            responseLength: data.count, responseStatus: status)
        clearStorageAckReceived = confirmed
        print("[Aidex-DEBUG] CLEAR_STORAGE response: status=0x\(String(format: "%02X", status)) confirmed=\(confirmed) bytes=\(data.count)")
        if confirmed {
            // Reset задел и PAIR-credential сенсора: на следующем соединении
            // fresh pair; хранимый ключ — fallback, если свежий не валидируется
            // (Kotlin `handleClearStorageResponse`).
            if AiDexPairKeyVault.shared.hasSavedPairKey(serial) {
                pairKeyResetPending = true
                keyExchangeFailures = 0
                savedKeyExhausted = false
                print("[AidexSensor] CLEAR_STORAGE confirmed — next connection pairs fresh (kept key is fallback)")
            }
        } else {
            print("[AidexSensor] CLEAR_STORAGE not confirmed by the sensor — reset abandoned, PAIR credential untouched")
        }
    }

    /// SET_NEW_SENSOR (0x20) acknowledged — mark activation complete.
    func handleNewSensorAck() {
        print("[AidexSensor] handleNewSensorAck: SET_NEW_SENSOR accepted")
        hasAuthoritativeSessionStart = true
        print("[Aidex-DEBUG] SET_NEW_SENSOR ACK: сенсор подтвердил активацию")
        if startupControlStage == .failed { startupControlStage = .idle }
    }

    /// SET_DYNAMIC_ADV_MODE (0x35) acknowledged — advance startup control to
    /// SET_AUTO_UPDATE_STATUS (0x34).
    func handleDynamicAdvModeAck() {
        print("[AidexSensor] handleDynamicAdvModeAck: dynamic adv mode enabled")
        guard startupControlStage == .waitDynamicAdvAck else { return }
        startupControlStage = .waitAutoUpdateAck
        if let cmd = commandBuilder.setAutoUpdateStatus(enabled: true), let f002 {
            print("[AidexSensor] handleDynamicAdvModeAck: writing setAutoUpdateStatus(true) to F002")
            peripheral?.writeValue(cmd, for: f002, type: .withoutResponse)
        } else {
            startupControlStage = .failed
        }
    }

    /// SET_AUTO_UPDATE_STATUS (0x34) acknowledged — startup control complete.
    /// Start polling connected broadcast (0x11) every 3s until F003 live streaming
    /// kicks in or the poll budget is exhausted.
    func handleAutoUpdateStatusAck() {
        print("[AidexSensor] handleAutoUpdateStatusAck: auto-update enabled")
        guard startupControlStage == .waitAutoUpdateAck else { return }
        startupControlStage = .complete
        // Startup control is complete — F003 live streaming should begin shortly.
        // Broadcast polling (0x11) is intentionally NOT used here because on GX-01S
        // constant 0x11 requests prevent the sensor from transitioning into F003 mode.
    }
}

// MARK: - Session Start Time

extension AidexSensor {

    func applySessionStartTime(_ st: LocalStartTime, source: String) {
        let ms = st.toEpochMs() ?? 0
        let date = ms > 0 ? Date(timeIntervalSince1970: Double(ms)/1000) : Date.distantPast
        print("[Aidex-DEBUG] ═══ APPLY_SESSION_START: source=\(source) epochMs=\(ms) date=\(date) isAllZeros=\(st.isAllZeros)")
        print("[Aidex-DEBUG]   needsPostResetActivation=\(needsPostResetActivation) autoActivationAttempted=\(autoActivationAttempted) postResetRequestedAtMs=\(postResetRequestedAtMs)")
        if st.isAllZeros {
            hasAuthoritativeSessionStart = false
            // All-zeros means the sensor has never been activated (new sensor) or
            // was reset via CLEAR_STORAGE. Auto-activate regardless of
            // needsPostResetActivation — new sensors need SET_NEW_SENSOR too.
            if !autoActivationAttempted {
                autoActivationAttempted = true
                needsPostResetActivation = false
                print("[AidexSensor] applySessionStartTime: 0x2AAA all-zeros, auto-activating sensor via SET_NEW_SENSOR")
                activateSensorNow()
                bleQueue.asyncAfter(deadline: .now() + .seconds(2)) { [weak self] in
                    guard let self, let c = self.cgmSessionStartChar else { return }
                    self.peripheral?.readValue(for: c)
                }
            }
            return
        }

        guard let startMs = st.toEpochMs(),
              startMs > 0,
              startMs < Int64(Date().timeIntervalSince1970 * 1000) + 86_400_000
        else { return }

        // Форсируем SET_NEW_SENSOR если время старта предшествует reset.
        if needsPostResetActivation, postResetRequestedAtMs > 0,
           startMs < postResetRequestedAtMs - 2 * 60_000 {
            needsPostResetActivation = false
            activateSensorNow()
            return
        }

        hasAuthoritativeSessionStart = true
        sensorStartTimeMs = startMs
        print("[AidexSensor] applySessionStartTime: SET sensorStartTimeMs=\(startMs) startDate=\(Date(timeIntervalSince1970: Double(startMs)/1000)) source=\(source)")
        // Update statusMessage with warmup state for user visibility
        let ws = warmupState
        statusMessage = "\(ws)"
        print("[Aidex-DEBUG]   warmupState=\(ws)")
        checkSensorExpiry()

        // Notify the upstream delegate (CGMAidexTransmitter) that the real
        // start time has been resolved. Without this, CGMAidexTransmitter has
        // no way to know the actual sensor activation time and reports a wrong
        // sensorAge (e.g. 336h for a fresh sensor).
        notifySensorStateChange()
    }

    /// Sends a didUpdateState snapshot to the delegate so CGMAidexTransmitter
    /// can pick up the latest sensorStartTimeMs, wearDays, and other metadata.
    func notifySensorStateChange() {
        guard let delegate else { return }
        let snapshot = SensorSnapshot(
            serial: serial,
            displayName: serial,
            deviceAddress: config.peripheralIdentifier?.uuidString ?? "",
            uiFamily: .aidex,
            connectionStatus: "\(connectionPhase)",
            detailedStatus: statusMessage,
            subtitleStatus: "",
            startTimeMs: sensorStartTimeMs,
            officialEndMs: sensorStartTimeMs > 0 && wearDays > 0
                ? sensorStartTimeMs + Int64(wearDays) * 86_400_000 : 0,
            isActive: connectionPhase == .streaming,
            isVendorPaired: isVendorPaired,
            isVendorConnected: peripheral?.state == .connected,
            rssi: rssi,
            batteryMillivolts: batteryMV,
            isSensorExpired: sensorExpired,
            sensorRemainingHours: sensorStartTimeMs > 0 && wearDays > 0
                ? max(0, Int((sensorStartTimeMs + Int64(wearDays) * 86_400_000
                    - Int64(Date().timeIntervalSince1970 * 1000)) / 3_600_000))
                : 0,
            sensorAgeHours: sensorStartTimeMs > 0
                ? max(0, Int((Int64(Date().timeIntervalSince1970 * 1000) - sensorStartTimeMs) / 3_600_000))
                : 0,
            vendorFirmware: firmwareVersion,
            vendorHardware: hardwareVersion,
            vendorModel: modelName,
            calibrations: calibrations
        )
        DispatchQueue.main.async {
            delegate.aidex(self, didUpdateState: snapshot)
        }
    }

    func checkSensorExpiry() {
        guard sensorReportedWearDays, wearDays > 0, sensorStartTimeMs > 0 else { return }
        let expiryMs = sensorStartTimeMs + Int64(wearDays) * 86_400_000
        sensorExpired = Int64(Date().timeIntervalSince1970 * 1000) > expiryMs
    }
}

extension AidexSensor {

    // MARK: - F002 ACK-хендлеры (дополнительные; §17 mapping)

    /// ACK SET_CALIBRATION (0x25): status 0x01 — сенсор принял калибровку.
    /// После успешного ACK — авто-re-read cal-records через 200 ms
    /// (Kotlin `handleCalibrationAck`, §17: «Android re-read'ит calib-records
    /// после ACK 0x25»).
    func handleCalibrationAck(_ data: Data) {
        guard data.count >= 2 else {
            print("[Aidex-DEBUG] F002 0x25 calibration ack rejected reason=too-short bytes=\(data.count)")
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.delegate?.aidex(self, didReceiveCalibrationResult: false, message: "Invalid calibration response from sensor")
            }
            return
        }
        let statusByte = Int(data[1])
        print("[Aidex-DEBUG] F002 0x25 calibration ack status=0x\(String(format: "%02X", statusByte))")
        guard statusByte == 0x01 else {
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.delegate?.aidex(self, didReceiveCalibrationResult: false, message: "Calibration rejected by sensor")
            }
            return
        }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.delegate?.aidex(self, didReceiveCalibrationResult: true, message: "Calibration accepted by sensor")
        }
        bleQueue.asyncAfter(deadline: .now() + .milliseconds(200)) { [weak self] in
            guard let self, let cmd = self.commandBuilder.getCalibrationRange(), let f2 = self.f002 else { return }
            print("[Aidex-DEBUG] F002 0x25 auto-reload calibration records")
            self.peripheral?.writeValue(cmd, for: f2, type: .withResponse)
        }
    }

    /// ACK SET_DEFAULT_PARAM (0x30). Полный apply-фло́у (plan/payload-continuation,
    /// guard-apply из §20) завязан на DP-catalog-порт — пока ACK-log.
    func handleSetDefaultParamResponse(_ data: Data) {
        let status = data.count >= 2 ? Int(data[1]) : -1
        print("[Aidex-DEBUG] F002 0x30 default-param ack status=\(status >= 0 ? String(format: "0x%02X", status) : "-") bytes=\(data.count)")
    }

    /// Ответ GET_DEFAULT_PARAM (0x31) — DP-chunk:
    /// `[lead, totalWords, startIndex(1-based), raw...]`;
    /// continuation = `startIndex + rawChunk.size/2` (2B-слова).
    /// Полный DP-assembler — с портом AiDexDefaultParamProvisioning.
    func handleDefaultParamResponse(_ data: Data) {
        let hasCRC = data.count >= 4 && CRC16.validateResponse(data)
        let payloadEnd = hasCRC ? data.count - 2 : data.count
        guard payloadEnd > 1 else {
            print("[Aidex-DEBUG] F002 0x31 default-param rejected reason=too-short bytes=\(data.count)")
            return
        }
        let payload = data.subdata(in: 1..<payloadEnd)
        guard let chunk = AidexParser.parseDefaultParamChunk(payload) else {
            print("[Aidex-DEBUG] F002 0x31 default-param parse failed bytes=\(payload.count)")
            return
        }
        let continuation = chunk.startIndex + chunk.rawChunk.count / 2
        print("[Aidex-DEBUG] F002 0x31 dp chunk start=\(chunk.startIndex)/\(chunk.totalWords) rawBytes=\(chunk.rawChunk.count) nextStart=\(continuation)")
    }

    /// RESET (0xF0) response — log-only (Kotlin `handleResetResponse`).
    func handleResetResponse(_ data: Data) {
        let status = data.count >= 2 ? Int(data[1]) : -1
        print("[Aidex-DEBUG] F002 0xF0 reset ack status=\(status >= 0 ? String(format: "0x%02X", status) : "-")")
    }
    /// AUTO_UPDATE_CALIBRATION — непредоставленный push калибровки от сенсора
    /// (неизвестный opcode, валидный CRC, size >= 12: op + status +
    /// startIndex_u16 + хотя бы 1×8B cal-record; §17 heuristic).
    func handleAutoUpdateCalibration(_ data: Data) {
        guard data.count >= 12 else {
            print("[Aidex-DEBUG] F002 auto-update-calibration rejected reason=too-short bytes=\(data.count)")
            return
        }
        // [op, status, startIndex_u16LE, N×8B rows, CRC-16] — payload между ними
        let payload = data.subdata(in: 2..<(data.count - 2))
        let records = AidexParser.parseCalibrationResponse(payload)
        print("[Aidex-DEBUG] F002 auto-update-calibration records=\(records.count) bytes=\(data.count)")
        if records.isEmpty { return }
        calibrations = records
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.delegate?.aidex(self, didReceiveCalibrations: records)
        }
    }
}



// MARK: - Timestamps / Reconnect

extension AidexSensor {

    /// Метка времени кадра. `nil` — показание принимать нельзя (неизвестный
    /// старт сенсора, отрицательное смещение или метка в будущем > 10 мин);
    /// вызывающий код такой кадр отбрасывает. Старт/смещение больше не
    /// подменяются на `now` (порт AidexReadingPolicy.timestamp из AidexKit).
    func resolveTimestamp(now: Date, offsetMinutes: Int) -> Date? {
        guard sensorStartTimeMs > 0 else {
            print("[Aidex-DEBUG] timestamp rejected reason=unknown-start offsetMin=\(offsetMinutes)")
            return nil
        }
        let candidate = Double(sensorStartTimeMs) / 1000 + Double(offsetMinutes) * 60
        let nowInterval = now.timeIntervalSince1970
        if candidate > nowInterval {
            // Фрейм с future-offset (сенсор переактивирован, время на телефоне
            // отстало). Если future > MAX valid offset (30 дней * у16LE-минут) —
            // сенсор expired (Kotlin AiDexBleManager.resolveTimestamp, §11).
            let maxOffsetSeconds = 30.0 * 24 * 60 * 60
            if candidate - nowInterval > maxOffsetSeconds, !sensorExpired {
                sensorExpired = true
                print("[Aidex-DEBUG] F003 sensorExpired: live offset beyond max (30 days) offsetMin=\(offsetMinutes)")
            }
        }
        guard let timestamp = AidexReadingPolicy.timestamp(
            startTimeMs: sensorStartTimeMs, offsetMinutes: offsetMinutes, now: now
        ) else {
            print("[Aidex-DEBUG] timestamp rejected reason=future-or-invalid offsetMin=\(offsetMinutes) candidate=\(candidate) now=\(nowInterval)")
            return nil
        }
        return timestamp
    }

    func scheduleReconnect(status: Int) {
        print("[AidexSensor] scheduleReconnect status=\(status) shouldReconnect=\(shouldReconnect) attempts=\(reconnectAttempts)")
        cancelAllTimers()

        let delay: Int
        switch status {
        case 5:   // GATT_INSUFFICIENT_AUTHENTICATION — SMP/auth-отклонение:
                 // экспоненциальный backoff 2 s * 2^n, cap 60 s (Kotlin
                 // authFailureBaseMs 2000 / authFailureMaxMs 60000, §24).
            authFailureCount += 1
            delay = min(2000 * (1 << min(authFailureCount, 10)), 60_000)
        case 133: // CONNECTION_FAILED_ESTABLISHMENT — вероятный competing
                 // session (другое приложение держит сенсор): 20 s (Kotlin
                 // competingSessionDelayMs, §24: «competing 20 s»).
            consecutiveConnectFailures += 1
            delay = Int(AidexTimeout.competingSession)
        default:
            // Обычный disconnect: 1st attempt 2.5 s, дальше fallback 5 s
            // (Kotlin reconnectBaseMs 2500 / reconnect2ndFallbackMs 5000,
            // §24: «1st attempt 2.5 s, 2nd 5 s»).
            reconnectAttempts += 1
            delay = reconnectAttempts == 1
                ? Int(AidexTimeout.reconnectBase)
                : Int(AidexTimeout.reconnectFallback)
        }

        print("[AidexSensor] scheduleReconnect: will reconnect in \(delay)ms")

        bleQueue.asyncAfter(deadline: .now() + .milliseconds(delay)) { [weak self] in
            guard let self, self.shouldReconnect else {
                print("[AidexSensor] scheduleReconnect: SKIPPED shouldReconnect=\(self?.shouldReconnect ?? false)")
                return
            }
            print("[AidexSensor] scheduleReconnect: timeout fired, state=\(self.centralManager.state.rawValue), starting connectForce")
            self.connectForce()
        }
    }

    func reconnect() {
        guard let p = peripheral, shouldReconnect else { return }
        centralManager.cancelPeripheralConnection(p)
    }

    func cancelAllTimers() {
        keyExchangeWatchdog?.cancel()
        historyPageWatchdog?.cancel()
        initialHistoryRequestWork?.cancel()
    }

    func requestCalibrationPage(index: Int) {
        guard let cmd = commandBuilder.getCalibration(index: index), let f002 else { return }
        peripheral?.writeValue(cmd, for: f002, type: .withResponse)
    }
}
