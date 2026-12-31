//
//  CGMOttaiTransmitter+Activation.swift
//  xdrip
//
//  WS-5 mechanical split of CGMOttaiTransmitter.swift (no behavior change).
//  Stored properties, overrides, nested types and init stay in the main file;
//  moved members are internal (extensions cannot declare stored properties).
//
//  Server-assisted activation and irreversible activation sections.
//

import CoreBluetooth
import Foundation
import os

extension CGMOttaiTransmitter {
    // MARK: - server-assisted activation (new Syai sensors, as in SyaiKit)
    func requestCgmAuthVerify(authDevHex: String, authFlagHex: String) {
        if authFlagHex.allSatisfy({ $0 == "0" }) {
            recoverAndReconnect("sensor sent an empty auth challenge")
            return
        }
        // The server refuses cgmAuth/verify for this sensor on every connection (produce-time
        // window expired, secure exchange refused). Cache the refusal: after the first round
        // trip, skip the server call so the auth param write and the synthetic writes land
        // inside the sensor's ~2.4s connection window instead of after it.
        let cachedRefusalKey = "ottaiVerifyRefused-" + OttaiConstants.canonicalSensorId(sensorId)
        if UserDefaults.standard.bool(forKey: cachedRefusalKey) {
            NSLog("OTTAI-DEBUG-RAW verify cached refusal — skipping the server round trip")
            let gen = connectionGeneration
            workQueue.async { [weak self] in
                guard let self = self, self.connectionGeneration == gen, self.phase == .auth,
                      self.activationContextIsCurrent() else { return }
                self.handleCgmAuthVerifyRefusal(OttaiCloudClient.CloudFailure(text: "cached secure_exchange refusal", code: "secure_exchange_Error"))
            }
            return
        }
        let mac = OttaiCrypto.bytesToHex(macBytes)
        let gen = connectionGeneration
        guard let account = activationAccount, activationContextIsCurrent() else {
            giveUpServerActivation("activation account or selected sensor changed")
            return
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard OttaiRegistry.isCurrent(account) else { return }
            let result = OttaiCloudClient.perform {
                OttaiCloudClient.cgmAuthVerify(mac: mac, authDevHex: authDevHex, authFlagHex: authFlagHex)
            }
            let material = result.value
            let failure = result.failure
            self?.workQueue.async { [weak self] in
                guard let self = self, self.connectionGeneration == gen, self.phase == .auth,
                      OttaiRegistry.isCurrent(account), self.activationContextIsCurrent() else { return }
                guard let material else {
                    self.handleCgmAuthVerifyRefusal(failure)
                    return
                }
                self.applyServerAuthentication(material)

            }
        }
    }

    /// Shared refusal path for a cgmAuth/verify that gave no material (live or cached).
    func handleCgmAuthVerifyRefusal(_ failure: OttaiCloudClient.CloudFailure?, skipAuthWrites: Bool = false) {
        if let rawCode = failure?.code, !rawCode.isEmpty {
            let txt = failure?.text ?? ""
            let code = (rawCode == "Error" && txt.lowercased().contains("secure_exchange"))
                ? "secure_exchange_Error" : rawCode
            if code == "DEVICE_AUTH_SIGN_ERROR" { serverAuthSignatureFailures += 1 }
            // Fresh sensor with no server material: send our ECDH public key to the
            // sensor (the param write carries pubX/pubY) so it can reproduce the
            // session key and decrypt the synthetic writes; the param ack derives
            // the session on this connection.
            if skipAuthWrites {
                // Session already derived on an earlier connection — nothing to prove again.
            } else if deviceTimeBytes.count == 4 { writeAppParam() } else { deriveLocalSessionForFreshSensor() }
            if provisionUnboundSensorAfterProduceRefusal(code: code) { return }
            switch ottaiServerAuthRecovery(code: code,
                                           signatureFailures: serverAuthSignatureFailures,
                                           activateSent: activationCommandSentAtMs > 0) {
            case .retryConnection:
                recoverAndReconnect("cgmAuth/verify rejected the device signature; retrying with a fresh challenge")
            case .scanNextSensor:
                // Keep the user's activation request. The next discovered
                // device must pass server verification before any writes.
                rotateAwayFromWrongSensor()
            case .stop:
                giveUpServerActivation("cgmAuth/verify refused: \(failure?.text ?? code)")
            }
        } else {
            recoverAndReconnect("cgmAuth/verify gave no answer: \(failure?.text ?? "unknown")")
        }
    }

    /// `AppDevice_OutOfProduceTime` against a fresh, unbound sensor is a status, not a
    /// verdict: the cloud produce-time window has passed, but the firmware cmd byte still
    /// decides whether the sensor can activate (NG recovers exactly this case; a pinned
    /// material bind is not enough — the sensor firmware answers `AppDevice_Upgrade_Version`).
    /// The kit's global-phone guard exists to keep a temp bind from stealing a LIVE binding —
    /// an unbound sensor has nothing to protect, so skip the server auth writes and enter the
    /// live-firmware preparation chain instead: rediscovery → firmware read → cmd gate →
    /// `prepareFreshSensorMaterials` (binds with the LIVE version) → keyA → reconnect →
    /// local ECDH auth → cmd byte → activation.
    func provisionUnboundSensorAfterProduceRefusal(code: String) -> Bool {
        guard activationCommandSentAtMs == 0 else {
            // The activate frame was already sent — possibly on a connection that dropped
            // before the +1s/+4s confirmation reads landed. Re-read the cmd byte instead of
            // giving up: handleCommandStatus(3) finishes the job; a stale inactive read
            // clears the sent flag and lets the write sequence replay on the new connection.
            if activationContextIsCurrent() {
                afterDelay(0.3) { [weak self] in self?.readChar(OttaiConstants.charCommand) }
            }
            return true
        }
        // The router evaluates the connected sensor: an expired produce-time window on a
        // keyA-less, unbound sensor selects the unsigned legacy bind with live firmware.
        let route = OttaiActivationRoute.resolve(verifyFailureCode: code, hasAuthKeys: authKeys != nil)
        if code.caseInsensitiveEquals(OttaiCloudClient.bizOutOfProduceTime) {
            OttaiRegistry.setWarrantyExpired(sensorId, true)
        }
        NSLog("OTTAI-DEBUG-RAW provision code=%@ route=%@ mac=%@", code, String(describing: route), OttaiConstants.looksLikeMac(OttaiConstants.canonicalSensorId(sensorId)) ? "yes" : "no")
        guard route == .legacyBindProvisioning,
              OttaiConstants.looksLikeMac(OttaiConstants.canonicalSensorId(sensorId)) else { return false }
        // Cache the refusal so subsequent connections skip the server round trip and reach
        // the sensor writes inside the ~2.4s connection window.
        UserDefaults.standard.set(true, forKey: "ottaiVerifyRefused-" + OttaiConstants.canonicalSensorId(sensorId))
        // Never steal a sensor that is already linked to another account.
        if let binding = OttaiCloudClient.bindState(mac: OttaiConstants.canonicalSensorId(sensorId)),
           case .other = binding { return false }
        trace("verify refused with %{public}@ on an unbound sensor — route=legacyBindProvisioning, entering the live-firmware preparation chain without the server auth writes",
              log: log, category: ConstantsLog.categoryCGMOttai, type: .info, code)
        // A pre-auth cmd>=3 read may have persisted an advisory activationStarted flag;
        // drop it so the downstream guards (rediscovery, writes) see a clean slate.
        OttaiRegistry.clearActivationStarted(sensorId)
        // A prior failed attempt may have persisted bindAttempted=true without the bind
        // ever being confirmed, and the flag is sticky across runs. An explicit Start
        // after this refusal is a fresh intent (NG retries the unsigned legacy bind on
        // every activation attempt), and an unbound sensor has no live binding to
        // protect — clear it so the preparation chain is allowed to bind.
        if var checkpoint = OttaiRegistry.loadPreparationCheckpoint(sensorId),
           checkpoint.sensorID == OttaiConstants.canonicalSensorId(sensorId),
           checkpoint.confirmedStartMs == 0, checkpoint.bindAttempted {
            checkpoint.bindAttempted = false
            OttaiRegistry.savePreparationCheckpoint(checkpoint)
            trace("cleared stale bindAttempted on the preparation checkpoint — the legacy bind will be retried",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
        }
        activationRoute = route
        requestPreparationRediscovery()
        return true
    }

    func applyServerAuthentication(_ material: OttaiCloudClient.V3AuthMaterial) {
        guard activationContextIsCurrent(),
              let host = try? OttaiCrypto.hexToBytesStrict(material.authHost),
              let flag = try? OttaiCrypto.hexToBytesStrict(material.authFlag),
              usesLegacySyaiServerActivation ? (!host.isEmpty && !flag.isEmpty) : (host.count == 68 && flag.count == 32) else {
            giveUpServerActivation("The server authentication fields are malformed. No activation frames were sent."); return
        }
        // The server answered verify for this sensor — the cached refusal no longer applies.
        UserDefaults.standard.removeObject(forKey: "ottaiVerifyRefused-" + OttaiConstants.canonicalSensorId(sensorId))
        if usesLegacySyaiServerActivation {
            // V3 Syai first returns authentication only; its live firmware selects
            // local factory preparation. Retain opaque frames for older revisions.
            if material.hasActivationFrames,
               let coefficient = try? OttaiCrypto.hexToBytesStrict(material.cf), !coefficient.isEmpty,
               let duration = try? OttaiCrypto.hexToBytesStrict(material.d), !duration.isEmpty,
               let activate = try? OttaiCrypto.hexToBytesStrict(material.c), !activate.isEmpty {
                serverFrames = (coefficient, duration, activate)
            } else {
                guard host.count == 68, flag.count == 32 else {
                    giveUpServerActivation("The Syai V3 authentication fields are malformed."); return
                }
                serverFrames = nil
            }
        } else {
            // CN/Global use cloud authentication only, then derive a locally owned
            // session for factory setup and mandatory 30-day parameter read-back.
            serverFrames = nil
        }
        serverAuthSignatureFailures = 0
        serverAuthHostBytes = host
        serverAuthFlagBytes = flag
        writeAppParam()
    }

    func requestPreparationRediscovery() {
        guard activationContextIsCurrent(), !released else { return }
        pendingActivation = true
        rediscoveredServices.removeAll()
        expectedRediscoveryCount = 0
        #if DEBUG
        if let discovery = preparationTestRediscover { discovery(); return }
        #endif
        guard let peripheral = connectedPeripheral, peripheral.state == .connected else {
            giveUpServerActivation("Reconnect to finish the fresh sensor preparation. No activation was sent."); return
        }
        peripheral.discoverServices(nil)
        afterDelay(10) { [weak self] in
            guard let self, self.pendingActivation, self.serverActivating else { return }
            self.giveUpServerActivation("Service rebinding timed out after server authentication. No preparation bind or activation was sent.")
        }
    }

    func readServerFirmware() {
        actStep = .serverFirmware
        if !charIsReadable(OttaiConstants.charSoftwareVersion) {
            if usesLegacySyaiServerActivation { readServerCmdGate(); return }
            giveUpServerActivation("The live firmware characteristic is missing. No factory parameters were written.")
        } else {
            readChar(OttaiConstants.charSoftwareVersion)
            afterDelay(10) { [weak self] in
                guard let self, self.actStep == .serverFirmware || self.actStep == .serverCmdGate else { return }
                self.giveUpServerActivation("The fresh sensor firmware/state read timed out. No preparation bind or activation was sent.")
            }
        }
    }

    func handleServerFirmware(_ value: [UInt8]) {
        var firmware = OttaiCloudClient.softwareRevision(value)
        // NG never gates activation on the 2A28 read: bind repeats the version the SERVER
        // validated. The ended sensor's BLE stack answers with its own revision
        // ("V1.5.SH2446.1,STDRD") instead of the CGM firmware, which is unparseable for the
        // bind format — fall back to the checkpoint's saved firmware in that case.
        if OttaiGlobalContract.preparationBindVersion(firmware) == nil,
           let saved = OttaiRegistry.loadPreparationCheckpoint(sensorId)?.liveFirmware,
           OttaiGlobalContract.preparationBindVersion(saved) != nil {
            trace("BLE firmware read unreadable (%{public}@), using checkpoint firmware %{public}@",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .info, firmware, saved)
            firmware = saved
        }
        if OttaiRegion.isSyaiFamily(activationAccount?.apiBase) {
            if OttaiPreparation.minor(firmware) == nil {
                guard usesLegacySyaiServerActivation, serverFrames != nil else {
                    giveUpServerActivation("Syai firmware cannot be verified and no legacy activation frames are available."); return
                }
                syaiLegacyFirmwareValidated = true
                if OttaiRegistry.loadLastValidatedDeviceVersion(sensorId: sensorId) == nil {
                    OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: sensorId,
                        version: OttaiCloudClient.deviceVersion(fromFirmware: firmware))
                }
                readServerCmdGate()
                return
            }
            guard saveSyaiPreparationFirmware(firmware) else { return }
            preparingSyaiFactory = true
            readServerCmdGate()
            return
        }
        guard let version = OttaiGlobalContract.preparationBindVersion(firmware),
              (activationAccount?.apiBase == OttaiConstants.apiBase ? OttaiCNPreparation.firmwareMinor(version) : OttaiGlobalActivation.firmwareMinor(version)) != nil,
              var checkpoint = OttaiRegistry.loadPreparationCheckpoint(sensorId),
              let account = activationAccount else {
            let probeVersion = OttaiGlobalContract.preparationBindVersion(firmware)
            let probeMinorOK = probeVersion != nil
                && (activationAccount?.apiBase == OttaiConstants.apiBase ? OttaiCNPreparation.firmwareMinor(probeVersion!) : OttaiGlobalActivation.firmwareMinor(probeVersion!)) != nil
            let probeCP = OttaiRegistry.loadPreparationCheckpoint(sensorId)
            let probeCPID = probeCP == nil ? "nil" : (probeCP!.bluetoothID.isEmpty ? "present/empty" : "present/" + probeCP!.bluetoothID)
            trace("preparation identity guard: firmware=%{public}@ version=%{public}@ minorOK=%{public}@ cp=%{public}@ liveBluetoothID=%{public}@ account=%{public}@",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .error,
                  firmware, probeVersion ?? "nil", probeMinorOK ? "yes" : "no", probeCPID,
                  deviceAddress ?? "-", activationAccount == nil ? "nil" : activationAccount!.apiBase)
            giveUpServerActivation("The live firmware or preparation identity cannot be verified. No factory parameters were written."); return
        }
        // Sensor/account identity is the real check. The CB identifier is per-connection
        // identity, not sensor identity (see startSensor): a re-paired sensor under the same
        // account must not fail the guard — repair the stale identifier in place instead.
        guard checkpoint.sensorID == OttaiConstants.canonicalSensorId(sensorId),
              checkpoint.apiBase == account.apiBase,
              checkpoint.userID == account.userId else {
            let probeCP = OttaiRegistry.loadPreparationCheckpoint(sensorId)
            let probeCPID = probeCP == nil ? "nil" : (probeCP!.bluetoothID.isEmpty ? "present/empty" : "present/" + probeCP!.bluetoothID)
            trace("preparation identity guard: firmware=%{public}@ version=%{public}@ minorOK=yes cp=%{public}@ liveBluetoothID=%{public}@ account=%{public}@",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .error,
                  firmware, version, probeCPID, deviceAddress ?? "-", account.apiBase)
            giveUpServerActivation("The live firmware or preparation identity cannot be verified. No factory parameters were written."); return
        }
        if !checkpoint.matches(sensorID: sensorId, bluetoothID: deviceAddress ?? "", account: account) {
            checkpoint.bluetoothID = deviceAddress ?? ""
            trace("identity guard: repaired per-connection bluetoothID to %{public}@",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .info, deviceAddress ?? "-")
        }
        if checkpoint.bindAttempted, !checkpoint.liveFirmware.isEmpty,
           !OttaiGlobalContract.preparationVersionMatches(sensor: checkpoint.liveFirmware, cloud: version) {
            giveUpServerActivation("The sensor firmware changed during preparation. No bind or activation was sent."); return
        }
        checkpoint.liveFirmware = version
        guard OttaiRegistry.savePreparationCheckpoint(checkpoint) else {
            giveUpServerActivation("Could not persist the live firmware before preparation."); return
        }
        OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: sensorId, version: version)
        readServerCmdGate()
    }

    /// The same account/Bluetooth-bound checkpoint protects both modern Syai and
    /// CN/Global. A cloud bind timestamp is never adopted as physical activation.
    func saveSyaiPreparationFirmware(_ firmware: String) -> Bool {
        guard activationContextIsCurrent(), let account = activationAccount,
              let bluetoothID = deviceAddress, OttaiPreparation.minor(firmware) != nil else {
            failActivation("The Syai preparation identity or firmware is missing."); return false
        }
        let saved = OttaiRegistry.loadPreparationCheckpoint(sensorId)
        guard !OttaiRegistry.hasPreparationCheckpoint(sensorId) || saved != nil else {
            failActivation("The saved Syai preparation checkpoint is unreadable."); return false
        }
        var checkpoint = saved ?? OttaiPreparationCheckpoint(sensorID: sensorId, bluetoothID: bluetoothID,
            apiBase: account.apiBase, userID: account.userId, authorizedAtMs: nowMs())
        guard checkpoint.matches(sensorID: sensorId, bluetoothID: bluetoothID, account: account),
              checkpoint.liveFirmware.isEmpty || OttaiPreparation.versionMatches(checkpoint.liveFirmware, firmware) else {
            failActivation("Syai preparation belongs to another sensor, account or firmware."); return false
        }
        checkpoint.liveFirmware = firmware
        if saved == nil, authKeys != nil {
            checkpoint.storedMaterials = true
            checkpoint.materialsSaved = syaiFactoryMaterialsReady(materials)
                && OttaiPreparation.versionMatches(firmware, materials.deviceVersion)
        }
        guard OttaiRegistry.savePreparationCheckpoint(checkpoint) else {
            failActivation("Could not save Syai factory preparation intent."); return false
        }
        OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: sensorId, version: firmware)
        return true
    }

    func syaiFactoryMaterialsReady(_ candidate: OttaiRegistry.DeviceMaterials) -> Bool {
        guard OttaiCloudClient.materialsAreComplete(candidate),
              let minor = OttaiPreparation.minor(candidate.deviceVersion) else { return false }
        if minor >= 6 {
            let fields = candidate.coefficient.split(separator: ",", omittingEmptySubsequences: false)
            let values = fields.compactMap { Float($0.trimmingCharacters(in: .whitespacesAndNewlines)) }
            guard values.count == fields.count, (1...255).contains(values.count),
                  values.allSatisfy({ $0.isFinite }) else { return false }
        }
        if minor >= 8 {
            guard let k = candidate.calibrationK, let b = candidate.calibrationB, k.isFinite, b.isFinite else { return false }
        }
        return true
    }

    func prepareFreshSensorMaterials() {
        guard !preparationBindInFlight, activationContextIsCurrent(), commandStatus >= 0, commandStatus < 3,
              let account = activationAccount,
              var checkpoint = OttaiRegistry.loadPreparationCheckpoint(sensorId),
              checkpoint.matches(sensorID: sensorId, bluetoothID: deviceAddress ?? "", account: account),
              !checkpoint.liveFirmware.isEmpty else {
            giveUpServerActivation("The fresh sensor preparation is not verified. Reconnect and read its state before retrying."); return
        }
        let wasAttempted = checkpoint.bindAttempted
        preparationBindInFlight = true
        let generation = connectionGeneration, id = sensorId, firmware = checkpoint.liveFirmware
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let stillAuthorized: () -> Bool = { [weak self] in
                guard let self else { return false }
                return self.workQueue.sync {
                    !self.released && self.connectionGeneration == generation && self.activationContextIsCurrent()
                }
            }
            let willBind: () -> Bool = { [weak self] in
                guard let self else { return false }
                return self.workQueue.sync {
                    guard !self.released, self.connectionGeneration == generation, self.activationContextIsCurrent(),
                          var current = OttaiRegistry.loadPreparationCheckpoint(id), !current.bindAttempted,
                          current.matches(sensorID: id, bluetoothID: self.deviceAddress ?? "", account: account) else { return false }
                    current.bindAttempted = true
                    return OttaiRegistry.savePreparationCheckpoint(current)
                }
            }
            func fetch() -> OttaiCloudClient.PreparationResult {
                if self?.activationRoute == .legacyBindProvisioning, !wasAttempted {
                    // The cloud produce-time window has passed: verify and bindV3 refuse the
                    // Active Auth handshake (DEVICE_AUTH_ILLEGAL_ERROR), but the unsigned legacy
                    // composite/bind recovers it. The server stores the firmware revision from
                    // production time and refuses a bind version NEWER than that record with
                    // AppDevice_Upgrade_Version — the pinned V1.7 material metadata is newer
                    // than this sensor's V1.5. Bind with the live BLE revision instead: NG's
                    // 2026-11-02 Global test bound and activated on that exact firmware.
                    let bindVersion = firmware.isEmpty ? (OttaiCloudClient.materialBindDeviceVersion(
                        apiBase: account.apiBase, selectedDeviceVersion: nil,
                        failureCode: OttaiCloudClient.bizOutOfProduceTime) ?? firmware) : firmware
                    NSLog("OTTAI-DEBUG-RAW legacy bind: version=%@ bindVersion=%@ profile=%@ active=%@",
                          firmware, bindVersion, OttaiRegistry.loadSessionProfile().rawValue,
                          OttaiCloudClient.activeProfile(account.apiBase).rawValue)
                    return .init(operation: OttaiCloudClient.perform {
                        guard stillAuthorized(), willBind() else { return nil }
                        let bound = OttaiCloudClient.bindForMaterials(mac: id, deviceVersion: bindVersion)
                        guard let resp = bound,
                              OttaiConstants.canonicalSensorId(resp.mac) == id else { return nil }
                        return OttaiCloudClient.toMaterials(mac: id, resp: resp)
                    }, bindRejected: false)
                }
                if OttaiRegion.isSyaiFamily(account.apiBase) {
                    return OttaiCloudClient.prepareMaterials(mac: id, version: firmware, allowBind: !wasAttempted,
                        requestedContext: account, stillAuthorized: stillAuthorized, willBind: willBind)
                }
                #if DEBUG
                let send = self?.preparationTestSend
                #else
                let send: OttaiGlobalContract.Send? = nil
                #endif
                return OttaiCloudClient.prepareActivationMaterialsResult(mac: id, liveFirmware: firmware,
                    requestedContext: account, bindAlreadyAttempted: wasAttempted,
                    send: send, stillAuthorized: stillAuthorized, willBind: willBind)
            }
            let result: OttaiCloudClient.PreparationResult
            #if DEBUG
            if let provider = self?.preparationTestMaterialFetch {
                result = .init(operation: OttaiCloudClient.perform { provider(wasAttempted, willBind) }, bindRejected: false)
            } else { result = fetch() }
            #else
            result = fetch()
            #endif
            let failure = result.operation.errorText
            NSLog("OTTAI-DEBUG-RAW prep result: failure=%@ valueNil=%@ bindRejected=%@",
                  failure, result.operation.value == nil ? "1" : "0", result.bindRejected ? "1" : "0")
            self?.workQueue.async { [weak self] in
                guard let self, self.connectionGeneration == generation, self.activationContextIsCurrent(),
                      self.preparationAccountIsCurrent(account) else {
                    NSLog("OTTAI-DEBUG-RAW prep continuation dropped: released=%d genMatch=%d ctxCurrent=%d accountCurrent=%d",
                          self == nil ? 1 : 0,
                          self?.connectionGeneration == generation ? 1 : 0,
                          self?.activationContextIsCurrent() == true ? 1 : 0,
                          self?.preparationAccountIsCurrent(account) == true ? 1 : 0)
                    return
                }
                self.preparationBindInFlight = false
                if result.bindRejected, result.operation.value == nil,
                   var rejected = OttaiRegistry.loadPreparationCheckpoint(id),
                   rejected.matches(sensorID: id, bluetoothID: self.deviceAddress ?? "", account: account),
                   rejected.confirmedStartMs == 0 {
                    // An explicit business refusal proves that this POST did not bind.
                    // The next explicit Start may retry it. HTTP/business 500, timeout
                    // and other uncertain outcomes keep the checkpoint and permit GET only.
                    rejected.bindAttempted = false
                    guard OttaiRegistry.savePreparationCheckpoint(rejected) else {
                        self.giveUpServerActivation("Could not save the refused sensor binding result."); return
                    }
                }
                guard var prepared = result.operation.value, prepared.authKeys != nil, OttaiCloudClient.materialsAreComplete(prepared),
                      var checkpoint = OttaiRegistry.loadPreparationCheckpoint(id) else {
                    // The server refuses this MAC's bind for every body/header variant and the
                    // official app reports the same expired produce window. The sensor is
                    // physically fine: activate it locally instead of giving up.
                    if result.operation.value == nil, failure.contains("AppDevice_Upgrade_Version"),
                       account.apiBase == OttaiConstants.apiBaseGlobal,
                       OttaiRegistry.loadSessionProfile() == .globalPhone,
                       !self.localSyntheticActivation, !self.syntheticActivationStored {
                        self.beginLocalSyntheticActivation(account)
                        return
                    }
                    if localSyntheticActivation || syntheticActivationStored { return }
                    self.giveUpServerActivation(failure.isEmpty ? "Preparation bind is unresolved. Retry reads its result without sending another bind or activation." : failure); return
                }
                prepared.activeTimeMs = 0
                do {
                    if OttaiRegion.isSyaiFamily(account.apiBase) {
                        guard self.syaiFactoryMaterialsReady(prepared) else { throw OttaiPreparation.Failure.coefficients }
                    } else if account.apiBase == OttaiConstants.apiBase { try OttaiCNPreparation.preflight(materials: prepared) }
                    else { try OttaiGlobalActivation.preflight(materials: prepared) }
                }
                catch { self.giveUpServerActivation(error.localizedDescription); return }
                guard OttaiRegistry.saveMaterials(sensorId: id, prepared) else {
                    self.giveUpServerActivation("Could not save prepared sensor materials. No activation was sent."); return
                }
                checkpoint.bindAttempted = true
                checkpoint.materialsSaved = true
                guard OttaiRegistry.savePreparationCheckpoint(checkpoint) else {
                    self.giveUpServerActivation("Could not checkpoint prepared materials. No activation was sent."); return
                }
                self.materials = prepared
                self.authKeys = prepared.authKeys
                self.serverActivating = false
                self.serverFrames = nil
                self.actStep = .none
                self.activationRequested = true
                // New local ECDH derives a key owned by xDrip. It must happen before
                // factory parameters, duration read-back and physical activation.
                #if DEBUG
                if let reauth = self.preparationTestLocalReauth { reauth(); return }
                #endif
                self.disconnect()
            }
        }
    }

    func preparationAccountIsCurrent(_ account: OttaiAccountContext) -> Bool {
        #if DEBUG
        if lifetimeTestContext { return account == activationAccount }
        #endif
        return OttaiRegistry.isCurrent(account)
    }

    func readServerCmdGate() {
        actStep = .serverCmdGate
        readChar(OttaiConstants.charCommand)
    }

    /// Nothing is written to a sensor with cmd 3 or more.
    func handleServerCmdGate(_ status: Int) {
        // NG only reads the command byte after an auth exchange; a pre-auth read can be a
        // placeholder. With no auth evidence at all (no server material, no keyA, no session,
        // no activation command sent) treat cmd>=4 as advisory: keep the live-firmware
        // preparation moving and let the post-session read make the real call.
        let advisory = !usesLegacySyaiServerActivation && status >= 4
            && authKeys == nil && serverAuthHostBytes == nil && sessionKeyHex.isEmpty
            && activationCommandSentAtMs == 0
        if !advisory {
            commandStatus = status
            OttaiRegistry.saveSensorStatus(sensorId, status)
        } else {
            // Placeholder so the preparation guards see a readable byte; the true value
            // arrives with the post-session read after the bind and local auth.
            commandStatus = 0
        }
        actStep = .none
        trace("server activation: cmd gate status=%{public}d%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, status, advisory ? " (advisory, pre-auth)" : "")
        guard activationContextIsCurrent() else {
            giveUpServerActivation("activation account or selected sensor changed")
            return
        }
        if advisory {
            prepareFreshSensorMaterials()
            return
        }
        guard status < 0 || status >= 3 || !activationHasStarted else {
            giveUpServerActivation("This sensor was already confirmed started; no activation parameters were sent.")
            return
        }
        let checkpoint = OttaiRegistry.loadActivationCheckpoint(sensorId)
        switch OttaiActivationGate.decide(commandStatus: status, commandSentAtMs: serverActivateAttemptedAtMs,
                                          commandFromCurrentConnection: checkpoint?.commandConnectionID == connectionID) {
        case .readStatus:
            recoverAndReconnect("server activation: empty cmd read")
        case .bind(let startMs):
            serverActivationLanded(atMs: startMs)
        case .alreadyActive:
            giveUpServerActivation("sensor already active; fetch its existing materials — activation time is not known")
        case .ended:
            OttaiRegistry.clearActivationCheckpoint(sensorId)
            giveUpServerActivation("the sensor has ended (cmd=\(status))")
        case .confirmOnly:
            guard activationConfirmAttempt < Self.postActivationConfirmMaxAttempts else {
                giveUpServerActivation("activation is not confirmed; reconnect and check the sensor before retrying")
                return
            }
            activationConfirmAttempt += 1
            afterDelay(Self.postActivationConfirmDelay) { [weak self] in self?.readServerCmdGate() }
        case .retryConfirmedInactive:
            guard clearCommandAfterFreshInactiveRead() else {
                giveUpServerActivation("could not checkpoint inactive sensor readback")
                return
            }
            requestActivationWithRediscovery()
        case .writeFrames:
            if localSyntheticActivation || syntheticActivationStored { startActivationWrites() }
            else if usesLegacySyaiServerActivation { requestActivationWithRediscovery() }
            else { prepareFreshSensorMaterials() }
        }
    }

    func startServerActivationWrites() {
        guard usesLegacySyaiServerActivation else {
            giveUpServerActivation("Opaque activation frames are not used for CN/Global preparation."); return
        }
        guard !activationHasStarted, activationContextIsCurrent(), commandStatus >= 0, commandStatus < 3,
              serverActivateAttemptedAtMs == 0 else {
            readServerCmdGate()
            return
        }
        guard let frames = serverFrames else {
            giveUpServerActivation("the activation frames are gone")
            return
        }
        trace("server activation: writing the frames", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
        writeServerStep(.serverCoefficient, OttaiConstants.charDestructive, frames.coefficient)
    }

    /// Order as in the official app: coefficient -> duration -> RTC(0) -> activate.
    func advanceServerActivation(acknowledgedUUID: String) {
        guard let frames = serverFrames else { return }
        let expected: OttaiServerActivationWrite?
        switch actStep {
        case .serverCoefficient: expected = .coefficient
        case .serverDuration: expected = .duration
        case .serverRtc: expected = .rtc
        case .serverActivate: expected = .activate
        default: expected = nil
        }
        guard let expected, expected.characteristic.caseInsensitiveCompare(acknowledgedUUID) == .orderedSame,
              activationContextIsCurrent() else { return }
        switch actStep {
        case .serverCoefficient:
            writeServerStep(.serverDuration, OttaiConstants.charMaxActiveTime, frames.duration)
        case .serverDuration:
            writeServerStep(.serverRtc, OttaiConstants.charCurrentTime, [0, 0, 0, 0])
        case .serverRtc:
            // Saved before the answer: a dropped link may never report this write.
            guard persistActivationCommandAttempt() else {
                giveUpServerActivation("could not persist activation command checkpoint")
                return
            }
            writeServerStep(.serverActivate, OttaiConstants.charCommand, frames.activate)
        case .serverActivate:
            // GATT ACK is not activation success. Confirm the sensor's command byte.
            activationConfirmAttempt = 0
            readServerCmdGate()
        default:
            break
        }
    }

    func writeServerStep(_ step: ActStep, _ characteristic: String, _ value: [UInt8]) {
        guard activationContextIsCurrent() else {
            giveUpServerActivation("activation account or selected sensor changed")
            return
        }
        actStep = step
        if !writeChar(characteristic, value) { failServerActivationWrite("characteristic is missing") }
    }

    /// Usually the link dropped. The cmd gate on the next link tells if the activate landed.
    func failServerActivationWrite(_ reason: String) {
        trace("server activation write failed at %{public}@: %{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, "\(actStep)", reason)
        let step = actStep
        actStep = .none
        pendingActivation = false
        if serverActivationStarts >= Self.maxServerActivationStarts {
            giveUpServerActivation("write failed at \(step) on the last try")
        } else {
            recoverAndReconnect("server activation interrupted")
        }
    }

    func serverActivationLanded(atMs startMs: Int64) {
        guard commandStatus == 3, activationContextIsCurrent(),
              var checkpoint = OttaiRegistry.loadActivationCheckpoint(sensorId),
              checkpoint.commandSentAtMs == startMs else {
            giveUpServerActivation("activation was not confirmed for this sensor")
            return
        }
        checkpoint.confirmed = true
        guard OttaiRegistry.saveActivationCheckpoint(checkpoint) else {
            giveUpServerActivation("could not persist confirmed activation")
            return
        }
        OttaiRegistry.savePendingBind(sensorId, activatedAtMs: startMs)
        if materials.activeTimeMs <= 0 { setProvisionalActiveTime(startMs, "server-activation") }
        trace("sensor activated through the server; binding", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
        endServerActivation()
        #if DEBUG
        if let pending = serverActivationTestPendingBind { pending(); return }
        #endif
        startPendingBind()
    }

    func giveUpServerActivation(_ reason: String) {
        trace("server-assisted activation failed: %{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, reason)
        OttaiRegistry.saveActivationStatus(sensorId, reason)
        // An uncertain write stays in its own checkpoint. Only cmd=3 permits cloud bind.
        endServerActivation()
    }

    /// The server refuses the bind for every client (expired produce window; the official
    /// app shows the same). The sensor is physically fine, so activate it locally: write
    /// duration + rtc + activate with the locally derived session key and let the sensor
    /// keep its factory calibration. No server materials, no coefficients write.
    func beginLocalSyntheticActivation(_ account: OttaiAccountContext) {
        localSyntheticActivation = true
        let id = sensorId
        // A fresh synthetic activation restarts the write sequence: the first connection must
        // carry duration+rtc+destruction+activate together (activate alone is refused with an
        // ATT error, and intermediate frames must not be skipped on the first pass).
        UserDefaults.standard.removeObject(forKey: "ottaiSyntheticRtcWritten-" + id)
        UserDefaults.standard.removeObject(forKey: "ottaiSyntheticDestructionWritten-" + id)
        var checkpoint = OttaiRegistry.loadPreparationCheckpoint(id)
            ?? OttaiPreparationCheckpoint(sensorID: OttaiConstants.canonicalSensorId(id),
                                          bluetoothID: deviceAddress ?? "",
                                          apiBase: account.apiBase, userID: account.userId,
                                          authorizedAtMs: OttaiCloudClient.now())
        if checkpoint.liveFirmware.isEmpty { checkpoint.liveFirmware = materials.deviceVersion }
        checkpoint.materialsSaved = true
        checkpoint.syntheticActivation = true
        guard OttaiRegistry.savePreparationCheckpoint(checkpoint) else {
            giveUpServerActivation("Could not save the local activation checkpoint."); return
        }
        var synthetic = materials
        synthetic.deviceVersion = checkpoint.liveFirmware
        synthetic.activeExpireTimeMs = OttaiConstants.defaultActiveExpireMs
        materials = synthetic
        trace("local synthetic activation: server bind refused — writing duration+rtc+activate with factory calibration",
              log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
        activationRequested = true
        forceRearmRequested = true
        disconnect()
    }

    /// The synthetic decision outlives the transmitter instance (the manager recreates it
    /// on every startSensor), so it is also persisted on the checkpoint.
    var syntheticActivationStored: Bool {
        OttaiRegistry.loadPreparationCheckpoint(sensorId)?.syntheticActivation == true
    }

    func endServerActivation() {
        OttaiRegistry.setActivationAttempted(sensorId, false)
        activationRequested = false
        forceRearmRequested = false
        serverActivating = false
        serverFrames = nil
        serverActivationStarts = 0
        serverActivateAttemptedAtMs = 0
        serverAuthSignatureFailures = 0
        actStep = .none
        pendingActivation = false
        disconnect()
    }

    /// Tried on every connection, and again after a minute when the network failed.
    func startPendingBind() {
        let id = sensorId
        let activatedAtMs = OttaiRegistry.loadPendingBind(id)
        let globalBind = activationAccount?.apiBase == OttaiConstants.apiBaseGlobal
            && OttaiRegistry.loadSessionProfile() == .globalPhone
        guard !released, activatedAtMs > 0, authKeys == nil || globalBind, !pendingBindInFlight else { return }
        guard let account = activationAccount, activationContextIsCurrent(),
              OttaiRegistry.loadActivationCheckpoint(id)?.confirmed == true else {
            trace("bind deferred — confirmed activation and original account required", log: log, category: ConstantsLog.categoryCGMOttai, type: .error)
            return
        }
        pendingBindInFlight = true
        let version = OttaiCloudClient.serverActivationBindVersion(id)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = OttaiCloudClient.perform {
                version.isEmpty || !OttaiRegistry.isCurrent(account) ? nil
                    : OttaiCloudClient.bindAfterServerActivation(mac: id, deviceVersion: version,
                        activatedAtMs: activatedAtMs, requestedContext: account)
            }
            let mats = result.value
            let failure = result.failure
            self?.workQueue.async { [weak self] in
                guard let self = self, !self.released else { return }
                self.pendingBindInFlight = false
                guard OttaiRegistry.isCurrent(account), self.activationContextIsCurrent() else { return }
                guard let mats = mats, OttaiCloudClient.materialsAreComplete(mats), OttaiRegistry.saveMaterials(sensorId: id, mats) else {
                    OttaiRegistry.saveActivationStatus(id, failure?.requiresSignIn == true
                        ? "Sensor started. Sign in again in xDrip and fetch its materials; do not activate it again."
                        : "Sensor started. Account linking is pending; fetch its materials again without reactivating.")
                    trace("bind after server activation failed: %{public}@", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .error,
                          version.isEmpty ? "no deviceVersion" : (failure?.text ?? "unknown"))
                    // A server code (e.g. another sensor still bound) needs the user.
                    if !version.isEmpty, (failure?.code ?? "").isEmpty {
                        self.workQueue.asyncAfter(deadline: .now() + Self.pendingBindRetryDelay) { [weak self] in self?.startPendingBind() }
                    }
                    return
                }
                OttaiRegistry.clearPendingBind(id)
                OttaiRegistry.clearActivationCheckpoint(id)
                OttaiRegistry.saveActivationStatus(id, nil)
                self.materials = OttaiRegistry.loadMaterials(sensorId: id)
                self.authKeys = self.materials.authKeys
                trace("sensor bound, keys saved; reconnecting", log: self.log, category: ConstantsLog.categoryCGMOttai, type: .info)
                self.disconnect()
            }
        }
    }

    // MARK: - activation (cannot be undone)
    func activationContextIsCurrent() -> Bool {
        guard !released else { return false }
        #if DEBUG
        if lifetimeTestContext {
            guard let account = activationAccount, let checkpoint = OttaiRegistry.loadActivationCheckpoint(sensorId) else { return false }
            return checkpoint.matches(sensorID: sensorId, bluetoothID: deviceAddress ?? "", account: account)
        }
        #endif
        guard let account = activationAccount, OttaiRegistry.isCurrent(account),
              let checkpoint = OttaiRegistry.loadActivationCheckpoint(sensorId) else { return false }
        return checkpoint.matches(sensorID: sensorId, bluetoothID: deviceAddress ?? "", account: account)
    }

    /// Persist the original uncertain-write timestamp before CoreBluetooth sees the command.
    func persistActivationCommandAttempt() -> Bool {
        guard activationContextIsCurrent(), var checkpoint = OttaiRegistry.loadActivationCheckpoint(sensorId) else { return false }
        if checkpoint.commandSentAtMs == 0 {
            checkpoint.commandSentAtMs = nowMs()
            checkpoint.commandConnectionID = connectionID
        }
        guard OttaiRegistry.saveActivationCheckpoint(checkpoint) else { return false }
        serverActivateAttemptedAtMs = checkpoint.commandSentAtMs
        activationCommandSentAtMs = checkpoint.commandSentAtMs
        return true
    }

    func clearCommandAfterFreshInactiveRead() -> Bool {
        guard commandStatus >= 0, commandStatus < 3, activationContextIsCurrent(),
              var checkpoint = OttaiRegistry.loadActivationCheckpoint(sensorId),
              checkpoint.commandConnectionID != connectionID, !checkpoint.confirmed else { return false }
        checkpoint.commandSentAtMs = 0
        checkpoint.commandConnectionID = ""
        guard OttaiRegistry.saveActivationCheckpoint(checkpoint) else { return false }
        serverActivateAttemptedAtMs = 0
        activationCommandSentAtMs = 0
        return true
    }

    /// Android looks up the services again before the activation writes. The
    /// handles found before login gave "invalid handle" for b8fd9848 / 6aa799b6.
    /// We do the same and start the writes when all services are back.
    func requestActivationWithRediscovery() {
        guard actStep == .none, !pendingActivation else { return }
        guard !activationHasStarted, activationContextIsCurrent(),
              (commandStatus >= 0 && commandStatus < 3) || forceRearmRequested else {
            trace("activation rediscovery refused — account, selected sensor or command state changed", log: log, category: ConstantsLog.categoryCGMOttai, type: .error)
            return
        }
        #if DEBUG
        if let discovery = activationTestRediscover {
            pendingActivation = true
            discovery()
            return
        }
        #endif
        guard let peripheral = connectedPeripheral else {
            trace("activation refused — no connected peripheral", log: log, category: ConstantsLog.categoryCGMOttai, type: .error)
            return
        }
        pendingActivation = true
        rediscoveredServices.removeAll()
        expectedRediscoveryCount = 0
        trace("re-discovering services before activation", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
        // All services, like Android's gatt.discoverServices(); this also brings in the
        // destruction service (84c5b711), which the normal connection does not look up.
        peripheral.discoverServices(nil)
        afterDelay(10.0) { [weak self] in
            guard let self = self, self.pendingActivation else { return }
            // Same as Android: a discovery that does not finish means the link is bad.
            // Reconnect and try again after the next login (activationRequested stays set).
            self.pendingActivation = false
            self.activationRequested = true
            if self.serverActivating, self.serverActivationStarts >= Self.maxServerActivationStarts {
                self.giveUpServerActivation("service discovery did not finish on the last attempt")
                return
            }
            self.recoverAndReconnect("service discovery callback timeout")
        }
    }

    func startActivationWrites() {
        guard (!activationHasStarted || forceRearmRequested), activationContextIsCurrent(),
              (commandStatus >= 0 && commandStatus < 3) || forceRearmRequested,
              activationCommandSentAtMs == 0 else {
            activationRequested = false
            activationConfirmAttempt = 0
            activationConfirmTick()
            return
        }
        guard !OttaiRegistry.hasPreparationCheckpoint(sensorId) || OttaiRegistry.loadPreparationCheckpoint(sensorId) != nil else {
            failActivation("The saved preparation checkpoint is unreadable. No activation parameters were written."); return
        }
        if !(localSyntheticActivation || syntheticActivationStored),
           let preparation = OttaiRegistry.loadPreparationCheckpoint(sensorId) {
            guard let account = activationAccount,
                  preparation.matches(sensorID: sensorId, bluetoothID: deviceAddress ?? "", account: account) else {
                failActivation("The preparation belongs to another account or Bluetooth sensor."); return
            }
        }
        if maxActiveCandidatesMs.isEmpty {
            maxActiveCandidatesMs = OttaiConstants.activationMaxActiveCandidatesMs(cloudActiveExpireMs: materials.activeExpireTimeMs)
            maxActiveCandidateIndex = 0
        }
        preparingCNFactory = activationAccount?.apiBase == OttaiConstants.apiBase
        preparingSyaiFactory = OttaiRegion.isSyaiFamily(activationAccount?.apiBase) && !syaiLegacyFirmwareValidated
        if localSyntheticActivation || syntheticActivationStored {
            // Skip the 2A28 read entirely: the ended sensor answers with its BLE stack's own
            // revision, which is unparseable. The checkpoint firmware is the validated one.
            globalActivationFirmware = OttaiRegistry.loadPreparationCheckpoint(sensorId)?.liveFirmware ?? materials.deviceVersion
            buildGlobalActivationWrites()
            return
        }
        if activationAccount?.apiBase == OttaiConstants.apiBaseGlobal || preparingCNFactory || preparingSyaiFactory {
            guard preparingCNFactory || preparingSyaiFactory || OttaiRegistry.loadSessionProfile() == .globalPhone else {
                failActivation("Sign in again to Global in xDrip before starting a new sensor.")
                return
            }
            readGlobalActivationFirmware()
            return
        }
        if maxActiveCandidatesMs.isEmpty {
            let cloudExpireMs = materials.activeExpireTimeMs > 0 ? materials.activeExpireTimeMs : OttaiConstants.defaultActiveExpireMs
            maxActiveCandidatesMs = OttaiConstants.activationMaxActiveCandidatesMs(cloudActiveExpireMs: cloudExpireMs)
            maxActiveCandidateIndex = 0
        }
        trace("starting activation sequence attempt=%{public}d/%{public}d", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, maxActiveCandidateIndex + 1, maxActiveCandidatesMs.count)
        actStep = .rtc
        writeRtc()
    }

    func readGlobalActivationFirmware() {
        guard charIsReadable(OttaiConstants.charSoftwareVersion) else {
            failActivation("The sensor firmware characteristic is missing. No factory parameters were written.")
            return
        }
        actStep = .globalFirmware
        readChar(OttaiConstants.charSoftwareVersion)
        afterDelay(10) { [weak self] in
            guard let self, self.actStep == .globalFirmware || self.actStep == .globalCmdGate else { return }
            self.failActivation("Sensor firmware or state read timed out. Reconnect and retry activation.")
        }
    }

    func buildGlobalActivationWrites() {
        do {
            var liveMaterials = materials
            liveMaterials.deviceVersion = globalActivationFirmware
            let target = maxActiveCandidatesMs.indices.contains(maxActiveCandidateIndex) ? maxActiveCandidatesMs[maxActiveCandidateIndex] : OttaiConstants.extendedLifetimeMs
            maxActiveAttemptMs = target
            let writes: [OttaiGlobalActivation.Write]
            if localSyntheticActivation || syntheticActivationStored {
                guard !sessionKeyHex.isEmpty else {
                    // The local ECDH session key derives during auth; the connection may
                    // still be mid-auth. Defer quietly — the post-auth cmd gate re-enters
                    // here with the key in place.
                    trace("synthetic writes deferred — waiting for the local session key",
                          log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
                    return
                }
                let seconds = UInt64(OttaiConstants.defaultActiveExpireMs / 1000)
                let durationBytes = (0..<4).map { UInt8(truncatingIfNeeded: seconds >> ($0 * 8)) }
                // NG always writes the retain (destruction) time in plaintext LE + 0x04 to the
                // destructive characteristic after maxActive; the synthetic sequence must too.
                let retainSeconds: UInt64 = 172_800 // NG DEFAULT_RETAIN_TIME_MS / 1000
                let retainBytes = (0..<4).map { UInt8(truncatingIfNeeded: retainSeconds >> ($0 * 8)) } + [0x04]
                guard let encryptedDuration = OttaiCrypto.encryptPayload(durationBytes, sessionKeyHex: sessionKeyHex),
                      let activate = OttaiCrypto.encryptActivateCmd([0x03], sessionKeyHex: sessionKeyHex) else {
                    throw OttaiGlobalActivation.Failure.encryption
                }
                // The sensor reboots right after an RTC write; on a resumed chain (stored
                // synthetic flag) rewriting RTC would reboot it forever and the chain would
                // never reach calibration/activate. Write RTC once per sensor.
                let rtcKey = "ottaiSyntheticRtcWritten-" + sensorId
                let rtcAlreadyWritten = UserDefaults.standard.bool(forKey: rtcKey)
                // The sensor also drops the connection right after a destruction write,
                // before its ack arrives; once the write has been issued, treat the frame
                // as done on resumed chains so the chain can reach activate.
                let destructionKey = "ottaiSyntheticDestructionWritten-" + sensorId
                let destructionAlreadyWritten = UserDefaults.standard.bool(forKey: destructionKey)
                // The sensor refuses the activate frame with an ATT error unless the lifetime
                // write preceded it on the SAME connection, so every connection carries
                // duration+activate together; the cmd byte is re-read immediately afterwards
                // because the sensor drops the link ~40ms after the lifetime write.
                var frames: [OttaiGlobalActivation.Write] = [.init(kind: .duration, characteristic: OttaiConstants.charMaxActiveTime, bytes: encryptedDuration)]
                if !rtcAlreadyWritten {
                    frames.append(.init(kind: .rtc, characteristic: OttaiConstants.charCurrentTime, bytes: OttaiBleAuth.intToBytesLE(Int32(Date().timeIntervalSince1970))))
                }
                if !destructionAlreadyWritten {
                    frames.append(.init(kind: .calibration, characteristic: OttaiConstants.charDestructive, bytes: retainBytes))
                }
                frames.append(.init(kind: .activate, characteristic: OttaiConstants.charCommand, bytes: activate))
                writes = frames
                NSLog("OTTAI-DEBUG-RAW synthetic activation writes: dur=%d bytes activate=%d bytes sessionKeyLen=%d firmware=%@",
                      encryptedDuration.count, activate.count, sessionKeyHex.count, globalActivationFirmware)
                // Experiment: ask the server's OTA judge whether it wants an upgrade of this
                // revision before it will accept the bind/validate. One probe per run, both
                // spellings (full BLE revision and variant-less), logged only.
                if !otaJudgeAsked, let account = activationAccount {
                    otaJudgeAsked = true
                    let fw = globalActivationFirmware
                    let id = sensorId
                    let variantless = fw.split(separator: ",").first.map(String.init) ?? fw
                    DispatchQueue.global(qos: .userInitiated).async {
                        _ = OttaiCloudClient.judgeOta(mac: id, firmware: fw, requestedContext: account)
                        if variantless != fw {
                            _ = OttaiCloudClient.judgeOta(mac: id, firmware: variantless, requestedContext: account)
                        }
                    }
                }
            } else if preparingSyaiFactory {
                guard syaiFactoryMaterialsReady(liveMaterials) else { throw OttaiPreparation.Failure.coefficients }
                let packets = try OttaiPreparation.packets(version: globalActivationFirmware, coefficients: liveMaterials.coefficient,
                    k: liveMaterials.calibrationK, b: liveMaterials.calibrationB, session: sessionKeyHex)
                writes = packets.map { packet in
                    .init(kind: packet.first == 0x0b ? .calibration : .coefficients,
                          characteristic: OttaiConstants.charDestructive, bytes: packet)
                }
                // Modern Syai uses its cloud-defined duration; the separate CN/Global
                // 30-day control is not an entitlement for a Syai sensor.
                let duration = liveMaterials.activeExpireTimeMs > 0 ? liveMaterials.activeExpireTimeMs : OttaiConstants.defaultActiveExpireMs
                guard (10 * 86_400_000...45 * 86_400_000).contains(duration), duration % 1000 == 0 else {
                    throw OttaiGlobalActivation.Failure.duration
                }
                maxActiveCandidatesMs = [duration]
                maxActiveCandidateIndex = 0
                maxActiveAttemptMs = duration
            } else {
                writes = try preparingCNFactory
                    ? OttaiCNPreparation.writes(materials: liveMaterials, sessionKeyHex: sessionKeyHex, durationMs: target).filter { $0.kind != .duration }
                    : OttaiGlobalActivation.writes(materials: liveMaterials, sessionKeyHex: sessionKeyHex, durationMs: target)
            }
            #if DEBUG
            let maximum = lifetimeTestWrite == nil ? (connectedPeripheral?.maximumWriteValueLength(for: .withResponse) ?? 0) : 512
            #else
            let maximum = connectedPeripheral?.maximumWriteValueLength(for: .withResponse) ?? 0
            #endif
            // Validate the complete plan before the first factory parameter is written.
            guard writes.allSatisfy({ frame in
                charIsWritable(frame.characteristic) && frame.bytes.count <= maximum
            }) else {
                failActivation("The sensor does not expose the required writable characteristics or Bluetooth packet capacity.")
                return
            }
            globalActivationWrites = writes
            globalActivationWriteIndex = 0
            actStep = .globalM8
            if preparingCNFactory || preparingSyaiFactory, writes.isEmpty { finishCNFactoryPreparation() }
            else { writeGlobalActivationStep() }
        } catch {
            failActivation(error.localizedDescription)
        }
    }

    func finishCNFactoryPreparation() {
        guard preparingCNFactory || preparingSyaiFactory, commandStatus >= 0, commandStatus < 3, activationContextIsCurrent() else {
            failActivation("The factory preparation state changed. No activation was sent."); return
        }
        if var preparation = OttaiRegistry.loadPreparationCheckpoint(sensorId) {
            guard preparation.materialsSaved else { failActivation("Factory Bluetooth materials are missing."); return }
            preparation.factoryComplete = true
            guard OttaiRegistry.savePreparationCheckpoint(preparation) else {
                failActivation("Could not save factory preparation completion."); return
            }
        }
        globalActivationWrites = []
        actStep = .rtc
        writeRtc()
    }

    func writeGlobalActivationStep() {
        guard !activationHasStarted, activationContextIsCurrent(), commandStatus >= 0, commandStatus < 3,
              globalActivationWrites.indices.contains(globalActivationWriteIndex) else {
            failActivation("Activation account, selected sensor or command state changed.")
            return
        }
        let frame = globalActivationWrites[globalActivationWriteIndex]
        if frame.kind == .duration {
            if var checkpoint = OttaiRegistry.loadPreparationCheckpoint(sensorId) {
                // The synthetic path never receives server materials; the bind-refusal save
                // clears materialsSaved, so treat the stored synthetic decision as sufficient.
                guard checkpoint.materialsSaved || syntheticActivationStored else { failActivation("Prepared sensor materials are missing."); return }
                // factoryComplete is only valid together with materials (the save guard
                // enforces that); the synthetic path runs on factory defaults instead.
                if checkpoint.materialsSaved { checkpoint.factoryComplete = true }
                guard OttaiRegistry.savePreparationCheckpoint(checkpoint) else { failActivation("Could not save factory preparation completion."); return }
            }
            beginActivationLifetime(maxActiveAttemptMs)
            return
        }
        if frame.kind == .activate, !persistActivationCommandAttempt() {
            failActivation("Could not save the activation checkpoint. No activation command was sent.")
            return
        }
        guard writeChar(frame.characteristic, frame.bytes) else {
            failActivation("The sensor refused a required activation parameter.")
            return
        }
        if frame.kind == .rtc {
            UserDefaults.standard.set(true, forKey: "ottaiSyntheticRtcWritten-" + sensorId)
        }
        if frame.kind == .calibration {
            UserDefaults.standard.set(true, forKey: "ottaiSyntheticDestructionWritten-" + sensorId)
        }
        if frame.kind == .activate {
            NSLog("OTTAI-DEBUG-RAW activate write issued — re-reading cmd byte at +0.15s/+0.4s/+1s/+4s")
            afterDelay(150) { [weak self] in self?.readChar(OttaiConstants.charCommand) }
            afterDelay(400) { [weak self] in self?.readChar(OttaiConstants.charCommand) }
            afterDelay(1000) { [weak self] in self?.readChar(OttaiConstants.charCommand) }
            afterDelay(4000) { [weak self] in self?.readChar(OttaiConstants.charCommand) }
        }
    }

    func advanceGlobalActivation(acknowledgedUUID: String) {
        NSLog("OTTAI-DEBUG-RAW advanceGlobal ack=%@ idx=%d writes=%d frameChar=%@", acknowledgedUUID, globalActivationWriteIndex, globalActivationWrites.count, globalActivationWrites.indices.contains(globalActivationWriteIndex) ? globalActivationWrites[globalActivationWriteIndex].characteristic : "none")
        guard globalActivationWrites.indices.contains(globalActivationWriteIndex), activationContextIsCurrent() else { return }
        let frame = globalActivationWrites[globalActivationWriteIndex]
        guard frame.characteristic.caseInsensitiveCompare(acknowledgedUUID) == .orderedSame else { return }
        if frame.kind == .activate {
            globalActivationWrites = []
            actStep = .done
            markActivationCommandSent()
            return
        }
        // The sensor drops the connection ~40ms after the lifetime write no matter what, so
        // activate must go out immediately after the duration ack — there is no stable window
        // for a lifetime read-back on this firmware.
        globalActivationWriteIndex += 1
        if preparingCNFactory || preparingSyaiFactory, globalActivationWriteIndex == globalActivationWrites.count { finishCNFactoryPreparation() }
        else { writeGlobalActivationStep() }
    }

    func advanceActivation(acknowledgedUUID: String? = nil) {
        guard (commandStatus >= 0 && commandStatus < 3) || actStep == .command || actStep == .done else {
            failActivation("The sensor is no longer inactive. No further activation parameters were sent."); return
        }
        guard activationContextIsCurrent() else {
            failActivation("activation account or selected sensor changed")
            return
        }
        if let acknowledgedUUID {
            let expected: String?
            switch actStep {
            case .rtc: expected = OttaiConstants.charCurrentTime
            case .maxActive: expected = OttaiConstants.charMaxActiveTime
            case .destruction: expected = OttaiConstants.charDestructive
            case .command: expected = OttaiConstants.charCommand
            default: expected = nil
            }
            guard expected?.caseInsensitiveCompare(acknowledgedUUID) == .orderedSame else { return }
        }
        switch actStep {
        case .rtc: actStep = .maxActive; writeMaxActiveTime()
        case .maxActive: actStep = .destruction; writeDestructionTime()
        case .destruction: actStep = .command; writeActivateCmd()
        case .command: actStep = .done; markActivationCommandSent()
        default: break
        }
    }

    func writeRtc() {
        guard commandStatus >= 0, commandStatus < 3, activationContextIsCurrent() else {
            failActivation("The sensor is no longer inactive. No clock write was sent."); return
        }
        let secs = Int32(truncatingIfNeeded: Int64(Date().timeIntervalSince1970))
        if !writeChar(OttaiConstants.charCurrentTime, OttaiBleAuth.intToBytesLE(secs)) {
            failActivation("RTC characteristic is unavailable")
        }
    }

    func writeMaxActiveTime() {
        guard maxActiveCandidatesMs.indices.contains(maxActiveCandidateIndex) else {
            failActivation("No supported lifetime candidate remains."); return
        }
        maxActiveAttemptMs = maxActiveCandidatesMs[maxActiveCandidateIndex]
        beginActivationLifetime(maxActiveAttemptMs)
    }

    /// The sensor said no to this lifetime. Try the next shorter one on a new connection.
    func retryMaxActiveTime() -> Bool {
        let nextIndex = maxActiveCandidateIndex + 1
        guard maxActiveCandidatesMs.indices.contains(nextIndex) else { return false }
        trace("maxActive rejected duration=%{public}ds; will reconnect and retry %{public}ds", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, Int(maxActiveAttemptMs / 1000), Int(maxActiveCandidatesMs[nextIndex] / 1000))
        lifetimeTransaction = nil
        lifetimeReadOwner = nil
        lifetimeReadsBlocked = true
        maxActiveCandidateIndex = nextIndex
        maxActiveAttemptMs = 0
        actStep = .none
        activationRequested = true
        afterDelay(0.2) { [weak self] in self?.disconnect() }
        return true
    }

    func writeDestructionTime() {
        guard commandStatus >= 0, commandStatus < 3, activationContextIsCurrent() else {
            failActivation("The sensor is no longer inactive. No retain parameter was written."); return
        }
        // retainTime is a short DURATION, not a date. Writing a date made the sensor drop the link.
        let retainMs = materials.retainTimeMs > 0 ? materials.retainTimeMs : OttaiConstants.defaultRetainTimeMs
        let payload = longToBytesLE(retainMs / 1000) + [0x04]
        if !writeChar(OttaiConstants.charDestructive, payload) {
            failActivation("destruction characteristic is unavailable")
        }
    }

    func writeActivateCmd() {
        guard !activationHasStarted, commandStatus >= 0, commandStatus < 3, activationContextIsCurrent() else {
            failActivation("The sensor is no longer inactive. No activation command was sent."); return
        }
        guard let cmd = OttaiCrypto.encryptActivateCmd([OttaiConstants.activateCmd], sessionKeyHex: sessionKeyHex) else {
            failActivation("activation command encryption failed"); return
        }
        guard persistActivationCommandAttempt() else {
            failActivation("could not persist activation command checkpoint"); return
        }
        if !writeChar(OttaiConstants.charCommand, cmd) {
            failActivation("activation command characteristic is unavailable")
        }
    }

    func markActivationCommandSent() {
        guard activationCommandSentAtMs > 0 else {
            failActivation("activation command checkpoint is missing"); return
        }
        maxActiveCandidatesMs = []
        maxActiveCandidateIndex = 0
        // The ACK records a sent attempt, not physical activation. The durable
        // checkpoint survives failure/restart until a fresh command-status read.
        OttaiRegistry.setActivationAttempted(sensorId, true)
        activationRequested = false
        if materials.activeTimeMs <= 0 { setProvisionalActiveTime(activationCommandSentAtMs, "activation-command") }
        reportSensorSessionIfNeeded()
        trace("activation command sent; sensor accepted activation writes", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
        // Check that the activation worked. Send nothing else in the meantime (only one
        // Bluetooth operation at a time).
        activationConfirmAttempt = 0
        afterDelay(Self.postActivationConfirmDelay) { [weak self] in self?.activationConfirmTick() }
    }

    func activationConfirmTick() {
        if commandStatus == 3 { return }
        if activationConfirmAttempt >= Self.postActivationConfirmMaxAttempts {
            failActivation("Activation is not yet confirmed. Reconnecting to read the sensor state; do not start it again.")
            recoverAndReconnect("activation confirmation timed out")
            return
        }
        activationConfirmAttempt += 1
        readChar(OttaiConstants.charCommand)
        afterDelay(Self.postActivationConfirmRetry) { [weak self] in self?.activationConfirmTick() }
    }

    func adoptActivatedMaxActive(_ ms: Int64, evidence: OttaiRegistry.LifetimeEvidence) {
        guard OttaiConstants.sanitizeActiveExpireMs(ms) > 0 else { return }
        // A matching read-back still upgrades provenance; do not skip equal values.
        activatedMaxActiveMs = ms
        OttaiRegistry.saveAcceptedMaxActive(sensorId, ms, evidence: evidence)
        trace("lifetime parameter = %{public}dd source=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, Int(ms / 86_400_000), evidence.rawValue)
    }

    func failActivation(_ reason: String) {
        trace("activation failed: %{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .error, reason)
        actStep = .none
        pendingActivation = false
        activationRequested = false
        OttaiRegistry.setActivationAttempted(sensorId, false)
        maxActiveCandidatesMs = []
        maxActiveCandidateIndex = 0
        globalActivationWrites = []
        OttaiRegistry.saveActivationStatus(sensorId, reason)
    }
}
