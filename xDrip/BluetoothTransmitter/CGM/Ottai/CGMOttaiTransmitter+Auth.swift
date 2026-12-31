//
//  CGMOttaiTransmitter+Auth.swift
//  xdrip
//
//  WS-5 mechanical split of CGMOttaiTransmitter.swift (no behavior change).
//  Stored properties, overrides, nested types and init stay in the main file;
//  moved members are internal (extensions cannot declare stored properties).
//
//  Login (Auth V2 / V3) section.
//

import CoreBluetooth
import Foundation
import os

extension CGMOttaiTransmitter {
    // MARK: - login (Auth V2 / V3)
    func startAuth() {
        // The session key survives in memory across connections of the same run. Re-deriving
        // it costs ~1.5s of the sensor's ~2s connection window — on a resumed connection skip
        // the auth reads/writes and go straight to the provision/synthetic path.
        if sessionKeyHex.isEmpty, !lastDerivedSessionHex.isEmpty {
            sessionKeyHex = lastDerivedSessionHex
            NSLog("OTTAI-DEBUG-RAW auth: restoring session from the previous connection")
        }
        if !sessionKeyHex.isEmpty {
            NSLog("OTTAI-DEBUG-RAW auth: session already derived — skipping auth round trip")
            phase = .auth
            handleCgmAuthVerifyRefusal(OttaiCloudClient.CloudFailure(text: "cached secure_exchange refusal", code: "secure_exchange_Error"),
                                       skipAuthWrites: true)
            return
        }
        NSLog("OTTAI-DEBUG-RAW auth: startAuth — reading device time")
        phase = .auth
        serverAuthHostBytes = nil
        serverAuthFlagBytes = nil
        authStep = .readDeviceTime
        readChar(OttaiConstants.charCurrentTime)
    }

    func handleValue(uuid: String, value: [UInt8]) {
        switch uuid {
        case OttaiConstants.charCurrentTime:
            NSLog("OTTAI-DEBUG-RAW auth: got device time len=%d", value.count)
            deviceTimeBytes = value
            authStep = .readDeviceParam
            readChar(OttaiConstants.charAuthDeviceParam)
        case OttaiConstants.charAuthDeviceParam:
            NSLog("OTTAI-DEBUG-RAW auth: got device param len=%d", value.count)
            lastAuthDevHex = OttaiCrypto.bytesToHex(value)
            parseDeviceAuthParam(value)
            authStep = .readDeviceSign
            readChar(OttaiConstants.charAuthSign)
        case OttaiConstants.charAuthSign:
            NSLog("OTTAI-DEBUG-RAW auth: got device sign len=%d", value.count)
            handleAuthSign(value)
        case OttaiConstants.charCgmInfoNotify:
            handleCgmInfo(value)
        case OttaiConstants.charGlucoseLive:
            // CoreBluetooth gives notifications and read answers the same way. A live
            // value that comes while no read is running must be a notification.
            let notification = !liveReadInFlight
            liveReadInFlight = false
            handleGlucosePayload(value, live: true, notification: notification)
        case OttaiConstants.charGlucoseHistory:
            handleGlucosePayload(value, live: false)
        case OttaiConstants.charCommand:
            commandReadOutstanding = false
            // Only a real command read confirms started/ended state. This is also
            // needed when a lifetime transaction consumes the reply below.
            OttaiRegistry.saveSensorStatus(sensorId, value.first.map { Int($0) } ?? -1)
            if let transaction = lifetimeTransaction {
                let status = value.first.map { Int($0) } ?? -1
                if transaction.mode != .activation, status != 3 {
                    commandStatus = status
                    failLifetimeOperation("The sensor stopped reporting an active state during the lifetime request. No activation was sent."); return
                }
                if transaction.mode == .activation, status >= 3 {
                    commandStatus = status
                    failLifetimeOperation("The sensor is no longer inactive. No activation was sent."); return
                }
            }
            if var transaction = lifetimeTransaction,
               transaction.stage == .freshStatus || transaction.stage == .finalStatus {
                guard lifetimeContextIsCurrent() else { failLifetimeOperation("The account, sensor or Bluetooth session changed."); return }
                let status = value.first.map { Int($0) } ?? -1
                commandStatus = status
                let effect = transaction.status(status)
                lifetimeTransaction = transaction
                runLifetimeEffect(effect)
                return
            }
            if actStep == .globalCmdGate {
                let status = value.first.map { Int($0) } ?? -1
                commandStatus = status
                guard !activationHasStarted, status >= 0, status < 3, activationContextIsCurrent() else {
                    failActivation("The sensor is not confirmed inactive. No factory parameters were written.")
                    return
                }
                if let preparation = OttaiRegistry.loadPreparationCheckpoint(sensorId), !preparation.materialsSaved,
                   preparation.bindAttempted || preparation.storedMaterials {
                    actStep = .none
                    prepareFreshSensorMaterials()
                } else { buildGlobalActivationWrites() }
            } else if actStep == .serverCmdGate {
                handleServerCmdGate(value.first.map { Int($0) } ?? -1)
            } else {
                handleCommandStatus(value.first.map { Int($0) } ?? -1)
            }
        case OttaiConstants.charSoftwareVersion:
            let raw = OttaiCloudClient.softwareRevision(value)
            trace("BLE firmware sensor=%{public}@ version=%{public}@ step=%{public}@",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .info,
                  sensorId, raw.isEmpty ? "missing" : raw, "\(actStep)")
            if actStep == .globalFirmware {
                if preparingSyaiFactory {
                    if OttaiPreparation.minor(raw) == nil, OttaiRegistry.loadPreparationCheckpoint(sensorId) == nil {
                        // Cached keys for an older Syai revision keep the existing local flow.
                        syaiLegacyFirmwareValidated = true
                        preparingSyaiFactory = false
                        actStep = .none
                        startActivationWrites()
                        return
                    }
                    guard saveSyaiPreparationFirmware(raw) else { return }
                    globalActivationFirmware = raw
                    actStep = .globalCmdGate
                    readChar(OttaiConstants.charCommand)
                    return
                }
                let candidate = preparingCNFactory ? OttaiGlobalContract.preparationBindVersion(raw) : OttaiGlobalActivation.bindFirmware(raw)
                guard activationContextIsCurrent(), let version = candidate,
                      !preparingCNFactory || OttaiCNPreparation.firmwareMinor(version) != nil else {
                    failActivation("The Bluetooth firmware version is missing or unsupported. No factory parameters were written.")
                    return
                }
                if var preparation = OttaiRegistry.loadPreparationCheckpoint(sensorId) {
                    if preparation.liveFirmware.isEmpty {
                        if preparation.storedMaterials, preparation.materialsSaved,
                           !OttaiGlobalContract.preparationVersionMatches(sensor: materials.deviceVersion, cloud: raw) {
                            failActivation("The cached factory materials do not match the live firmware. Retry preparation to refresh its metadata."); return
                        }
                        guard let live = OttaiGlobalContract.preparationBindVersion(raw) else {
                            failActivation("The live firmware revision is malformed. No factory parameters were written."); return
                        }
                        preparation.liveFirmware = live
                        guard OttaiRegistry.savePreparationCheckpoint(preparation) else {
                            failActivation("Could not checkpoint the live firmware. No factory parameters were written."); return
                        }
                    } else if !OttaiGlobalContract.preparationVersionMatches(sensor: preparation.liveFirmware, cloud: raw) {
                        failActivation("The live sensor firmware differs from its prepared materials. No factory parameters were written."); return
                    }
                }
                globalActivationFirmware = version
                // This is flushed with the command checkpoint before activation,
                // so a post-kill bind never falls back to stale cloud firmware.
                OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: sensorId, version: version)
                actStep = .globalCmdGate
                readChar(OttaiConstants.charCommand)
            } else if actStep == .serverFirmware { handleServerFirmware(value) }
        case OttaiConstants.charMaxActiveTime:
            handleMaxActiveRead(value)
        default:
            break
        }
    }

    func parseDeviceAuthParam(_ v: [UInt8]) {
        guard v.count >= 68 else { return }
        deviceParamIndex = Int(v[0])
        deviceParamTime = Array(v[1 ..< 4])
        devicePubX = Array(v[4 ..< 36])
        devicePubY = Array(v[36 ..< 68])
    }

    func handleAuthSign(_ value: [UInt8]) {
        let authFlagHex = OttaiCrypto.bytesToHex(value)
        if serverActivating && authKeys == nil {
            guard usesLegacySyaiServerActivation || (deviceTimeBytes.count == 4 && lastAuthDevHex.count == 136 && value.count == 32) else {
                giveUpServerActivation("The fresh sensor authentication fields have invalid lengths."); return
            }
            requestCgmAuthVerify(authDevHex: lastAuthDevHex, authFlagHex: authFlagHex)
            return
        }
        let verified = verifyDeviceSign(value)
        if OttaiRegistry.loadPreparationCheckpoint(sensorId) != nil && !verified {
            rotateAwayFromWrongSensor()
            return
        }
        writeAppParam()
    }

    @discardableResult
    func verifyDeviceSign(_ deviceSign: [UInt8]) -> Bool {
        guard let keys = authKeys, deviceParamIndex >= 0, deviceParamIndex < keys.count else { return false }
        let ok = OttaiBleAuth.verifyDeviceSign(
            deviceSign: deviceSign,
            authKeyHex: OttaiCrypto.bytesToHex(keys[deviceParamIndex]),
            macHex: OttaiCrypto.bytesToHex(macBytes),
            devPubX: devicePubX, devPubY: devicePubY, devTime: deviceParamTime)
        // The result is not reliable in the original app, so we only log it. But when
        // the login then also fails, a failed verify points to a wrong physical sensor.
        lastVerifyFailed = !ok
        trace("device sign verify=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, ok.description)
        return ok
    }

    func writeAppParam() {
        if let host = serverAuthHostBytes, !host.isEmpty {
            authStep = .writeAppParam
            writeChar(OttaiConstants.charAuthAppParam, host)
            return
        }
        guard let keys = authKeys, !keys.isEmpty else {
            // Fresh sensor: no stored key to sign with. The param write still carries our ECDH
            // public key so the sensor can decrypt the session; only the sign write (which needs
            // a stored key) is skipped — the param ack derives the session instead.
            let kp = OttaiBleAuth.generateKeyPair()
            appKeyPair = kp
            appTime3 = OttaiBleAuth.appTime3(deviceTimeBytes)
            appIndex = 0
            let param = OttaiBleAuth.appAuthParameter(selectedIndex: 0, time3: appTime3, pubX: kp.pubX, pubY: kp.pubY)
            authStep = .writeAppParam
            writeChar(OttaiConstants.charAuthAppParam, param)
            return
        }
        let kp = OttaiBleAuth.generateKeyPair()
        appKeyPair = kp
        appTime3 = OttaiBleAuth.appTime3(deviceTimeBytes)
        appIndex = Int.random(in: 0 ..< keys.count)
        let param = OttaiBleAuth.appAuthParameter(selectedIndex: appIndex, time3: appTime3, pubX: kp.pubX, pubY: kp.pubY)
        authStep = .writeAppParam
        writeChar(OttaiConstants.charAuthAppParam, param)
    }

    func handleWriteAck(uuid: String) {
        if uuid == OttaiConstants.charHistoryRequest { return }
        if authStep == .writeAppParam, uuid == OttaiConstants.charAuthAppParam {
            if let serverFlag = serverAuthFlagBytes, !serverFlag.isEmpty {
                authStep = .writeAppSign
                writeChar(OttaiConstants.charAuthSign, serverFlag)
                return
            }
            guard let keys = authKeys, let kp = appKeyPair else {
                // Fresh sensor: no stored key to sign with and no server material. The sign
                // write only proves ownership to a sensor that already knows us, so skip it
                // and derive the session straight from ECDH instead of stalling forever.
                deriveLocalSessionForFreshSensor()
                authStep = .done
                guard !sessionKeyHex.isEmpty else {
                    recoverAndReconnect("auth complete; session=FAILED — no session key derived")
                    return
                }
                phase = .streaming
                trace("auth complete; session ok (no-key local auth)", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
                readChar(OttaiConstants.charCommand)
                return
            }
            let sign = OttaiBleAuth.authSignHex(authKeyHex: OttaiCrypto.bytesToHex(keys[appIndex]),
                                                macHex: OttaiCrypto.bytesToHex(macBytes),
                                                pubX: kp.pubX, pubY: kp.pubY, time3: appTime3)
            authStep = .writeAppSign
            writeChar(OttaiConstants.charAuthSign, sign)
            return
        }
        if authStep == .writeAppSign, uuid == OttaiConstants.charAuthSign {
            if serverAuthFlagBytes != nil {
                serverAuthHostBytes = nil
                serverAuthFlagBytes = nil
                authStep = .done
                sessionKeyHex = ""
                if usesLegacySyaiServerActivation {
                    readServerFirmware()
                } else {
                    trace("server login answer written; waiting for service rebinding before reading the fresh sensor state", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
                    afterDelay(2.5) { [weak self] in self?.requestPreparationRediscovery() }
                }
                return
            }
            deriveSession()
            authStep = .done
            if sessionKeyHex.isEmpty {
                recoverAndReconnect("auth complete; session=FAILED — no session key derived")
                return
            }
            phase = .streaming
            reportSensorSessionIfNeeded()
            lastVerifyFailed = false
            wrongSensorStrikes = 0
            rejectedIdentifiersLock.lock()
            rejectedPeripheralIdentifiers.removeAll()
            rejectedIdentifiersLock.unlock()
            trace("auth complete; session ok", log: log, category: ConstantsLog.categoryCGMOttai, type: .info)
            OttaiRegistry.ensureSensorRecord(sensorId: sensorId, address: deviceAddress ?? "", displayName: OttaiConstants.defaultDisplayName)
            // The command byte tells the true state: 0..2 = activate, 3 = stream,
            // 4 or more = the sensor has ended.
            // Fresh status comes before the durable preparation firmware gate.
            readChar(OttaiConstants.charCommand)
            return
        }
        if uuid == OttaiConstants.charMaxActiveTime, var transaction = lifetimeTransaction {
            guard lifetimeContextIsCurrent() else { failLifetimeOperation("The account, sensor or Bluetooth session changed."); return }
            let effect = transaction.acknowledged()
            lifetimeTransaction = transaction
            runLifetimeEffect(effect)
            return
        }
        if actStep == .globalM8 {
            advanceGlobalActivation(acknowledgedUUID: uuid)
        } else if actStep.isServer {
            advanceServerActivation(acknowledgedUUID: uuid)
        } else if actStep != .none {
            advanceActivation(acknowledgedUUID: uuid)
        }
    }

    func deriveSession() {
        guard let kp = appKeyPair else { return }
        sessionKeyHex = OttaiBleAuth.deriveSessionKey(devPubX: devicePubX, devPubY: devicePubY, ourPrivate: kp.privateKey) ?? ""
        lastDerivedSessionHex = sessionKeyHex
        trace("session key derived len=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, "\(sessionKeyHex.count)")
    }

    /// Fresh sensors never receive stored keys or server material, so the ownership
    /// writes are skipped. Derive the session key straight from ECDH so the synthetic
    /// activation writes have something to encrypt with on this very connection.
    func deriveLocalSessionForFreshSensor() {
        if appKeyPair == nil {
            guard !devicePubX.isEmpty, !devicePubY.isEmpty else { return }
            appKeyPair = OttaiBleAuth.generateKeyPair()
        }
        deriveSession()
    }

}
