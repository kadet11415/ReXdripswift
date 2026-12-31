//
//  OttaiCloudClient+Crypto.swift
//  xdrip
//
//  WS-5 mechanical split of OttaiCloudClient.swift (no behavior change).
//  Static stored properties, nested types and the private String/CharacterSet
//  extensions stay in the main file; moved members are internal.
//
//  cgmAuth (V3 Active_Auth), parse + decrypt, sensor key get/save.
//

import CryptoKit
import Foundation
import os

extension OttaiCloudClient {
    // MARK: - cgmAuth (V3 Active_Auth)
    static func cgmAuthVerify(mac: String, authDevHex: String, authFlagHex: String) -> V3AuthMaterial? {
        guard requireCurrentGlobalSession() else { return nil }
        let canonical = OttaiConstants.canonicalSensorId(mac)
        if canonical.isEmpty { lastFailure = CloudFailure(text: "verify requires mac"); return nil }
        let paramStr = authDevHex.uppercased()
        let shaInfo = authFlagHex.uppercased()
        let answer: [String: Any]?
        if isSyai {
            answer = OttaiSyaiClient.cgmAuthVerify(mac: canonical, paramStr: paramStr, shaInfo: shaInfo)
        } else {
            let apiBase = base()
            let profile = activeProfile(apiBase)
            let ts = now()
            let sign = cgmAuthVerifySign(profile, deviceId: requestDeviceId(profile), timestampMillis: ts, mac: canonical, paramStr: paramStr, shaInfo: shaInfo)
            let body: [String: Any] = ["mac": canonical, "paramStr": paramStr, "shaInfo": shaInfo, "sign": sign, "timestamp": String(ts)]
            answer = httpPostJson(apiBase + OttaiConstants.epCgmAuthVerify, json(body), headers(ts: ts, apiBase: apiBase, profileOverride: profile), timeoutMs: 60_000)
        }
        guard let resp = answer else { return nil }
        let data = dataObject(resp)
        let answeredMac = OttaiConstants.canonicalSensorId(str(data, "mac"))
        if !answeredMac.isEmpty, answeredMac != canonical {
            lastFailure = CloudFailure(text: "cgmAuth/verify answered for a different sensor")
            return nil
        }
        let mat = V3AuthMaterial(authHost: str(data, "auth"), authFlag: str(data, "shaInfo"), keyB: str(data, "kb"),
                                 cf: str(data, "cf"), d: str(data, "d"), c: str(data, "c"))
        if !mat.ok, lastFailure == nil { lastFailure = CloudFailure(text: "cgmAuth/verify gave no auth answer") }
        return mat.ok ? mat : nil
    }

    // MARK: - parse + decrypt
    static func parseDeviceResp(_ resp: [String: Any], requireKeyA: Bool = true) -> DeviceResp? {
        guard let data = dataObject(resp) else {
            // A refusal without a device record still carries a biz code (e.g.
            // AppDevice_OutOfProduceTime). Remember it: the fetch path decides
            // whether the code is a status it can work around.
            let code = str(resp, "code")
            NSLog("OTTAI-DEBUG-RAW parseDeviceResp: data nil, code=%@, setFailure=%@",
                  code, (!code.isEmpty && !code.caseInsensitiveEquals("OK")) ? "yes" : "no")
            if !code.isEmpty, !code.caseInsensitiveEquals("OK") {
                // Some bind-variant answers carry the biz code without a msg; falling back to
                // the code keeps displayText (and the refusal checks) meaningful.
                let message = str(resp, "msg")
                lastFailure = CloudFailure(text: message.isEmpty ? code : message, code: code)
            }
            return nil
        }
        let vo = (data["cgmDeviceRespVO"] as? [String: Any]) ?? data
        let mvo = (data["cgmDeviceMethodVO"] as? [String: Any]) ?? vo
        let keyA = str(vo, "keyA")
        if requireKeyA && keyA.isEmpty { return nil }
        func pick(_ key: String) -> String {
            let m = str(mvo, key)
            if !m.isEmpty { return m }
            let v = str(vo, key)
            return v.isEmpty ? str(data, key) : v
        }
        func pickTime(_ key: String) -> Int64 { let m = longLoose(mvo, key); return m != 0 ? m : longLoose(vo, key) }
        let device = DeviceResp(
            mac: str(vo, "mac"), keyA: keyA, method: pick("method"), coefficient: pick("coefficient"),
            produceTime: longLoose(vo, "produceTime"), methodUpdateTime: pickTime("methodUpdateTime"), coeffUpdateTime: pickTime("coeffUpdateTime"),
            activeTime: longLoose(vo, "activeTime"), activeExpireTime: longLoose(vo, "activeExpireTime"),
            preheatPeriodTime: longLoose(vo, "preheatPeriodTime"), retainTime: longLoose(vo, "retainTime"),
            deviceVersion: str(vo, "deviceVersion"), deviceId: Int(longLoose(vo, "id")),
            gracePeriodTime: longLoose(vo, "gracePeriodTime"),
            calibrationValueK: Double(pick("calibrationValueK")), calibrationValueB: Double(pick("calibrationValueB"))
        )
        trace("cloud sensor settings sensor=%{public}@ firmware=%{public}@ calibrationK=%{public}@ calibrationB=%{public}@",
              log: log, category: ConstantsLog.categoryCGMOttai, type: .info,
              device.mac, device.deviceVersion.isEmpty ? "missing" : device.deviceVersion,
              device.calibrationK.map { String($0) } ?? "missing", device.calibrationB.map { String($0) } ?? "missing")
        return device
    }

    /// Decrypt the sensor keys from the cloud answer with the account secret key.
    static func toMaterials(mac: String, resp: DeviceResp) -> OttaiRegistry.DeviceMaterials? {
        let secret = OttaiRegistry.loadGlucoseSecretKey()
        if secret.isEmpty { return nil }
        let canonical = OttaiConstants.canonicalSensorId(mac)
        guard let keyAPlain = OttaiCrypto.decryptKeyA(base64KeyA: resp.keyA, glucoseSecretKey: secret, produceTime: String(resp.produceTime), mac: canonical) else { return nil }
        if OttaiCrypto.parseAuthKeys(keyAPlain) == nil { return nil }
        let methodPlain = resp.method.isEmpty ? "" : (OttaiCrypto.decryptMethod(base64Method: resp.method, glucoseSecretKey: secret, methodUpdateTime: String(resp.methodUpdateTime), mac: canonical) ?? "")
        let coeffPlain = resp.coefficient.isEmpty ? "" : (OttaiCrypto.decryptCoefficient(base64Coeff: resp.coefficient, glucoseSecretKey: secret, coeffUpdateTime: String(resp.coeffUpdateTime), mac: canonical) ?? "")
        // WS-3: the donor redaction contract (SyaiWireRedactionTests) masks the
        // MAC to its last two bytes and keeps factory coefficients out of the
        // user-exportable log; the count is not sensitive.
        trace("cloud factory coefficients sensor=%{public}@ coefficients_count=%{public}d",
              log: log, category: ConstantsLog.categoryCGMOttai, type: .info,
              SyaiRedact.mac(canonical), coeffPlain.isEmpty ? 0 : coeffPlain.components(separatedBy: ",").count)
        return OttaiRegistry.DeviceMaterials(
            keyAHex: keyAPlain,
            method: OttaiMethodDefaults.resolve(method: methodPlain, coefficient: coeffPlain),
            coefficient: coeffPlain,
            activeTimeMs: normalizeOttaiActiveTimeMs(resp.activeTime),
            deviceVersion: resp.deviceVersion,
            deviceId: resp.deviceId,
            activeExpireTimeMs: resp.activeExpireTime,
            retainTimeMs: resp.retainTime,
            preheatPeriodMs: resp.preheatPeriodTime,
            gracePeriodMs: resp.gracePeriodTime,
            calibrationValueK: resp.calibrationValueK, calibrationValueB: resp.calibrationValueB
        )
    }

    // MARK: - get and save the keys of one sensor (same as fetchOttaiMaterials in JugglucoNG)
    /// After login, get the keys for [cloudId] and save them. Order: saved keys -> an open
    /// bind after a server activation -> check by mac -> the sensor bound to the account ->
    /// a short bind and unbind (old Syai / Global sensor). A new V3 sensor is never bound
    /// before activation: it gets `.readyForServerActivation`. Not on the main thread.
    static func fetchAndSaveMaterials(cloudId: String, requestedContext: OttaiAccountContext? = nil) -> MaterialsOutcome {
        guard requireCurrentGlobalSession() else { return .failed }
        let context = requestedContext ?? OttaiRegistry.accountContext()
        func isCurrent() -> Bool { OttaiRegistry.isCurrent(context) }
        let canonical = OttaiConstants.canonicalSensorId(cloudId)
        if canonical.isEmpty || !isCurrent() { return .failed }
        func preparationAllowsFetch() -> Bool {
            guard OttaiRegistry.hasPreparationCheckpoint(canonical) else { return true }
            // A checkpoint that will not load is garbage — never block the fetch on it.
            guard let preparation = OttaiRegistry.loadPreparationCheckpoint(canonical) else { return true }
            trace("preparation checkpoint: %{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info,
                  "sensor=\(canonical) confirmedStartMs=\(preparation.confirmedStartMs) cpApi=\(preparation.apiBase) cpUser=\(preparation.userID) ctxApi=\(context.apiBase) ctxUser=\(context.userId)")
            // confirmedStartMs > 0 means this preparation physically activated the sensor, so it is
            // authoritative: a fetch from a different account/region must not clobber it. An
            // unconfirmed preparation (confirmedStartMs == 0) is only intent — the sensor was never
            // physically activated — so it must never block the fetch. Otherwise the cloud V3
            // bootstrap that resumes the activation can never run: fetch blocked -> bootstrapPending
            // never set -> entry mode .blocked -> activation never starts to confirm the checkpoint.
            if preparation.confirmedStartMs > 0,
               preparation.apiBase != context.apiBase || preparation.userID != context.userId {
                lastFailure = CloudFailure(text: "This sensor is prepared and confirmed for another account or region. Resume Start using its original account; cloud linking does not confirm physical activation.")
                return false
            }
            return true
        }
        guard preparationAllowsFetch() else { return .failed }
        if OttaiRegistry.loadPendingBind(canonical) == 0,
           materialsReadyForSetup(OttaiRegistry.loadMaterials(sensorId: canonical), apiBase: context.apiBase,
                                  profile: activeProfile(context.apiBase)) { return .saved }
        func save(_ materials: OttaiRegistry.DeviceMaterials) -> MaterialsOutcome {
            guard isCurrent(), preparationAllowsFetch() else { return .failed }
            var m = materials
            if let preparation = OttaiRegistry.loadPreparationCheckpoint(canonical) {
                m.activeTimeMs = preparation.confirmedStartMs
            }
            return materialsAreComplete(m) && OttaiRegistry.saveMaterials(sensorId: canonical, m) ? .saved : .failed
        }

        if let materials = boundSensorMaterials(canonical),
           materialsReadyForSetup(materials, apiBase: context.apiBase, profile: activeProfile(context.apiBase)) {
            let outcome = save(materials)
            if outcome == .saved, materials.activeTimeMs > 0 {
                OttaiRegistry.clearPendingBind(canonical)
                OttaiRegistry.clearActivationCheckpoint(canonical)
                OttaiRegistry.setActivationAttempted(canonical, false)
                OttaiRegistry.saveActivationStatus(canonical, nil)
            }
            return outcome
        }

        let pendingBindAtMs = OttaiRegistry.loadPendingBind(canonical)
        if pendingBindAtMs > 0 {
            guard let checkpoint = OttaiRegistry.loadActivationCheckpoint(canonical), checkpoint.confirmed,
                  checkpoint.apiBase == context.apiBase, checkpoint.userID == context.userId else {
                lastFailure = CloudFailure(text: "A previous activation is not confirmed for this account. No bind or repeat activation was attempted.")
                return .failed
            }
            guard isCurrent(), preparationAllowsFetch(), let m = bindAfterServerActivation(mac: canonical, deviceVersion: serverActivationBindVersion(canonical), activatedAtMs: pendingBindAtMs, requestedContext: context) else { return .failed }
            let outcome = save(m)
            if outcome == .saved { OttaiRegistry.clearPendingBind(canonical); OttaiRegistry.clearActivationCheckpoint(canonical) }
            return outcome
        }

        var firstFailure: CloudFailure?
        func remember() { if firstFailure == nil { firstFailure = lastFailure } }

        if let v = validateForSetup(mac: canonical) {
            if !v.device.keyA.isEmpty, let m = toMaterials(mac: canonical, resp: v.device), m.authKeys != nil {
                if activeProfile(base()) == .globalPhone, m.activeTimeMs <= 0 {
                    guard isCurrent(), let binding = bindState(mac: canonical), isCurrent() else { return .failed }
                    if case .other = binding {
                        lastFailure = CloudFailure(text: "Another sensor remains linked to this account. Finish using it and release it explicitly before starting a new sensor.", code: bizAlreadyBinding)
                        return .failed
                    }
                    do { try OttaiGlobalActivation.preflight(materials: m) }
                    catch { lastFailure = CloudFailure(text: error.localizedDescription); return .failed }
                }
                return save(m)
            }
            if v.requiresV3Bind {
                // Maybe already started and bound, e.g. by the official app.
                if let m = boundSensorMaterials(canonical) { return save(m) }
                guard isCurrent(), let binding = bindState(mac: canonical), isCurrent() else { return .failed }
                if case .other = binding {
                    lastFailure = CloudFailure(text: "Another sensor is still linked to this account. Release it explicitly before starting the new sensor.", code: bizAlreadyBinding)
                    return .failed
                }
                OttaiRegistry.setV3CredentialBootstrapPending(canonical, true)
                // An old Activate tap must not start the sensor; the user taps again.
                OttaiRegistry.setActivationAttempted(canonical, false)
                lastFailure = nil
                return .readyForServerActivation
            }
        }
        // AppDevice_OutOfProduceTime: the server's produce-time window for this sensor has passed.
        // That is a status, not a verdict: the firmware cmd byte decides whether the sensor can still
        // activate (JugglucoNG force-activates exactly this case). For a fresh sensor with no stored
        // materials and nothing bound, arm the server-assisted activation instead of failing, so the
        // BLE cmd-byte gate gets to make the call. This also covers the case where the expired
        // validation response carried no device record at all.
        if (lastFailure?.code ?? "").caseInsensitiveEquals(bizOutOfProduceTime) {
            let boundNow = boundSensorMaterials(canonical)
            let savedReady = materialsReadyForSetup(OttaiRegistry.loadMaterials(sensorId: canonical), apiBase: context.apiBase, profile: activeProfile(context.apiBase))
            trace("fetch: OutOfProduceTime gate inputs: lastFailureAfter=%{public}@ pendingBind=%{public}@ boundMaterials=%{public}@ savedMaterialsReady=%{public}@",
                  log: log, category: ConstantsLog.categoryCGMOttai, type: .info,
                  lastFailure?.code ?? "nil",
                  String(OttaiRegistry.loadPendingBind(canonical)),
                  boundNow == nil ? "nil" : "present(authKeys=\(boundNow?.authKeys != nil))",
                  String(savedReady))
        }
        if (lastFailure?.code ?? "").caseInsensitiveEquals(bizOutOfProduceTime),
           OttaiRegistry.loadPendingBind(canonical) == 0,
           boundSensorMaterials(canonical) == nil,
           !materialsReadyForSetup(OttaiRegistry.loadMaterials(sensorId: canonical), apiBase: context.apiBase, profile: activeProfile(context.apiBase)) {
            trace("fetch: OutOfProduceTime on fresh sensor; deferring to BLE cmd-byte gate: %{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, "sensor=\(canonical)")
            OttaiRegistry.setV3CredentialBootstrapPending(canonical, true)
            OttaiRegistry.setActivationAttempted(canonical, false)
            lastFailure = nil
            return .readyForServerActivation
        }
        remember()

        if let m = boundSensorMaterials(canonical) { return save(m) }
        remember()

        // Never perform an automatic temporary bind/unbind using the native Global account.
        // Its read-only materials flow must be used, preserving the live sensor's binding.
        if isCurrent(), preparationAllowsFetch(), activeProfile(base()) != .globalPhone,
           let version = materialBindDeviceVersion(selectedDeviceVersion: nil, failureCode: firstFailure?.code),
           let resp = bindForMaterials(mac: canonical, deviceVersion: version),
           let m = toMaterials(mac: canonical, resp: resp), m.authKeys != nil {
            return save(m)
        }
        if lastFailure == nil { lastFailure = firstFailure }
        return .failed
    }

    /// From the V3 check, or from the firmware (the transmitter saves it there).
    static func serverActivationBindVersion(_ sensorId: String) -> String {
        OttaiRegistry.loadLastValidatedDeviceVersion(sensorId: sensorId) ?? OttaiRegistry.loadMaterials(sensorId: sensorId).deviceVersion
    }
}
