//
//  OttaiCloudClient+Account.swift
//  xdrip
//
//  WS-5 mechanical split of OttaiCloudClient.swift (no behavior change).
//  Static stored properties, nested types and the private String/CharacterSet
//  extensions stay in the main file; moved members are internal.
//
//  Identity/signature, login, bind, unbind/list, account binding, website API, fresh-sensor preparation.
//

import CryptoKit
import Foundation
import os

extension OttaiCloudClient {
    // MARK: - identity / signature
    static func sessionIdentity(_ profile: OttaiRegistry.SessionProfile) -> ApiIdentity {
        switch profile {
        case .cnPhone: return ApiIdentity(appName: phoneAppName, packageName: phonePkg)
        case .globalPhone: return ApiIdentity(appName: OttaiGlobalContract.appName, packageName: OttaiGlobalContract.packageName, fullDeviceID: true)
        case .globalPhoneLegacy: return ApiIdentity(appName: OttaiGlobalContract.legacyAppName, packageName: OttaiGlobalContract.packageName, fullDeviceID: true)
        case .watch: return ApiIdentity(appName: watchAppName, packageName: watchPkg)
        }
    }

    static func md5Hex(_ s: String) -> String {
        // The cloud signs with MD5. CryptoKit returns a digest sequence; keep the previous
        // lowercase hex string format.
        Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    static func signForProfile(_ profile: OttaiRegistry.SessionProfile, deviceId: String, ts: Int64, _ args: String...) -> String {
        let identity = sessionIdentity(profile)
        return md5Hex(identity.appName + identity.deviceId(deviceId) + String(ts) + args.joined() + seed)
    }

    static func cgmAuthVerifySign(_ profile: OttaiRegistry.SessionProfile, deviceId: String, timestampMillis: Int64, mac: String, paramStr: String, shaInfo: String) -> String {
        let identity = sessionIdentity(profile)
        return md5Hex(identity.appName + identity.deviceId(deviceId) + mac.uppercased() + paramStr.uppercased() + shaInfo.uppercased() + String(timestampMillis) + seed)
    }

    static func globalAuthInfoSign(deviceID: String, timestampMillis: Int64, mac: String) -> String {
        md5Hex(seed + OttaiGlobalContract.legacyAppName + deviceID + mac.uppercased() + String(timestampMillis) + seed)
    }

    static func activeProfile(_ apiBase: String, stored: OttaiRegistry.SessionProfile = OttaiRegistry.loadSessionProfile()) -> OttaiRegistry.SessionProfile {
        if apiBase == OttaiConstants.apiBaseGlobal {
            return stored == .globalPhone || stored == .globalPhoneLegacy ? stored : .watch
        }
        if apiBase == OttaiConstants.apiBase { return stored == .cnPhone ? .cnPhone : .watch }
        return .watch
    }

    static func requestDeviceId(_ profile: OttaiRegistry.SessionProfile) -> String {
        switch profile {
        case .cnPhone: return OttaiRegistry.loadCnHeaderDeviceId()
        case .globalPhone: return OttaiRegistry.loadOrCreateGlobalHeaderDeviceId()
        case .globalPhoneLegacy: return OttaiRegistry.loadLegacyGlobalHeaderDeviceId()
        case .watch: return OttaiRegistry.loadOrCreateDeviceId()
        }
    }

    static func headers(ts: Int64, apiBase: String, authorizationOverride: String? = nil, profileOverride: OttaiRegistry.SessionProfile? = nil) -> [String: String] {
        let token = authorizationOverride ?? OttaiRegistry.loadAccessToken()
        let profile = profileOverride ?? activeProfile(apiBase)
        let deviceId = requestDeviceId(profile)
        if profile == .globalPhone {
            return OttaiGlobalContract.headers(deviceID: deviceId, timestamp: ts, accessToken: token, deviceModel: OttaiCloudUploader.deviceModel)
        }
        if profile == .globalPhoneLegacy {
            return OttaiGlobalContract.legacyHeaders(deviceID: deviceId, timestamp: ts, accessToken: token, deviceModel: OttaiCloudUploader.deviceModel)
        }
        if profile == .cnPhone {
            var h = cnPhoneHeaders(deviceId: deviceId, accessToken: token, timestamp: ts, traceId: UUID().uuidString)
            if token.isEmpty { h.removeValue(forKey: "Authorization") }
            return h
        }
        let identity = sessionIdentity(.watch)
        let offsetSec = TimeZone.current.secondsFromGMT()
        var h: [String: String] = [
            "appName": identity.appName,
            "versionName": "1.1.0",
            "versionCode": "244301",
            "packageName": identity.packageName,
            "ua": "Android_Watch_Ottai_Arc",
            "timezone": String(offsetSec),
            "timeZoneName": TimeZone.current.identifier,
            "language": Locale.current.language.languageCode?.identifier ?? "en",
            "traceId": "trace_testtest",
            "timestamp": String(ts),
            "country": "zh_CN",
            "deviceId": identity.deviceId(deviceId),
        ]
        // The China server only accepts China IPs. Send a fake one, but ONLY to that server.
        if apiBase == OttaiConstants.apiBase {
            h["X-Forwarded-For"] = OttaiConstants.cnForwardIp
            h["X-Real-IP"] = OttaiConstants.cnForwardIp
            h["CF-Connecting-IP"] = OttaiConstants.cnForwardIp
            h["True-Client-IP"] = OttaiConstants.cnForwardIp
        }
        if !token.isEmpty { h["Authorization"] = token }
        return h
    }

    static func cnPhoneHeaders(deviceId: String, accessToken: String, timestamp: Int64, traceId: String) -> [String: String] {
        let identity = sessionIdentity(.cnPhone)
        return [
            "User-Agent": "Dart/3.8 (dart:io)",
            "ua": "Android",
            "deviceId": identity.deviceId(deviceId),
            "applicationType": "ottai_main",
            "appName": identity.appName,
            "versionCode": "263121",
            "country": "CN",
            "language": "zh",
            "timezone": "28800",
            "packageName": identity.packageName,
            "productModel": "MB",
            "unit": "mmol_L",
            "timeZoneName": "Asia/Shanghai",
            "deviceModel": "SM-A205FN",
            "versionName": "1.55.0",
            "X-Forwarded-For": OttaiConstants.cnForwardIp,
            "X-Real-IP": OttaiConstants.cnForwardIp,
            "CF-Connecting-IP": OttaiConstants.cnForwardIp,
            "True-Client-IP": OttaiConstants.cnForwardIp,
            "timestamp": String(timestamp),
            "traceId": traceId,
            "Authorization": accessToken,
        ]
    }

    static func now() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    static func base() -> String { OttaiRegistry.loadApiBase() }

    /// Tokens issued to WATCH/ottai-seas cannot be upgraded by changing a header.
    /// Keep their saved Bluetooth keys; only an explicit sign-in creates the new session.
    static func requireCurrentGlobalSession() -> Bool {
        guard base() == OttaiConstants.apiBaseGlobal else { return true }
        guard activeProfile(base()) == .globalPhone, isSignedIn else {
            lastFailure = CloudFailure(text: "Sign in to Ottai Global again in Account. This version uses the updated Global phone session; saved sensor Bluetooth keys and history are kept.",
                code: "AuthFailed_TokenInvalid", stage: "Global sign-in required")
            return false
        }
        return true
    }

    static func normalizePhone(_ raw: String) -> String {
        var d = raw.filter { $0.isNumber }
        if d.count == 13 && d.hasPrefix("86") { d = String(d.dropFirst(2)) }
        if d.count == 14 && d.hasPrefix("0086") { d = String(d.dropFirst(4)) }
        return d
    }

    // MARK: - login
    static func getApiToken(apiBase: String = base(), authorizationOverride: String? = nil, profileOverride: OttaiRegistry.SessionProfile? = nil) -> String? {
        let ts = now()
        let profile = profileOverride ?? activeProfile(apiBase)
        let deviceId = requestDeviceId(profile)
        let sig = signForProfile(profile, deviceId: deviceId, ts: ts)
        let resp = httpGet(apiBase + OttaiConstants.epApiToken, ["signature": sig], headers(ts: ts, apiBase: apiBase, authorizationOverride: authorizationOverride, profileOverride: profile))
        return str(resp, "data").nilIfEmpty
    }

    static func requestSmsCode(phone: String, phoneCode: String = "86") -> String? {
        let profile = OttaiRegistry.SessionProfile.cnPhone
        guard let apiToken = getApiToken(apiBase: OttaiConstants.apiBase, authorizationOverride: "", profileOverride: profile) else {
            lastFailure = CloudFailure(text: "apiToken failed"); return nil
        }
        let ts = now()
        let deviceId = requestDeviceId(profile)
        let ph = normalizePhone(phone)
        let body: [String: Any] = [
            "phoneCode": phoneCode, "phone": ph, "apiToken": apiToken, "smsType": 1,
            "signature": signForProfile(profile, deviceId: deviceId, ts: ts, ph, apiToken),
        ]
        let resp = httpPostJson(OttaiConstants.apiBase + OttaiConstants.epSmsCode, json(body), headers(ts: ts, apiBase: OttaiConstants.apiBase, authorizationOverride: "", profileOverride: profile))
        return str(resp, "data").nilIfEmpty
    }

    static func smsLogin(phone: String, code: String, requestId: String, phoneCode: String = "86") -> LoginResult? {
        let profile = OttaiRegistry.SessionProfile.cnPhone
        let ts = now()
        let deviceId = requestDeviceId(profile)
        let ph = normalizePhone(phone)
        let body: [String: Any] = [
            "phoneCode": phoneCode, "phone": ph, "validCode": code, "requestId": requestId,
            "signature": signForProfile(profile, deviceId: deviceId, ts: ts, requestId, ph, code),
        ]
        guard let resp = httpPostJson(OttaiConstants.apiBase + OttaiConstants.epSmsLogin, json(body), headers(ts: ts, apiBase: OttaiConstants.apiBase, authorizationOverride: "", profileOverride: profile)),
              let data = dataObject(resp) else { return nil }
        let result = LoginResult(userId: str(data, "userId"), accessToken: mobileAccessToken(data), glucoseSecretKey: str(data, "glucoseSecretKey"))
        if result.ok {
            OttaiRegistry.saveApiBase(OttaiConstants.apiBase)
            OttaiRegistry.saveSessionProfile(profile)
            OttaiRegistry.saveAccessToken(result.accessToken)
            OttaiRegistry.saveGlucoseSecretKey(result.glucoseSecretKey)
            OttaiRegistry.saveUserId(result.userId)
        }
        return result
    }

    /// A login never inherits an earlier stored token. Only an explicit web-token override is allowed.
    static func passwordLogin(account: String, password: String, base baseUrl: String = OttaiConstants.apiBaseGlobal, authorizationOverride: String? = nil) -> LoginResult? {
        finishMobileLogin(nativePasswordLogin(account: account, password: password, base: baseUrl, authorization: authorizationOverride ?? ""), apiBase: baseUrl)
    }

    static func nativePasswordLogin(account: String, password: String, base baseUrl: String, authorization: String) -> Result<LoginResult, CloudFailure> {
        let acct = account.trimmingCharacters(in: .whitespaces)
        guard !acct.isEmpty, !password.isEmpty else { return .failure(CloudFailure(text: "Account/password required.")) }
        let profile = OttaiRegistry.SessionProfile.watch
        let deviceId = requestDeviceId(profile)
        let tokenTs = now()
        let tokenReply = httpGetResult(baseUrl + OttaiConstants.epApiToken,
            ["signature": signForProfile(profile, deviceId: deviceId, ts: tokenTs)],
            headers(ts: tokenTs, apiBase: baseUrl, authorizationOverride: authorization, profileOverride: profile))
        if let failure = tokenReply.failure { return .failure(failure) }
        guard let apiToken = str(tokenReply.body, "data").nilIfEmpty else { return .failure(CloudFailure(text: "Mobile apiToken failed.")) }
        let ts = now()
        let body: [String: Any] = ["account": acct, "username": acct, "userName": acct, "password": password, "apiToken": apiToken,
            "signature": signForProfile(profile, deviceId: deviceId, ts: ts, apiToken, acct, password)]
        let reply = httpPostJsonResult(baseUrl + OttaiConstants.epAccountLogin, json(body),
            headers(ts: ts, apiBase: baseUrl, authorizationOverride: authorization, profileOverride: profile))
        if let failure = reply.failure { return .failure(failure) }
        guard let data = dataObject(reply.body) else { return .failure(CloudFailure(text: "Mobile login returned no account data.")) }
        let result = OttaiLoginFlow.mobileLogin(data)
        return result.ok ? .success(result) : .failure(CloudFailure(text: "Mobile login returned incomplete credentials."))
    }

    static func finishMobileLogin(_ reply: Result<LoginResult, CloudFailure>, apiBase: String) -> LoginResult? {
        switch reply {
        case .failure(let failure): lastFailure = failure; return nil
        case .success(let result):
            guard result.ok else { lastFailure = CloudFailure(text: "Mobile login returned incomplete credentials."); return nil }
            OttaiRegistry.saveApiBase(apiBase)
            OttaiRegistry.saveSessionProfile(.watch)
            OttaiRegistry.saveAccessToken(result.accessToken)
            OttaiRegistry.saveGlucoseSecretKey(result.glucoseSecretKey)
            OttaiRegistry.saveUserId(result.userId)
            lastFailure = nil
            return result
        }
    }

    static func logout() {
        if isSyai {
            OttaiSyaiClient.logout()
        } else if base() != OttaiConstants.apiBaseGlobal || activeProfile(base()) == .globalPhone {
            _ = httpPostJson(base() + OttaiConstants.epLogout, "{}", headers(ts: now(), apiBase: base()))
        }
        OttaiRegistry.clearAccountSession()
        OttaiRegistry.saveAccountLogin(nil)
        OttaiRegistry.saveCloudUploadStatus(nil)
    }

    // MARK: - device validate / bind
    static func validateForSetup(mac: String, send: OttaiGlobalContract.Send? = nil) -> DeviceValidation? {
        let canonical = OttaiConstants.canonicalSensorId(mac)
        if canonical.isEmpty { return nil }
        let apiBase = base()
        guard requireCurrentGlobalSession() else { return nil }
        // Syai checks every sensor with V3, as the Syai Tag app does.
        if isSyai {
            trace("validateForSetup: Syai V3 validate mac=%{public}@ base=%{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info, canonical, apiBase)
            guard let resp = OttaiSyaiClient.validateDeviceByMacV3(mac: canonical),
                  let device = parseDeviceResp(resp, requireKeyA: false) else { return nil }
            OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: canonical, version: device.deviceVersion)
            return DeviceValidation(device: device, requiresV3Bind: device.keyA.isEmpty)
        }
        let ts = now()
        let profile = activeProfile(apiBase)
        let deviceId = requestDeviceId(profile)
        if profile == .globalPhone {
            // Global's November 2026 phone contract uses V3 even when the sensor
            // has no keyA yet. Do not fall back to the retired M8/watch identity.
            // 1.53.5 (JugglucoNG 76bdeb6e0): V3 additionally carries productModel=M8.
            var v3Headers = headers(ts: ts, apiBase: apiBase, profileOverride: profile)
            v3Headers["productModel"] = "M8"
            let request = OttaiGlobalContract.Request(method: "POST", url: apiBase + OttaiConstants.epValidateByMacV3,
                body: ["mac": canonical, "signature": signForProfile(profile, deviceId: deviceId, ts: ts, canonical)],
                headers: v3Headers)
            let reply = preparationSend(request, send: send)
            let device = reply.body.flatMap { parseDeviceResp($0, requireKeyA: false) }
            let macMatches = device.map { OttaiConstants.canonicalSensorId($0.mac) == canonical } ?? false
            // AppDevice_OutOfProduceTime is a status: the sensor's produce-time window has passed.
            // It is not a hard error. The firmware cmd byte is the authority on whether the sensor can
            // still activate (JugglucoNG force-activates exactly this case), so a parsed device record
            // must survive this code instead of failing the whole validation.
            let outOfProduce = (reply.failure?.code ?? "").caseInsensitiveEquals(bizOutOfProduceTime)
            if outOfProduce { OttaiRegistry.setWarrantyExpired(canonical, true) }
            trace("validateForSetup V3: %{public}@", log: log, category: ConstantsLog.categoryCGMOttai, type: .info,
                  "sensor=\(canonical) outOfProduce=\(outOfProduce) parsedDevice=\(device != nil) macMatches=\(macMatches) keyAEmpty=\(device.map { $0.keyA.isEmpty } ?? true) firmware=\(device?.deviceVersion ?? "?")")
            guard (reply.failure == nil || outOfProduce), let device = device, macMatches else {
                if lastFailure == nil { lastFailure = CloudFailure(text: "The Global server returned no matching sensor metadata.", stage: "New sensor validation (V3)") }
                return nil
            }
            OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: canonical, version: device.deviceVersion)
            return DeviceValidation(device: device, requiresV3Bind: device.keyA.isEmpty)
        }
        let resp = httpGet(apiBase + OttaiConstants.epValidateByMac,
                           ["mac": canonical, "signature": signForProfile(profile, deviceId: deviceId, ts: ts, canonical)],
                           headers(ts: ts, apiBase: apiBase, profileOverride: profile))
        if let resp = resp, let device = parseDeviceResp(resp) {
            return DeviceValidation(device: device, requiresV3Bind: false)
        }
        let v2Failure = lastFailure
        guard shouldTryValidateV3(apiBase: apiBase, profile: profile, v2FailureCode: v2Failure?.code ?? "") else { return nil }
        let v3Ts = now()
        let body: [String: Any] = ["mac": canonical, "signature": signForProfile(profile, deviceId: deviceId, ts: v3Ts, canonical)]
        guard let v3 = httpPostJson(apiBase + OttaiConstants.epValidateByMacV3, json(body), headers(ts: v3Ts, apiBase: apiBase, profileOverride: profile)),
              let device = parseDeviceResp(v3, requireKeyA: false) else {
            if (lastFailure?.code ?? "").isEmpty, v2Failure != nil { lastFailure = v2Failure }
            return nil
        }
        OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: canonical, version: device.deviceVersion)
        return DeviceValidation(device: device, requiresV3Bind: device.keyA.isEmpty)
    }

    /// China only, when V2 asks for a newer app. (Syai always uses V3, see validateForSetup.)
    static func shouldTryValidateV3(apiBase: String, profile: OttaiRegistry.SessionProfile, v2FailureCode: String) -> Bool {
        apiBase == OttaiConstants.apiBase && profile == .cnPhone && v2FailureCode.caseInsensitiveEquals(bizUpgradeVersion)
    }

    static func bindRequestBody(mac: String, deviceVersion: String, userId: String?, activeTime: Int64, contract: BindContract) -> [String: Any] {
        var body: [String: Any] = ["mac": mac, "deviceType": "cgm", "deviceVersion": deviceVersion, "activeTime": activeTime]
        if let userId = userId, !userId.isEmpty { body["userId"] = userId }
        if contract == .v3 { body["newBindType"] = 2 }
        if contract == .globalM8 { body["newBindType"] = 1 }
        return body
    }

    static func bind(mac: String, deviceVersion: String, userId: String) -> DeviceResp? {
        bind(mac: mac, deviceVersion: deviceVersion, userId: userId,
             contract: activeProfile(base()) == .globalPhone ? .v3 : .legacy)
    }

    static func bind(mac: String, deviceVersion: String, userId: String?, contract: BindContract, activeTimeMs: Int64? = nil) -> DeviceResp? {
        guard requireCurrentGlobalSession() else { return nil }
        let canonical = OttaiConstants.canonicalSensorId(mac)
        if canonical.isEmpty || deviceVersion.isEmpty { lastFailure = CloudFailure(text: "bind requires mac and deviceVersion"); return nil }
        if isSyai {
            let resp = OttaiSyaiClient.bindV3(mac: canonical, deviceVersion: deviceVersion.trimmingCharacters(in: .whitespaces), activeTimeMs: activeTimeMs ?? now())
            return resp.flatMap { parseDeviceResp($0) }
        }
        if contract == .v3 && (userId?.isEmpty ?? true) { lastFailure = CloudFailure(text: "bindV3 requires a signed-in session (userId)"); return nil }
        let ts = now()
        let activeMs = activeTimeMs ?? ts
        let body = bindRequestBody(mac: canonical, deviceVersion: deviceVersion.trimmingCharacters(in: .whitespaces), userId: userId,
                                   activeTime: contract == .v3 ? activeMs / 1000 : activeMs, contract: contract)
        let endpoint = contract == .v3 ? OttaiConstants.epBindV3 : OttaiConstants.epBind
        guard let resp = httpPostJson(base() + endpoint, json(body), headers(ts: ts, apiBase: base())) else { return nil }
        return parseDeviceResp(resp)
    }

    static func materialBindDeviceVersion(apiBase: String, selectedDeviceVersion: String?, failureCode: String?) -> String? {
        if let sel = selectedDeviceVersion?.trimmingCharacters(in: .whitespaces), !sel.isEmpty { return sel }
        if !(failureCode?.caseInsensitiveEquals(bizOutOfProduceTime) ?? false) { return nil }
        if OttaiRegion.isSyaiFamily(apiBase) { return syaiMaterialBindDeviceVersion }
        if apiBase == OttaiConstants.apiBaseGlobal { return globalMaterialBindDeviceVersion }
        return nil
    }

    static func materialBindDeviceVersion(selectedDeviceVersion: String?, failureCode: String?) -> String? {
        materialBindDeviceVersion(apiBase: base(), selectedDeviceVersion: selectedDeviceVersion, failureCode: failureCode)
    }

    static func bindForMaterials(mac: String, deviceVersion: String, historicalActiveTimeMs: Int64 = 0) -> DeviceResp? {
        let canonical = OttaiConstants.canonicalSensorId(mac)
        let userId = OttaiRegistry.loadUserId()
        guard let resp = bind(mac: canonical, deviceVersion: deviceVersion.trimmingCharacters(in: .whitespaces), userId: userId, contract: .legacy) else { return nil }
        let bindFailure = lastFailure
        usleep(temporaryUnbindDelayMs * 1000)
        _ = unbind(mac: canonical, headerOverride: nil)
        lastFailure = bindFailure
        return sanitizeTemporaryBindResponse(resp, historicalActiveTimeMs: historicalActiveTimeMs)
    }

    static func sanitizeTemporaryBindResponse(_ response: DeviceResp, historicalActiveTimeMs: Int64) -> DeviceResp {
        var r = response
        r.activeTime = historicalActiveTimeMs > 0 ? historicalActiveTimeMs : 0
        return r
    }

    // MARK: - Explicit fresh-sensor preparation (no activation command)
    /// Port of ctqvva/JugglucoNG@91fed63ffb83b5b002186a8574b4af696c3839f9
    /// OtaClient.verifySensor/bindMaterials + FirmwareSession.savePreparedMaterials.
    /// Explicit Start and read-only Fetch use the same current Global phone identity.
    /// The caller still owns physical BLE identity, command-state checks and durable intent.
    static func checkActivationBootstrap(mac: String, requestedContext: OttaiAccountContext,
                                         send: OttaiGlobalContract.Send? = nil, stillAuthorized: () -> Bool = { true }) -> Bool {
        let canonical = OttaiConstants.canonicalSensorId(mac)
        guard (stillAuthorized() && preparationContextIsCurrent(requestedContext)), OttaiConstants.looksLikeMac(canonical) else { return false }
        let ts = now(), profile = activeProfile(requestedContext.apiBase)
        let deviceId = requestDeviceId(profile)
        let capturedHeaders = headers(ts: ts, apiBase: requestedContext.apiBase,
                                      authorizationOverride: OttaiRegistry.loadAccessToken(), profileOverride: profile)
        guard stillAuthorized(), preparationContextIsCurrent(requestedContext) else { return false }
        let request = OttaiGlobalContract.Request(method: "POST", url: requestedContext.apiBase + OttaiConstants.epValidateByMacV3,
            body: ["mac": canonical, "signature": signForProfile(profile, deviceId: deviceId, ts: ts, canonical)],
            headers: capturedHeaders)
        let reply = preparationSend(request, send: send)
        // A secure gateway 500 is not evidence that the sensor is invalid or that
        // activation was attempted. Keep the exact failed stage in a safe diagnostic.
        // AppDevice_OutOfProduceTime: the server's produce-time window for this sensor has
        // passed. That is a status, not a verdict (JugglucoNG force-activates exactly this
        // case): the firmware cmd byte still decides whether the sensor can activate. Arm the
        // bootstrap and let the activation chain proceed; the bind version is recovered from
        // the firmware read later, so a missing device record here must not stop preparation.
        if let failure = reply.failure,
           failure.code.caseInsensitiveEquals(bizOutOfProduceTime) {
            OttaiRegistry.setWarrantyExpired(canonical, true)
            OttaiRegistry.setV3CredentialBootstrapPending(canonical, true)
            return true
        }
        if let failure = reply.failure {
            let gateway500 = requestedContext.apiBase == OttaiConstants.apiBaseGlobal
                && failure.httpStatus == 500
                && failure.code.caseInsensitiveCompare("NET_SECURITY_SYSTEM_ERROR") == .orderedSame
            lastFailure = CloudFailure(
                text: gateway500
                    ? "Ottai Global rejected the V3 check (HTTP 500 / NET_SECURITY_SYSTEM_ERROR). No binding or activation was sent. Sign in again under Account for the updated Global phone session; if it persists, report this exact stage and code."
                    : failure.text,
                code: failure.code, httpStatus: failure.httpStatus,
                stage: "New sensor validation (V3)", origin: failure.origin)
            return false
        }
        guard (stillAuthorized() && preparationContextIsCurrent(requestedContext)),
              let body = reply.body, let device = parseDeviceResp(body, requireKeyA: false),
              OttaiConstants.canonicalSensorId(device.mac) == canonical,
              OttaiGlobalContract.preparationBindVersion(device.deviceVersion) != nil else {
            if lastFailure == nil { lastFailure = CloudFailure(text: "The fresh sensor check returned no matching firmware metadata.") }
            return false
        }
        OttaiRegistry.saveLastValidatedDeviceVersion(sensorId: canonical, version: device.deviceVersion)
        OttaiRegistry.setV3CredentialBootstrapPending(canonical, true)
        return true
    }

    /// Called only AFTER cloud-auth writeback and a fresh inactive BLE status read.
    /// willBind must durably mark the attempt immediately before the single POST. A failed
    /// preliminary GET does not consume the bind attempt. On recovery, true permits GET
    /// reconciliation only. This function never saves a fake activation time.
    static func prepareActivationMaterials(mac: String, liveFirmware: String,
                                           requestedContext: OttaiAccountContext, bindAlreadyAttempted: Bool,
                                           send: OttaiGlobalContract.Send? = nil, stillAuthorized: () -> Bool = { true },
                                           willBind: () -> Bool = { true }) -> OttaiRegistry.DeviceMaterials? {
        let result = prepareActivationMaterialsResult(mac: mac, liveFirmware: liveFirmware,
            requestedContext: requestedContext, bindAlreadyAttempted: bindAlreadyAttempted,
            send: send, stillAuthorized: stillAuthorized, willBind: willBind)
        lastFailure = result.operation.failure
        return result.operation.value
    }

    /// Carry the actual POST outcome to the BLE owner. A failed lookup alone is
    /// never evidence that an earlier bind was refused.
    static func prepareActivationMaterialsResult(mac: String, liveFirmware: String,
                                                  requestedContext: OttaiAccountContext, bindAlreadyAttempted: Bool,
                                                  send: OttaiGlobalContract.Send? = nil, stillAuthorized: () -> Bool = { true },
                                                  willBind: () -> Bool = { true }) -> PreparationResult {
        var bindRejected = false
        let operation = perform {
            prepareActivationMaterialsImpl(mac: mac, liveFirmware: liveFirmware,
                requestedContext: requestedContext, bindAlreadyAttempted: bindAlreadyAttempted,
                send: send, stillAuthorized: stillAuthorized, willBind: willBind,
                onBindRejected: { bindRejected = true })
        }
        return PreparationResult(operation: operation, bindRejected: operation.value == nil && bindRejected)
    }

    static func prepareActivationMaterialsImpl(mac: String, liveFirmware: String,
                                                        requestedContext: OttaiAccountContext, bindAlreadyAttempted: Bool,
                                                        send: OttaiGlobalContract.Send?, stillAuthorized: () -> Bool,
                                                        willBind: () -> Bool, onBindRejected: () -> Void) -> OttaiRegistry.DeviceMaterials? {
        let canonical = OttaiConstants.canonicalSensorId(mac)
        guard (stillAuthorized() && preparationContextIsCurrent(requestedContext)), OttaiConstants.looksLikeMac(canonical),
              let version = OttaiGlobalContract.preparationBindVersion(liveFirmware),
              !OttaiRegistry.loadGlucoseSecretKey().isEmpty else { return nil }
        // Capture one account's wire credentials, then recheck its generation. Later requests
        // must never reload a replacement account's token/profile for this fixed regional URL.
        let capturedHeaders = headers(ts: now(), apiBase: requestedContext.apiBase,
                                      authorizationOverride: OttaiRegistry.loadAccessToken(),
                                      profileOverride: activeProfile(requestedContext.apiBase))
        guard stillAuthorized(), preparationContextIsCurrent(requestedContext) else { return nil }
        func requestHeaders(_ timestamp: Int64) -> [String: String] {
            var result = capturedHeaders
            result["timestamp"] = String(timestamp)
            result["traceId"] = UUID().uuidString
            return result
        }
        func matching(_ body: [String: Any]?) -> OttaiRegistry.DeviceMaterials? {
            guard let body, let device = parseDeviceResp(body),
                  OttaiConstants.canonicalSensorId(device.mac) == canonical,
                  OttaiGlobalContract.preparationVersionMatches(sensor: liveFirmware, cloud: device.deviceVersion),
                  var materials = toMaterials(mac: canonical, resp: device), materialsAreComplete(materials),
                  (stillAuthorized() && preparationContextIsCurrent(requestedContext)) else { return nil }
            // bindV3 echoes activeTime=now even though the physical sensor is still inactive.
            materials.activeTimeMs = 0
            return materials
        }
        func bound() -> RequestResult {
            let ts = now()
            return preparationSend(.init(method: "GET", url: requestedContext.apiBase + OttaiConstants.epGetBindDevice,
                headers: requestHeaders(ts)), send: send)
        }
        let before = bound()
        guard (stillAuthorized() && preparationContextIsCurrent(requestedContext)), before.failure == nil, let beforeBody = before.body else { return nil }
        if let materials = matching(beforeBody) { return materials }
        guard (try? OttaiAccountSensors.snapshot(current: .init(body: beforeBody, failure: nil), history: nil)) != nil else {
            lastFailure = CloudFailure(text: "The account binding response is incomplete. No binding or activation was attempted.")
            return nil
        }
        // Do not replace another sensor or rebind a mismatching/incomplete result for this one.
        let data = dataObject(before.body)
        let vo = data?["cgmDeviceRespVO"] as? [String: Any] ?? data
        let existing = OttaiConstants.canonicalSensorId(str(vo, "mac"))
        guard existing.isEmpty else {
            lastFailure = CloudFailure(text: existing == canonical
                ? "The account's sensor materials do not match this live firmware. Preparation remains unfinished."
                : "Another sensor is linked to this account. Release it explicitly before starting a new sensor.",
                code: existing == canonical ? "" : bizAlreadyBinding)
            return nil
        }
        guard !bindAlreadyAttempted else {
            lastFailure = CloudFailure(text: "A previous credential binding is not confirmed. No binding or activation was repeated.")
            return nil
        }
        guard (stillAuthorized() && preparationContextIsCurrent(requestedContext)) else { return nil }
        let ts = now()
        let body = bindRequestBody(mac: canonical, deviceVersion: version, userId: requestedContext.userId,
                                   activeTime: ts / 1000, contract: .v3)
        guard stillAuthorized(), preparationContextIsCurrent(requestedContext), willBind(),
              stillAuthorized(), preparationContextIsCurrent(requestedContext) else {
            lastFailure = CloudFailure(text: "The credential binding intent could not be saved or was cancelled. No binding was sent.")
            return nil
        }
        let reply = preparationSend(.init(method: "POST", url: requestedContext.apiBase + OttaiConstants.epBindV3,
            body: body, headers: requestHeaders(ts)), send: send)
        guard (stillAuthorized() && preparationContextIsCurrent(requestedContext)) else { return nil }
        if reply.failure == nil, let materials = matching(reply.body) { return materials }
        let bindFailure = reply.failure
        if bindFailure?.isExplicitBindRefusal == true { onBindRejected() }
        // Token errors stop immediately. A lost response is reconciled without a second POST.
        guard bindFailure?.requiresSignIn != true else { return nil }
        let after = bound()
        guard (stillAuthorized() && preparationContextIsCurrent(requestedContext)) else { return nil }
        if after.failure == nil, let materials = matching(after.body) { return materials }
        lastFailure = bindFailure ?? after.failure ?? CloudFailure(text: "Credential binding did not return matching sensor materials. No activation was sent.")
        return nil
    }

    static func preparationContextIsCurrent(_ context: OttaiAccountContext) -> Bool {
        let supported = context.apiBase == OttaiConstants.apiBaseGlobal
            ? activeProfile(context.apiBase) == .globalPhone
            : context.apiBase == OttaiConstants.apiBase && activeProfile(context.apiBase) == .cnPhone
        guard supported, !context.userId.isEmpty, !OttaiRegistry.loadAccessToken().isEmpty,
              OttaiRegistry.isCurrent(context) else {
            lastFailure = CloudFailure(text: "The activation account changed or its supported phone sign-in is missing.")
            return false
        }
        return true
    }

    /// GET /ota/upgradeVersion/judge — JugglucoNG's prepareImage probe: does the server want
    /// the sensor to OTA-upgrade before it will accept the bind/validate? Diagnostic call:
    /// the offer is logged, not acted on yet.
    static func judgeOta(mac: String, firmware: String, requestedContext: OttaiAccountContext,
                         send: OttaiGlobalContract.Send? = nil) -> CloudFailure? {
        let canonical = OttaiConstants.canonicalSensorId(mac)
        guard OttaiConstants.looksLikeMac(canonical) else { return CloudFailure(text: "bad mac", code: "bad_mac") }
        let ts = now(), profile = activeProfile(requestedContext.apiBase)
        let deviceId = requestDeviceId(profile)
        let capturedHeaders = headers(ts: ts, apiBase: requestedContext.apiBase,
                                      authorizationOverride: OttaiRegistry.loadAccessToken(), profileOverride: profile)
        let request = OttaiGlobalContract.Request(method: "GET",
            url: requestedContext.apiBase + OttaiConstants.epOtaJudge,
            query: ["mac": canonical, "deviceVersion": firmware, "deviceType": "cgm"],
            body: nil, headers: capturedHeaders)
        let reply = preparationSend(request, send: send)
        if let failure = reply.failure {
            NSLog("OTTAI-DEBUG-RAW ota judge %@ failed code=%@ text=%@", firmware, failure.code, failure.text)
            return failure
        }
        guard let body = reply.body else { return CloudFailure(text: "empty judge body", code: "ota_response") }
        let data = (body["data"] as? [String: Any]) ?? (body["result"] as? [String: Any]) ?? [:]
        let required = (data["requiredUpgrade"] as? Bool) ?? false
        let allowed = (data["allowUpgrade"] as? Bool) ?? false
        let url = (data["downloadUrl"] as? String) ?? ""
        NSLog("OTTAI-DEBUG-RAW ota judge %@ required=%d allowed=%d url=%@",
              firmware, required ? 1 : 0, allowed ? 1 : 0, url.isEmpty ? "none" : url)
        return nil
    }

    static func preparationSend(_ request: OttaiGlobalContract.Request, send: OttaiGlobalContract.Send?) -> RequestResult {
        let reply: RequestResult
        if let send { reply = send(request) }
        else if request.method == "GET" { reply = httpGetResult(request.url, request.query, request.headers) }
        else if request.method == "PUT" { reply = httpPutJsonResult(request.url, json(request.body ?? [:]), request.headers) }
        else { reply = httpPostJsonResult(request.url, json(request.body ?? [:]), request.headers) }
        lastFailure = reply.failure
        return reply
    }

    /// Fetch keys for this sensor before activation.
    /// After a lost bind response, only read the saved keys from the server.
    static func prepareMaterials(mac: String, version: String, allowBind: Bool,
                                 requestedContext: OttaiAccountContext? = nil,
                                 stillAuthorized: @escaping () -> Bool = { true },
                                 willBind: @escaping () -> Bool = { true }) -> PreparationResult {
        let id = OttaiConstants.canonicalSensorId(mac)
        func cancelled() -> PreparationResult {
            PreparationResult(operation: .init(value: nil, failure: CloudFailure(
                text: "The preparation account or Bluetooth session changed. No further binding was sent.")), bindRejected: false)
        }
        func authorized() -> Bool {
            stillAuthorized() && (requestedContext.map { OttaiRegistry.isCurrent($0) } ?? true)
        }
        func operation() -> PreparationResult {
            guard authorized() else { return cancelled() }
            // The guarded production path checks the existing binding first. A new
            // sensor must never replace another sensor implicitly, and a failed GET
            // cannot consume or authorize a binding attempt.
            if requestedContext != nil, allowBind {
                let state = perform { bindState(mac: id) }
                guard authorized(), let binding = state.value else {
                    return PreparationResult(operation: .init(value: nil, failure: state.failure), bindRejected: false)
                }
                switch binding {
                case .other:
                    return PreparationResult(operation: .init(value: nil, failure: CloudFailure(
                        text: "Another sensor is linked to this account. Release it explicitly before starting a new sensor.",
                        code: bizAlreadyBinding)), bindRejected: false)
                case .thisSensor:
                    return recoverPreparation(version: version, bind: nil, lookup: {
                        perform { authorized() ? boundSensorMaterials(id) : nil }
                    })
                case .unbound: break
                }
            }
            let bindOperation: (() -> OperationResult<OttaiRegistry.DeviceMaterials?>)? = allowBind ? {
                perform {
                    guard authorized(), willBind(), authorized() else {
                        lastFailure = cancelled().operation.failure
                        return nil
                    }
                    let response = isSyai
                        ? OttaiSyaiClient.bindForPreparation(mac: id, firmware: version).flatMap { parseDeviceResp($0) }
                        : bind(mac: id, deviceVersion: version, userId: OttaiRegistry.loadUserId(), contract: .v3)
                    guard authorized(), let response = response,
                          OttaiConstants.canonicalSensorId(response.mac) == id else { return nil }
                    return toMaterials(mac: id, resp: response)
                }
            } : nil
            let result = recoverPreparation(version: version, bind: bindOperation, lookup: {
                perform { authorized() ? boundSensorMaterials(id) : nil }
            })
            return authorized() ? result : cancelled()
        }
        if let requestedContext, OttaiRegion.isSyaiFamily(requestedContext.apiBase) {
            return OttaiSyaiClient.withPreparationContext(requestedContext, stillAuthorized: stillAuthorized,
                operation: operation) ?? cancelled()
        }
        return operation()
    }

    static func recoverPreparation(version: String,
                                   bind: (() -> OperationResult<OttaiRegistry.DeviceMaterials?>)?,
                                   lookup: () -> OperationResult<OttaiRegistry.DeviceMaterials?>) -> PreparationResult {
        func ready(_ materials: OttaiRegistry.DeviceMaterials?) -> PreparationResult? {
            guard var materials = materials, materials.authKeys != nil,
                  OttaiPreparation.versionMatches(version, materials.deviceVersion) else { return nil }
            // A bind time does not prove when the sensor started.
            materials.activeTimeMs = 0
            return PreparationResult(operation: OperationResult(value: materials, failure: nil), bindRejected: false)
        }
        let bound = bind?()
        if let result = ready(bound?.value) { return result }
        let recovered = lookup()
        if let result = ready(recovered.value) { return result }
        let failure = bound?.failure ?? recovered.failure
            ?? CloudFailure(text: "preparation did not return matching sensor credentials")
        // A lookup error cannot prove that the earlier bind was refused.
        let rejected = bound?.value == nil && bound?.failure?.isExplicitBindRefusal == true
        return PreparationResult(operation: OperationResult(value: nil, failure: failure), bindRejected: rejected)
    }

    // MARK: - bind after a server-assisted activation
    /// The bind answer has keyA. If the bind fails (it may have worked on an earlier try),
    /// ask for the sensor bound to the account. The server takes activatedAtMs as the start.
    static func bindAfterServerActivation(mac: String, deviceVersion: String, activatedAtMs: Int64,
                                         requestedContext: OttaiAccountContext? = nil) -> OttaiRegistry.DeviceMaterials? {
        let context = requestedContext ?? OttaiRegistry.accountContext()
        guard activatedAtMs > 0, OttaiRegistry.isCurrent(context) else { return nil }
        let canonical = OttaiConstants.canonicalSensorId(mac)
        let contract: BindContract = activeProfile(base()) == .globalPhone || base() == OttaiConstants.apiBase ? .v3 : .legacy
        if let current = boundSensorMaterials(canonical), materialsAreComplete(current), OttaiRegistry.isCurrent(context) {
            return current
        }
        guard OttaiRegistry.isCurrent(context), let binding = bindState(mac: canonical), OttaiRegistry.isCurrent(context) else { return nil }
        if case .other = binding {
            lastFailure = CloudFailure(text: "Another sensor remains linked to this account. Release it explicitly, then fetch this already-activated sensor again.", code: bizAlreadyBinding)
            return nil
        }
        var m: OttaiRegistry.DeviceMaterials?
        if let resp = bind(mac: canonical, deviceVersion: deviceVersion, userId: OttaiRegistry.loadUserId(), contract: contract, activeTimeMs: activatedAtMs) {
            m = toMaterials(mac: canonical, resp: resp).flatMap { $0.authKeys != nil ? $0 : nil }
        }
        guard OttaiRegistry.isCurrent(context) else { return nil }
        if m == nil {
            let bindFailure = lastFailure
            m = boundSensorMaterials(canonical)
            if m == nil { lastFailure = bindFailure ?? lastFailure ?? CloudFailure(text: "the bind gave no keys") }
        }
        if let current = m, current.activeTimeMs <= 0 { m?.activeTimeMs = activatedAtMs }
        guard OttaiRegistry.isCurrent(context), let m, materialsAreComplete(m) else {
            if lastFailure == nil { lastFailure = CloudFailure(text: "Sensor credentials or glucose calculation materials are incomplete. Retry fetching this sensor without activating it again.") }
            return nil
        }
        return m
    }

    static func materialsAreComplete(_ materials: OttaiRegistry.DeviceMaterials) -> Bool {
        let coefficients = materials.coefficients
        let tokens = materials.method.components(separatedBy: CharacterSet.alphanumerics.inverted).filter { !$0.isEmpty }
        let indices = tokens.filter { $0.first == "C" }.map { Int($0.dropFirst()) }
        return materials.authKeys != nil && !materials.method.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !coefficients.isEmpty && coefficients.allSatisfy(\.isFinite)
            && coefficients.count == materials.coefficient.split(separator: ",", omittingEmptySubsequences: false).count
            && indices.allSatisfy { $0.map { $0 >= 0 && $0 < coefficients.count } ?? false }
    }

    static func materialsReadyForSetup(_ materials: OttaiRegistry.DeviceMaterials, apiBase: String, profile: OttaiRegistry.SessionProfile) -> Bool {
        guard materialsAreComplete(materials) else { return false }
        if apiBase == OttaiConstants.apiBaseGlobal, profile == .globalPhone, materials.activeTimeMs <= 0 {
            return (try? OttaiGlobalActivation.preflight(materials: materials)) != nil
        }
        return true
    }

    /// The keys of this sensor if it is the one bound to the account. On Syai, authInfo
    /// gives the keys like in the app; its values win over getBindDevice (as in SyaiKit).
    static func boundSensorMaterials(_ canonical: String) -> OttaiRegistry.DeviceMaterials? {
        guard var raw = bindDeviceResponse(), lastFailure == nil, var data = dataObject(raw) else { return nil }
        if let vo = data["cgmDeviceRespVO"] as? [String: Any] { data = vo }
        let boundId = OttaiConstants.canonicalSensorId(str(data, "mac"))
        guard !boundId.isEmpty, OttaiConstants.matchesCanonicalOrKnownNativeAlias(boundId, canonical) else { return nil }
        if isSyai, let auth = dataObject(OttaiSyaiClient.authInfo(mac: boundId)) {
            data.merge(auth.filter { !($0.value is NSNull) }) { _, fromAuthInfo in fromAuthInfo }
            raw = ["data": data]
        }
        guard let resp = parseDeviceResp(raw), let m = toMaterials(mac: boundId, resp: resp), m.authKeys != nil else { return nil }
        return m
    }

    /// GET deviceBind/getBindDevice, raw.
    static func bindDeviceResponse() -> [String: Any]? {
        guard requireCurrentGlobalSession() else { return nil }
        if isSyai { return OttaiSyaiClient.getBindDevice() }
        return httpGet(base() + OttaiConstants.epGetBindDevice, [:], headers(ts: now(), apiBase: base()))
    }

    /// The firmware text ends at the first zero byte.
    static func softwareRevision(_ bytes: [UInt8]) -> String {
        String(bytes: bytes.prefix { $0 != 0 }, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    /// "E2.0.3(V1.7.SH22601.3),STDRD" -> "V1.7.SH22601.3".
    static func deviceVersion(fromFirmware firmware: String) -> String {
        guard let open = firmware.firstIndex(of: "("),
              let close = firmware[open...].firstIndex(of: ")"),
              firmware.index(after: open) < close
        else { return firmware.trimmingCharacters(in: .whitespaces) }
        return String(firmware[firmware.index(after: open) ..< close])
    }

    // MARK: - unbind / list
    /// Uses only read-only sensor endpoints. Call on the serial cloud queue, not the main thread.
    static func accountSensors() -> Result<OttaiAccountSensorsSnapshot, Error> {
        guard requireCurrentGlobalSession() else {
            return .failure(OttaiAccountSensorsError(message: lastError, requiresSignIn: true))
        }
        let apiBase = base()
        let syai = isSyai
        let current: OttaiAccountSensors.Response
        if syai {
            let result = OttaiSyaiClient.getBindDeviceResult()
            current = .init(body: result.body, failure: result.failure?.displayText, requiresSignIn: result.failure?.requiresSignIn ?? false)
        } else {
            let result = httpGetResult(apiBase + OttaiConstants.epGetBindDevice, [:], headers(ts: now(), apiBase: apiBase))
            current = .init(body: result.body, failure: result.failure?.displayText, requiresSignIn: result.failure?.requiresSignIn ?? false)
        }
        if let failure = current.failure { return .failure(OttaiAccountSensorsError(message: failure, requiresSignIn: current.requiresSignIn)) }
        var history: OttaiAccountSensors.Response?
        if !syai {
            let result = httpGetResult(apiBase + OttaiConstants.epDeviceList, ["pageSize": "80", "pageNumber": "1"], headers(ts: now(), apiBase: apiBase))
            history = .init(body: result.body, failure: result.failure?.displayText, requiresSignIn: result.failure?.requiresSignIn ?? false)
        }
        return Result { try OttaiAccountSensors.snapshot(current: current, history: history) }
    }

    /// Read only the currently linked sensor. No keyA is required: a newly linked
    /// V3 sensor may not have any reusable Bluetooth keys in this response.
    /// Historical records must never be used to choose what to unlink.
    static func currentGlobalBinding(requestedContext: OttaiAccountContext,
                                     send: OttaiGlobalContract.Send? = nil) -> GlobalBindingLookup {
        guard requestedContext.apiBase == OttaiConstants.apiBaseGlobal,
              preparationContextIsCurrent(requestedContext) else { return .failed }
        let ts = now()
        let req = OttaiGlobalContract.Request(
            method: "GET", url: requestedContext.apiBase + OttaiConstants.epGetBindDevice,
            headers: headers(ts: ts, apiBase: requestedContext.apiBase))
        let reply = preparationSend(req, send: send)
        guard preparationContextIsCurrent(requestedContext), reply.failure == nil, let body = reply.body else {
            if lastFailure == nil {
                lastFailure = CloudFailure(text: "Could not verify the account's current sensor. No unlink request was sent.",
                                           stage: "Current account sensor")
            }
            return .failed
        }
        do {
            let snapshot = try OttaiAccountSensors.snapshot(
                current: .init(body: body, failure: nil), history: nil)
            guard let current = snapshot.sensors.first(where: { $0.boundToAccount }) else { return .unbound }
            return .bound(current.mac)
        } catch {
            lastFailure = CloudFailure(text: "The current account binding response was incomplete. No unlink request was sent.",
                                       stage: "Current account sensor")
            return .failed
        }
    }

    /// Exactly one user-confirmed PUT, surrounded by fresh read-only account checks.
    /// Does not touch local BLE keys, sensor IDs, activation or lifetime state.
    /// A failed/ambiguous PUT is reconciled by GET; it is never automatically repeated.
    static func releasePreviousGlobalBinding(oldMac: String, newMac: String,
                                             requestedContext: OttaiAccountContext,
                                             send: OttaiGlobalContract.Send? = nil) -> GlobalUnbindOutcome {
        guard let old = OttaiAccountSensors.canonicalMAC(oldMac),
              let target = OttaiAccountSensors.canonicalMAC(newMac),
              requestedContext.apiBase == OttaiConstants.apiBaseGlobal,
              preparationContextIsCurrent(requestedContext) else { return .failed }
        guard old != target else { return .currentSensor }

        switch currentGlobalBinding(requestedContext: requestedContext, send: send) {
        case .unbound: return .alreadyUnbound
        case .bound(let linked):
            guard linked == old else { return .bindingChanged(linked) }
        case .failed: return .failed
        }

        // The account can be changed or logged out while the first GET is running.
        guard preparationContextIsCurrent(requestedContext) else { return .failed }
        let ts = now()
        let req = OttaiGlobalContract.Request(
            method: "PUT", url: requestedContext.apiBase + OttaiConstants.epUnbind,
            body: ["mac": old, "deviceType": "cgm", "unbindType": globalRetiredSensorUnbindType],
            headers: headers(ts: ts, apiBase: requestedContext.apiBase))
        let write = preparationSend(req, send: send)
        guard preparationContextIsCurrent(requestedContext) else { return .unverified }

        // Verify even if the PUT response was lost; no second mutation is attempted.
        let verified = currentGlobalBinding(requestedContext: requestedContext, send: send)
        switch verified {
        case .unbound: return .released
        case .bound(let linked):
            if linked == old {
                lastFailure = write.failure ?? CloudFailure(
                    text: "The server still lists the previous sensor as linked. Nothing else was changed.",
                    stage: "Unlink previous sensor")
                return .stillBound
            }
            return .bindingChanged(linked)
        case .failed:
            lastFailure = write.failure ?? lastFailure ?? CloudFailure(
                text: "The unlink response could not be verified. Recheck the account before trying again.",
                stage: "Unlink previous sensor")
            return .unverified
        }
    }

    static func unbind(mac: String) -> Bool { unbind(mac: mac, headerOverride: nil) }

    /// Syai: unbindType 10 = wear time over, 13 = ended early (SyaiUnbindReason).
    static func syaiUnbindType(materials: OttaiRegistry.DeviceMaterials, acceptedMaxActiveMs: Int64, nowMs: Int64) -> Int {
        let lifetime = OttaiConstants.expectedLifetimeMs(cloudActiveExpireMs: materials.activeExpireTimeMs, acceptedMaxActiveMs: acceptedMaxActiveMs)
        return materials.activeTimeMs > 0 && materials.activeTimeMs + lifetime <= nowMs ? 10 : 13
    }

    static func unbind(mac: String, headerOverride: ((Int64) -> [String: String])?) -> Bool {
        guard requireCurrentGlobalSession() else { return false }
        let canonical = OttaiConstants.canonicalSensorId(mac)
        if canonical.isEmpty { return false }
        if isSyai {
            let type = syaiUnbindType(materials: OttaiRegistry.loadMaterials(sensorId: canonical),
                                      acceptedMaxActiveMs: OttaiRegistry.loadAcceptedMaxActive(canonical), nowMs: now())
            return OttaiSyaiClient.unbind(mac: canonical, unbindType: type) != nil || (lastFailure?.code.caseInsensitiveEquals(bizEndUsing) ?? false)
        }
        let ts = now()
        // Keep the China route unchanged; Global must use a supported end reason,
        // including when the older read-only Fetch path offers an explicit unlink.
        let reason = base() == OttaiConstants.apiBaseGlobal ? globalRetiredSensorUnbindType : 0
        let body: [String: Any] = ["mac": canonical, "deviceType": "cgm", "unbindType": reason]
        let requestHeaders = headerOverride?(ts) ?? headers(ts: ts, apiBase: base())
        guard let resp = httpPutJson(base() + OttaiConstants.epUnbind, json(body), requestHeaders) else { return false }
        let bizCode = anyToString(resp["code"])
        return bizCode.isEmpty || bizCode == "200" || bizCode.caseInsensitiveEquals("OK") || bizCode.caseInsensitiveEquals(bizEndUsing)
    }

    static func getBindDevice() -> DeviceResp? {
        bindDeviceResponse().flatMap { parseDeviceResp($0) }
    }

    // MARK: - account binding (xDrip only)
    /// Nil when the server could not be asked (see lastFailure).
    static func bindState(mac: String) -> BindState? {
        guard let resp = bindDeviceResponse(), lastFailure == nil else { return nil }
        let data = dataObject(resp)
        let vo = (data?["cgmDeviceRespVO"] as? [String: Any]) ?? data
        let bound = OttaiConstants.canonicalSensorId(str(vo, "mac"))
        if bound.isEmpty { return .unbound }
        return OttaiConstants.matchesCanonicalOrKnownNativeAlias(bound, mac) ? .thisSensor(deviceId: Int(longLoose(vo, "id"))) : .other(bound)
    }

    /// Binds the sensor for good. The server takes activeTime as the sensor start, so it must be the real one.
    static func bindPermanently(mac: String, materials: OttaiRegistry.DeviceMaterials) -> Bool {
        guard materials.activeTimeMs > 0 else { lastFailure = CloudFailure(text: "activation time not known yet"); return false }
        let version = materials.deviceVersion.isEmpty ? syaiMaterialBindDeviceVersion : materials.deviceVersion
        _ = bind(mac: mac, deviceVersion: version, userId: OttaiRegistry.loadUserId(),
                 contract: activeProfile(base()) == .globalPhone ? .v3 : .legacy, activeTimeMs: materials.activeTimeMs)
        return lastFailure == nil
    }

    // MARK: - website API (email login and sign-up)
    static func isSyaiWeb(_ webBase: String) -> Bool { webBase.contains("syai") }

    static func webAppFor(_ webBase: String) -> String { isSyaiWeb(webBase) ? webAppSyai : webApp }

    static func webSign(_ parts: String...) -> String { md5Hex(parts.joined() + seed) }

    static func webHeaders(_ webBase: String, ts: Int64) -> [String: String] {
        if isSyaiWeb(webBase) {
            return ["appName": webAppSyai, "timestamp": String(ts), "deviceFingerprinting": webFingerprintSyai,
                    "country": "US", "region": "Americas", "ua": "Android", "versionCode": "5",
                    "traceId": "trace_\(ts)", "language": "en", "timezone": "-18000"]
        }
        return ["appName": webApp, "timestamp": String(ts), "deviceId": webDeviceId, "deviceFingerprinting": webFingerprint,
                "region": "Europe", "ua": "web", "versionCode": "253201", "traceId": "trace_\(ts)",
                "language": "en", "timezone": "0", "X-Canary-Mode": "OFF", "country": "RU"]
    }

    static func webEncrypt(_ plainJson: String) -> String {
        guard let out = OttaiCrypto.aesECB(.encrypt, key: Array(webAesKey.utf8), data: Array(plainJson.utf8), pkcs7Padded: true) else { return "" }
        return Data(out).base64EncodedString()
    }

    static func getWebApiToken(_ webBase: String) -> String? {
        for attempt in 0 ..< 2 {
            let ts = now()
            let reply = httpGetResult("\(webBase)/user/apiToken", ["signature": webSign(webAppFor(webBase), String(ts))], webHeaders(webBase, ts: ts))
            lastFailure = reply.failure
            if reply.failure == nil, let tok = str(reply.body, "data").nilIfEmpty { return tok }
            if attempt == 0 { usleep(900_000) }
        }
        return nil
    }

    static func webPostRetry(_ webBase: String, _ path: String, buildBody: (_ apiToken: String, _ ts: Int64) -> [String: Any]) -> [String: Any]? {
        for attempt in 0 ..< 5 {
            guard let apiToken = getWebApiToken(webBase) else { if lastFailure == nil { lastFailure = CloudFailure(text: "apiToken failed", stage: "Web API token") }; return nil }
            let ts = now()
            let reply = httpPostJsonResult("\(webBase)\(path)", json(buildBody(apiToken, ts)), webHeaders(webBase, ts: ts))
            lastFailure = reply.failure
            guard let resp = reply.body else { return nil }
            if !anyToString(resp["code"]).caseInsensitiveEquals("User_SignatureInvalid") { return reply.failure == nil ? resp : nil }
            if attempt < 4 { usleep(500_000) }
        }
        return nil
    }

    static func mailLogin(email: String, password: String, webBase: String = OttaiConstants.webBaseOttai) -> LoginResult? {
        let em = email.trimmingCharacters(in: .whitespaces)
        if em.isEmpty || password.isEmpty { lastFailure = CloudFailure(text: "email/password required"); return nil }
        if webBase == OttaiConstants.webBaseOttai { return globalMailLogin(email: em, password: password) }
        OttaiRegistry.clearAccountSession()
        if isSyaiWeb(webBase) { return OttaiSyaiClient.login(email: em, password: password) }
        let encInfo = webEncrypt(json(["username": em, "password": password]))
        guard let resp = webPostRetry(webBase, "/user/login/thirdLoginByPassword", buildBody: { apiToken, ts in
            ["uuid": UUID().uuidString.replacingOccurrences(of: "-", with: ""), "encryptInfo": encInfo, "apiToken": apiToken, "source": 5,
             "signature": webSign(webApp, webDeviceId, String(ts), apiToken, em, password)]
        }) else { return nil }
        return upgradeWebLogin(resp, password: password, webBase: webBase)
    }

    /// Global uses the official native email contract, not the legacy web-to-WATCH upgrade.
    static func globalMailLogin(email: String, password: String) -> LoginResult? {
        guard let requested = OttaiRegistry.beginGlobalLogin() else {
            lastFailure = CloudFailure(text: "Account region changed. Open Sign in again.", stage: "Global sign-in"); return nil
        }
        let owner = OttaiRegistry.loadOrCreateGlobalHeaderDeviceId()
        let reply = OttaiGlobalContract.authenticate(email: email, password: password, deviceID: owner,
            deviceModel: OttaiCloudUploader.deviceModel, send: { request in
                if request.method == "GET" { return httpGetResult(request.url, request.query, request.headers) }
                return httpPostJsonResult(request.url, json(request.body ?? [:]), request.headers)
            })
        switch reply {
        case .failure(let failure): lastFailure = failure; return nil
        case .success(let login):
            guard OttaiRegistry.commitGlobalLogin(login, email: email, requested: requested) else {
                lastFailure = CloudFailure(text: "Account or region changed. Sign in again.", stage: "Global sign-in"); return nil
            }
            lastFailure = nil
            return login
        }
    }

    static func sendMail(email: String, type: String = "SIGN_UP", webBase: String = OttaiConstants.webBaseOttai) -> String? {
        let em = email.trimmingCharacters(in: .whitespaces)
        guard let resp = webPostRetry(webBase, "/user/mail/sendMail", buildBody: { apiToken, ts in
            ["type": type, "isSend": 1, "email": em, "apiToken": apiToken, "signature": webSign(webAppFor(webBase), String(ts), em, apiToken)]
        }) else { return nil }
        if !anyToString(resp["code"]).caseInsensitiveEquals("OK") { return nil }
        return str(dataObject(resp), "key").nilIfEmpty
    }

    static func signUp(email: String, password: String, profileName: String, requestId: String, validCode: String, webBase: String = OttaiConstants.webBaseOttai) -> LoginResult? {
        OttaiRegistry.clearAccountSession()
        let em = email.trimmingCharacters(in: .whitespaces)
        if isSyaiWeb(webBase) { return syaiSignUp(em: em, password: password, requestId: requestId, validCode: validCode, webBase: webBase) }
        let encInfo = webEncrypt(json(["email": em, "password": password, "profileName": profileName]))
        guard let resp = webPostRetry(webBase, "/user/mail/signUp", buildBody: { apiToken, ts in
            ["apiToken": apiToken, "encryptInfo": encInfo, "requestId": requestId, "validCode": validCode,
             "recommendFlag": false, "country": "RU", "language": "en", "signature": webSign(webApp, String(ts), requestId, em, validCode)]
        }) else { return nil }
        return upgradeWebLogin(resp, password: password, webBase: webBase)
    }

    static func syaiSignUp(em: String, password: String, requestId: String, validCode: String, webBase: String) -> LoginResult? {
        guard let verify = webPostRetry(webBase, "/user/mail/verifyMail", buildBody: { _, ts in
            ["type": "SIGN_UP", "validCode": validCode, "requestId": requestId, "email": em, "signature": webSign(webAppSyai, String(ts), requestId, em, validCode)]
        }), anyToString(verify["code"]).caseInsensitiveEquals("OK") else { return nil }
        let encInfo = webEncrypt(json(["email": em, "password": password]))
        guard webPostRetry(webBase, "/user/mail/signUp", buildBody: { _, ts in
            ["encryptInfo": encInfo, "requestId": requestId, "signature": webSign(webAppSyai, String(ts), requestId, em)]
        }) != nil else { return nil }
        return OttaiSyaiClient.login(email: em, password: password)
    }

    static func webBaseToMobile(_ webBase: String) -> String {
        webBase.contains("syai") ? OttaiConstants.apiBaseSyai : OttaiConstants.apiBaseGlobal
    }

    static func upgradeWebLogin(_ response: [String: Any], password: String, webBase: String) -> LoginResult? {
        let mobileBase = webBaseToMobile(webBase)
        let reply = OttaiLoginFlow.upgrade(webResponse: response,
            readProfile: { token in webProfile(webBase, accessToken: token) },
            login: { name, token in nativePasswordLogin(account: name, password: password, base: mobileBase, authorization: token) },
            retryDelay: { usleep(500_000) })
        return finishMobileLogin(reply, apiBase: mobileBase)
    }

    static func webProfile(_ webBase: String, accessToken: String) -> Result<[String: Any], CloudFailure> {
        let ts = now()
        var headers = webHeaders(webBase, ts: ts)
        headers["Authorization"] = "Bearer \(accessToken)"
        let reply = httpGetResult("\(webBase)/user/getUser", [:], headers)
        if let failure = reply.failure { return .failure(failure) }
        guard let data = dataObject(reply.body) else { return .failure(CloudFailure(text: "Account profile lookup returned no data.")) }
        return .success(data)
    }
}
