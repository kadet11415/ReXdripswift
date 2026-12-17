//
//  OttaiCloudClient.swift
//  xdrip
//
//  Ottai / Syai CGM driver — talks to the cloud (login, check and bind a sensor,
//  cgmAuth, unbind, decrypt the sensor keys). Works with all three servers:
//  China (api.ottai.com, phone + SMS), Global (seas.ottai.com), Syai
//  (api.syai.com), and also the website API for email login and sign-up.
//
//  This is a Swift copy of OttaiCloudClient.kt from JugglucoNG. The HTTP calls
//  wait for the answer, so call them from a background queue, never from the
//  main thread.
//

import CryptoKit
import Foundation
import os

enum OttaiCloudClient {

    static let log = OSLog(subsystem: ConstantsLog.subSystem, category: ConstantsLog.categoryCGMOttai)

    // The secret used to sign requests. The old endpoints and cgmAuth use MD5.
    static let seed = "dy7234hbnrnfh7q89eru8ybfn899"
    static let watchAppName = "ottai-watch"
    static let watchPkg = "com.ottai.tag.watch"
    static let phoneAppName = "ottai"
    static let phonePkg = "com.ottai.tag"
    static let timeoutMs = 30_000
    static let temporaryUnbindDelayMs: UInt32 = 2_000

    // Error codes from the server that the caller must handle.
    static let bizAlreadyBinding = "AppUser_AlreadyBinding"
    static let bizOutOfProduceTime = "AppDevice_OutOfProduceTime"
    static let bizUpgradeVersion = "AppDevice_Upgrade_Version"
    static let bizEndUsing = "AppDevice_EndUsing"

    struct CloudFailure: Error {
        let text: String
        var code: String = ""
        var httpStatus: Int = 0
        var stage: String = ""
        var origin: String = ""
        var displayText: String { stage.isEmpty ? text : stage + (origin.isEmpty ? "" : " [" + origin + "]") + ": " + text }
        func contextualized(stage: String, origin: String = "") -> CloudFailure {
            var copy = self; copy.stage = stage; copy.origin = origin; return copy
        }
        init(text: String, code: String = "", httpStatus: Int = 0, stage: String = "", origin: String = "") {
            self.text = code.caseInsensitiveCompare("OTA_UPGRADE_REQUIRED") == .orderedSame
                ? "The server has not finished sensor setup. Check the sensor in the official app. If it offers a firmware update, install it, then fetch the sensor again. (OTA_UPGRADE_REQUIRED)" : text
            self.code = code
            self.httpStatus = httpStatus
            self.stage = stage
            self.origin = origin
        }
        var isTokenInvalid: Bool { code.caseInsensitiveCompare("AuthFailed_TokenInvalid") == .orderedSame }
        var requiresSignIn: Bool { httpStatus == 401 || code == "401" || isTokenInvalid || code == "AuthFailed_LoginElsewhere" }

        /// Only a known application refusal proves that a bind was not committed.
        /// A 5xx response (including an encrypted HTTP 200 / business 500), a
        /// transport error or an unknown code must retain the reconciliation intent.
        var isExplicitBindRefusal: Bool {
            guard (200...499).contains(httpStatus), origin != "transport" else { return false }
            let known = ["AppUser_AlreadyBinding", "AppDevice_OutOfProduceTime",
                         "AppDevice_Upgrade_Version", "AppDevice_EndUsing", "AppDevice_NotExist",
                         "DEVICE_ALREADY_USED", "DEVICE_AUTH_SIGN_ERROR", "DEVICE_AUTH_ILLEGAL_ERROR",
                         "OTA_UPGRADE_REQUIRED", "AuthFailed_TokenInvalid", "AuthFailed_LoginElsewhere"]
            return known.contains { code.caseInsensitiveCompare($0) == .orderedSame }
        }
    }

    // The legacy synchronous helpers exchange errors through the calling thread.
    // Never share this slot between concurrent upload, activation and UI operations.
    private static let failureKey = "xdrip.ottai.cloud.operationFailure"
    static var lastFailure: CloudFailure? {
        get { Thread.current.threadDictionary[failureKey] as? CloudFailure }
        set {
            if let newValue = newValue { Thread.current.threadDictionary[failureKey] = newValue }
            else { Thread.current.threadDictionary.removeObject(forKey: failureKey) }
        }
    }
    static var lastError: String { lastFailure?.displayText ?? "" }

    struct OperationResult<Value> {
        let value: Value
        let failure: CloudFailure?
        var errorText: String { failure?.displayText ?? "" }
    }

    /// Run a complete synchronous operation and carry its error with its value when
    /// dispatching to another queue. Nested operations restore their caller's error.
    static func perform<Value>(_ operation: () -> Value) -> OperationResult<Value> {
        let previous = lastFailure
        lastFailure = nil
        defer { lastFailure = previous }
        let value = operation()
        return OperationResult(value: value, failure: lastFailure)
    }

    static func mobileAccessToken(_ data: [String: Any]) -> String {
        str((data["jwtToken"] as? [String: Any]) ?? data, "accessToken")
    }

    struct LoginResult {
        let userId: String
        let accessToken: String
        let glucoseSecretKey: String
        var ok: Bool { !accessToken.isEmpty && !glucoseSecretKey.isEmpty }
    }

    struct DeviceResp {
        var mac: String
        var keyA: String
        var method: String
        var coefficient: String
        var produceTime: Int64
        var methodUpdateTime: Int64
        var coeffUpdateTime: Int64
        var activeTime: Int64
        var activeExpireTime: Int64  // sensor lifetime in ms
        var preheatPeriodTime: Int64
        var retainTime: Int64        // "destruction" time in ms
        var deviceVersion: String
        var deviceId: Int
        var gracePeriodTime: Int64 = 0
        var calibrationValueK: Double?
        var calibrationValueB: Double?
        var calibrationK: Double? { calibrationValueK }
        var calibrationB: Double? { calibrationValueB }
    }

    struct DeviceValidation {
        let device: DeviceResp
        /// New China sensors answer the V3 check with info only. keyA comes later from bindV3.
        let requiresV3Bind: Bool
    }

    /// Server login answer for this Bluetooth connection, in hex.
    struct V3AuthMaterial {
        let authHost: String
        let authFlag: String
        let keyB: String
        let cf: String
        let d: String
        let c: String
        var ok: Bool { !authHost.isEmpty && !authFlag.isEmpty }
        var hasActivationFrames: Bool { !cf.isEmpty && !d.isEmpty && !c.isEmpty }
    }

    enum MaterialsOutcome {
        case saved
        /// New sensor: keyA comes only from the bind after the server-assisted activation.
        case readyForServerActivation
        case failed
    }

    // MARK: - identity / signature — WS-5: methods moved to extension(s)

    struct ApiIdentity {
        let appName: String
        let packageName: String
        var fullDeviceID = false
        func deviceId(_ value: String) -> String { fullDeviceID ? value : "\(appName):a:\(value)" }
    }










    /// The Syai family (any tenant) goes through OttaiSyaiClient (encrypted, as the Syai Tag app).
    static var isSyai: Bool { OttaiRegion.isSyaiFamily(base()) }

    /// Syai needs a Syai Tag session (with a refresh token); an older login does not count.
    static var isSignedIn: Bool {
        (base() != OttaiConstants.apiBaseGlobal || activeProfile(base()) == .globalPhone)
            && !OttaiRegistry.loadAccessToken().isEmpty && !OttaiRegistry.loadGlucoseSecretKey().isEmpty
            && (!isSyai || !OttaiRegistry.loadRefreshToken().isEmpty)
    }



    // MARK: - login — WS-5: methods moved to extension(s)








    // MARK: - device validate / bind — WS-5: methods moved to extension(s)



    /// legacy: activeTime in ms. v3 (China): seconds, newBindType 2. Syai binds through OttaiSyaiClient.bindV3.
    enum BindContract { case legacy, v3, globalM8 }




    static let syaiMaterialBindDeviceVersion = "E1.1.4(V1.7.S2530.1)"
    static let globalMaterialBindDeviceVersion = "vE1.2.3(V1.7.SH2542.1)"





    // MARK: - cgmAuth (V3 Active_Auth) — WS-5: methods moved to extension(s)


    // MARK: - Explicit fresh-sensor preparation (no activation command) — WS-5: methods moved to extension(s)







    struct PreparationResult {
        let operation: OperationResult<OttaiRegistry.DeviceMaterials?>
        let bindRejected: Bool
    }



    // MARK: - bind after a server-assisted activation — WS-5: methods moved to extension(s)








    // MARK: - unbind / list — WS-5: methods moved to extension(s)



    // The cloud may allow just one currently linked sensor per account. This is
    // independent of the sensor's physical BLE state, which cannot be inferred
    // from the account history or from the AlreadyBinding business code.
    enum GlobalBindingLookup: Equatable {
        case bound(String)
        case unbound
        case failed
    }

    /// Unlink reason supported by the CGM server's unBindDevice contract.
    /// SyaiUnbindReason.endedEarly = 13 (voluntary retirement before expiry).
    /// Global rejected the legacy placeholder 0 with 解绑类型输入不合法
    /// ("invalid unbind type"). Do not auto-retry with another reason code.
    static let globalRetiredSensorUnbindType = 13

    enum GlobalUnbindOutcome: Equatable {
        case released
        case alreadyUnbound
        case bindingChanged(String)
        case currentSensor
        case stillBound
        case unverified
        case failed
    }







    // MARK: - account binding (xDrip only) — WS-5: methods moved to extension(s)

    // The Syai app shows only the sensor bound to the account, and an account has one bound sensor.
    enum BindState: Equatable {
        /// deviceId is the id of the bound device record, the one the Syai app shows.
        case thisSensor(deviceId: Int)
        case unbound
        case other(String)
    }



    // MARK: - parse + decrypt — WS-5: methods moved to extension(s)



    // MARK: - get and save the keys of one sensor (same as fetchOttaiMaterials in JugglucoNG) — WS-5: methods moved to extension(s)



    // MARK: - website API (email login and sign-up) — WS-5: methods moved to extension(s)

    static let webApp = "ottai-seas"
    static let webDeviceId = "8"
    static let webAesKey = "miH5ngQ7z4NZU3JgZFq87Gg6v1Y7YJm9"
    static let webFingerprint = "0123456789abcdef0123456789abcdef01234567"
    static let webAppSyai = "cgm"
    static let webFingerprintSyai = "90507337afdab98e443d3ec8fcccb672"














    // MARK: - HTTP — WS-5: methods moved to extension(s)






    struct RequestResult {
        let body: [String: Any]?
        let failure: CloudFailure?
    }







    // MARK: - JSON helpers — WS-5: methods moved to extension(s)






}

extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
    func caseInsensitiveEquals(_ other: String) -> Bool { caseInsensitiveCompare(other) == .orderedSame }
}

extension CharacterSet {
    static let urlQueryValueAllowed: CharacterSet = {
        var cs = CharacterSet.urlQueryAllowed
        cs.remove(charactersIn: "&=?+")
        return cs
    }()
}
