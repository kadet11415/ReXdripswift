//
//  OttaiConstants.swift
//  xdrip
//
//  Ottai / Syai CGM driver — Bluetooth UUIDs, cloud addresses, sensor id helpers
//  and lifetime rules. This is a Swift copy of OttaiConstants.kt from JugglucoNG
//  (without the Android preference keys).
//
//  The cloud "mac" is a 12-character hex id. The server and the Bluetooth login
//  use it. It is not always the same as the Bluetooth address of the sensor.
//
//  Only Foundation is used here, so this file can be tested without Bluetooth.
//

import Foundation

enum OttaiConstants {

    static let tag = "Ottai"
    static let defaultDisplayName = "Ottai CGM"

    // MARK: - Bluetooth services and characteristics (UUID text)

    static let serviceDeviceInfo = "0000180a-0000-1000-8000-00805f9b34fb"
    static let charSoftwareVersion = "00002a28-0000-1000-8000-00805f9b34fb"
    static let charCurrentTime = "00002a2b-0000-1000-8000-00805f9b34fb"
    static let charMaxActiveTime = "b8fd9848-0ccd-423f-bd34-2419aa7ea004"
    static let charCgmInfoNotify = "cb627922-4e79-42e3-b107-a10e816f6caa"

    static let serviceCgm = "0000181f-0000-1000-8000-00805f9b34fb"
    static let charGlucoseLive = "00002aa7-0000-1000-8000-00805f9b34fb"
    static let charHistoryRequest = "ccecb015-6750-41fd-ba78-3fb77d350574"
    static let charGlucoseHistory = "69e4f45f-a180-422c-83c0-324146402112"
    static let charCommand = "d78d0706-c775-448d-8a78-01215e7c2e11"

    static let serviceAuth = "e06e1d43-1319-4ebf-94b0-5b0e5313b1f4"
    static let charAuthDeviceParam = "86805092-92b5-4d8c-9d73-0785ff6f9147"
    static let charAuthAppParam = "1756ef6e-884b-4eb0-b646-f04ab18408f9"
    static let charAuthSign = "785022c6-08c0-48af-ad17-684bb889aa83"

    static let charDestructive = "6aa799b6-b374-4148-8f36-6d440c0ec203"

    /// The "activate" command byte. It is padded with zeros and encrypted before it is sent.
    static let activateCmd: UInt8 = 0x03

    // MARK: - Cloud

    static let apiBase = "https://api.ottai.com"          // Ottai China app (phone + SMS account)
    static let apiBaseGlobal = "https://seas.ottai.com"   // Ottai global app (user name + password)
    // Syai family tenants. RU/CN host + wire identity ported from SyaiKit
    // (MIT, Nightscout Foundation, SyaiRegion.swift); the model lives in OttaiRegion.
    static let apiBaseSyai = "https://api.syai.com"       // Syai global tenant
    static let apiBaseSyaiRussia = "https://ru.syai.com"  // Syai Russia tenant
    static let apiBaseSyaiChina = "https://api.aliyun.syai.com" // Syai China tenant
    static let webBaseOttai = "https://www.ottai.com/api/cgm/web"
    static let webBaseSyai = "https://www.syai.com/api/cgm/web"
    static let prefix = "/cgm/app/server"

    static let epApiToken = "\(prefix)/user/apiToken"
    static let epSmsCode = "\(prefix)/user/smsCode"
    static let epSmsLogin = "\(prefix)/user/smsLogin"
    static let epAccountLogin = "\(prefix)/user/accountLogin"
    static let epLogout = "\(prefix)/user/logout"
    static let epValidateByMac = "\(prefix)/device/validateDeviceByMacV2"
    static let epValidateByMacV3 = "\(prefix)/device/validateDeviceByMacV3"
    static let epOtaJudge = "\(prefix)/ota/upgradeVersion/judge"
    static let epBind = "\(prefix)/deviceBind/composite/bind"
    static let epBindV3 = "\(prefix)/deviceBind/composite/bindV3"
    static let epCgmAuthVerify = "\(prefix)/cgmAuth/verify"
    static let epUnbind = "\(prefix)/deviceBind/unBindDevice"
    static let epGetBindDevice = "\(prefix)/deviceBind/getBindDevice"
    static let epDeviceList = "\(prefix)/deviceBind/list"

    /// A fake China IP. The China server only answers requests that look like they come from China.
    static let cnForwardIp = "114.114.114.114"

    // MARK: - Sensor id helpers

    private static let macColonRegex = try! NSRegularExpression(
        pattern: "^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$", options: [.caseInsensitive])
    private static let macPlainRegex = try! NSRegularExpression(
        pattern: "^[0-9A-F]{12}$", options: [.caseInsensitive])

    private static func fullMatch(_ regex: NSRegularExpression, _ s: String) -> Bool {
        let range = NSRange(s.startIndex..., in: s)
        return regex.firstMatch(in: s, options: [], range: range) != nil
    }

    /// The cloud id in its standard form: 12 upper-case hex characters, no colons.
    static func canonicalSensorId(_ sensorId: String?) -> String {
        let trimmed = sensorId?.trimmingCharacters(in: .whitespaces) ?? ""
        if trimmed.isEmpty { return "" }
        if fullMatch(macColonRegex, trimmed) { return trimmed.uppercased().replacingOccurrences(of: ":", with: "") }
        if fullMatch(macPlainRegex, trimmed) { return trimmed.uppercased() }
        return trimmed
    }

    /// Add colons to a 12-hex id. Only use this when you know it is a Bluetooth address.
    static func macWithColons(_ canonical: String) -> String {
        let c = canonicalSensorId(canonical)
        if !fullMatch(macPlainRegex, c) { return c }
        return stride(from: 0, to: c.count, by: 2).map { i -> String in
            let start = c.index(c.startIndex, offsetBy: i)
            let end = c.index(start, offsetBy: 2)
            return String(c[start ..< end])
        }.joined(separator: ":")
    }

    /// Make a Bluetooth address upper-case with colons. A plain 12-hex text is only
    /// accepted when the caller says so.
    static func normalizeBleAddress(_ address: String?, allowPlain: Bool = false) -> String? {
        let t = address?.trimmingCharacters(in: .whitespaces) ?? ""
        if t.isEmpty { return nil }
        if fullMatch(macColonRegex, t) { return t.uppercased() }
        if allowPlain && fullMatch(macPlainRegex, t) {
            return macWithColons(t.uppercased())
        }
        return nil
    }

    static func looksLikeMac(_ s: String?) -> Bool {
        let t = s?.trimmingCharacters(in: .whitespaces) ?? ""
        return fullMatch(macColonRegex, t) || fullMatch(macPlainRegex, t)
    }

    static func matchesCanonicalOrKnownNativeAlias(_ a: String?, _ b: String?) -> Bool {
        let ca = canonicalSensorId(a)
        let cb = canonicalSensorId(b)
        if ca.isEmpty || cb.isEmpty { return false }
        return ca.caseInsensitiveCompare(cb) == .orderedSame
    }

    /// Find the 12-hex sensor id in a QR / barcode text.
    ///
    /// The box label is a GS1 code. The id is the (21) serial number, NOT the (01)
    /// product number at the start. We score every 12-hex run: right after "21"
    /// (+8), has a letter A-F (+4), stands alone (+2). The best one wins. If nothing
    /// scores, the first 12-hex run is used.
    static func extractMacFromQr(_ qr: String?) -> String? {
        guard let qr = qr, !qr.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        let raw = Array(qr.uppercased())
        // A MAC with colons wins at once.
        let rawStr = String(raw)
        let colonRange = NSRange(rawStr.startIndex..., in: rawStr)
        if let m = try? NSRegularExpression(pattern: "(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")
            .firstMatch(in: rawStr, options: [], range: colonRange),
           let r = Range(m.range, in: rawStr) {
            return canonicalSensorId(String(rawStr[r]))
        }
        func isHex(_ c: Character) -> Bool {
            ("0" ... "9").contains(c) || ("A" ... "F").contains(c)
        }
        var best: String?
        var bestScore = -1
        var i = 0
        while i + 12 <= raw.count {
            if (i ..< i + 12).allSatisfy({ isHex(raw[$0]) }) {
                let sub = String(raw[i ..< i + 12])
                let afterAi21 = i >= 2 && raw[i - 1] == "1" && raw[i - 2] == "2"
                let standalone = (i == 0 || !isHex(raw[i - 1])) && (i + 12 == raw.count || !isHex(raw[i + 12]))
                let hasLetter = sub.contains { ("A" ... "F").contains($0) }
                let score = (afterAi21 ? 8 : 0) + (hasLetter ? 4 : 0) + (standalone ? 2 : 0)
                if score > bestScore { bestScore = score; best = sub }
            }
            i += 1
        }
        return best
    }

    /// The sensor Cloud ID from a sensor-box label: the printed 12-hex ID, or the
    /// GS1 element string on the box. GS1 AI (01) is the product GTIN (14 digits,
    /// same for the whole batch); AI (21) is the individual sensor serial, the ID.
    static func sensorIdFromBox(_ value: String) -> String? {
        let label = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if looksLikeMac(label) { return canonicalSensorId(label) }
        // AI 01 is the product GTIN. AI 21 identifies the individual sensor.
        let pattern = #"(?:^|\x1D|(?:^|\]d2|\]Q3)01[0-9]{14})21([A-Fa-f0-9]{12})(?=$|\x1D)|\(21\)([A-Fa-f0-9]{12})(?=$|\(|\x1D)"#
        guard let range = label.range(of: pattern, options: .regularExpression) else { return nil }
        return String(label[range].suffix(12)).uppercased()
    }

    // MARK: - Lifetime

    /// The sensor lifetime the cloud reports for the tested Chinese M8.
    static let defaultRatedLifetimeDays: Int64 = 15

    static let defaultRetainTimeMs: Int64 = 172_800_000
    static let defaultActiveExpireMs: Int64 = defaultRatedLifetimeDays * 24 * 3600 * 1000

    private static let minActiveExpireMs: Int64 = 10 * 24 * 3600 * 1000
    private static let maxActiveExpireMs: Int64 = 45 * 24 * 3600 * 1000

    /// The longest lifetime we ask for during activation.
    static let extendedLifetimeDays: Int64 = 30
    static let extendedLifetimeMs: Int64 = extendedLifetimeDays * 24 * 3600 * 1000

    /// Keep the value only if it is between 10 and 45 days. Else return 0.
    static func sanitizeActiveExpireMs(_ value: Int64) -> Int64 {
        (value >= minActiveExpireMs && value <= maxActiveExpireMs) ? value : 0
    }

    /// The lifetimes to try during activation, longest first. Mirrors JugglucoNG
    /// (OttaiConstants.activationMaxActiveCandidatesMs): a cloud-reported lifetime
    /// longer than the 30-day ladder is requested FIRST (up to the 45-day sanitize
    /// cap), then the 30...15-day ladder, then the cloud value for sub-ladder
    /// durations. Duplicates removed, order kept.
    static func activationMaxActiveCandidatesMs(cloudActiveExpireMs: Int64) -> [Int64] {
        let cloudMs = sanitizeActiveExpireMs(cloudActiveExpireMs) > 0
            ? sanitizeActiveExpireMs(cloudActiveExpireMs)
            : defaultActiveExpireMs
        var candidates: [Int64] = []
        if cloudMs > extendedLifetimeMs {
            candidates.append(cloudMs)
        }
        var days = extendedLifetimeDays
        while days >= 15 {
            candidates.append(days * 24 * 3600 * 1000)
            days -= 1
        }
        candidates.append(cloudMs)
        // remove doubles, keep the order
        var seen = Set<Int64>()
        return candidates.filter { seen.insert($0).inserted }
    }

    static func expectedLifetimeMs(cloudActiveExpireMs: Int64, acceptedMaxActiveMs: Int64) -> Int64 {
        if sanitizeActiveExpireMs(acceptedMaxActiveMs) > 0 { return sanitizeActiveExpireMs(acceptedMaxActiveMs) }
        if sanitizeActiveExpireMs(cloudActiveExpireMs) > 0 { return sanitizeActiveExpireMs(cloudActiveExpireMs) }
        return defaultActiveExpireMs
    }

    /// The sensor's command byte is the truth. 0, 1 or 2 means "not activated yet".
    static func commandNeedsActivation(_ commandStatus: Int) -> Bool {
        commandStatus >= 0 && commandStatus <= 2
    }

    /// Activation cannot be undone, so the user must ask for it.
    static func shouldStartActivation(commandStatus: Int, explicitlyRequested: Bool) -> Bool {
        explicitlyRequested && commandNeedsActivation(commandStatus)
    }

    // MARK: - Ended-sensor recovery & activation ad probing (JugglucoNG parity)

    /// An ended sensor (cmd==4) can be re-armed while still inside its managed
    /// lifetime: now >= activeTime and now < activeTime + EXTENDED_LIFETIME.
    /// Ported from JugglucoNG OttaiConstants.shouldAttemptEndedSensorRecovery.
    static func shouldAttemptEndedSensorRecovery(commandStatus: Int, activeTimeMs: Int64, nowMs: Int64) -> Bool {
        commandStatus == 4 &&
            activeTimeMs > 0 &&
            nowMs >= activeTimeMs &&
            nowMs < activeTimeMs + extendedLifetimeMs
    }

    /// Rescan only while the command state is still unknown. Ported from
    /// JugglucoNG OttaiConstants.shouldRescanPendingSetupActivation.
    static func shouldRescanPendingSetupActivation(commandStatus: Int, explicitlyRequested: Bool) -> Bool {
        commandStatus < 0 && explicitlyRequested
    }

    /// How long a freshly armed candidate scan insists on the sensor's own address before
    /// the name-only fallback is allowed to admit anything else. The fallback exists for
    /// the address-changed case, but the scanner stops on the first hit, so every stranger
    /// it admits costs a whole connect/discover/auth cycle and another scan restart before
    /// the real sensor can be seen. Ported from JugglucoNG ACTIVATION_EXACT_ONLY_WINDOW_MS.
    static let activationExactOnlyWindowMs: Int64 = 15_000

    static func isActivationExactOnlyWindowOpen(discoveryStartedAtMs: Int64, nowMs: Int64) -> Bool {
        discoveryStartedAtMs > 0 && nowMs - discoveryStartedAtMs < activationExactOnlyWindowMs
    }

    /// Which advertisements the activation recovery scan may connect to. A Chinese sensor
    /// can resume advertising under a different BLE address after NFC wake; only admit that
    /// address while an activation recovery scan is already armed. allowNameMatch governs
    /// the name-only fallback (any name containing "ottai") — callers must disable it once
    /// the sensor's own address is known stable (already activated), or the transport
    /// retargets at every neighbouring Ottai in turn, each failing the auth-signature check.
    /// Ported from JugglucoNG OttaiConstants.shouldProbeActivationAdvertisement.
    static func shouldProbeActivationAdvertisement(
        discoveryPending: Bool,
        scannedAddress: String?,
        expectedAddress: String?,
        advertisedName: String?,
        rejectedAddresses: Set<String> = [],
        allowNameMatch: Bool = true,
        exactOnlyWindowOpen: Bool = false
    ) -> Bool {
        if !discoveryPending { return false }
        guard let scanned = normalizeBleAddress(scannedAddress, allowPlain: false) else { return false }
        for rejected in rejectedAddresses {
            if let r = normalizeBleAddress(rejected, allowPlain: false),
               r.caseInsensitiveCompare(scanned) == .orderedSame {
                return false
            }
        }
        if let expected = normalizeBleAddress(expectedAddress, allowPlain: false),
           expected.caseInsensitiveCompare(scanned) == .orderedSame {
            return true
        }
        if !allowNameMatch || exactOnlyWindowOpen { return false }
        return advertisedName?.trimmingCharacters(in: .whitespaces).lowercased().contains("ottai") == true
    }

    // MARK: - Warmup

    static let defaultReadingIntervalMinutes = 1
    static let defaultWarmupSeconds = 3600
    static let defaultPreheatPeriodMs: Int64 = 3_600_000

    /// For this time after activation, readings are decoded but not used.
    /// Never shorten the manufacturer's 60-minute warmup for an AID data source.
    static let warmupSuppressMs: Int64 = defaultPreheatPeriodMs

    /// True if the sample is inside the warmup window. Pass 0 as the start to turn
    /// the check off.
    static func isWithinWarmup(activationStartMs: Int64, sampleMs: Int64, preheatPeriodMs: Int64 = defaultPreheatPeriodMs) -> Bool {
        let period = max(warmupSuppressMs, preheatPeriodMs)
        return activationStartMs > 0 && sampleMs > 0 && sampleMs - activationStartMs < period
    }

}


// MARK: - Region / identity formalization

/// Single source of truth for the identity strings (appName, packageName,
/// versionName, versionCode) that go on the wire for each Ottai / Syai region
/// and session profile. Values are byte-identical to the vendor apps' traffic;
/// this formalization only centralizes where they live (the SyaiRegion pattern).
enum OttaiIdentity {
    struct Wire {
        let appName: String
        let packageName: String
        let versionName: String
        let versionCode: String
    }

    /// Ottai China phone app (api.ottai.com, phone + SMS login).
    static let chinaPhone = Wire(appName: "ottai", packageName: "com.ottai.tag", versionName: "1.55.0", versionCode: "263121")
    /// Watch identity used by the WATCH session-profile headers.
    static let watch = Wire(appName: "ottai-watch", packageName: "com.ottai.tag.watch", versionName: "1.1.0", versionCode: "244301")
    /// Current Global phone session (ottai / com.ottai.seas), 1.53.5 per JugglucoNG 76bdeb6e0.
    static let globalPhone = Wire(appName: "ottai", packageName: "com.ottai.seas", versionName: "1.53.5", versionCode: "264626")
    /// Legacy Global phone session (ottai-seas / com.ottai.seas).
    static let globalPhoneLegacy = Wire(appName: "ottai-seas", packageName: "com.ottai.seas", versionName: "1.38.0", versionCode: "261721")
    /// CN secure-transport route override (versionName/versionCode on the CN route).
    static let cnSecureTransport = Wire(appName: "ottai", packageName: "com.ottai.tag", versionName: "1.63.0", versionCode: "264122")
}
