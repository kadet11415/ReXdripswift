import Foundation
import CryptoKit
import Security

/// Крипто-часть BloodControl API: credеншелы сборки, RSA-PSS подписи,
/// AES-GCM envelope и разбор ключей сенсора.
///
/// Порт 1:1 из JugglucoNG `BloodControlProtocol` (Kotlin):
/// RSA-PSS (SHA-256/MGF1-SHA256/salt 32/trailer 1) — `SecKeyAlgorithm
/// .rsaSignatureMessagePSSSHA256` (salt=digest size, trailer=1 — байт-в-байт
/// как Kotlin `PSSParameterSpec("SHA-256","MGF1",MGF1-SHA256,32,1)`);
/// AES-GCM 128-bit tag — CryptoKit `AES.GCM`.
///
/// Все подписи покрывают точные байты на проводе; credеншелы и тела не логируются.
enum BloodControlProtocol {

    // MARK: - CA-сертификат (публичный, не секрет)

    /// BloodControl Server CA (ECDSA P-256, self-signed) — единственный
    /// trust-anchor для transport'а (Kotlin `R.raw.bloodcontrol_ca`).
    static let caCertificatePEM = """
    -----BEGIN CERTIFICATE-----
    MIIB1zCCAX6gAwIBAgIUVLy4eljHQ0AxnB3Y764XzehwrfAwCgYIKoZIzj0EAwIw
    ODEVMBMGA1UECgwMQmxvb2RDb250cm9sMR8wHQYDVQQDDBZCbG9vZENvbnRyb2wg
    U2VydmVyIENBMB4XDTI2MTAyOTE4MzIwMVoXDTQ2MTAyNDE4MzIwMVowODEVMBMG
    A1UECgwMQmxvb2RDb250cm9sMR8wHQYDVQQDDBZCbG9vZENvbnRyb2wgU2VydmVy
    IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFsUInPKzoWaVyJ7k82zZu9Pd
    Ijj2kWCWdd6SufD6ecanfEU31VswjPjntmAqepBN8uzNoN+VbLuMEzQheok1dqNm
    MGQwHQYDVR0OBBYEFDvLLKLXyp9QOcrUka6lNPFGOfkaMB8GA1UdIwQYMBaAFDvL
    LKLXyp9QOcrUka6lNPFGOfkaMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/
    BAQDAgEGMAoGCCqGSM49BAMCA0cAMEQCIHaPxDolbg3WDvI47pIpDYveLHeGVjg4
    f5hjgcyPcZYAAiAaWqcawYH/e31oB9SLY141xnIU6t7AUgCrYtTdb8t/Fg==
    -----END CERTIFICATE-----
    """

    static var caCertificate: SecCertificate? {
        guard let data = caCertificatePEM.data(using: .utf8) else { return nil }
        return SecCertificateCreateWithData(nil, data as CFData)
    }

    // MARK: - Credentials

    /// Credеншелы сборки (Kotlin `BloodControlCredentials`). Декодируются из
    /// Info.plist (`$(BC_AIDEX_*)` ← `xDripConfigOverride.xcconfig`); при
    /// любом мусоре — nil (BloodControl просто недоступен в этой сборке).
    struct Credentials {
        let bearer: String
        let aes: Data          // ровно 32B
        let signingKey: SecKey // PKCS#8 RSA — подпись запросов
        let serverKey: SecKey  // X.509 RSA — проверка подписи ответов
    }

    /// Kotlin `BloodControlCredentials.decode` — 1:1 (require + runCatching).
    static func decodeCredentials(bearer: String, aes: String, signing: String, server: String) -> Credentials? {
        guard !bearer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !bearer.contains("\n"), !bearer.contains("\r") else { return nil }
        guard let aesData = Data(base64Encoded: aes), aesData.count == 32 else { return nil }
        // signing — PKCS#8 (AidexSecKey разворачивает в PKCS#1), server — X.509.
        guard let signingKey = AidexSecKey.rsa(base64: signing, isPublic: false),
              let serverKey = AidexSecKey.rsa(base64: server, isPublic: true) else { return nil }
        return Credentials(bearer: bearer, aes: aesData, signingKey: signingKey, serverKey: serverKey)
    }

    /// Credеншелы из Info.plist; nil если сборка без секретов.
    static func credentialsFromBundle(_ bundle: Bundle = .main) -> Credentials? {
        func value(_ key: String) -> String {
            (bundle.object(forInfoDictionaryKey: key) as? String) ?? ""
        }
        return decodeCredentials(
            bearer: value("BC_AIDEX_BEARER_TOKEN"),
            aes: value("BC_AIDEX_ENVELOPE_AES_BASE64"),
            signing: value("BC_AIDEX_SIGNING_KEY_PKCS8_BASE64"),
            server: value("BC_AIDEX_SERVER_PUBLIC_DER_BASE64"))
    }

    // MARK: - Протокол

    /// ISO-8601 UTC до секунд (Kotlin `Instant.truncatedTo(SECONDS).toString()`).
    static func timestamp(_ nowMillis: Int64) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
        let date = Date(timeIntervalSince1970: Double(nowMillis / 1000))
        return formatter.string(from: date)
    }

    /// Нормализация серийника (Kotlin `normalizeSerial`): bare через
    /// `AiDexSerialIdentity`, upper, ровно [A-Z0-9]{8,14}.
    static func normalizeSerial(_ value: String) -> String? {
        let bare = AiDexSerialIdentity.bareSerial(value).uppercased()
        guard bare.count >= 8, bare.count <= 14,
              bare.allSatisfy({ $0.isNumber || ("A"..."Z").contains($0) }) else { return nil }
        return bare
    }

    /// Нормализация записи allowlist (Kotlin `normalizeAllowlistEntry`):
    /// upper/trim, снять один из префиксов, удалить `-`, `:`, пробелы.
    static func normalizeAllowlistEntry(_ value: String) -> String {
        let upper = value.uppercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let prefixes = ["SIBIONICS2:", "SIBIONICS3:", "SIBIONICS:", "AIDEX:", "ICAN:", "LIBRE2:"]
        var result = upper
        if let prefix = prefixes.first(where: { upper.hasPrefix($0) }) {
            result = String(upper.dropFirst(prefix.count))
        }
        return result.replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: ":", with: "")
            .replacingOccurrences(of: " ", with: "")
    }

    /// Открытый текст запроса (Kotlin `plaintext`): deviceID/requestedAt
    /// (allowlist) либо serialNumber/deviceId/requestedAt (keys).
    static func plaintext(deviceId: String, timestamp: String, serial: String? = nil) -> Data? {
        var object: [String: String] = ["requestedAt": timestamp]
        if let serial {
            object["serialNumber"] = serial
            object["deviceId"] = deviceId
        } else {
            object["deviceID"] = deviceId
        }
        return try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    /// Envelope запроса (Kotlin `wrap`): PSS-подпись по plaintext,
    /// AES-GCM(iv 12B) над plaintext, envelope-JSON отдельно, outer-JSON.
    static func wrap(plaintext: Data, timestamp: String, credentials: Credentials) -> Data? {
        guard let signature = pssSign(plaintext, key: credentials.signingKey) else { return nil }
        var ivBytes = [UInt8](repeating: 0, count: 12)
        guard SecRandomCopyBytes(kSecRandomDefault, ivBytes.count, &ivBytes) == errSecSuccess else { return nil }
        let sealed: AES.GCM.SealedBox
        do {
            sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: credentials.aes),
                                      nonce: AES.GCM.Nonce(data: Data(ivBytes)))
        } catch {
            return nil
        }
        let ciphertext = Data(sealed.ciphertext)
        let tag = Data(sealed.tag)
        let envelope: [String: String] = [
            "ivBase64": Data(ivBytes).base64EncodedString(),
            "ciphertextBase64": ciphertext.base64EncodedString(),
            "tagBase64": tag.base64EncodedString(),
        ]
        guard let envelopeData = try? JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys]),
              let envelopeString = String(data: envelopeData, encoding: .utf8) else { return nil }
        // Java UUID.toString() — строчный hex (паритет с Kotlin [a-f0-9]{32});
        // Swift UUID().uuidString — ВЕРХНИЙ регистр, поэтому lowercased.
        let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let outer: [String: String] = [
            "clientId": "android-client",
            "signatureBase64": signature.base64EncodedString(),
            "envelopeBase64": Data(envelopeString.utf8).base64EncodedString(),
            "requestId": UUID().uuidString,
            "timestampUtc": timestamp,
            "nonce": nonce,
        ]
        return try? JSONSerialization.data(withJSONObject: outer, options: [.sortedKeys])
    }

    /// Проверка подписи ответа (Kotlin `verify`): PSS по байтам тела ответа.
    /// У PSS в Security.framework нет отдельного verification-алгоритма —
    /// используется тот же `.rsaSignatureMessagePSSSHA256` (в отличие от
    /// PKCS1v15, где есть пара Message/Verification).
    static func verify(body: Data, header: String?, key: SecKey) -> Bool {
        guard let header, !header.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let signature = Data(base64Encoded: header) else { return false }
        var error: Unmanaged<CFError>?
        return SecKeyVerifySignature(key, .rsaSignatureMessagePSSSHA256,
                                     body as CFData, signature as CFData, &error)
    }

    /// Разбор ключей сенсора (Kotlin `parseKeys`): серийник должен совпасть,
    /// publicKey/communicationKey — ровно 16B (`AiDexCnProtocol.decodeMaterial`).
    static func parseKeys(_ json: [String: Any], serial: String) -> AidexPairingMaterial? {
        guard let responseSerial = json["serialNumber"] as? String,
              normalizeSerial(responseSerial) == serial else { return nil }
        guard let secret = AiDexCnProtocol.decodeMaterial((json["publicKey"] as? String) ?? ""),
              let iv = AiDexCnProtocol.decodeMaterial((json["communicationKey"] as? String) ?? "") else { return nil }
        return AidexPairingMaterial(secret: secret, iv: iv)
    }

    // MARK: - RSA-PSS (SecKey)

    private static func pssSign(_ data: Data, key: SecKey) -> Data? {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, .rsaSignatureMessagePSSSHA256,
                                                    data as CFData, &error) as Data? else { return nil }
        return signature
    }
}