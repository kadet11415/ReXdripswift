import XCTest
import CryptoKit
import Security
@testable import xdrip

/// Порт JugglucoNG `BloodControlAidexTests` / `BloodControlProviderRetryTests` /
/// `BloodControlTransportRetryTests` (1:1 по поведению). Синтетические credеншелы
/// (BCTestKeys) — ни один запрос не достигает сети.
///
/// Отличия iOS-порта, задокументированные в соответствующих файлах:
/// — `.timedOut` fallback-able (URLSession не различает connect/read timeout);
/// — verify приватным SecKey не поддерживается (проверка только публичной частью);
/// — ключи CN-облака намеренно из разных пар (A — запросы, B — ответы).
final class BloodControlTests: XCTestCase {

    private let serial = "BCTEST0001"
    private let time: Int64 = 1_799_999_999_123

    private lazy var signingKey = AidexSecKey.rsa(base64: BCTestKeys.pkcs8Private, isPublic: false)!
    private lazy var serverKey = AidexSecKey.rsa(base64: BCTestKeys.x509Public, isPublic: true)!
    private lazy var credentials = BloodControlProtocol.Credentials(
        bearer: "synthetic-token",
        aes: Data((0..<32).map { UInt8($0) }),
        signingKey: signingKey,
        serverKey: serverKey)

    // MARK: - Helpers

    /// Подписанный ответ (Kotlin `response`): PSS-подпись по байтам тела.
    private func signedResponse(_ status: Int, _ body: String) -> BloodControlResponse {
        let bytes = Data(body.utf8)
        var error: Unmanaged<CFError>?
        let signature = SecKeyCreateSignature(signingKey, .rsaSignatureMessagePSSSHA256,
                                              bytes as CFData, &error) as Data?
        return BloodControlResponse(status: status, body: bytes, signature: signature?.base64EncodedString())
    }

    private func keysJSON(_ serial: String? = nil) -> [String: Any] {
        var json: [String: Any] = [
            "publicKey": "000102030405060708090a0b0c0d0e0f",
            "communicationKey": Data((0..<16).map { UInt8($0 + 16) }).base64EncodedString(),
        ]
        json["serialNumber"] = serial ?? self.serial
        return json
    }

    private func keysBody(_ serial: String? = nil) -> String {
        let data = try! JSONSerialization.data(withJSONObject: keysJSON(serial))
        return String(data: data, encoding: .utf8)!
    }

    private final class InMemoryCache: BloodControlCache {
        var values = [String: Any]()
        func string(_ key: String) -> String? { values[key] as? String }
        func long(_ key: String) -> Int64 { values[key] as? Int64 ?? 0 }
        func put(_ key: String, _ value: String) { values[key] = value }
        func put(_ key: String, _ value: Int64) { values[key] = value }
    }

    private final class FakeTransport: BloodControlTransport {
        var paths = [String]()
        private let handler: (String) throws -> BloodControlResponse
        init(handler: @escaping (String) throws -> BloodControlResponse) {
            self.handler = handler
        }
        func post(path: String, body: Data) -> Result<BloodControlResponse, Error> {
            paths.append(path)
            do { return .success(try handler(path)) } catch { return .failure(error) }
        }
    }

    // MARK: - Протокол: envelope / подпись / parseKeys

    func testEnvelopeSignsAndEncryptsExactlyTheSamePlaintext() throws {
        let stamp = BloodControlProtocol.timestamp(time)
        XCTAssertEqual(stamp, "2027-01-15T07:59:59Z")
        let plain = try XCTUnwrap(BloodControlProtocol.plaintext(deviceId: "device", timestamp: stamp, serial: serial))
        let wrapperData = try XCTUnwrap(BloodControlProtocol.wrap(plaintext: plain, timestamp: stamp, credentials: credentials))
        let wrapper = try XCTUnwrap(try JSONSerialization.jsonObject(with: wrapperData) as? [String: String])
        XCTAssertEqual(wrapper["timestampUtc"], stamp)
        XCTAssertEqual(wrapper["clientId"], "android-client")
        XCTAssertNotNil(wrapper["nonce"]?.range(of: "^[a-f0-9]{32}$", options: .regularExpression))
        XCTAssertEqual(wrapper["requestId"]?.count, 36)
        XCTAssertTrue(BloodControlProtocol.verify(body: plain, header: wrapper["signatureBase64"], key: serverKey))

        let envelopeData = try XCTUnwrap(wrapper["envelopeBase64"].flatMap { Data(base64Encoded: $0) })
        let envelope = try XCTUnwrap(try JSONSerialization.jsonObject(with: envelopeData) as? [String: String])
        let iv = try XCTUnwrap(envelope["ivBase64"].flatMap { Data(base64Encoded: $0) })
        let tag = try XCTUnwrap(envelope["tagBase64"].flatMap { Data(base64Encoded: $0) })
        XCTAssertEqual(iv.count, 12)
        XCTAssertEqual(tag.count, 16)
        let ciphertext = try XCTUnwrap(envelope["ciphertextBase64"].flatMap { Data(base64Encoded: $0) })
        let sealed = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ciphertext, tag: tag)
        let decrypted = try AES.GCM.open(sealed, using: SymmetricKey(data: credentials.aes))
        XCTAssertEqual(decrypted, plain)

        let data = try XCTUnwrap(try JSONSerialization.jsonObject(with: plain) as? [String: String])
        XCTAssertEqual(data["serialNumber"], serial)
        XCTAssertEqual(data["deviceId"], "device")
        XCTAssertEqual(data["requestedAt"], stamp)
        XCTAssertNil(data["deviceID"])
        // allowlist-вариант: deviceID вместо deviceId
        let allowPlain = try XCTUnwrap(BloodControlProtocol.plaintext(deviceId: "device", timestamp: stamp))
        let allow = try XCTUnwrap(try JSONSerialization.jsonObject(with: allowPlain) as? [String: String])
        XCTAssertEqual(allow["deviceID"], "device")
        XCTAssertNil(allow["deviceId"])
        // Случайные iv/nonce — два wrap разных байт
        let wrapper2 = try XCTUnwrap(BloodControlProtocol.wrap(plaintext: plain, timestamp: stamp, credentials: credentials))
        XCTAssertNotEqual(wrapper2, wrapperData)
    }

    func testSignatureRejectsMissingHeaderOrChangedRawBytes() {
        let r = signedResponse(200, "{\"ok\":true}")
        XCTAssertTrue(BloodControlProtocol.verify(body: r.body, header: r.signature, key: serverKey))
        XCTAssertFalse(BloodControlProtocol.verify(body: r.body + Data([0x20]), header: r.signature, key: serverKey))
        XCTAssertFalse(BloodControlProtocol.verify(body: r.body, header: nil, key: serverKey))
        XCTAssertFalse(BloodControlProtocol.verify(body: r.body, header: "invalid", key: serverKey))
    }

    func testParserRejectsWrongSensorMissingAndWrongLengthKeys() throws {
        let parsed = try XCTUnwrap(BloodControlProtocol.parseKeys(keysJSON(), serial: serial))
        XCTAssertEqual(parsed.secret, Data((0..<16).map { UInt8($0) }))
        XCTAssertEqual(parsed.iv, Data((0..<16).map { UInt8($0 + 16) }))
        XCTAssertNil(BloodControlProtocol.parseKeys(keysJSON("BCTEST0002"), serial: serial))
        var emptySerial = keysJSON()
        emptySerial["serialNumber"] = ""
        XCTAssertNil(BloodControlProtocol.parseKeys(emptySerial, serial: serial))
        var shortKey = keysJSON()
        shortKey["publicKey"] = Data((0..<15).map { UInt8($0) }).base64EncodedString()
        XCTAssertNil(BloodControlProtocol.parseKeys(shortKey, serial: serial))
        var noComm = keysJSON()
        noComm.removeValue(forKey: "communicationKey")
        XCTAssertNil(BloodControlProtocol.parseKeys(noComm, serial: serial))
        var noSerial = keysJSON()
        noSerial.removeValue(forKey: "serialNumber")
        XCTAssertNil(BloodControlProtocol.parseKeys(noSerial, serial: serial))
    }

    // MARK: - Провайдер: allowlist / кэши / backoff / disable

    func testAllowlistNormalizesAndCachesWithoutRequestingOtherSensors() {
        let cache = InMemoryCache()
        let transport = FakeTransport { path in
            if path == BloodControlAidexKeyProvider.allowlistPath {
                return self.signedResponse(200, "{\"allowlistAidex\":[\"aidex:bc-test 0001\",\"1)\",\"16ШТ.\"]}")
            }
            return self.signedResponse(200, self.keysBody())
        }
        let provider = BloodControlAidexKeyProvider(credentials: credentials, transport: transport, cache: cache, now: { self.time })
        XCTAssertNotNil(provider.request(serialInput: "X-\(serial)").keys)
        XCTAssertEqual(transport.paths, [BloodControlAidexKeyProvider.allowlistPath, BloodControlAidexKeyProvider.keysPath])
        XCTAssertEqual(cache.string("allowlist"), "[\"BCTEST0001\"]")
        transport.paths.removeAll()
        XCTAssertNotNil(provider.request(serialInput: serial).keys)
        XCTAssertEqual(transport.paths, [BloodControlAidexKeyProvider.keysPath])
        transport.paths.removeAll()
        XCTAssertNil(provider.request(serialInput: "BCTEST0002").keys)
        XCTAssertTrue(transport.paths.isEmpty)
    }

    func testUnsignedInvalidJsonDisablesSessionBeforeParsing() {
        var calls = 0
        let provider = BloodControlAidexKeyProvider(
            credentials: credentials,
            transport: FakeTransport { _ in
                calls += 1
                return BloodControlResponse(status: 200, body: Data("not json".utf8), signature: nil)
            },
            cache: InMemoryCache(),
            now: { self.time })
        XCTAssertNil(provider.request(serialInput: serial).keys)
        XCTAssertNil(provider.request(serialInput: serial).keys)
        XCTAssertEqual(calls, 1)
    }

    func testAuthenticationFailuresDisableEvenWithUnsignedBody() {
        for status in [401, 403] {
            var calls = 0
            let provider = BloodControlAidexKeyProvider(
                credentials: credentials,
                transport: FakeTransport { _ in
                    calls += 1
                    return BloodControlResponse(status: status, body: Data(), signature: nil)
                },
                cache: InMemoryCache(),
                now: { self.time })
            XCTAssertNil(provider.request(serialInput: serial).keys)
            XCTAssertNil(provider.request(serialInput: serial).keys)
            XCTAssertEqual(calls, 1)
        }
    }

    func testUnavailableKeysAreNegativeCachedForAnHour() {
        var clock = time
        var keyCalls = 0
        let provider = BloodControlAidexKeyProvider(
            credentials: credentials,
            transport: FakeTransport { path in
                if path == BloodControlAidexKeyProvider.allowlistPath {
                    return self.signedResponse(200, "{\"allowlistAidex\":[\"\(self.serial)\"]}")
                }
                keyCalls += 1
                return self.signedResponse(400, "{\"detail\":\"AIDEX_KEYS_NOT_AVAILABLE\"}")
            },
            cache: InMemoryCache(),
            now: { clock })
        XCTAssertNil(provider.request(serialInput: serial).keys)
        clock += 59 * 60_000
        XCTAssertNil(provider.request(serialInput: serial).keys)
        XCTAssertEqual(keyCalls, 1)
        clock += 60_001
        XCTAssertNil(provider.request(serialInput: serial).keys)
        XCTAssertEqual(keyCalls, 2)
    }

    func testRateLimitAndServerFailuresUseIncreasingBackoff() {
        for status in [429, 500] {
            var clock = time
            var calls = 0
            let cache = InMemoryCache()
            let provider = BloodControlAidexKeyProvider(
                credentials: credentials,
                transport: FakeTransport { _ in
                    calls += 1
                    return self.signedResponse(status, "{}")
                },
                cache: cache,
                now: { clock })
            provider.request(serialInput: serial)
            provider.request(serialInput: serial)
            XCTAssertEqual(calls, 1)
            XCTAssertEqual(cache.long("retry_global"), time + 15 * 60_000)
            clock += 15 * 60_000
            provider.request(serialInput: serial)
            XCTAssertEqual(calls, 2)
            XCTAssertEqual(cache.long("retry_global"), clock + 60 * 60_000)
        }
    }

    func testFailedAllowlistWithoutCacheNeverRequestsKeys() {
        let transport = FakeTransport { _ in throw URLError(.cannotConnectToHost) }
        let provider = BloodControlAidexKeyProvider(credentials: credentials, transport: transport, cache: InMemoryCache(), now: { self.time })
        XCTAssertNil(provider.request(serialInput: serial).keys)
        XCTAssertEqual(transport.paths, [BloodControlAidexKeyProvider.allowlistPath])
    }

    func testStaleAllowlistIsUsedWhenRefreshCannotConnect() {
        let cache = InMemoryCache()
        cache.put("allowlist", "[\"\(serial)\"]")
        cache.put("allowlist_at", time - 6 * 60_000)
        let transport = FakeTransport { path in
            if path == BloodControlAidexKeyProvider.allowlistPath {
                throw URLError(.cannotConnectToHost)
            }
            return self.signedResponse(200, self.keysBody())
        }
        let provider = BloodControlAidexKeyProvider(credentials: credentials, transport: transport, cache: cache, now: { self.time })
        XCTAssertNotNil(provider.request(serialInput: serial).keys)
        XCTAssertEqual(transport.paths, [BloodControlAidexKeyProvider.allowlistPath, BloodControlAidexKeyProvider.keysPath])
    }

    func testSerialNormalizationRejectsInvalidInputs() {
        XCTAssertEqual(BloodControlProtocol.normalizeSerial("F-22222FXYT3"), "22222FXYT3")
        for s in [".", "(21)", "16ШТ.", "A", "ABCDEFG", "ABCDEFGHIJKLMNO", "ABC 123"] {
            XCTAssertNil(BloodControlProtocol.normalizeSerial(s), "\(s) should be rejected")
        }
    }

    // MARK: - Транспорт: fallback маршрутов / canFallback

    func testTransportFallsBackAndRemembersRoute() {
        var clock = time
        var routes = [String]()
        let transport = BloodControlHttpsTransport(bearer: "synthetic", now: { clock }, exchange: { route, _, _ in
            routes.append(route)
            if route.hasSuffix("5.23.53.98") { throw URLError(.cannotConnectToHost) }
            return BloodControlResponse(status: 200, body: Data("{}".utf8), signature: nil)
        })
        _ = transport.post(path: "/test", body: Data())
        XCTAssertEqual(routes, ["https://5.23.53.98", "https://178.253.22.116"])
        routes.removeAll()
        _ = transport.post(path: "/test", body: Data())
        // Успешный secondary -> следующий запрос начинает с него
        XCTAssertEqual(routes, ["https://178.253.22.116"])
        routes.removeAll()
        clock += 15 * 60_000
        _ = transport.post(path: "/test", body: Data())
        XCTAssertEqual(routes.count, 2)
    }

    func testCanFallback() {
        // Отличие iOS: URLSession не различает connect/read timeout — .timedOut fallback-able.
        XCTAssertTrue(BloodControlHttpsTransport.canFallback(URLError(.timedOut)))
        XCTAssertTrue(BloodControlHttpsTransport.canFallback(URLError(.cannotConnectToHost)))
        XCTAssertTrue(BloodControlHttpsTransport.canFallback(URLError(.cannotFindHost)))
        XCTAssertTrue(BloodControlHttpsTransport.canFallback(URLError(.dnsLookupFailed)))
        XCTAssertTrue(BloodControlHttpsTransport.canFallback(URLError(URLError.Code(rawValue: -1200))))  // TLS/secure connection failed
        XCTAssertFalse(BloodControlHttpsTransport.canFallback(URLError(.badServerResponse)))
        XCTAssertFalse(BloodControlHttpsTransport.canFallback(BloodControlTransportError.noRoute))
    }

    // MARK: - AidexSecKey: PKCS#8 unwrap + кроссплатформенный PSS-вектор

    func testPKCS8UnwrapAndCrossPlatformVector() throws {
        let der = try XCTUnwrap(Data(base64Encoded: BCTestKeys.pkcs8Private))
        let pkcs1 = try XCTUnwrap(AidexSecKey.pkcs1(fromPKCS8: der))
        // PKCS#1: SEQUENCE, затем INTEGER version
        XCTAssertEqual(pkcs1[0], 0x30)
        // Импорт обоих ключей (PKCS#8 приватный разворачивается, X509 публичный — как есть)
        XCTAssertNotNil(AidexSecKey.rsa(base64: BCTestKeys.pkcs8Private, isPublic: false))
        XCTAssertNotNil(AidexSecKey.rsa(base64: BCTestKeys.x509Public, isPublic: true))
        // Кроссплатформенный вектор: подпись Python cryptography (PSS SHA-256/MGF1-256/salt32/trailer1)
        let plain = Data(BCTestKeys.pythonPlaintext.utf8)
        XCTAssertTrue(BloodControlProtocol.verify(body: plain, header: BCTestKeys.pythonSignature, key: serverKey))
        XCTAssertFalse(BloodControlProtocol.verify(body: plain + Data([0x20]), header: BCTestKeys.pythonSignature, key: serverKey))
        // Roundtrip: подпись SecKey, проверка публичной частью (verify приватным SecKey не поддерживается)
        var error: Unmanaged<CFError>?
        let sig = SecKeyCreateSignature(signingKey, .rsaSignatureMessagePSSSHA256, plain as CFData, &error) as Data?
        XCTAssertNotNil(sig)
        XCTAssertEqual(sig?.count, 256)
        XCTAssertTrue(BloodControlProtocol.verify(body: plain, header: sig?.base64EncodedString(), key: serverKey))
    }

    func testDecodeCredentialsRejectsMalformed() {
        XCTAssertNil(BloodControlProtocol.decodeCredentials(bearer: "  ", aes: Data((0..<32).map { UInt8($0) }).base64EncodedString(), signing: BCTestKeys.pkcs8Private, server: BCTestKeys.x509Public))
        XCTAssertNil(BloodControlProtocol.decodeCredentials(bearer: "tok\nen", aes: Data((0..<32).map { UInt8($0) }).base64EncodedString(), signing: BCTestKeys.pkcs8Private, server: BCTestKeys.x509Public))
        // AES не 32 байт
        XCTAssertNil(BloodControlProtocol.decodeCredentials(bearer: "tok", aes: Data((0..<16).map { UInt8($0) }).base64EncodedString(), signing: BCTestKeys.pkcs8Private, server: BCTestKeys.x509Public))
        // Мусор вместо ключей
        XCTAssertNil(BloodControlProtocol.decodeCredentials(bearer: "tok", aes: Data((0..<32).map { UInt8($0) }).base64EncodedString(), signing: "not-base64-!!!", server: BCTestKeys.x509Public))
        // Валидные входные данные
        XCTAssertNotNil(BloodControlProtocol.decodeCredentials(bearer: "tok", aes: Data((0..<32).map { UInt8($0) }).base64EncodedString(), signing: BCTestKeys.pkcs8Private, server: BCTestKeys.x509Public))
    }
}