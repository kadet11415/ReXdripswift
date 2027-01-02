import XCTest
import CryptoKit
@testable import xdrip

final class AidexProtocolTests: XCTestCase {
    func testStartupInfoFrameParsesOpcodePayloadAndCRC() {
        var frame = Data([0x10, 0x00, 0x00, 1, 2, 3, 14, 14, 0, 0x47, 0x58, 0x2D, 0x30, 0x31, 0, 0, 0])
        frame = CRC16.append(frame)

        let info = AidexParser.parseStartupDeviceInfoFrame(frame)

        XCTAssertEqual(info?.firmwareVersion, "1.2")
        XCTAssertEqual(info?.hardwareVersion, "3.14")
        XCTAssertEqual(info?.wearDays, 14)
        XCTAssertEqual(info?.modelName, "GX-01")
    }

    func testStartupInfoFrameRejectsInvalidCRCAndMalformedHeader() {
        var invalidCRC = CRC16.append(Data([0x10, 0x00, 0x00, 1, 2, 3, 14, 0, 0, 0x47, 0x58, 0x2D, 0x30, 0x31, 0, 0, 0]))
        invalidCRC[invalidCRC.count - 1] ^= 0x01
        XCTAssertNil(AidexParser.parseStartupDeviceInfoFrame(invalidCRC))

        let badHeader = CRC16.append(Data([0x10, 0x01, 0x00, 1, 2, 3, 14, 0, 0, 0x47, 0x58, 0x2D, 0x30, 0x31, 0, 0, 0]))
        XCTAssertNil(AidexParser.parseStartupDeviceInfoFrame(badHeader))
        XCTAssertNil(AidexParser.parseStartupDeviceInfoFrame(Data([0x10])))
    }

    func testLegacyStartTimeParserAcceptsValidAndAllZeroPayloads() {
        let valid = Data([0xE8, 0x07, 10, 21, 12, 30, 45, 0, 0])
        let parsed = AidexParser.parseLocalStartTimePayload(valid)
        XCTAssertEqual(parsed?.year, 2024)
        XCTAssertEqual(parsed?.month, 10)
        XCTAssertEqual(parsed?.day, 21)

        XCTAssertTrue(AidexParser.parseLocalStartTimePayload(Data(repeating: 0, count: 9))?.isAllZeros == true)
        XCTAssertNil(AidexParser.parseLocalStartTimePayload(Data([0xFF, 0xFF, 13, 32, 25, 61, 61])))
    }

    /// §24 test vector: serial `2222267V4E` — если secret/IV не match'ит,
    /// весь ключевой обмен и шифрование не заработают.
    func testSerialCryptoKeyDerivationTestVector() {
        let secret = SerialCrypto.deriveSecret("2222267V4E")
        let iv = SerialCrypto.deriveIV("2222267V4E")
        XCTAssertEqual(secret.count, 16)
        XCTAssertEqual(iv.count, 16)
        XCTAssertEqual(
            secret.map { String(format: "%02x", $0) }.joined(),
            "4b76169576da80e4eeacf886230873d2"
        )
        XCTAssertEqual(
            iv.map { String(format: "%02x", $0) }.joined(),
            "14cb6a3a39b96c448ebc39185f70f8aa"
        )
    }

    func testF003FrameClassificationAndCRCValidation() {
        var frame = Data(repeating: 0, count: AidexFrame.dataFrameLength)
        frame[0] = 0xA1
        frame[6] = 100
        let crc = CRC16.checksum(frame.prefix(15))
        frame[15] = UInt8(crc & 0xFF)
        frame[16] = UInt8(crc >> 8)

        XCTAssertTrue(isDataFrame(AidexParser.classifyFrame(frame)))
        XCTAssertTrue(AidexParser.validateFrameCRC(frame))
        XCTAssertEqual(AidexParser.parseDataFrame(frame)?.glucoseMgDl, 100)

        frame[15] ^= 0x01
        XCTAssertFalse(AidexParser.validateFrameCRC(frame))
    }

    /// Порт AidexKit/AidexIntegrationTests: захваченный F003-кадр из
    /// JugglucoNG (AiDexParserDataFrameTests) с оригинальным CRC — offset 43 мин, 63 mg/dL.
    func testF003CapturedMinuteOffset() throws {
        let data = Data([0x01, 0x00, 0x02, 0x00, 0x2B, 0x00, 0x3F, 0x84, 0x4F, 0x03, 0x86, 0x0B, 0x43, 0x02, 0x00, 0x7D, 0xCE])
        XCTAssertTrue(AidexParser.validateFrameCRC(data))
        let frame = try XCTUnwrap(AidexParser.parseDataFrame(data))
        XCTAssertEqual(frame.timeOffsetMinutes, 43)
        XCTAssertEqual(frame.glucoseMgDl, 63)
    }

    func testF003LengthsCRCScalingAndSentinel() throws {
        var payload = Data(repeating: 0, count: 15)
        payload[0] = 0xD2
        payload[4] = 2
        payload[6] = 200
        let valid = CRC16.append(payload)
        XCTAssertTrue(AidexParser.validateFrameCRC(valid))
        let parsed = try XCTUnwrap(AidexParser.parseDataFrame(valid))
        XCTAssertTrue(parsed.isValid)
        XCTAssertEqual(parsed.glucoseMgDl, 100)
        XCTAssertEqual(parsed.timeOffsetMinutes, 2)
        var corrupt = valid
        corrupt[6] ^= 1
        XCTAssertFalse(AidexParser.validateFrameCRC(corrupt))
        XCTAssertNil(AidexParser.parseDataFrame(Data(valid.prefix(16))))
        XCTAssertNil(AidexParser.parseDataFrame(valid + Data([0])))
        payload[6] = 0xFF
        payload[7] = 0x03
        XCTAssertFalse(try XCTUnwrap(AidexParser.parseDataFrame(CRC16.append(payload))).isValid)
    }

    /// Диапазон 20..500 mg/dL проверяется ПОСЛЕ opcode scaling (0xD2 = x0.5),
    /// sentinel 1023 — по raw 10-bit значению.
    func testRangeUsesScaledMgDlWhileSentinelUsesRawValue() throws {
        let cases: [(UInt8, Int, Float, Bool)] = [
            (0xD2, 40, 20, true), (0xD2, 39, 19.5, false),
            (0xD2, 600, 300, true), (0xD2, 1000, 500, true),
            (0xD2, 1001, 500.5, false), (0xD2, 1023, 511.5, false),
            (0xA1, 20, 20, true), (0xA1, 500, 500, true), (0xA1, 501, 501, false)
        ]
        for (opcode, raw, expected, valid) in cases {
            var payload = Data(repeating: 0, count: 15)
            payload[0] = opcode
            payload[6] = UInt8(raw & 0xFF)
            payload[7] = UInt8(raw >> 8)
            let frame = try XCTUnwrap(AidexParser.parseDataFrame(CRC16.append(payload)))
            XCTAssertEqual(frame.glucoseMgDl, expected, "opcode=\(opcode) raw=\(raw)")
            XCTAssertEqual(frame.isValid, valid, "opcode=\(opcode) raw=\(raw)")
        }
    }

    /// Порт AidexKit: гейт прогрева — offset кадра обязателен, sessionAge
    /// проверяется, только если время старта уже известно.
    func testWarmupPolicyUsesOffsetAndOptionalSessionAge() {
        XCTAssertEqual(ConstantsAidex.warmupMinutes, 7)
        XCTAssertFalse(AidexReadingPolicy.finishedWarmup(offsetMinutes: nil, sessionAge: 3600))
        XCTAssertFalse(AidexReadingPolicy.finishedWarmup(offsetMinutes: 6, sessionAge: 3600))
        XCTAssertTrue(AidexReadingPolicy.finishedWarmup(offsetMinutes: 7, sessionAge: 3600))
        XCTAssertTrue(AidexReadingPolicy.finishedWarmup(offsetMinutes: 7, sessionAge: nil))
        XCTAssertFalse(AidexReadingPolicy.finishedWarmup(offsetMinutes: 7, sessionAge: 419))
        XCTAssertTrue(AidexReadingPolicy.finishedWarmup(offsetMinutes: 7, sessionAge: 420))
    }

    /// Порт AidexKit: неизвестный старт / будущее > 10 мин / отрицательный offset
    /// дают nil — метка не подменяется на now.
    func testTimestampPolicyRejectsUnknownStartAndFuture() {
        let now = Date(timeIntervalSince1970: 1_790_000_000)
        // старт неизвестен (0) или в будущем — nil
        XCTAssertNil(AidexReadingPolicy.timestamp(startTimeMs: 0, offsetMinutes: 2, now: now))
        XCTAssertNil(AidexReadingPolicy.timestamp(startTimeMs: 1_790_000_000_000, offsetMinutes: -1, now: now))
        // старт через 10 минут от now, смещение 11 мин → будущее 11 мин → nil
        XCTAssertNil(AidexReadingPolicy.timestamp(startTimeMs: 1_790_000_000_000, offsetMinutes: 11, now: now))
        // старт 1000 с назад + 2 мин → метка в прошлом
        XCTAssertEqual(
            AidexReadingPolicy.timestamp(startTimeMs: 1_789_999_000_000, offsetMinutes: 2, now: now),
            Date(timeIntervalSince1970: 1_789_999_120)
        )
        // будущее 5 мин допускается, 601 с — нет
        XCTAssertTrue(AidexReadingPolicy.accepts(timestamp: now.addingTimeInterval(300), now: now))
        XCTAssertFalse(AidexReadingPolicy.accepts(timestamp: now.addingTimeInterval(601), now: now))
        XCTAssertFalse(AidexReadingPolicy.accepts(timestamp: Date(timeIntervalSince1970: 0), now: now))
    }

    private func isDataFrame(_ type: AidexParser.FrameType) -> Bool {
        if case .data = type { return true }
        return false
    }

    // MARK: - AiDexSerialIdentity (порт JugglucoNG)

    func testSerialIdentityCoversWholeFamily() {
        // Канонические generation/family-имена → X- namespace
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("AiDEX X-2222267V4E"), "X-2222267V4E")
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("Aidex F-22222KWPGG"), "X-22222KWPGG")
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("Linx X-2222267V4E"), "X-2222267V4E")
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("Lumiflex F-22222KWPGG"), "X-22222KWPGG")
        // Склеенные и семейные формы (старый stripPrefix их не покрыл бы)
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("IndiaX-22222E7T6K"), "X-22222E7T6K")
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("VitaTok-22222DA48D"), "X-22222DA48D")
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("Vista-22222ABCDEF"), "X-22222ABCDEF")
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("Lumi-2222258CUW"), "X-2222258CUW")
        // bare-11 fallback
        XCTAssertEqual(AiDexSerialIdentity.canonicalFromAdvertisement("2222267V4EX"), "X-2222267V4EX")
        // MAC fallback
        XCTAssertEqual(AiDexSerialIdentity.fallbackCanonicalFromAddress("AA:BB:CC:DD:EE:FF"), "X-AABBCCDDEEFF")
        XCTAssertNil(AiDexSerialIdentity.canonicalFromAdvertisement("garbage!!"))
    }

    /// RXC- — рекламный префикс новых партий AiDex (JugglucoNG 0cdf202c7):
    /// серийник берётся из имени; MAC-fallback и крипто-деривация те же.
    func testRxcUsesAdvertisedSerialForNewAndMacFallbackSensors() {
        let name = "RXC-22222ABC9P"
        let canonical = AiDexSerialIdentity.canonicalFromAdvertisement(name)
        XCTAssertEqual(canonical, "X-22222ABC9P")
        let recovered = AiDexSerialIdentity.advertisedProtocolSerialForMacFallback(
            storedSensorId: "X-020000000001", address: "02:00:00:00:00:01", advertisedName: name)
        XCTAssertEqual(recovered, "22222ABC9P")
        // Продакшн нормализует серийник до key exchange (AidexSensor init).
        for input in [name, canonical!, recovered!] {
            let exchange = AidexKeyExchange(bareSerial: AiDexSerialIdentity.bareSerial(input))
            XCTAssertEqual(exchange.bareSerial, "22222ABC9P")
            XCTAssertEqual(exchange.challenge, SerialCrypto.deriveSecret("22222ABC9P"))
        }
        for invalid in ["RXCX-22222ABC9P", "RXC-1234567", "RXC-22222ABC9P-extra"] {
            XCTAssertNil(AiDexSerialIdentity.canonicalFromAdvertisement(invalid), invalid)
        }
    }

    func testSerialIdentityBareSerialAndProductBrand() {
        XCTAssertEqual(AiDexSerialIdentity.bareSerial("AiDEX X-2222267V4E"), "2222267V4E")
        XCTAssertEqual(AiDexSerialIdentity.bareSerial("Aidex F-22222KWPGG"), "22222KWPGG")
        XCTAssertEqual(AiDexSerialIdentity.bareSerial("IndiaX-22222E7T6K"), "22222E7T6K")
        XCTAssertEqual(AiDexSerialIdentity.bareSerial("VitaTok-22222DA48D"), "22222DA48D")
        XCTAssertEqual(AiDexSerialIdentity.productBrandFromAdvertisement("Lumi-2222258CUW"), "LUMI")
        XCTAssertEqual(AiDexSerialIdentity.productBrandFromAdvertisement("Lumiflex X-2222267V4E"), "LUMI")
        // Бейдж бренда — только LUMI; AIDEX/LINX/INDIA — семейные слова, не бренды (1:1 Kotlin).
        XCTAssertNil(AiDexSerialIdentity.productBrandFromAdvertisement("IndiaX-22222E7T6K"))
        XCTAssertNil(AiDexSerialIdentity.productBrandFromAdvertisement("AiDEX X-2222267V4E"))
    }

    /// «Пользователи не потеряют работающие сенсоры»: для всех имён, которые
    /// поддерживал старый SerialCrypto.stripPrefix, новый bareSerial обязан
    /// давать тот же bare — иначе vault-ключи сменились бы и существующие
    /// pair-креденциалы стали бы недостижимы.
    func testSerialIdentityParityWithLegacyStripPrefix() {
        let names = [
            "AiDEX X-2222267V4E", "AIDEX X-2222267V4E", "AiDex X-2222267V4E",
            "Linx X-2222267V4E", "Lumiflex X-2222267V4E",
            "AiDEX F-22222KWPGG", "AIDEX F-22222KWPGG", "AiDex F-22222KWPGG",
            "Linx F-22222KWPGG", "Lumiflex F-22222KWPGG",
            "Lumi-2222258CUW", "LUMI-2222258CUW",
            "X-2222267V4E", "F-22222KWPGG",
        ]
        for name in names {
            let legacy = SerialCrypto.stripPrefix(name)
                .trimmingCharacters(in: .whitespaces).uppercased()
            XCTAssertEqual(
                AiDexSerialIdentity.bareSerial(name), legacy,
                "bareSerial diverged from legacy stripPrefix for \(name)"
            )
        }
    }

    func testProvisioningStoreNormalizeSerialCoversFamilyPrefixes() {
        XCTAssertEqual(AidexProvisioningStore.normalizeSerial("AiDEX X-2222267V4E"), "2222267V4E")
        XCTAssertEqual(AidexProvisioningStore.normalizeSerial("IndiaX-22222E7T6K"), "22222E7T6K")
        XCTAssertEqual(AidexProvisioningStore.normalizeSerial("VitaTok-22222DA48D"), "22222DA48D")
        XCTAssertNil(AidexProvisioningStore.normalizeSerial("garbage!!"))
    }

    // MARK: - AiDexSetupKeyGate

    func testSetupKeyGateRequiresKeysForFSeriesOnly() {
        // Уникальные bare — гейт персистит F-наблюдения в UserDefaults-suite
        XCTAssertTrue(AiDexSetupKeyGate.requiresKeys(serial: "22222TESTF001", advertisedName: "Aidex F-22222TESTF001"))
        XCTAssertFalse(AiDexSetupKeyGate.requiresKeys(serial: "22222TESTX001", advertisedName: "AiDEX X-22222TESTX001"))
        // F-наблюдение персистентно: ключи нужны и без имени на этом запуске
        XCTAssertTrue(AiDexSetupKeyGate.requiresKeys(serial: "22222TESTF001", advertisedName: ""))
        // X-серия без ключей подключается сразу
        XCTAssertTrue(AiDexSetupKeyGate.mayConnect(serial: "22222TESTX001", advertisedName: "AiDEX X-22222TESTX001"))
    }

    // MARK: - Vault legacy-миграция

    func testVaultMigratesLegacyKeyedPairCredential() {
        let primary = InMemoryPairKeyStore()
        let recovery = InMemoryPairKeyStore()
        let vault = AiDexPairKeyVault(primary: primary, recovery: recovery)

        // Запись, сделанная СТАРЫМ приложением: sensor=VISTA-22222ABCDEF
        // (старый stripPrefix неcoverил семейные имена без «X-» и возвращал
        // имя как есть), checksum по этому полю, ключ pairKey_v1_VISTA-….
        let pairKey = Data((0..<16).map { UInt8(($0 * 17) & 0xFF) })
        let keyHex = pairKey.map { String(format: "%02X", $0) }.joined()
        let legacySensor = "VISTA-22222ABCDEF"
        let checksum = Data(SHA256.hash(data: Data(
            "JUGGLUCONG_AIDEX_PAIR_KEY\n1\n\(legacySensor)\n\(keyHex)".utf8
        ))).map { String(format: "%02x", $0) }.joined()
        let legacyPayload = """
        JUGGLUCONG_AIDEX_PAIR_KEY
        version=1
        sensor=\(legacySensor)
        pair_key=\(keyHex)
        sha256=\(checksum)
        """
        primary.write("pairKey_v1_VISTA-22222ABCDEF", legacyPayload)

        // Новая канонизация: «Vista-22222ABCDEF» → «22222ABCDEF»; vault обязан
        // найти legacy-запись и мигрировать её под новый ключ.
        XCTAssertEqual(vault.load("Vista-22222ABCDEF"), pairKey)
        XCTAssertNotNil(primary.read("pairKey_v1_22222ABCDEF"))
        // Повторное чтение — уже по новому ключу
        XCTAssertEqual(vault.load("Vista-22222ABCDEF"), pairKey)
    }

    // MARK: - Bootstrap policy (AiDexBootstrapStep)

    func testBootstrapStepResolveCoversAllBranches() {
        // X-серия (ключи не нужны) — connect при любом состоянии материала.
        XCTAssertEqual(AiDexBootstrapStep.resolve(requiresKeys: false, hasKeys: false, bloodControlAvailable: false, hasCnSession: false), .connect)
        // Ключи уже есть (материал или PAIR-vault) — connect.
        XCTAssertEqual(AiDexBootstrapStep.resolve(requiresKeys: true, hasKeys: true, bloodControlAvailable: false, hasCnSession: false), .connect)
        // F-серия без ключей: BloodControl приоритетнее CN-облака.
        XCTAssertEqual(AiDexBootstrapStep.resolve(requiresKeys: true, hasKeys: false, bloodControlAvailable: true, hasCnSession: true), .fetchBloodControl)
        // Нет BloodControl, но есть CN-сессия — fetchCN.
        XCTAssertEqual(AiDexBootstrapStep.resolve(requiresKeys: true, hasKeys: false, bloodControlAvailable: false, hasCnSession: true), .fetchCN)
        // Ни BloodControl, ни CN-сессии — нужен вход пользователя.
        XCTAssertEqual(AiDexBootstrapStep.resolve(requiresKeys: true, hasKeys: false, bloodControlAvailable: false, hasCnSession: false), .signInRequired)
        // user-action требуется только у signInRequired.
        XCTAssertTrue(AiDexBootstrapStep.signInRequired.requiresUserAction)
        XCTAssertFalse(AiDexBootstrapStep.connect.requiresUserAction)
        XCTAssertFalse(AiDexBootstrapStep.fetchCN.requiresUserAction)
        XCTAssertFalse(AiDexBootstrapStep.fetchBloodControl.requiresUserAction)
    }
}

private final class InMemoryPairKeyStore: AiDexPairKeyVault.PairKeyStore {
    var items: [String: String] = [:]
    func read(_ account: String) -> String? { items[account] }
    func write(_ account: String, _ payload: String) -> Bool { items[account] = payload; return true }
    func remove(_ account: String) -> Bool { items.removeValue(forKey: account); return true }
}
