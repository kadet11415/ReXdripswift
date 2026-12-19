import Foundation

/// Кэш провайдера (Kotlin `BloodControlCache`): UserDefaults-реализация в
/// фасаде; in-memory — для тестов.
protocol BloodControlCache {
    func string(_ key: String) -> String?
    func long(_ key: String) -> Int64
    func put(_ key: String, _ value: String)
    func put(_ key: String, _ value: Int64)
}

/// Результат запроса ключей (Kotlin `BloodControlKeyResult`): ключи, ошибка
/// (понятный текст — показывается пользователю), дедлайн повторной попытки.
struct BloodControlKeyResult {
    let keys: AidexPairingMaterial?
    let error: String
    let retryAtMillis: Int64?

    init(keys: AidexPairingMaterial? = nil, error: String = "", retryAtMillis: Int64? = nil) {
        self.keys = keys
        self.error = error
        self.retryAtMillis = retryAtMillis
    }
}

/// Ошибки протокола (Kotlin GeneralSecurityException vs JSONException):
/// `.crypto` — подпись/GCM (не transient, не ретраить как outage),
/// `.invalidResponse` — невалидный JSON/схема.
enum BloodControlError: Error {
    case crypto
    case invalidResponse
}

/// Serial-запросы сериализуются, кэшируются и rate-лимитятся, включая явные
/// UI-запросы (Kotlin `BloodControlAidexKeyProvider` — 1:1).
///
/// Состояние (`disabled`, `disabledSensors`) защищено рекурсивным локом —
/// аналог Kotlin `@Synchronized`; post/backoff/disable вызываются из
/// `request` под уже захваченным локом.
final class BloodControlAidexKeyProvider {

    static let allowlistPath = "/v2/clients/android/allowlist"
    static let keysPath = "\(allowlistPath)/aidex-keys"

    private static let allowlistTtlMillis: Int64 = 5 * 60_000
    private static let serialMissTtlMillis: Int64 = 5 * 60_000
    private static let negativeCacheTtlMillis: Int64 = 60 * 60_000
    private static let backoffDelays: [Int64] = [15 * 60_000, 60 * 60_000, 6 * 60 * 60_000, 24 * 60 * 60_000]

    private let credentials: BloodControlProtocol.Credentials
    private let transport: BloodControlTransport
    private let cache: BloodControlCache
    private let now: () -> Int64

    private let lock = NSRecursiveLock()
    private var disabled = false
    private var disabledReason = "BloodControl API недоступен в этом сеансе"
    private var disabledSensors = Set<String>()

    init(credentials: BloodControlProtocol.Credentials,
         transport: BloodControlTransport,
         cache: BloodControlCache,
         now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) {
        self.credentials = credentials
        self.transport = transport
        self.cache = cache
        self.now = now
    }

    // MARK: - Kotlin `request` (1:1)

    func request(serialInput: String) -> BloodControlKeyResult {
        lock.lock()
        defer { lock.unlock() }
        guard let serial = BloodControlProtocol.normalizeSerial(serialInput) else {
            return failure("Проверьте серийный номер")
        }
        if disabled { return failure(disabledReason) }
        if disabledSensors.contains(serial) {
            return failure("BloodControl API недоступен для этого сенсора")
        }
        if let deadline = activeDeadline("retry_global") {
            return failure("Повторите запрос позже", deadline)
        }
        if now() < cache.long("retry_\(serial)") {
            return failure("Повторите запрос позже")
        }
        do {
            var allowlist = cachedAllowlist()
            if (allowlist == nil || now() - cache.long("allowlist_at") >= Self.allowlistTtlMillis),
               now() >= cache.long("retry_allowlist") {
                if let response = try post(Self.allowlistPath) {
                    guard let entries = response["allowlistAidex"] as? [Any] else {
                        disable("allowlist_schema", "BloodControl вернул некорректный список сенсоров")
                        return failure("Некорректный ответ BloodControl")
                    }
                    var normalized: [String] = []
                    for entry in entries {
                        guard let raw = entry as? String else { continue }
                        let value = BloodControlProtocol.normalizeAllowlistEntry(raw)
                        if BloodControlProtocol.normalizeSerial(value) != nil { normalized.append(value) }
                    }
                    if let data = try? JSONSerialization.data(withJSONObject: normalized),
                       let string = String(data: data, encoding: .utf8) {
                        cache.put("allowlist", string)
                    }
                    cache.put("allowlist_at", now())
                    cache.put("allowlist_failures", 0)
                    cache.put("retry_allowlist_transient", 0)
                    allowlist = normalized
                }
            }
            if disabled { return failure(disabledReason) }
            if let deadline = activeDeadline("retry_global") {
                return failure("BloodControl API временно недоступен", deadline)
            }
            guard let entries = allowlist else {
                // Сбой обновления не может установить отсутствие нового серийника —
                // сохраняем transient-дедлайн вместо terminal serial miss.
                return failure("Не удалось проверить доступность сенсора в BloodControl",
                               activeDeadline("retry_allowlist_transient"))
            }
            if !entries.contains(serial) {
                if let deadline = activeDeadline("retry_allowlist_transient") {
                    return failure("Не удалось проверить доступность сенсора в BloodControl", deadline)
                }
                cache.put("retry_\(serial)", now() + Self.serialMissTtlMillis)
                return failure("Сенсор отсутствует в списке BloodControl")
            }
            guard let response = try post(Self.keysPath, serial: serial) else {
                return failure(disabled ? disabledReason : "Ключи BloodControl недоступны. Повторите запрос позже",
                               activeDeadline("retry_global"))
            }
            guard let keys = BloodControlProtocol.parseKeys(response, serial: serial) else {
                disabledSensors.insert(serial)
                return failure("BloodControl вернул некорректные ключи")
            }
            cache.put("failures", 0)
            // Вызывающий (фасад) коммитит ключи в зашифрованный provisioning store.
            return BloodControlKeyResult(keys: keys)
        } catch {
            // Сетевые ошибки обработаны в post(); невалидные envelope/JSON — не
            // transient network failure и не должны ретраиться как outage.
            let cryptoFailure = (error as? BloodControlError) == .crypto
            disable(cryptoFailure ? "request_crypto" : "invalid_response",
                    cryptoFailure ? "Не удалось подготовить защищённый запрос BloodControl"
                                  : "Некорректный ответ BloodControl")
            return failure(disabledReason)
        }
    }

    // MARK: - private (Kotlin `post`, `backoff`, `disable`, `failure`)

    private func cachedAllowlist() -> [String]? {
        guard let raw = cache.string("allowlist"),
              let data = raw.data(using: .utf8),
              let array = try? JSONSerialization.jsonObject(with: data) as? [Any] else { return nil }
        return array.compactMap { $0 as? String }
    }

    /// Kotlin `post` — бросает `.crypto`/`.invalidResponse` наружу (в catch
    /// `request`); сетевые ошибки гасятся здесь с backoff.
    private func post(_ path: String, serial: String? = nil) throws -> [String: Any]? {
        let time = BloodControlProtocol.timestamp(now())
        let deviceId: String
        if let existing = cache.string("device_id") {
            deviceId = existing
        } else {
            deviceId = UUID().uuidString
            cache.put("device_id", deviceId)
        }
        guard let plain = BloodControlProtocol.plaintext(deviceId: deviceId, timestamp: time, serial: serial),
              let body = BloodControlProtocol.wrap(plaintext: plain, timestamp: time, credentials: credentials) else {
            throw BloodControlError.crypto
        }
        let operation = serial == nil ? "allowlist" : "keys"
        let response: BloodControlResponse
        do {
            response = try transport.post(path: path, body: body).get()
        } catch {
            print("[BloodControlAidex] \(operation) failure=network")
            backoff(allowlistOnly: serial == nil)
            return nil
        }
        // Аутентификационные ошибки могут быть неподписанными — тело не парсим.
        print("[BloodControlAidex] \(operation) http=\(response.status)")
        if response.status == 401 {
            disable("authorization", "Сервер BloodControl отклонил авторизацию (401)")
            return nil
        }
        if response.status == 403 {
            if serial == nil {
                disable("forbidden", "Сервер BloodControl отказал в доступе (403)")
            } else if let serial {
                disabledSensors.insert(serial)
            }
            return nil
        }
        // Шлюзы/rate-limiter могут отдать неподписанные ошибки — классифицируем
        // только статус; тела не парсим и не считаем permanent signature failure.
        if response.status == 429 || (500...599).contains(response.status) {
            backoff()
            return nil
        }
        guard let signature = response.signature,
              BloodControlProtocol.verify(body: response.body, header: signature, key: credentials.serverKey) else {
            disable("response_signature", "Не удалось проверить подлинность ответа BloodControl")
            return nil
        }
        if response.status != 200 {
            if let serial {
                cache.put("retry_\(serial)", now() + Self.negativeCacheTtlMillis)
            } else {
                // Подписанные client/content ошибки тоже negative-cache: иначе
                // пустой кэш позволил бы каждому явному UI-запросу повторить отказ.
                cache.put("retry_allowlist", now() + Self.negativeCacheTtlMillis)
                cache.put("retry_allowlist_transient", 0)
            }
            return nil
        }
        guard let json = try? JSONSerialization.jsonObject(with: response.body) as? [String: Any] else {
            throw BloodControlError.invalidResponse
        }
        return json
    }

    private func backoff(allowlistOnly: Bool = false) {
        let failuresKey = allowlistOnly ? "allowlist_failures" : "failures"
        let failures = Int(min(max(cache.long(failuresKey), 0), 3))
        let delay = Self.backoffDelays[failures]
        cache.put(failuresKey, Int64(failures + 1))
        let deadline = now() + delay
        if allowlistOnly {
            cache.put("retry_allowlist", deadline)
            cache.put("retry_allowlist_transient", deadline)
        } else {
            cache.put("retry_global", deadline)
        }
    }

    private func activeDeadline(_ key: String) -> Int64? {
        let value = cache.long(key)
        return now() < value ? value : nil
    }

    /// Никогда не логируем сообщения исключений, тела, заголовки, ключи или
    /// записи allowlist — только код причины.
    private func disable(_ code: String, _ reason: String) {
        disabled = true
        disabledReason = reason
        print("[BloodControlAidex] disabled reason=\(code)")
    }

    private func failure(_ message: String, _ retryAtMillis: Int64? = nil) -> BloodControlKeyResult {
        BloodControlKeyResult(error: message, retryAtMillis: retryAtMillis)
    }
}