import Foundation

/// Фасад BloodControl API (Kotlin `BloodControlAidex` — object, 1:1).
///
/// Отличия iOS-порта:
/// — секреты сборки читаются из Info.plist (`$(BC_AIDEX_*)` ←
///   `xDripConfigOverride.xcconfig`, gitignored); без них `available == false`;
/// — RU-гейт: `Locale.preferredLanguages.first` начинается с "ru";
/// — `requestAndInstall` асинхронный (Kotlin — synchronous `@Synchronized`):
///   выполнение на фоновой serial-очереди, completion — на main;
/// — кэш: `UserDefaults(suiteName: "bloodcontrol_aidex")` (аналог
///   SharedPreferences "bloodcontrol_aidex").
final class BloodControlAidex {

    static let shared = BloodControlAidex()

    /// Credеншелы сборки; nil — BloodControl не настроен в этой сборке.
    /// Вычисляются eagerly (дешёво: base64 + SecKey) — `available` читается
    /// из UI-потока.
    private let credentials: BloodControlProtocol.Credentials?

    /// Русская локализация — условие включения BloodControl (Kotlin
    /// `isRussian`: locales[0].language == "ru").
    static var isRussian: Bool {
        Locale.preferredLanguages.first?.hasPrefix("ru") == true
    }

    /// BloodControl доступен в этой сборке (RU + 4 секрета).
    var available: Bool { credentials != nil }

    private let queue = DispatchQueue(label: "bloodcontrol.aidex", qos: .utility)
    private let providerLock = NSLock()
    private var storedProvider: BloodControlAidexKeyProvider?
    private let cache: BloodControlCache

    init() {
        credentials = BloodControlProtocol.credentialsFromBundle()
        let defaults = UserDefaults(suiteName: "bloodcontrol_aidex") ?? .standard
        cache = UserDefaultsBloodControlCache(defaults: defaults)
    }

    private var provider: BloodControlAidexKeyProvider? {
        providerLock.lock()
        defer { providerLock.unlock() }
        if let storedProvider { return storedProvider }
        guard let credentials else { return nil }
        let created = BloodControlAidexKeyProvider(
            credentials: credentials,
            transport: BloodControlHttpsTransport(bearer: credentials.bearer),
            cache: cache)
        storedProvider = created
        return created
    }

    // MARK: - Kotlin API (1:1)

    /// Оффлайн-идентичности могут найти пред-индексированные зашифрованные
    /// ключи; этот кэш здесь никогда не обновляется (Kotlin `cachedSerials`).
    var cachedSerials: [String] {
        guard let raw = cache.string("allowlist"),
              let data = raw.data(using: .utf8),
              let array = try? JSONSerialization.jsonObject(with: data) as? [Any] else { return [] }
        return array.compactMap { entry in
            guard let raw = entry as? String else { return nil }
            return BloodControlProtocol.normalizeSerial(raw)
        }
    }

    /// Запросить ключи сенсора и установить их в provisioning store.
    ///
    /// - Parameter reuseSaved: импортированный или ранее полученный материал
    ///   всегда важнее нового сетевого запроса (Kotlin `reuseSaved = true`).
    ///   Ручная UI-кнопка передаёт `false` — явный запрос должен получить
    ///   явный ответ сервера.
    /// - Parameter completion: результат — на main queue.
    func requestAndInstall(serial: String,
                           reuseSaved: Bool = true,
                           completion: @escaping (BloodControlKeyResult) -> Void) {
        queue.async { [weak self] in
            guard let self else { return }
            let result = self.performRequestAndInstall(serial: serial, reuseSaved: reuseSaved)
            DispatchQueue.main.async { completion(result) }
        }
    }

    private func performRequestAndInstall(serial: String, reuseSaved: Bool) -> BloodControlKeyResult {
        if !Self.isRussian {
            return BloodControlKeyResult(error: "BloodControl API недоступен")
        }
        // Импортированный или ранее полученный материал всегда важнее
        // нового сетевого запроса.
        if reuseSaved, AidexProvisioningStore.shared.hasSaved(serial) {
            return BloodControlKeyResult()
        }
        let result = requestKeys(serial: serial)
        guard let keys = result.keys else { return result }
        return AidexProvisioningStore.shared.saveAndInstall(serial, secret: keys.secret, iv: keys.iv)
            ? result
            : BloodControlKeyResult(error: "Не удалось сохранить ключи сенсора")
    }

    private func requestKeys(serial: String) -> BloodControlKeyResult {
        if !Self.isRussian {
            return BloodControlKeyResult(error: "BloodControl API недоступен")
        }
        guard let provider else {
            return BloodControlKeyResult(error: "BloodControl API не настроен в этой сборке")
        }
        return provider.request(serialInput: serial)
    }
}

/// UserDefaults-кэш (Kotlin — SharedPreferences-обёртка в `requestKeys`).
final class UserDefaultsBloodControlCache: BloodControlCache {
    private let defaults: UserDefaults

    init(defaults: UserDefaults) {
        self.defaults = defaults
    }

    func string(_ key: String) -> String? {
        defaults.string(forKey: key)
    }

    func long(_ key: String) -> Int64 {
        Int64(defaults.integer(forKey: key))
    }

    func put(_ key: String, _ value: String) {
        defaults.set(value, forKey: key)
    }

    func put(_ key: String, _ value: Int64) {
        defaults.set(value, forKey: key)
    }
}