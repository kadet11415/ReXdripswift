import Foundation

/// Setup-политика: продуктовые метки никогда не меняют криптографическую
/// стратегию драйвера.
///
/// iOS-порт 1:1 от JugglucoNG `AiDexSetupKeyGate`: F-меткаobserved-персистентна
/// (отдельная suite UserDefaults `aidex_setup_key_requirements_v2`), т.к.
/// некоторые F-партии несут G/H-серийники, а более поздний выбор может нести
/// только stored serial без имени рекламы.
enum AiDexSetupKeyGate {

    private static let prefsSuiteName = "aidex_setup_key_requirements_v2"

    /// «Aidex F-22222KWPGG» / «F-22222KWPGG» / «AIDEX F-…» — F-серия.
    private static let fName = try! NSRegularExpression(
        pattern: "(?:^|\\s)(?:AIDEX\\s+)?F\\s*-\\s*[A-Z0-9]{8,14}(?=$|\\s)",
        options: [.caseInsensitive])

    private static var prefs: UserDefaults {
        UserDefaults(suiteName: prefsSuiteName) ?? .standard
    }

    /// Сенсору нужны provisioned-ключи (F-серия). Наблюдение F-имени
    /// персистентно: после первой встречи метка сохраняется для bare-серии.
    static func requiresKeys(serial: String, advertisedName: String) -> Bool {
        guard let bare = AidexProvisioningStore.normalizeSerial(serial) else { return false }
        let range = NSRange(advertisedName.startIndex..., in: advertisedName)
        if fName.firstMatch(in: advertisedName, range: range) != nil {
            if !prefs.bool(forKey: bare) { prefs.set(true, forKey: bare) }
            return true
        }
        return prefs.bool(forKey: bare)
    }

    /// Есть ли ключи: provisioned-материал (store) или vault pair-key.
    /// (Kotlin дополнительно проверяет in-memory `AiDexPairingMaterialRegistry`;
    /// на iOS его роль покрывает store — импорт JSON всегда проходит через него.)
    static func hasKeys(serial: String) -> Bool {
        AidexProvisioningStore.shared.hasSaved(serial) ||
            AiDexPairKeyVault.shared.load(serial) != nil
    }

    static func mayConnect(serial: String, advertisedName: String) -> Bool {
        !requiresKeys(serial: serial, advertisedName: advertisedName) || hasKeys(serial: serial)
    }
}