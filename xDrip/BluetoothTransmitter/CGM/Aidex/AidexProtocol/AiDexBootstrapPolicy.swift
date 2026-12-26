import Foundation

/// Setup-политика AiDEX: какой шаг нужен, чтобы довести сенсор (особенно F-серию)
/// до рабочего key-exchange. Чистая функция (без BLE/сети) — используется и драйвером
/// (`AidexSensor` key-exchange), и UI настроек периферии.
///
/// Образец — JugglucoNG `AiDexSetupKeyGate` + bootstrap-policy-подход драйвера Ottai
/// (`OttaiV3BootstrapPolicy`). Продуктовые метки (F-/X-/G-) не меняют крипто-стратегию —
/// они решают только routing ключей (Aidex.md §1/§2/§6).
///
/// Полная активация нового F-сенсора (Aidex.md §6): SN-challenge отклонён → нужен
/// provisioned-материал (CN-облак `getSnConfig` или BloodControl RU) → повторный F001.
enum AiDexBootstrapStep: Equatable {
    /// Ключи доступны (provisioned-материал или PAIR-vault) или не нужны (X-серия) —
    /// подключаемся как обычно.
    case connect
    /// F-серия, ключей нет, BloodControl доступен (RU-сборка) — запрашиваем ключи там.
    case fetchBloodControl
    /// F-серия, ключей нет, есть сессия CN-облака — забираем материал через getSnConfig.
    case fetchCN
    /// F-серия, ключей нет, и нет ни CN-сессии, ни BloodControl — нужен вход пользователя
    /// (CN-облак по телефону +86) либо импорт материала / BloodControl-ключей.
    case signInRequired

    static func resolve(requiresKeys: Bool,
                        hasKeys: Bool,
                        bloodControlAvailable: Bool,
                        hasCnSession: Bool) -> Self {
        if !requiresKeys || hasKeys { return .connect }
        if bloodControlAvailable { return .fetchBloodControl }
        if hasCnSession { return .fetchCN }
        return .signInRequired
    }

    /// Resolve из фактического состояния store/vault для конкретного сенсора.
    static func resolve(serial: String, advertisedName: String) -> Self {
        resolve(
            requiresKeys: AiDexSetupKeyGate.requiresKeys(serial: serial, advertisedName: advertisedName),
            hasKeys: AiDexSetupKeyGate.hasKeys(serial: serial),
            bloodControlAvailable: BloodControlAidex.shared.available,
            hasCnSession: AidexProvisioningStore.shared.hasSession())
    }

    var title: String {
        switch self {
        case .connect: return "Ключи доступны"
        case .fetchBloodControl: return "Запрос ключей BloodControl"
        case .fetchCN: return "Получение ключей из CN-облака"
        case .signInRequired: return "Нужен вход в CN-облако"
        }
    }

    var detail: String {
        switch self {
        case .connect:
            return "Provisioned-материал или сохранённый PAIR-ключ на месте — подключаемся как обычно."
        case .fetchBloodControl:
            return "F-сенсор без ключей; запрашиваем provisioned-материал в BloodControl (RU)."
        case .fetchCN:
            return "F-сенсор без ключей; забираем материал через getSnConfig из CN-облака."
        case .signInRequired:
            return "F-сенсору нужны provisioned-ключи, но нет ни сессии CN-облака, ни BloodControl. Войдите в CN-облако (телефон +86), импортируйте материал или запросите BloodControl-ключи."
        }
    }

    /// Нужна ли пользовательская акция (вход/импорт) — автоматические повторы бессмысленны.
    var requiresUserAction: Bool { self == .signInRequired }
}