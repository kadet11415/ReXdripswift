# SyaiKit → ReXdripswift: таблица различий и план переработки

**Дата:** 2026-12-15
**Донор:** `/Volumes/Kakao/SyaiKit` (MIT, Nightscout Foundation; драйвер Syai Ultra X1 для Trio/Loop; 26 коммитов 08.10–11.12.2026; 132 swift-файла; 38 тест-файлов + 2 бинарные фикстуры `syai_glucose_dump_v16.bin`, `v17_consolidated.bin`; тесты подключены через `fileSystemSynchronizedGroups`, objectVersion 77)
**Цель:** `/Volumes/Kakao/ReXdripswift`, ветка `7.2.1-4235.6-l2ru`; модуль Ottai (21 файл, ~507 КБ) + монолит `CGMOttaiTransmitter.swift` (178 КБ); 7 Ottai-тестов (~190 КБ)
**Правило:** правки только после явного «Добро». GPL-совместимость: донор MIT — атрибуты Nightscout Foundation сохранять в переносимых файлах.

---

## 1. Таблица различий

| # | Фича | Донор SyaiKit | Цель ReXdripswift | Вердикт |
|---|------|---------------|-------------------|---------|
| 1 | Ground-truth тесты с фикстурами | 38 тест-файлов; `SyaiGroundTruthDBTests` реплеит историю официального приложения (SQLCipher-дамп V1.6, HTTP-капчуры V1.7) через реальный парсер/декодер | 7 Ottai-тестов (облако/логин/активация/backfill), бинарных фикстур реальных данных нет | **ПЕРЕНЕСТИ (приоритет 1)** — это и есть «проверенные кейсы»; становятся рег Gate до любых правок парсинга |
| 2 | Version-gate парсинга | `SyaiFrameParser`: V1.6/V1.7 — аппаратно-верифицированные байтовые окна; любая другая версия бросает `.notVerified` («plausible-but-wrong glucose never reaches the loop»); V1.8/V2.0 мапятся на V1.7 | `OttaiParser` парсит 8/9-байтовые записи без гейта по версии прошивки | **ПЕРЕНЕСТИ** (safety-фича донора) |
| 3 | Мольная масса / mg-dL | `mmolToMgDL = 18.01559`, literal зашит в RPN-программу, тесты пинят побитово (коммиты 67dad3d…8161089) | `mgdlPerMmoll = 18.0` (CGMOttaiTransmitter:53) | **ПЕРЕНЕСТИ константу** + тест-пин; расхождение ~0.09% |
| 4 | RPN-декодер葡萄糖 | `SyaiGlucoseDecoder` + `SyaiRPNEvaluator` (отдельный evaluator с типизированными ошибками), фиксированная программа декода | `OttaiFormula` (копия JugglucoNG .kt) исполняет cloud-`method` | **СРАВНИТЬ**, не сливать вслепую: две линии (Loop vs JugglucoNG); тесты донора дадут эталон |
| 5 | Регионы Syai | `SyaiRegion` enum (global/russia/china) + `SyaiBackend` (per-region baseURL/packageName/versionName/versionCode/country/region), region picker на логине, регион в сессии, подсказка о несовпадении региона (коммиты e760c84…af2b16f, 11.12) | Константы `apiBaseSyai`/`apiBaseSyaiLegacy`(ru) + `OttaiSmsCountry`; единой модели региона с привязкой к сессии нет | **ПЕРЕНЕСТИ модель региона** (паттерн уже отработан в OttaiCGMKit — см. скил) |
| 6 | Коды ошибок логина | `SyaiLoginError`: 13 кодов сервера (`User_InvalidParams`, `User_NotExist`, `User_Deleted`, `User_Disabled`, `User_FAILED_RETRY_TIMES`, `User_IpPhoneLimitExceeded`, `User_TimestampExpired`, …) + человекочитаемые подсказки + hint про регион | 3 кода: `OTA_UPGRADE_REQUIRED`, `AuthFailed_TokenInvalid`, `AuthFailed_LoginElsewhere` | **ПЕРЕНЕСТИ маппинг** |
| 7 | Redaction логов | Системный слой (`SyaiRedact`, `SyaiWireRedactionTests`, коммит 6f517ab «Redact the bound-sensor responses in the log») | Частично: `sanitizedMessage` только в `OttaiRegionalTransport` | **ПЕРЕНЕСТИ** как единый слой на все логи Ottai/Syai |
| 8 | Телеметрия: tiers + consent | `SyaiTelemetryTier` (minimal/standard/full), consent-экран, `SyaiUploadRecord`, `SyaiTelemetryService` (conn-state beacon, `cgm_state` events) | `OttaiCloudUploader` безусловно шлёт все принятые readings в облако Syai, consent/tiers нет | **ПЕРЕНЕСТИ tiers+consent** (приватность; решение пользователя — см. open questions) |
| 9 | Парность данных | `SyaiPlausibilityGuard`: мульти-детектор (lowCurrent, glucoseHigh0/1, glucoseLow0), attention-latch, «firmware never reports sensor-health failures» | `OttaiOutputFilter` (JugglucoNG: температура, single-sample delta, raw excursion) + inline `rejectReading` | **СРАВНИТЬ/ДОПОЛНИТЬ**: guard донора — отдельный прослойка с тестами; не заменять фильтр вслепую |
| 10 | Applicator QR | `SyaiApplicatorCode` (QR → MAC, 12 hex) + scanner view | Нет (у G7 свой applicator-flow) | Опционально |
| 11 | Keychain vs UserDefaults | `SyaiKeychain` (service-scoped, generic password) | Токены в `UserDefaults` (`OttaiRegistry`), частично Keychain в `OttaiSyaiClient` (private enum) | **МИГРИРОВАТЬ** по отработанному паттерну (private bridge enum + one-time migration, без разлогина) |
| 12 | Восстановление сессии | `SyaiSessionRetrying`, коммит 6bb1772 «recover from sessions revoked by a login elsewhere» | Флаг `signedInElsewhere` ставится, но авто-recovery цикла не видно | **ПЕРЕНЕСТИ логику retry/recovery** |
| 13 | Simulation mode | `CGMManager+Simulation` (только simulator: синус-волна, фейковый аккаунт, takeover-отказ) | Нет | Опционально (помогает тестам на симуляторе) |
| 14 | Lifecycle/alerts | `SyaiSensorLifecycle` (noSensor/warmup/active/expired/signalLost/failed/unactivated) → LoopKit `Alert.Identifier` | Система статусов xDrip (`BluetoothPeripheralDisplayStatus` и т.п.) | **АДАПТИРОВАТЬ**, не переносить 1:1 (разные host-модели) |
| 15 | История сенсоров | `SyaiSensorHistoryStore` — plist в Documents, переживает удаление менеджера хостом | UserDefaults/CoreData | Адаптировать под xDrip-модель |
| 16 | Архитектура менеджера | `CGMManager` разбит на 12 extension-файлов (+Connection/+Auth/+Activation/+Ingest/+Delivery и др.) | `CGMOttaiTransmitter.swift` 178 КБ монолит + `OttaiCloudClient.swift` 95 КБ | **ПЕРЕРАБОТАТЬ** по паттерну донора (рецепт split уже в скиле loopkit-cgm-kit-port) |
| 17 | Версии приложения-оригинала | «Report current Syai app versions» (af2b16f): per-region versionName/versionCode в шаблонах | Хардкод `versionName 1.35.0`, `versionCode 263931` в `OttaiSyaiClient` | ПЕРЕНЕСТИ механизм + сверить актуальные версии официального приложения |
| 18 | BLE Auth V2 | `SyaiBLEAuthV2` с типизированными ошибками (badKeyGroup 6×16, badDevicePubkey, badDeviceSignature) | `OttaiBleAuth` (копия JugglucoNG .kt) | СРАВНИТЬ побайтово на фикстурах |
| 19 | Активация | Сервер-assisted flow 1.35.0 (f1c1ca6), `SyaiActivationSequence` со стейджами | `OttaiV3BootstrapPolicy`/`OttaiGlobalActivation`/`OttaiServerActivationWrite` | СРАВНИТЬ последовательности байт-в-байт |
| 20 | CRC16/AES примитивы | Отдельные `CRC16`, `AESECB` с тестами | `OttaiCrypto` (AESOperation), CRC16 в Aidex-модуле | СРАВНИТЬ; примитивы донора покрыты тестами |

**Итого:** ~8 фич «перенести», ~6 «сравнить/адаптировать», 2-3 опциональных, 1 крупная переработка (монолит).

---

## 2. План переработки (workstreams)

### WS-0. Фундамент доверия: тесты и фикстуры (ПЕРВЫМ ДЕЛОМ)
1. Скопировать `SyaiKitTests/Fixtures/*.bin` (v16 dump, v17 consolidated) в `xDrip Tests/Fixtures/Syai/`.
2. Перенести как есть value-type тесты донора: `SyaiGlucoseDecoderTests`, `SyaiRPNEvaluator`-related, `CRC16Tests`, `SyaiWireRedactionTests`, `SyaiRegionTests`, `SyaiLoginErrorTests`, `SyaiPlausibilityGuardTests`, `SyaiBackfillGridTests`, `SyaiBackfillWarmupGuardTests`, `SyaiGroundTruthDBTests`, `SyaiCoefficientDecipherTests`, `SyaiEnvelopedClientTests`, `SyaiUploadRecordTests`, `SyaiTelemetryServiceTests`.
   - Типы-значения портируются 1:1 с переименованием префикса; атрибуты MIT сохранить; пороги НЕ «улучшать» — тесты их пинят.
3. Завести test target/схему в ReXdripswift.xcodeproj (4 согласованных правки pbxproj: PBXBuildFile, PBXFileReference, Sources, Testables — паттерн из скила, defect #8).
4. Gate: весь перенесённый suite зелёный на симуляторе ДО любых правок продакшн-кода.
**Файлы:** `xDrip Tests/Fixtures/Syai/*`, `xDrip Tests/Syai*Tests.swift`, `ReXdripswift.xcodeproj/project.pbxproj`
**Верификация:** `xcodebuild test -scheme ... -destination 'platform=iOS Simulator,...' -only-testing` — зелёный; затем прогнать ground-truth фикстуры через целевой `OttaiParser`/`OttaiFormula` и зафиксировать расхождения байт-в-байт (ожидаются: п.2 таблицы — version-gate, п.3 — 18.0 vs 18.01559).

### WS-1. Safety-числа парсинга
1. Ввести version-gate: `parseVersion(forDeviceVersion:)` + `isVerified(parseVersion:)` по донору; V1.8/V2.0 → V1.7; неиз verified → нет readings (а не «правдоподобный мусор»).
2. `mgdlPerMmoll: 18.0 → 18.01559` + literal в RPN-программу + тест-пин (как 67dad3d…8161089 у донора).
3. Прогнать фикстуры v16/v17 через новый путь; сверить с ground-truth колонками `cgmGlucose`.
**Риск:** изменение конверсии сдвигает все mg/dL на ~0.09% — это корRECTно (Nightscout MMOL_TO_MGDL, Android xDrip), но пользователи увидят slight сдвиг; задокументировать в release notes.

### WS-2. Регионы + ошибки логина
1. Ввести `OttaiSyaiRegion` (global/russia/china) как single source of truth wire-identity (appName/packageName/versionName/versionCode/country/region) — инвентаризация所有 literals через `grep -rn` версий, затем замена пофайлово; значения байт-идентичны (readability refactor, НЕ protocol change).
2. Перенести `SyaiLoginError`-маппинг 13 кодов + hint про несовпад regions в `OttaiSyaiClient`/`OttaiCloudClient`.
3. Регион в persisted-сессии (`OttaiRegistry`): сохранить при логине, показать в настройках аккаунта, использовать для base URL до логина.
4. Проверка: `OttaiRegionTests`-эквиваленты + `SyaiLoginErrorTests` зелёные; логин на ru.syai.com и api.syai.com не регрессирует.

### WS-3. Приватность: redaction + telemetry consent + Keychain
1. Единый redaction-слой (`OttaiRedact`) на все trace/os_log вызовы Ottai/Syai; аудит: сначала grep всех secret-carrying переменных в логах, потом код (dead code хуже чистого аудита).
2. Telemetry tiers (minimal/standard/full) + consent-хранилище + gating `OttaiCloudUploader` (по умолчанию — решение пользователя, open question).
3. Миграция секретов UserDefaults → Keychain через private bridge enum + one-time migration (сохранить совместимость обратного пути до отката; без разлогина пользователей).
**Верификация:** `SyaiWireRedactionTests`-эквивалент; manual: логин → проверить логи на отсутствие MAC/токенов.

### WS-4. Качество данных: plausibility guard + backfill — ✅ СЛАЙС ГОТОВ (16.12)
1. ✅ Plausibility guard: донорский `SyaiPlausibilityGuard` уже был vendored+wired+запинен тестами (WS-0) — отдельный тип-дубль `OttaiPlausibilityGuard` НЕ заводился (избегаем расхождения). Интеграция: `CGMOttaiTransmitter` фидит guard на каждом декодированном сэмпле в `emitReading` (unclamped mmol + raw current + dataNo→UInt16 как sequence — тот же входной набор, что видит ingest-guard донора). События → только developer trace; readings НЕ гейтятся (принцип WS-1). Reset в `resetConnectionState`; состояние наружу через `plausibilityAttentionActive` (для будущего UI). Отличие от донора: донор фидит только post-warmup, цель фидит всё, что доходит до emitReading (включая warmup-era и value-rejected) — так high0/low0 детекторы полностью функциональны; побочка — возможные attention-трейсы в warmup (косметика, без гейтинга). NSLock — emitReading может вызываться с BLE/work очередей.
2. ✅ Grid-тесты донора (`SyaiBackfillGridTests`, `SyaiBackfillWarmupGuardTests`) — НЕ портились, решение: они пинят `isOnForwardGrid` (5-минутная сетка форвардинга) + backfill range/chunk логику донорского CGMManager (модель Trio/Loop). Цель намеренно форвардит все accepted readings в xDrip (дедупликация ниже по стеку); сетка отбрасывала бы 4/5 измерений → против принципа WS-1 (readings никогда не отбрасываются). Логика guard пинится vendored `SyaiPlausibilityGuardTests` (зелёные); target-specific backfill покрыт `OttaiStartupBackfillTests` (821 строк).
3. ✅ Session recovery — паритет подтверждён, код НЕ менялся: `OttaiSyaiClient.renewSession()` (:306: refresh токена → re-login паролем из Keychain → один retry; проактивно :285, реактивно на isAuthError=401/403 :289, анти-луп через loginElsewhere) = политика донорского `SyaiSessionRetrying` (recover once + retry once). `OttaiCloudClient.requiresSignIn` (:57) всплывает как `OttaiAccountSensorsError(requiresSignIn:)` → UI re-auth — эквивалент для cloud-транспорта.
- **ФИНАЛЬНАЯ ВЕРИФИКАЦИЯ WS-4 СЛАЙСА: ПРОЙДЕНА 2026-12-16.** Полный прогон: 37 failed — все ⊂ baseline-38 (новых ноль); 0 сбоев boot симулятора; Ottai-падения идентичны baseline-набору (GlobalLogin×17, AccountSensors×1, Preparation×1 — среда ru-RU). Guard-feed компилируется и не вносит регрессий. Коммит `3ae6fb34` (2 файла, +45/−4).

### WS-5. Переработка монолита — ✅ ГОТОВ (оба файла, верифицировано полным прогоном)
1. ✅ Split `CGMOttaiTransmitter.swift` (3355 строк) → main 878 + 5 extensions: +Connection (913), +Auth (289), +Activation (956), +Ingest (621), +Delivery (70). Механический split: stored properties/override/init/nested types остались в main, 143 функции перенесены, 121 private-модификатор снят с перенесённых + 143 объявлений в main открыто до internal по фактическим ссылкам (Phase/AuthStep/connectedPeripheral/cgmTransmitterDelegate/full128). pbxproj wired (20 строк, plutil OK; нюанс: path с `+` требует кавычек в OpenStep-plist). Верификация: targeted 67/67 зелёные; полный прогон 37 failed ⊂ baseline-38, новых ноль, 0 boot-сбоев. Коммит `2ec7c013`.
2. ✅ Split `OttaiCloudClient.swift` (enum-неймспейс, 1629 строк) → main 356 + 3 extensions: +Account (1081, 68 func: identity/signature, login, bind, unbind/list, account binding, website API, fresh-sensor preparation), +Crypto (222, 5 func: cgmAuth, parse+decrypt, keys), +Transport (201, 17 func: HTTP, JSON helpers). Отступление от «Account/Crypto/Telemetry по донору»: в этом файле нет telemetry-секции (телеметрия = отдельный OttaiCloudUploader.swift), поэтому третья секция названа +Transport. enum-специфика: static stored properties/вложенные типы остались в main; 45 private снято с перенесённых func, 15 private-объявлений main открыто по ссылкам, 2 private extension (String nilIfEmpty/caseInsensitiveEquals, CharacterSet urlQueryValueAllowed) открыты до internal, MARK-дедупликация. pbxproj +12 строк (plutil OK). Targeted: 1 падение = baseline (OttaiAccountSensors, среда), новых ноль. **Финальная верификация (полный прогон после обоих сплитов): 37 failed ⊂ baseline-38, новых ноль, 0 boot-сбоев.** Коммит `e91ab9d5`.
1.Split `CGMOttaiTransmitter.swift` (178 КБ) по MARK-секциям в `CGMOttaiTransmitter+Connection/+Auth/+Activation/+Ingest/+Delivery.swift` (рецепт из скила: механический сплит с точным покрытием строк, private→internal, override stays в main file).
2. Аналогично `OttaiCloudClient.swift` (95 КБ) → Account/Crypto/Telemetry extensions по структуре донора.
3. После каждого файла: `plutil -lint` pbxproj → сборка → тесты.

### WS-6. Опционально (по желанию) — ✅ (1) чистые типы vendored; ✅ (б) lifecycle→statuses; ⏳ (в) QR-скан
- ✅ **Слайс 1 (16.12):** vendored `SyaiKit/Sensor/SyaiSensorLifecycle.swift` (122 строки, донорский local `LocalizedString` удалён — работает через target-шим) + `SyaiKit/Sensor/SyaiAlertCondition.swift` (71 строка, TRIMMED: LoopKit-члены identifier/alert/interruptionLevel удалены — в target нет LoopKit; enum+currentlyFiring+title/body дословно) + тесты `SyaiSensorLifecycleTests` (11) + `SyaiSensorAgeTests` (3) + `SyaiAlertConditionTests` (2 pure; 3 LoopKit-теста удалены вместе сtrimmed-типом). pbxproj +14 (plutil OK). Прогон: все зелёные (PlausibilityGuard 13, SensorStore 29 — sanity). Удалён мёртвый `Libre2SecureRandom.swift` (0 ссылок, не в pbxproj).
- ✅ **Решение пользователя (16.12):** делаем (б), потом (в); (а) simulation mode и (г) донорский pairing-flow ПРОПУЩЕНЫ.
- ✅ **(б) lifecycle→xDrip statuses (16.12):** новый `xDrip/BluetoothTransmitter/CGM/Ottai/Core/OttaiLifecycleStatus.swift` — маппер Ottai-состояния (commandStatus, plausibilityAttentionActive, lastGlucoseAtMs, connectedPeripheral, materials-длительности) → донорский `SyaiSensorLifecycle.compute` → статусы. Три новых состояния сверх generic-цепочки: **signalLost** (нет readings >6 мин; оранжевый), **failed** (guard attention / commandStatus ≥ 4; красный), **unactivated** (commandStatus 0…2 при paired; красный). Semantics=device-state-wins-over-guard. `SensorManagementView`: ветка в status-цепочке + `usesNormalStatusTextColor`. Локализация: 3 ключа (`sensorManagementStatusSignalLost/SensorFailed/Unactivated`) в `Texts_HomeView.swift` + en/ru `HomeView.strings` (ru: «Потеря сигнала»/«Сбой сенсора»/«Сенсор не активирован»; остальные 16 локалей — fallback на en, как и существующие Expired/NotStarted). Тесты `OttaiLifecycleStatusTests` (10) — все зелёные; единственное падение прогона = baseline (OttaiAccountSensors, ru-RU). pbxproj wiring 2 файлов × 4 секции (plutil OK).
- ✅ **Уже было vendored+ wired (WS-0):** `SyaiApplicatorCode` (+тесты), `SyaiSensorHistoryStore`, `SyaiSensorStore` — приложение QR→MAC хелпер и history store готовы на уровне типов.
- ✅ **(в) applicator QR-скан → мягкий пре-фильтр BLE-скана — готов (17.12, P16: мягкий фильтр + кнопка всегда активна):** `OttaiApplicatorScan.swift` (чистые функции: manufacturer data → MAC в формате донора dropFirst(2)→hex; name → MAC fallback; предикат matches, case-insensitive); `CGMOttaiTransmitter`: `scannedApplicatorMAC` + `setApplicatorFilter(mac:timeout:onNoMatch:)` (мягкий: 10 сек без совпадения → фильтр снимается, full scan) + оверрайд `didDiscover`; `OttaiApplicatorScannerView.swift` — AVFoundation QR-сканер (16.2+); кнопка в toolbar DetailView (иконка qrcode.viewfinder, только Ottai, всегда активна); `BluetoothPeripheralManaging` + temp-transmitter; `DetailState.applyScannedApplicatorMAC` (temp во время скана / подключённый после) + алерт «Аппликатор не найден» по таймауту; `OttaiApplicatorScanTests` (7) — 0 падений; 4 ключа локализации (en/ru). pbxproj wiring 3 файла × 4 секции (plutil OK).
- ✅ **Полный прогон (б)+(в) — ws6v_full: 1337 тестов, 1299 passed / 38 failed; 38 = baseline-37 + известный интермиттентный GlucoseAdjustment.testLegacyOversizedOffset (падал в ws1/ws4/ws5_full2). Регрессий ноль; новые тесты (7+10) зелёные.** (ws6_full3 «7 failed/164» был НЕПОЛНЫМ прогоном — прервался после erase симулятора; сегодняшний полный прогон перекрыл.) Первые два прогона убивал зависший симулятор (BackupService.restore SIGBUS + DYLD libc++.1.dylib — среда, не код); после `simctl erase` — зелёный.

---

## 3. Порядок и верификация каждого WS
- Каждый WS = отдельная ветка/коммит-серия; сборка всегда через Xcode GUI (standing rule), device-логи только через MCP GetConsoleOutput активной launch-сессии.
- Критерий готовности WS-0…WS-4: все портированные тесты донора + существующие 7 Ottai-тестов зелёные; Gen1/EU Libre2 не регрессирует (running rule #2).
- Финал: полная сборка workspace для device, установка, manual-прогон на живом сенсоре (только с согласия пользователя).

## 4. Open questions (нужны ответы ДОWS-3/WS-6)
1. **Telemetry consent:** отправлять ли readings в облако Syai по умолчанию (как сейчас — безусловно), или ввести tiers с consent-экраном (default minimal)?
2. **Область:** только Syai-путь или также Ottai CN/Global (регион-модель затронет все три)?
3. **Simulation mode** нужен?
4. Какие версии прошивки у реальных сенсоров пользователя (V1.6/V1.7 — verified у донора; V1.8/V2.0 «supported, not yet tested»)?

## 5. Риски
- **Регресс Gen1 Libre 2 EU** — standing rule; все WS не должны трогать Libre2-путь; проверка test-прогоном.
- **Двойные линии декода** (JugglucoNG OttaiFormula vs SyaiGlucoseDecoder) — не сливать до побайтового сравнения на фикстурах (WS-0 даст данные).
- **License:** донор MIT (Nightscout Foundation) — сохранить head-атрибуции в перенесённых файлах; GPL-проект совместим.
- **pbxproj churn:** Xcode dirty-serializes Localizable.xcstrings — проверять семантически перед revert (паттерн из скила).

---
## WS-0 статус: ВЫПОЛНЕН 2026-12-15 (не закоммичено — по требованию пользователя)
- 45 vendored-файлов → `SyaiKit/` в app-таргете xdrip; коллизии переименованы: CRC16→SyaiCRC16, Calibration→SyaiCalibration; добавлен шим `SyaiKit/Shims/LocalizedStringShim.swift` (глобальная LocalizedString, Bundle.main).
- 27 перенесённых тестов → `SyaiKitTests/` (таргет xdripTests), `@testable import xdrip`; фикстуры → `SyaiKitTests/Fixtures/` (резолвятся через #filePath, ресурс-фаза не нужна).
- pbxproj: +73 fileref, +146 buildfile, +2 верхнеуровневые группы (SyaiKit, SyaiKitTests), sources phases обоих таргетов; plutil lint OK. Урок: в PBXSourcesBuildPhase `files = (...)` вставляются ТОЛЬКО ссылки `UUID /* name in Sources */,` — не полные PBXBuildFile-объявления (иначе парсер падает с «Unexpected character / at line 1»).
- Тест-гейт: **257 passed / 0 failed / 4 skipped** (skip = SyaiLiveVerifyTests, нужен SYAI_LIVE=1). GroundTruth v16+v17 — зелёные.
- Device-проверка: сборка+запуск на iPhone «Александр Репников» через Xcode GUI (RunProject, PID 20277, session 7936bc9200) — приложение в foreground, крэшей нет.
- Git: НЕ коммитить и НЕ пушить (явное требование пользователя 15.12).

## WS-1 статус: В ПРОЦЕССЕ 2026-12-16 (ветка rebase-ottai-syai)
- Константа: `CGMOttaiTransmitter.mgdlPerMmoll: Double = 18.01559` (:57, internal static для @testable). RPN-литерал в целевую программу НЕ добавляем: архитектурное различие — целевая формула отдаёт ммоль и конвертируется один раз внешним множителем (:1854); литерал внутри `standard14CoeffMethod` дал бы двойную конверсию. Тест-пин фиксирует обе стороны.
- Тест-пины `SyaiKitTests/OttaiSafetyNumbersTests.swift` (4/4 зелёные): бит-идентичность констант; литерал 18.01559 есть только в донорской программе и ОТСУТСТВУЕТ в целевой;маппинг parseVersion на реальных строках прошивок incl. острых краёв (голый "V2.0"→V1.5, нижний регистр "v1.7"→V1.5, "V1.9"→V1.5, ""→V1.5); isVerified только V1.6/V1.7. pbxproj wired (UUID B3F7A1C9D2E54068A4C1E907 / C5E8B0D4F6A219375C8E0B2D), plutil OK.
- Эмпирическая сверка фикстур (байтовый анализ): донорские V1.6-окна (current=LE16(d[0:2]), run=LE32(d[4:8])&0x3FFFFF, temp=(>>22)/10) воспроизводят ground-truth колонки raw/elapsed фикстуры на 100% из 26017 записей; целевая 8-байтовая раскладка (voltage=d[0], current=LE16(d[4:6]), temp=LE16(d[6:8])/100) расходится со ею на 100% → раскладка целевого 8-байтного пути относится ДРУГОМУ поколению прошивок, чем донорский V1.6 (сам целевой код: V1.5→8 байт). Для V1.7: целевой current 16-битный, донорский hardware-verified 18-битный (LE24&0x3FFFF); d[2]≠0 в 240/243 записей. Вывод: линии декода не взаимозаменяемы; целевой production сейчас корректен для сенсоров пользователя эмпирически → окна НЕ трогаем, только additive.
- ОТКРЫТЫЙ ВОПРОС (нужен пользователь): как wire-ить version-gate в production. (a) не wire-ить жёсткий gate — content-evidence остаётся судьёй; (b) по донору: unverified→нет readings — но донорский маппинг отправляет V1.9/V1.07/голый V2.0/пустую версию в V1.5→unverified, что противоречит скоупу пользователя «все прошивки 1.6–2.0»; (c) гибрид: версия только подтверждает record size при слабой content-evidence.
- Полный гейт набора (симулятор iPhone 17 Gen2Test, локаль симулятора ru-RU): С правками WS-1 — 1250 passed / 40 failed / 4 skipped; baseline на закоммиченном состоянии b0e141c9 (stash-сравнение) — 42 failed (суперсет). Все 40 падений PRE-EXISTING, не связаны с WS-1: (1) тесты ждут английских строк при ru-RU локали («Завершено»/«Completed», «3д»/«3d» и т.п.); (2) краши приложения DYLD «Library not loaded: /usr/lib/libc++.1.dylib» (среда симулятора, SIGABRT at launch); (3) пустые mock-capture в Ottai login/bind тестах («[]» vs «["GET"]»). Правки WS-1 не добавили ни одного нового падения; новые тесты 4/4 зелёные.
- Version-gate РЕШЁН пользователем (P12 = «Гибрид», 2026-12-16) и РЕАЛИЗОВАН: `OttaiParser.versionConfirmedRecordSize(_:)` (internal static) — донорский маппинг SyaiFrameParser.parseVersion: V1.7/V1.8./V2.0.→9, V1.6→8; unverified (V1.5/V1.9/V1.07/голый V2.0/""/lowercase)→nil + лог один раз на строку (OTTAI-VERSION, дедуп Set+NSLock). Встроен в confirmedRecordSize последним слоем: приоритет content→learned→confirmed(E-number/V1.5)→version→data-guess; readings НЕ отбрасываются никогда, content-evidence всегда судья. Тесты +3 (маппинг, приоритет hybrid, content>version) — 7/7 зелёные; targeted-прогон 8 Ottai-сюитов: 18 failed = тот же pre-existing flaky набор (OttaiGlobalLogin/AccountSensors, падает и на baseline), новых нет.
- Полный набор (гибрид, финальная верификация WS-1): 1251 passed / 38 failed / 4 skipped, 0 крашей; множество падений ИДЕНТИЧНО baseline (38 уникальных, comm-сверка) — ни одного нового падения от WS-1.

## WS-2 статус: СЛАЙС 1 ГОТОВ 2026-12-16 (ветка rebase-ottai-syai)
- `OttaiRegion` (china/global/syai) ПОВЫШЕН из private-enum в UI-файле (BluetoothPeripheralDetailState) в Core-модуль (новый файл `xDrip/BluetoothTransmitter/CGM/Ottai/Core/OttaiRegion.swift`) — single source of truth для bases/webBase/usesSms/from(apiBase:) + syai wire identity. Решение пользователя «регион-модель на все три базы» = триада china/global/syai (ответ на open question #2). Донорский SyaiRegion (global/russia/china —.syai-тенанты) остаётся vendored для перенесённых тестов; RU/CN Syai-тенанты в wire цели не используются (ru.syai.com нормализуется → api.syai.com).
- Syai wire identity консолидирована в модели (syaiFallbackAppName/syaiPackageName/syaiVersionName/syaiVersionCode = "Syai Tag"/"com.syai.tag"/"1.35.0"/"263931" — байт-идентично прежним литералам); OttaiSyaiClient теперь ссылается на модель.
- Маппинг ошибок логина (п.2 WS-2): `OttaiSyaiClient.loginErrorText(_:)` — 12 кодов vendored SyaiLoginErrorCode → человеческий текст + region-hint для User_InvalidParams/User_NotExist (suggestsRegionMismatch); встроен в finish(): известные коды мапятся, неизвестные сохраняют прежний вид «http=… biz=…»; control flow (ok/requiresSignIn/isExplicitBindRefusal) не изменён.
- Регион в persisted-сессии (п.3) уже существовал в цели (OttaiRegistry.loadApiBase/saveApiBase + строка региона + пикер requestOttaiRegion в UI) — запинён тестами.
- Новый `xDrip Tests/OttaiRegionTests.swift` (8 тестов: байт-идентичные bases, round-trip from() + fallback→.syai, webBase/usesSms, rawValue пикера, identity-пины, маппинг всех 12 кодов + hint только у suggests-кодов) — 8/8 зелёные; pbxproj wired (UUID D4E5F6A7B8C9012345678901 / E5F6A7B8C9D0123456789012 / F6A7B8C9D0E1234567890123 / A7B8C9D0E1F2345678901234), plutil OK. Targeted-прогон 10 сюитов: 18 failed = тот же pre-existing flaky набор, новых нет.
- ОТЛОЖЕНО ДО WS-5: консолидация CN/Global identity-литералов (phoneAppName/watchAppName/seed в OttaiCloudClient:24-28, OttaiGlobalContract appName/legacyAppName/packageName, versionName/versionCode :231/:262/:271) — это часть переработки монолита с полным покрытием; сейчас значения не менялись (byte-identical требование WS-2 соблюдено для Syai-триады).
- **ФИНАЛЬНАЯ ВЕРИФИКАЦИЯ WS-2: ПРОЙДЕНА 2026-12-16.** Полный прогон: 1147 passed / 35 failed — все 35 ⊂ baseline-38 (comm пусто), новых падений ноль. 8 сюит не стартовали в этом прогоне (инфраструктурный сбой: «Timed out trying to boot simulator», IDELaunchReport, строка 809 лога) — прогнаны отдельным targeted-прогоном: 113 passed / 2 failed, оба ⊂ baseline. WS-2 ЗАКРЫТ (cfb5cb7a).

## WS-3 аудит (read-only, 2026-12-16) — что уже есть и что делать
Уже есть в цели: (1) OttaiSyaiClient:578 private Keychain enum (service «xdrip.ottai.syai», account «password», AfterFirstUnlock) — пароль от Syai уже в Keychain; (2) OttaiRegionalTransport.sanitizedMessage (secrets + regex → [redacted]); (3) OttaiGlobalContract.privateFailure (redacting privateValues); (4) донорский SyaiEnvelopedClient.redactedJSON запинён SyaiWireRedactionTests (зелёные в полном прогоне); (5) Libre3CredentialStore/AidexPairKeyVault/CareLinkTokenStore — уже Keychain.
НАЙДЕНА проблема: OttaiRegistry.K хранит в UserDefaults accessToken/refreshToken/glucoseSecret (+userId/accountLogin) — открытые секреты в plist. Все обращения идут через чистые аксессоры OttaiRegistry (:158-177+) — миграция сводится к одному файлу + bridge enum.
План WS-3 (ждёт «добро» + P14/P15): OttaiSecrets bridge (Keychain, service «xdrip.ottai.secrets», AfterFirstUnlock) + one-time миграция секретов из UserDefaults + аудит логов + тесты миграции. Telemetry tiers — НЕ делаем (решение пользователя: безусловная отправка).
РЕЗУЛЬТАТ read-only аудита логов: (1) НАЙДЕНА УТЕЧКА — OttaiCloudClient:1162 trace() пишет полный canonical sensor id (MAC-производный) + расшифрованные factory coefficients; контракт донора (SyaiWireRedactionTests) требует маскировать MAC (оставлять 2 байта) и coefficients — чинить в WS-3 через SyaiRedact.mac()-подобный редактор + не логировать coeffPlain; (2) остальные log-вызовы с secret-словами чистые: CGMOttaiTransmitter:1025 логирует только длину session key, :598/:980 — текст без переменных; (3) пароль Syai уже в Keychain (OttaiSyaiClient:578); (4) P14 (delete vs dual-write) и P15 (объём миграции) — ждут ответа пользователя, миграция не начата.

## WS-3 статус: СЛАЙС ГОТОВ 2026-12-16 (решения пользователя: P14 = двойная запись, P15 = 5 значений)
- Новый `OttaiSecrets.swift` (Core) — Keychain-мост (service «xdrip.ottai.secrets», AfterFirstUnlock, account = UD-ключ). P14 двойная запись: save → UD-зеркало + Keychain; load → UD-first (поведение байт-идентично дорабочему состоянию — все тесты, пишущие в UD напрямую, остаются зелёными) + ленивый backfill Keychain для старых установок; удаление — с двух сторон.
- `OttaiRegistry`: 5 аксессоров (accessToken/refreshToken/glucoseSecret/userId/accountLogin) маршрутизируются через мост; clearAccountSession удаляет Keychain-копии (accountLogin сохраняется — legacy-parity); commitRefreshedSyaiSession пишет через аксессоры.
- Утечка из аудита починена: OttaiCloudClient:1162 — canonical sensor id маскируется SyaiRedact.mac (последние 2 байта), factory coefficients в логе заменены на количество (контракт донора SyaiWireRedactionTests).
- Новый `OttaiSecretsTests` (6 тестов: dual-write, nil/empty удаляет обе копии, UD-first, ленивый backfill, clearAccountSession, маршрутизация аксессоров) — 6/6 зелёные; pbxproj wired (UUID 5E6F…/6F7A…/7A8B…/8B9C…), plutil OK; targeted-прогон 10 сюит: 198 passed / 18 failed — все ⊂ baseline-38, новых ноль.
- Telemetry tiers — НЕ вводим (решение пользователя: безусловная отправка). Двойная запись означает, что секреты остаются в открытом plist — пользователь выбрал этот вариант осознанно (откат совместим).
- Runtime-верификация на устройстве (логин → чистые логи) — через Xcode GUI (standing rule), после добро пользователя.
- **ФИНАЛЬНАЯ ВЕРИФИКАЦИЯ WS-3 СЛАЙСА: ПРОЙДЕНА 2026-12-16.** Полный прогон: 1267 passed / 37 failed — все ⊂ baseline-38 (comm пусто), новых падений ноль; все 88 сюит запущены (сбоев симулятора нет); OttaiSecretsTests 6/6. WS-3 слайс 1 верифицирован (0817cb4b).

## WS-7 (done 18.12, commit 3c19588a, build 4236.2)
Двухступенчатый онбординг облака: семейство (Ottai/Syai) → регион сервера.
- Ottai: China (api.ottai.com, SMS) / Global (seas.ottai.com, email)
- Syai: Global (api.syai.com) / Russia (ru.syai.com) / China (api.aliyun.syai.com)
- Identity RU/CN из SyaiKit (MIT, Nightscout Foundation); syai global сохранил app-пин 1.35.0/263931.
- OttaiSyaiClient: base/identity/country теперь по выбранному тенанту; channel-кэш ключуется по base.
- normalizeApiBase больше не сворачивает ru.syai.com → api.syai.com.
- Все == apiBaseSyai сравнения → OttaiRegion.isSyaiFamily (12 мест).
- Тесты: OttaiRegionTests переписан (+5 новых пинов), полный прогон 1343/1306/37 = baseline-37 (падения идентичны чистому HEAD — проверено stash-экспериментом).
- На физическом iPhone 4236.2 запущен, консоль в GUI (session 76a522b000).
