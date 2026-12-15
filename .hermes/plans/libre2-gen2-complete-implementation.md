# Libre 2 Gen2 (RU) — доведение до «самой полной реализации»

Цель: закрыть все пробелы, найденные аудитом, так чтобы порт ReXdripswift стал
самым полным RU-Gen2 драйвером (ядро уже есть — это «верхний этаж» + точечные
правки). Ядро (Speck/KDF/CTR/CRC, сессии, pайплайн MESS→mg/dL) НЕ трогаем, если
не требуется.

## Текущее состояние (аудит)
Есть и корректно: `Libre2Gen2Crypto` (+KAT), `Libre2Gen2Exchange`, `Libre2Gen2Nfc`,
`Libre2Gen2BleLogin`, `Libre2Gen2Pipeline`, `Libre2Activation`, `Libre2Factory*`,
`Libre2Temporal*`, `Libre2NfcPayload`, `Libre2BleProcessing`, `Libre2SecureRandom`,
интеграция в `CGMLibre2Transmitter` + `LibreNFC` (NFC enableStreaming+readFram →
BLE login → фреймы → processFrame).

## Пробелы (порядок = порядок реализации)

### Этап 1 — безопасные, не спорные (делаем вперёд)
1. **Унифицировать RNG**: `CGMLibre2Transmitter.random7()` → `Libre2SecureRandom.bytes(7)`
   (сейчас BLE-login использует слабую Foundation-RNG, а NFC — SecRandom).
   Файл: `CGMLibre2Transmitter.swift:571`.
2. **Gen2-активация**: в `LibreNFC.processGen2Nfc` вызывать `driver.activate(uid:)`
   до `enableStreaming` (для свежего сенсора). Уже есть метод, не вызывается.
   Файл: `LibreNFC.swift:788`.
3. **FRAM-backfill (история)**: это НЕ просто «извлечь 32 точки». Модуль
   `process_active_nfc`/`apply_nfc_payload` из Juggluco `nfc_processing.hpp` **не
   портирован вообще**. Нужно: (a) перенести `nfc_processing` (344B FRAM → history ring
   → backfilled-показания), (b) в `LibreNFC.readFram` → `received(fram:)` прогнать FRAM
   через него и выдать историю через delegate (как Gen1 `processFrameOnMain`).
   Файлы: новый `Libre2NfcProcessing.swift` + `LibreNFC.swift:789` +
   `CGMLibre2Transmitter.received(fram:)`.
4. **Периферия/heartbeat Gen2**: в `Libre2+BluetoothPeripheral` и
   `Libre2HeartBeat+BluetoothPeripheral` добавить ветку Gen2 (login через Speck) или
   явный guard «Gen2 не поддерживается этим путём» + понятный лог.
   Файлы: оба `*+BluetoothPeripheral.swift`.
5. **Persist start date**: закрыть `TODO: add sensor start date -> userdefaults`
   (`CGMLibre2Transmitter:395`), сохранить start (epoch 2010 / unix) из
   `libre2Gen2State` при buildState.
6. **Тесты**: добавить `Libre2Gen2PipelineTests` (KAT buildState/processFrame),
   `Libre2Gen2BleLoginTests` (вектор BLE login request из l2ru §14), recovery/e2e-заглушки.
7. **Lifecycle состояния**: `resetState()` никогда не вызывается — при смерти/деактивации
   сенсора застарелые 13.6KB `libre2Gen2State` не очищаются. Добавить вызов `resetState()`
   на deactivation/new sensor; версия+размер state. `libre2Gen2FRAM` пишется но не читается
   (dead store) — либо подключить к backfill (п.3), либо удалить. Опционально: Core Data
   поле для Gen2 state (сейчас только UserDefaults).
8. **Документация**: `l2ru.md §15.1` устарела (писала «Нет: Gen2-крипто/FRAM/пайплайн/state»,
   а всё это уже есть). Переписать §15.1 под текущее состояние (ядро есть, остались
   интеграционные пробелы).

### Этап 2 — надёжность сессии (надёжность длинных сессий)
9. **Watchdog/relink/backfill** (порт `Libre2GattCallback` JugglucoNG):
   - 150 c без полного кадра → разрыв + реконнект;
   - пауза relink ≥ 5 s (сенсор игнорирует login, пока старая связь не отпустится);
   - generation-guard на retry (новый challenge сбрасывает предыдущую сессию —
     у тебя уже в `Libre2Gen2BleLogin.answerChallenge`, нужно добавить тайминг);
   - «never restart a streaming link, let a dropped link go».
   Новый модуль: `Libre2Gen2Watchdog.swift` + привязка в `CGMLibre2Transmitter`.

### Этап 3 — спорное место (решение ниже, по умолчанию консервативное)
10. **`acceptAuthentication`**: сверить раскладку session-key с референсом.
   Kotlin/`l2ru.md §5.3`: `plain = sensorRandom7 || hostRandom7 || 16B`,
   `sessionKey = plain[7..23)` (т.е. hostRandom7 + первые 8B контекста), проверка
   только hostRandom. Твой порт: `sessionKey = plain[14..30)`, проверка обоих random.
   → **Решение по умолчанию**: оставить текущую (более строгую) проверку обоих
   random, но добавить **компилируемый флаг/константу `Libre2Gen2Protocol.sessionKeyOffset`**
   (сейчас 14; альтернатива 7) и покрыть обе раскладки тестом-заглушкой с пометкой
   «требует сверки на реальном сенсоре». Не менять значение молча. После прогона
   на реальном RU-сенсоре зафиксировать правильное.

## Что НЕ делаем
- Не меняем Speck/KDF/CTR/CRC (KAT-покрыто, 1:1).
- Не трогам Libre 3 / Dexcom / Aidex.

## Риск
Gen2-часть в JugglucoNG — reverse-engineered, вектора синтетические; физическая
интероперабельность НЕ доказана. После этапа 1–3 **обязателен прогон на реальном
RU-сенсоре** (slot→challenge→activate→enable→BLE login→первый кадр), сверка с LibreLink.

## Критерий готовности
Все этапы скомпилированы, новые тесты зелёные, реальный сенсор отдаёт показания,
совпадающие с LibreLink.
