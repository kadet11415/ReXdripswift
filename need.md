# need.md — План портирования RU Libre 2 (Gen2) в ReXdripswift

Сверка: **рабочий Juggluco** (`j-kaltes/Juggluco`, ветка `primary`) ↔ **ReXdripswift** (Swift).
Цель: RU‑сенсор Libre 2 (Gen2) должен отдавать **значения глюкозы**, а не только
авторизацию/дешифровку кадра.

## 1. Что уже есть в Swift (сделано — работает)
Gen2‑протокол/авторизация **портирован** (кадры реально дешифруются):
- `Libre2Gen2Crypto.swift` — Speck‑64/128, CMAC‑KDF, CTR, CRC‑16 0x8408 (known‑answer ✓)
- `Libre2Gen2Nfc.swift` — NFC root slot, challenge, activate/enable/auth, FRAM‑read
- `Libre2Gen2Exchange.swift` — BLE login: answerChallenge / onReplyPart / sessionKey / decryptFrame
- `Libre2FrameAssembler.swift` — сборка 46B кадра из 20/18/8
- `CGMLibre2Transmitter.swift` — dispatch gen1/gen2 (`isGen2`), login‑флоу, gen2StatusText

## 2. GAP (чего нет) — где это в рабочем Juggluco
Gen2‑кадр **дешифруется, но в глюкозу не превращается**:
`processGen2DecryptedFrame` (`CGMLibre2Transmitter.swift:546`) = **STUB** (только trace).
Расчёт живёт в **нативном бэкенде Juggluco** `Common/src/main/cpp/libre2_imp/`
(он **читается** — не бинарная либа):

- **`processing/`** — numeric pipeline (raw → мг/дЛ) — ЭТО И ЕСТЬ ГЛАВНЫЙ GAP:
  `numeric_pipeline.hpp`, `recovered_components.hpp`, `factory_lookup.hpp`,
  `temporal_current.hpp`, `temporal_history.hpp`, `temporal_components.hpp`,
  `reference_cache.hpp`, `input_window.hpp`, `patch_profile.hpp`,
  `persistent_state.hpp`, `activation.hpp`, `factory_activation.hpp`,
  `eu_crypto.hpp` (Gen1), `nfc_payload.hpp`, `nfc_processing.hpp`,
  `ble_processing.hpp`, `decoded_inputs.hpp`
- **`gen2/`** — протокол: `legacy.cpp/hpp`, `protocol.c/h` (апп. слой Gen2)
- **`backend.cpp/hpp`** — публичный API (вход):
  - `scan(uid, info, data, prev, next, now, start, end, warmup, known_start)` — NFC
  - `stream(uid, info, packet, prev, next, now, known_start, plaintext)` — BLE;
    **`plaintext=true` для Gen2** (апп дешифрует, натив получает plaintext)
  - `results(state)` → `GlucoseValue` / `GlucoseNow` (trend, rate, history)
- **поток** (ключевой):
  1. BLE‑кадр Gen2 → (апп, Speck) **decrypt** → plaintext 46B
  2. plaintext → raw‑записи: `trend` (80×u16) + `history` (160×u16) + `NumericParameters`
     (calibration: adc_upper/lower, temperature_coefficient, glucose.divisor/offset, age, indices)
  3. `evaluate_numeric(trend, history, p, previous)` → `NumericResult` (glucose, rate, quality)
     — внутри: `calibrate_raw_records(16,3,trend)` + `calibrate_raw_records(32,1,history)`
  4. `calculate_factory_coefficients(index, …)` — **таблица 1023** (`factory_lookup`),
     index = `(fram[2]>>3)&1023` → divisor/offset сенсора
  5. `scan_curve()` → мг/дЛ; warmup (<60 мин) → 0/нет значения

## 3. Карта модулей (C++ libre2_imp → Swift)

Новые Swift-файлы в `xDrip/BluetoothTransmitter/CGM/Libre/Libre2/` (подпапка `Native/`):

| C++ (libre2_imp/) | Что делает | Новый Swift |
|---|---|---|
| `processing/factory_lookup.hpp` | таблица 1023 чувствительности (sensitivity/bias) | `Libre2FactoryLookup.swift` (массив [1024]) |
| `processing/recovered_components.hpp` | `calculate_factory_coefficients`, `normalize_raw_signal`, `convert_raw_temperature`, `compensate_temperature`, `scan_curve`, `age/early/late_correction`, `calibrate_raw_records` | `Libre2RecoveredComponents.swift` |
| `processing/numeric_pipeline.hpp` | `evaluate_numeric` (ядро), `refresh_reference_anchors`, `reject_history_changes`, `combine_current_projections`, `current_quality`, `round_reported_glucose`, `trend_arrow`, `projected_range_category`, `merge_reported_history` | `Libre2NumericPipeline.swift` |
| `processing/temporal_current.hpp` | CurrentEstimates, combine_current_projections | `Libre2TemporalCurrent.swift` |
| `processing/temporal_history.hpp` | filter_calibrated_history, merge_reported_history | `Libre2TemporalHistory.swift` |
| `processing/temporal_components.hpp` | общие типы (TemporalSample, PersistedHistory) | `Libre2TemporalTypes.swift` |
| `processing/reference_cache.hpp` | refresh_reference_anchors | (в pipeline) |
| `processing/input_window.hpp` | eligible_input_window | (в pipeline) |
| `processing/patch_profile.hpp` | age/wear лимиты | `Libre2PatchProfile.swift` |
| `processing/persistent_state.hpp` | **MESS 13664** (read/write state u16/u32) | `Libre2PersistentState.swift` |
| `processing/activation.hpp` | activation state, epoch, elapsed | `Libre2Activation.swift` |
| `processing/factory_activation.hpp` | factory activation | `Libre2FactoryActivation.swift` |
| `processing/decoded_inputs.hpp` | recovered input windows | `Libre2DecodedInputs.swift` |
| `processing/nfc_payload.hpp` | decode_nfc_payload (344B FRAM → поля) | `Libre2NfcPayload.swift` |
| `processing/nfc_processing.hpp` | process_active_nfc | `Libre2NfcProcessing.swift` |
| `processing/ble_processing.hpp` | process_active_ble | `Libre2BleProcessing.swift` |
| `processing/eu_crypto.hpp` | Gen1 (classic) encryption | `Libre2EuCrypto.swift` (Gen1) |
| `backend.cpp` | scan/stream/results (вход/glue) | `Libre2Backend.swift` (Swift-обёртка) |

**Точка интеграции:** `processGen2DecryptedFrame` (сейчас STUB) вызывает
`Libre2Backend.stream(plaintext, prev, now, known_start)` → `GlucoseValue` →
`cgmTransmitterInfoReceived(...)` (тот же выход, что и у Gen1-пути).

## 4. План портирования (по шагам, в порядке исполнения)

Каждый шаг = один Swift-модуль + юнит-тест по known-answer вектору из C++/Juggluco.

**Ш0 · Базовая линия (0.5д)**
Зафиксировать, что Gen2-протокол уже работает: login → decrypt → trace.
Тест: `Libre2Gen2Exchange` decryptFrame на реальном кадре (из l2ru.md known-answer).
Контроль: не трогаем протокол, дальше добавляем расчёт.

**Ш1 · Типы (0.5д)**
`Libre2TemporalTypes.swift` ← `temporal_components.hpp`:
TemporalSample, PersistedHistory, NumericState/Result, CalibrationParameters.
Основа для всех следующих модулей.

**Ш2 · Таблица 1023 (1д)**
`Libre2FactoryLookup.swift` ← `factory_lookup.hpp`:
`factory_lookup[1023]` (sensitivity/bias) + `calculate_factory_coefficients(index, adj, cc)`.
Контроль: index из FRAM `(fram[2]>>3)&1023`; index 0 или >1023 → {0,0}.
known-answer: пара (index→divisor/offset) из C++.

**Ш3 · Calibration-математика (1.5д)**
`Libre2RecoveredComponents.swift` ← `recovered_components.hpp`:
`normalize_raw_signal`, `convert_raw_temperature`, `classify_temperature`,
`smooth_temperature_records`, `compensate_temperature`, `apply_factory_calibration`,
`scan_curve`, `age/early/late_correction`, `prepare_trend/history_signals`,
`calibrate_raw_records(16,3 / 32,1)`.
Важно: float‑операции 1:1, `-ffp-contract=off` → в Swift держать точность/порядок.

**Ш4 · Pipeline building blocks (1.5д)**
`Libre2TemporalCurrent` + `Libre2TemporalHistory` + `reference_cache` + `input_window`:
`combine_current_projections`, `filter_calibrated_history`,
`refresh_reference_anchors`, `reject_history_changes`, `eligible_input_window`,
`current_quality`, `round_reported_glucose`, `trend_arrow`,
`projected_range_category`, `merge_reported_history`.

**Ш5 · Ядро `evaluate_numeric` (1.5д)**
`Libre2NumericPipeline.swift` ← `numeric_pipeline.hpp`:
`evaluate_numeric(trend[80], history[160], p, previous)` → NumericResult.
Собирает Ш3–Ш4; warmup‑гейт (<60 мин → 0), quality‑биты, history[31].
Контроль: known-answer «synthetic trend/history → mg/dL» из l2ru.md.

**Ш6 · Parse кадра → raw (1д)**
`Libre2BleProcessing` + `Libre2NfcPayload` (+`nfc_processing`, `decoded_inputs`):
plaintext 46B → `trend`(80×u16) + `history`(160×u16) + `NumericParameters`.
Это «мост» между decryptFrame и evaluate_numeric.
Контроль: на известном plaintext‑кадре из l2ru.md получить trend/history.

**Ш7 · Glue `backend` (1д)**
`Libre2Backend.swift` ← `backend.cpp`: `stream(..., plaintext=true)` / `scan(...)`,
`results(state)` → GlucoseValue/GlucoseNow (trend, rate, history).
Принимает state (prev/next) и возвращает результат для UI.

**Ш8 · Time/Activation (1д)**
`Libre2Activation` + `Libre2FactoryActivation` ← `activation.hpp`/`factory_activation.hpp`:
epoch, `sensor_elapsed_seconds` (Gen2, не device_clock), activation state.
Контроль: warmup по elapsed, не по device_clock.

**Ш9 · Persistent state MESS 13664 (1д)**
`Libre2PersistentState.swift` ← `persistent_state.hpp`:
read/write u16/u32, state header, `compatible_state`, save/restore.
Сохранять в app‑хранилище (Keychain/UserDefaults) между рестартами.

**Ш10 · Интеграция (1д)**
`processGen2DecryptedFrame` (CGMLibre2Transmitter.swift:546):
заместить trace на `Libre2Backend.stream(plaintext, prev, now)` →
`cgmTransmitterInfoReceived(glucose, rate, quality, …)`.
Gen1-путь (`parseBLEData`) НЕ трогать (он свой, xDrip).

## 5. Приёмка (контрольные точки)
**A. Юнит (known-answer, без железа):**
1. Speck/KDF/CRC — уже ✓ (есть тесты).
2. `factory_lookup` index→(divisor,offset) — вектор из C++.
3. `calibrate_raw_records` trend/history — вход/выход из C++/Juggluco.
4. `evaluate_numeric` synthetic (trend+history)→мг/дЛ — вектор из l2ru.md §15.
5. `decode_nfc_payload` FRAM 344B → поля (index, correction_code, …).
Каждый модуль = ≥1 known-answer тест, запущенный в `xdripTests`.

**B. Железо (обязательно, l2ru.md §15.4 — «физическая интероперабельность НЕ доказана»):**
1. Реальный RU Libre 2 (Gen2): NFC‑activate → BLE‑login → **появилось значение**
   (не только «connected/decrypted», а мг/дЛ в UI).
2. Срезон (рестарт/переподключение): MESS 13664 сохранён → значение продолжает
   строиться, история не сбросилась.
3. Warmup: первые ~60 мин — «нет значения», затем — стабильно.
4. Сверка со значением, которое отдаёт **Juggluco** (рабочий) на том же сенсоре
   (погрешность ≤ ±1–2 ммоль/л в покое).

## 6. Риски
- **float‑точность/порядок** (Ш3): C++ собран с `-ffp-contract=off`, без fast-math.
  В Swift повторить порядок операций (не «оптимизировать»), иначе ±сдвиг.
- **Таблица 1023** (Ш2): 1023 записи — перенести 1:1, проконтролировать хэшем/суммой
  и known-answer (не «по памяти»).
- **Time/activation** (Ш8): Gen2 использует `sensor_elapsed`, не `device_clock` —
  перепутать → неверный warmup.
- **Gen1/Gen2 не мешать**: Gen1 = свой `Libre2BLEUtilities.parseBLEData` (xDrip);
  Gen2 = новый numeric pipeline. Держать раздельно (`isGen2`), не смешивать.
- **Gen2 vs «RU»**: RU Libre 2 = gen2 (0x39–0x3F / 0x79–0x7F) — основной путь Gen2;
  Gen1 (classic) остаётся как отдельная ветка (eu_crypto).

## 7. Оценка трудоёмкости
- Чистая разработка (Ш0–Ш10): **≈ 11–13 человеко-дней** (по шагам, с тестами).
- Железонастройка/калибровка под сенсор (приёмка B): **≈ 2–4 дня** (зависит от
  поведения конкретного RU‑сенсора).
- Итого до «RU‑сенсор отдаёт значения в UI»: **≈ 2.5–3 недели** (part-time).

## 8. Итог
- **Сделано:** Gen2‑протокол (Speck/KDF/NFC/BLE‑login/decrypt) — работает.
- **Не сделано (это и есть задача):** numeric pipeline (raw→мг/дЛ) = `libre2_imp/processing/`
  + `backend` glue + persistent state MESS 13664 + time/activation.
- **Порядок:** типы → factory_lookup → recovered_components → temporal → numeric_pipeline
  → parse кадра → backend → activation → persistent_state → интеграция в
  `processGen2DecryptedFrame` → known-answer + реальная проверка.
- **Контроль качества:** каждый модуль = known-answer тест; финал = реальный RU‑сенсор
  даёт значение, срезон держит MESS, warmup корректен.
