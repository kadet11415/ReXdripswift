# Протокол Libre 2 (RU) — из JugglucoNG

Исходники: `/Volumes/Kakao/JugglucoNG` (ветка `main` + ветка `origin/t3/libre2-kotlin-driver`).
Лицензия Juggluco: GPL-3.0-or-later; бэкенд `libre2_imp` — открытая реализация из Juggluco 12.
RU-специфических флагов в коде НЕТ: российский Libre 2 работает тем же протоколом,
что и EU-вариант. Поколение и длительность выбираются автоматически байтом типа
(info[2], читается по NFC). «RU» — только маркетинговый вариант; вся логика та же.

## 1. Источники (файлы)

Kotlin-драйвер (ветка `origin/t3/libre2-kotlin-driver`), `Common/src/main/java/tk/glucodata/drivers/libre2/`:
- `Libre2Gen2Crypto.kt` — Speck-64/128, CMAC-KDF, CRC-16, CTR (чистые функции, JVM-тесты).
- `Libre2Gen2Protocol.kt` — обмен challenge/response, конструкторы запросов, nonces, provisioning.
- `Libre2Gen2Nfc.kt` — NFC-транзакции: activate, enable streaming, чтение FRAM.
- `Libre2ManagedDriver.kt` — BLE login (answerChallenge / onReplyPart / decryptFrame), entry points.

Nativ-бэкенд (ветка `t3/libre2-kotlin-driver`), `Common/src/main/cpp/libre2_imp/`:
- `processing/eu_crypto.hpp` — Gen1 (классическое) шифрование, FRAM/BLE.
- `processing/nfc_payload.hpp` — раскладка FRAM 344B, разпаковка записей.
- `processing/ble_processing.hpp` — слияние BLE-кадра, пайплайн кадра.
- `processing/recovered_components.hpp` — калибровка сигнала, температура, заводские коэффициенты.
- `processing/numeric_pipeline.hpp` — основная численная оценка (glucose, rate).
- `processing/temporal_*.hpp` — временные проекции, rate, фильтрация истории.
- `processing/factory_lookup.hpp` — таблица 1023 чувствительностей (sensitivity/bias).
- `processing/factory_activation.hpp`, `activation.hpp` — стартовое состояние, активация.
- `processing/persistent_state.hpp` — MESS 13664B, offsets конфига.
- `backend.cpp` — JNI-обёртки: scan(), stream(), payloads.

GATT: `Common/src/main/java/tk/glucodata/Libre2GattCallback.java` (UUID, фазы, watchdog).
Serial: `Common/src/main/cpp/share/serial.cpp` (getserial/unserial).
NFC-транспорт: `Common/src/main/java/tk/glucodata/AlgNfcV.java` (transceive-кадров).
Тесты (known-answer): `Common/src/test/java/tk/glucodata/drivers/libre2/Libre2ManagedDriverTest.kt`.

## 2. Идентификация сенсора

### 2.1 UID (8 байт)
`uid = tag.getId()` — 8 байт NFC-тега. Для Libre 2: `uid[6] == 7`
(Libre 3 определяется как `uid.length == 8 && uid[6] != 7`).
Последние 2 байта (uid[6], uid[7]) при выводе ключей Gen2 НЕ участвуют
(context = uid[0..6), см. §4).

### 2.2 Info (6 байт)
Чтение по NFC `02 A1 <uid6>` (3-байтовый кадр, без 4-го байта) → 6-байтовый ответ.
Поля:
- `info[2]` = байт типа (type). Всё остальное определяется из него.
- `info[4..6)` = patch_word (u16 LE) — используется в Gen1-шифре.
- `info[0..2)`, `info[3]` — в бэкенде не используются (регион/резерв).

### 2.3 Байт типа → параметры
```
family = type >> 4                 // 3 (0x3x) = EU, 7 (0x7x) = EU+
generation (security gen):
  family == 3: (type & 15) < 9  -> gen1, иначе gen2
  family == 7: (type & 15) < 4  -> gen1, иначе gen2
  иначе        -> 0 (не Libre 1/2)
classic_payload_cipher: type ∈ [0x30..0x38] ∪ [0x70..0x78]  // Gen1-шифр
encrypted_scan_only:    type ∈ [3..15]                      // US scan-only, без BLE
bluetooth_supported:    family ∈ {3,7}                     // BLE только gen1/gen2
activation_command:     0xA1 (signed) если family ∈ {3,7}, иначе 0xA0
```
Длительность (wear) по type:
- 15 дн (Plus): 4, 0x31, 0x36, 0x3a, 0x71, 0x7a
- 21 дн: 6, 0x32, 0x37, 0x3b, 0x72, 0x7b
- 30 дн: 0x33
- 10 дн: 5, 0x34, 0x38, 0x3c, 0x74, 0x7c
- иначе: 14 дн (20160 мин)

Вывод для RU: RU-сенсор Libre 2 — это либо gen1 (0x30–0x38/0x70–0x78), либо gen2
(0x39–0x3F/0x79–0x7F). Путь выбирается автоматически по info[2]; RU-флагов нет.

### 2.4 Serial number (15 символов)
Алфавит `selnum = "0123456789ACDEFGHJKLMNPQRTUVWXYZ"` (34 символа, без I/O/B/S/T и т.п.).
Из 8-байтного uid:
```
serial[0..2) = hex(uid[7])   (старший/младший nibble)
serial[2..4) = hex(uid[6])
serial[4]    = '-'
serial[5]    = selnum[family]          // '3' или '7'
serial[6..15)= 9 символов base-34 из uid[0..6) (битуки, см. serial.cpp)
```
Формат: `XXXXXXXX-NNNNNNNNNNN` (4 hex + '-' + 10 alphanumeric).
BLE-имя: `"ABBOTT" + serial` (у новых 7F-сенсоров — MAC-derived имя).

## 3. NFC-транспорт (ISO 15693, NfcV.transceive)

Сырые кадры; 1-й байт = длина хвоста. Ответы: 1-й байт = status (bit0 = 0 → OK),
дальше данные. Таймаут чтения ~ несколько попыток (retries = 5).

| Кадр | Назначение | Ответ |
|---|---|---|
| `02 A1 <uid6>` | info/version | 6B info |
| `02 23 <block> <count-1>` | FRAM блок БЕЗ auth (Gen1/legacy), count ≤ 3, 8B/блок | 8B × count |
| `02 A1 <uid6> 22` | Gen2: read root slot | status + … slot u16 LE @ [3..5) |
| `02 A1 <uid6> 20` | Gen2: read challenge | 25B (см. §5.2) |
| `02 A1 07 <cmd> \|\| 15B cipher` | Gen2: команда (activate/enable/auth) | см. §5.3 |
| `02 A1 07 21 <first> <count-1>` | Gen2: read FRAM block (после auth) | status + 8 framing + 8B × count |

Командные байты Gen2: `0x1B` activate, `0x1E` enable streaming, `0x1F` authenticate,
`0x20` read challenge, `0x21` read block, `0x22` read root slot.
3-й байт кадра должен совпадать с `uid[6]` тегом (для Libre 2 = 0x07).

## 4. Gen2-криптография (Speck-64/128)

Корни (по 2 «слота»; слот сенсора читается по `02 A1 <uid6> 22`):
```
SENSOR_ROOTS  [1] = a1aa738f0cf75801a16dd4f7906e972a
SENSOR_ROOTS  [2] = 3ce8bdbb8cb30a48a7d693f7b72eec6c
SESSION_ROOTS [1] = e82f8fc32199563cfda80c7f6c2a6721
SESSION_ROOTS [2] = 4e2873bd16c54adce038ead5b25b68a3
SENSOR_LABEL  = "ADC_*SpeckPatch#" + 0x00   (17B)
SESSION_LABEL = "ADC_*SpecKpatch#"  + 0x00  (17B)
```
Слот 0/отсутствует/0xFFFF → трактуется как 1; прочие значения → ошибка (неизвестные корни).

### 4.1 Speck-64/128 (блок 64, ключ 128, 27 раундов)
```
expandKey(k[16]):
  c0=LE32(k[0..4)), c1=LE32(k[4..8)), c2=LE32(k[8..12)), c3=LE32(k[12..16))
  for r in 0..26:
    rk[r] = c0
    next = rotR32(c1, 8) + c0 XOR r
    c0 = rotL32(c0, 3) XOR next
    c1, c2, c3 = c2, c3, next
  return rk[0..26]

encryptBlock(rk, in[8]):
  L = LE32(in[4..8)), R = LE32(in[0..4))
  for x in rk:
    L = rotR32(L, 8) + R XOR x
    R = rotL32(R, 3) XOR L
  out = LE32(R) || LE32(L)        // порядок: правое слово первым
```
Примечание: + и XOR — над 32-битными словами; rotR/rotL — повороты 32-битного слова.

### 4.2 KDF (CMAC-подобный counter mode на Speck)
```
doubleBlock(block[8])  // GF(2^8)-удвоение big-endian 64-битного поля:
  carry = block[0] & 0x80 != 0
  for i in 0..6: block[i] = (block[i] << 1) | (block[i+1] >> 7)
  block[7] = (block[7] << 1) ^ (carry ? 0x1B : 0)

deriveKey(root, label, context):
  rk = expandKey(root)
  subkey = E(8×0)
  doubleBlock(subkey)
  if (1 + |label| + |context| + 2) % 8 != 0: doubleBlock(subkey)
  for counter in {1, 2}:
    msg = [counter] || label || context || [0x80, 0x00]   // L=128, LE
    block = 0; used = 0
    for b in msg:
      if used == 8: block = E(block); used = 0   // ОБРАТНАЯ СВЯЗЬ: шифроблок → аккумулятор
      block[used] ^= b; used++
    if used < 8: block[used] ^= 0x80
    block ^= subkey
    key[8*(counter-1)..) = E(block)
  return key[16]

sensorKey   = deriveKey(SENSOR_ROOTS[slot-1],  SENSOR_LABEL,  uid[0..6))   // 6B
sessionKey  = deriveKey(SESSION_ROOTS[slot-1], SESSION_LABEL, context[16B]) // из ответа auth
```

### 4.3 CRC-16
Reflected 0x8408, init 0xFFFF, без xorout:
```
crc = 0xFFFF
для каждого байта b: crc ^= b; 8×: crc = (crc>>1) ^ ((crc&1) ? 0x8408 : 0)
если длина НЕЧЁТНАЯ: обработать один лишний 0x00
результат — bit-reversed (16 бит)
```
Хранится little-endian сразу после payload. НЕ взаимозаменяем с CRC16-CCITT
(из-за нулевого байта при нечётной длине).

### 4.4 CTR
8-байтовые блоки; счётчик — nonce[0], инкремент БЕЗ переноса (0xFF → 0x00);
keystream-блок = E(nonce).

### 4.5 Nonces
- Auth (NFC/BLE): `[0, salt0, salt1, (salt2 & 0x7F) | (ble ? 0x80 : 0), LE32(counter + step)]`,
  step 0 = запрос, 1 = ответ. counter — u32 из challenge.
- FRAM-блоки: `[0, block#, p0, p1, p2, p3 & 0x7F, e0, e1]` — ОДИН Speck-блок на
  8B FRAM-блок (не CTR-поток); номер блока — в nonce[1].
- BLE-кадры: `[0, 0, p0, p1, p2, p3 | 0x80, seq0, seq1]` — CTR над 44B.
  (Bit7 в nonce[5] различает FRAM (0) и BLE (1).)

## 5. Gen2-сессии (NFC)

Каждая NFC-транзакция читает СВЕЖИЙ slot и challenge (ключи не живут дольше транзакции).
hostRandom — 7 байт (SecureRandom).

### 5.1 Read root slot
`02 A1 <uid6> 22` → ответ: status + … slot = u16 LE в [3..5).

### 5.2 Read challenge
`02 A1 <uid6> 20` → 25B:
```
[0..7)   sensorRandom (7)
[7..11)  counter u32 LE
[14..17) salt (3)
[17..21) streamPrefix (4)
[21..23) nfcEpoch (2)
[23..25) CRC16 над [0..23)
```

### 5.3 Командный запрос (activate / enable / authenticate)
Кадр: `02 A1 07 <cmd> || CTR(sensorKey, nonce0) ⊕ (hostRandom7 || ~cmd || sensorRandom7)`
(15B шифра). Ответ (без status):
```
8B framing || cipher || CRC16
auth:      cipher = 23B = sensorRandom7 || hostRandom7 || 16B
           CRC по [8, +23); plain = CTR(sensorKey, nonce1)
           проверка: plain[0..7) == hostRandom
           sessionKey = deriveKey(SESSION_ROOTS[slot-1], SESSION_LABEL, plain[7..23))
activate:  cipher = 19B = sensorRandom7 || payload(5) || hostRandom7
enable:    cipher = 23B = sensorRandom7 || payload(9) || hostRandom7
           (проверки обоих random-эхо; CRC по cipher-области)
```

### 5.4 Activate
`cmd = 0x1B`, payload 5B. Успех = payload получен и прошёл проверки.

### 5.5 Enable streaming
`cmd = 0x1E`, payload 9B:
```
[0..6)  BLE-адрес сенсора
[6..9)  extra (3B) — часть provisioning-записи
```
Provisioning-запись (хранится в файле сенсора, `streamingAuthenticationData`):
```
[0..4)  streamPrefix   (из challenge)
[4..7)  salt           (из challenge)
[7..10) extra          (из payload enable)
[10..12) root slot u16 LE   // 12B-формат; в legacy-10B слота нет
```
Составляется при enable, сохраняется вместе с BLE-адресом.

### 5.6 Чтение FRAM (Gen2, с auth)
1) challenge → 2) authenticate (`0x1F`) с сохранённой provisioning-записью → sessionKey
3) `02 A1 07 21 <first> <count-1>` (count ≤ 3) → 8B-блоки, расшифровка:
   `plain = cryptBlocks(sessionKey, [0, block#, p0,p1,p2, p3&0x7F, e0,e1], first, cipher)`
4) срезы по offset/length (общий объём FRAM 344B).

## 6. Gen2 BLE login и GATT

### 6.1 UUID
```
Service:            0000FDE3-0000-1000-8000-00805f9b34fb
BLELogin:          0000F001-0000-1000-8000-00805f9b34fb   (write + notify)
CompositeRawData:  0000F002-0000-1000-8000-00805f9b34fb   (notify)
CCC descriptor:    00002902-0000-1000-8000-00805f9b34fb
```

### 6.2 Последовательность Gen2
```
CONNECTED → discovery
→ subscribe notify 0xF001 (BLELogin)
→ сенсор шлёт challenge 14B: sensorRandom7 || counter4
→ app пишет 19B в 0xF001:  0x1F || 18B cipher
     cipher = CTR(sensorKey, nonce0) ⊕ (hostRandom7 || ~0x1F || extra3 || sensorRandom7)
     (extra3 — из provisioning-записи)
→ сенсор отвечает 25B (фрагментами 7 + 18):
     plain23 = sensorRandom7 || hostRandom7 || 16B   (расшифровано CTR nonce1)
     sessionKey = deriveKey(SESSION_ROOTS[slot-1], SESSION_LABEL, plain[7..23))
     последние 2B ответа — НЕ проверяются (CRC по BLE нет)
     проверка: plain[0..7) == sensorRandom, plain[7..14) == hostRandom
→ subscribe notify 0xF002 (CompositeRawData)
→ стрим: кадры 46B (MTU-фрагменты 20/18/8)
```
Один `Libre2Gen2BleLogin` на GATT-попытку; при новом challenge предыдущая сессия
сбрасывается (answerChallenge закрывает exchange). Закрытая/не-logged-in связь
не расшифровывает кадры.

### 6.3 Последовательность Gen1 (classic)
```
CONNECTED → discovery
→ write 12B unlock payload в 0xF001
→ subscribe notify 0xF002
→ стрим 46B (расшифровка — §7.4)
```
unlockCount инкрементируется при каждом unlock; enableTime (unlock code) — из
NFC enable streaming, сохраняется в файле сенсора.

### 6.4 Watchdog и relink
- 150 c без полного кадра → разрыв и повторное подключение.
- Relink пауза ≥ 5 s: сенсор игнорирует новый login, пока старая связь не
  отпустится полностью (не autoConnect; повтор только после полного drop).
- «never restart a streaming link, and let a dropped link go» — при разрыве
  стрима не перезапускать связь самовольно.

## 7. Gen1 (классическое) шифрование

Константы:
```
KEY    = [0xA0C5, 0x6860, 0x0000, 0x14C6]   (16-бит)
SECRET = 0x1B6A
MASK   = 0xFFFF
```

### 7.1 Базовые функции (16-битные слова)
```
op(v)   = (v>>2) ^ (v&1 ? 0x6860 : 0) ^ (v&2 ? 0xA0C5 : 0)
round(in[4]):
  r0 = op(in0) ^ in3
  r1 = op(r0)  ^ in2
  r2 = op(r1)  ^ in1
  r3 = op(r2)  ^ in0
  r4 = op(r3)
  r5 = op(r4 ^ r0)
  r6 = op(r5 ^ r1)
  r7 = op(r6 ^ r2)
  return [r3^r7, r2^r6, r1^r5, r0^r4]

seed(uid, x, y) = [
  u16(uid[4..6)) + x + y,
  u16(uid[2..4)),
  u16(uid[0..2)) + 2x,
  0x241A ^ 0x14C6
]

sig(uid, cmd, arg) = 4B:  w = round(seed(uid, cmd, arg))
                         return [LE16(w0 ^ 0x4163), LE16(w1 ^ 0x4344)]
```

### 7.2 Расшифровка FRAM (43 блока × 8B)
```
patch_word = u16(info[4..6))
body_argument = patch_word ^ 0x44
для блока b in 0..42:
  argument = (US-14d: b ∈ {0,1,2} ∪ {40,41,42}) ? 0xCADC : body_argument
  key8 = 8B из round(seed(uid, b, argument))
  out[8b..8b+8) = in[8b..8b+8) ^ key8
```

### 7.3 Payload'ы NFC (Gen1)
```
activation (5B):   0x1B || sig(uid, 0x1B, 0x1B6A)
enable streaming (9B): 0x1E || LE32(enableTime) || sig(uid, 0x1E, enableTime ^ patch_word)
```
enableTime запоминается сенсором — нужен для каждого BLE unlock.

### 7.4 Unlock (BLE login, 12B) и расшифровка BLE-кадра
```
unlockPayload(uid, info, enableTime, unlockCount):
  b = LE32(enableTime + (unlockCount & 0xFFFF))
  ad = sig(uid, 0x1B, 0x1B6A)
  ed = sig(uid, 0x1E, (enableTime ^ patch_word))
  t2 = round(prepareVariables2(uid,
        u16(ed[1..3)) ^ u16(b[3..5)), u16(ad[1..3)),
        u16(ed[3..5)) ^ u16(b[1..3)), u16(ad[3..5))))
  t31 = crc16([0xC1,0xC4,0xC3,0xC0,0xD4,0xE1,0xE7,0xBA] || words(t2[0]))
  t32 = crc16(words(t2[1], t2[2], t2[3]))
  t33 = crc16(ad || ed[0..2))
  t34 = crc16(ed[2..4) || b)
  t4 = round(prepareVariables2(uid, t31, t32, t33, t34))
  return b || words(t4[0], t4[1], t4[2], t4[3])      // 4 + 8 = 12B

decryptBle(uid, frame46):
  d = sig(uid, 0x1B, 0x1B6A)
  x = (u16(d[0..2)) ^ u16(d[2..4))) | 0x63
  y = u16(frame[0..2)) ^ 0x63
  state = round(seed(uid, x, y))
  для 8 итераций:
    ks = words(state[0],state[1],state[2],state[3])   // 8B
    result[i..i+8) = frame[i+2 .. i+10) ^ ks          // 44B
    state = round(state)
  валидно если crc16(result[0..42)) == u16(result[42..44))
```
( crc16 здесь — тот же CRC, чётная длина; `words(...)` = LE16-слова в 8B. )

## 8. FRAM 344B — раскладка (после расшифровки)

```
[0..2)     CRC16        над [2..24)
[2..4)     (u16 >> 3) & 0x3FF            // заводской index
[4]        phase         (1 = свежий/неактивирован; 2..4 = читаемый)
[24..26)   CRC16        над [26..320)
[26]       trend_pointer      (< 16, ring)
[27]       history_pointer    (< 32, ring)
[28..124)  16 × 6B   записи trend  (ring, указатель = следующая запись)
[124..316) 32 × 6B   записи history (ring)
[316..318) fram_age u16 (минуты)
[320..322) CRC16        над [322..344)
[324..326) factory_day u16
[326..328) footer_age u16
[334]      average_delta  (& 0x1F)
[335]      peak_delta     (& 0x3F)
[336..344) заводской footer (8B):
           upper = b[1] | (b[2] & 0x3F) << 8
           lower = b[0],  sign = b[4] & 0x2
           tempRef = (b[6] >> 4) | (b[7] << 4)
[342..344) — входят в CRC [322..344)
```
Контроль: 3 CRC (`starts {0,24,320}`, `ends {24,320,344}`) + pointers_valid:
`trend_pointer < 16`, `history_pointer < 32`, lag = (age - ptr) & 15 ≤ min(age,5).

### 8.1 Запись 6B → поля (u48)
```
bits = 48-бит LE
adc       = bits & 0x3FFF
temperature = (bits >> 26) & 0xFFF
delta     = (bits >> 38) & 0x1FF   (знаковое)
denominator = tempRef + ((bits >> 47) ? -delta : delta)
high = (bits >> 14) & 0xC00 ; low = (bits >> 14) & 0x3FF
libre2 формат:  [adc, temp, high, denom, low]
libre1 формат:  [adc, temp, high?high:low, denom, high?(low&0x1FF):0]
```
В пайплайне: word[0]=sample, word[1]=temp-num, word[3]=temp-den, word[4]=status.

### 8.2 «Минута» обработки и raw-кэш
```
minute = fram_age - ((u32(fram_age) - trend_pointer) & 15)
young raw cache: записи, завершённые к minute, с нулевым хвостом;
shift ring happens после (см. nfc_raw_cache)
```

## 9. BLE-кадр 46B (после login)

```
[0..2)   seq u16 LE  (plaintext; Gen1 — nonce для keystream)
[2..42)  10 × u32 записи @ 0,4,8,...,36
[42..44) minute u16 LE  (возраст сенсора, минуты)
[44..46) CRC16 над [0..42)
```
Записи u32 (lags trend = {0,2,4,6,7,12,15} относительно минуты, затем 3 history:
last, last-1, last-2 по 15-минутным индексам):
```
adc     = bits & 0x3FFF
temp    = (bits >> 14) & 0xFFF
delta   = (bits >> 26) & 31   (знаковое)
denom   = tempRef + (bit31 ? -delta : delta)
adc == 0 → status 0x8000
```
Расшифровка:
- Gen2: 44B = CTR(sessionKey, [0,0,p0,p1,p2, p3|0x80, seq0, seq1]) (см. §4.5).
- Gen1: keystream 44B = 8 × round (см. §7.4).
Натив принимает `plaintext=true` для Gen2 (кадр уже расшифрован приложением).

## 10. Постоянное состояние (MESS 13664B)

```
[0..12)  header: 38 78 22 14 01 00 0C 00 01 00 20 05
[12..0x4F2)  configuration (0x4E0 B; последние 2B = CRC16 над [12..0x4F0))
```
Offsets конфигурации (от начала state, конфиг смещён на 12):
```
+0x00   start u32          (epoch 2010-01-01, секунды)
+0x04   timestamp u32
+0x0E   age u16
+0x10   minute u16
+0x12   warmup u16
+0x14   wear u16
+0x16   low u16            (70)
+0x18   high u16           (240)
+0x1A   temp_coeff u16 milli (старт 1045 = 1.045)
+0x1C   max u16            (500)
+0x1E   min u16            (40)
+0x30   feature_bits       (старт 14 = биты 4|8)
+0x32   factory_hist_index u16
+0x34..0x40) reference float ×3   (4294967296 = невалидно)
+0x40..0x140) factory history cache 320 × 1B
+0x180  ADC_upper i16
+0x182  ADC_lower i16
+0x184  footer_age u16
+0x186  thermistor_ref u16
+0x188  factory_offset float
+0x18C  factory_divisor float
+0x190  correction_code
+0x191  average_delta
+0x192  peak_delta
+0x193  processing_flags (bit0 skip_current_blend, bit1 packet_samples_only, bit2 delayed_history)
+0x194..0x234) trend raw 80 × u16
+0x234..0x2D4) history raw 160 × u16
+0x380..0x3A4) PersistedResult (см. ниже)
+0x3A4..0x4E4) history report 31 × {glucose u16, quality u16, minute u16, filtered_glucose f32}
```
PersistedResult (+0x380): minute, glucose, quality, secondary_glucose,
rate_hundredths i16, history_count, filtered_glucose f32, filtered_slope f32,
rate_quality, trend u32, range_category u32, temperature_tenths u16,
history[31].
FAKE-слот = 2 (флаг открытого бэкендера; vendor-путь использовал 0/1).
Контроль: header совпал + CRC конфигурации.

## 11. Численный пайплайн (raw → mg/dL)

### 11.1 Окна входа
```
settle = 10 мин            // до 10-й минуты данных нет
warmup = 60 мин            // warm-up отображения
wear_grace = 12*60 = 720 мин
processing_wear = min(nominal + grace, 0xFFFF)
eligible_input_window(history, latest, sensor_minute, elapsed, wear):
  history:
    aligned = elapsed - ((sensor_minute + 13) % 15)
    first = max(0, latest - floor15(aligned - settle))
    last  = latest - max(0, (excess+14)/15 if excess=aligned-wear >0 else 0)
  trend:
    first = max(0, latest + settle - elapsed)
    last  = min(latest, latest + wear - elapsed)
  если first > latest || last < 0 || first > last → пусто
qualify: вне окна status = 0x8000 (НЕ OR-ов)
```
`completed_history_index(minute) = minute < 2 ? 0 : (minute-2)/15`.

### 11.2 Калибровка сырых записей (calibrate_raw_records)
Каждая запись — 5 u16 слов: [sample, temp_num, ?, temp_den, status].
```
normalize:  signal = (sample - lower) * 65000 / (upper - lower)
temperature (из temp_num, temp_den):
  R = 72500 * num / den - 1000
  x = ln(R)
  T = 1/(5.283566e-8·x³ + 7.061775e-7·x² + 1.964561e-4·x + 9.180023e-4) - 273.15
  (невалидно → номинал 32.5)
  сглаживание: окно 2*radius+1
temp-компенсация: signal *= (temp_coeff_milli/1000) ^ (32.5 - T)
factory-калибровка: value = signal / divisor + offset
```

### 11.3 Заводские коэффициенты
Таблица `factory_lookup` — 1023 позиций (sensitivity float, bias u8),
индекс = (u16(fram[2..4)) >> 3) & 0x3FF.
```
native_params = {-965071, 10500544, -1469174, 13193833}
p0 = param0/1e6 ; p1 = param1/1e7 ; p2 = param2/1e3 ; p3 = param3/1e7
base      = 1000·sens·p1 + p0
intercept = bias·250·p3 + p2
adjust    = storage_days > 180 ? min(cc·2·(storage-180)/30000, 0.1) : 0
divisor   = (1 - adjust) · base
offset    = -intercept / base
```

### 11.4 Коррекции
```
age_correction (age 60..5760 мин):
  80·(1.005b06^-age - 1.00a80a^-age), cap 8
early_signal_correction (feature bit 4):
  коэффициент по history_index 4..96, cap 36
late_age_correction (feature bit 8, age > 11520):
  (age - 11520)·15/12960, cap 24480
```

### 11.5 Ссылочные якоря и временные проекции
```
reference anchors: history-индексы 3,4,5 (45/60/75 мин),
  взвешенно (11, 6, 1); clamp [97, 125]
current-проекция: микс из 3 trend-проекций (lags 15/6, 7/2, 12/4)
  + history (30/15) + отфильтрованное измерение + аддитивная коррекция
rate: из тех же lags, сжатие:
  |r| ≤ 1.25        → 0.8·r
  |r| ≥ 2          → r
  иначе            → 1.3333333730697632·(|r| - 1.25) + 1
scan_curve(x):
  x /= 37.5 ; sixth = x^6
  frac  = (1 - sixth)/(sixth + 1)
  slope = (frac + 1)·0.49 + 1.02
  y = slope·x - 4
```

### 11.6 Скругление, качество, warm-up
```
round_unclipped; вне [min-1, max+1] → sentinel (min-1 / max+1)
quality 0x8000 = невалидно/отсутствует
warm-up (до 60 мин): считаем только значения в [40, 500]
rate unknown (0x8000) → тренд NaN
```

### 11.7 История
31 точка, 15-минутные слоты; отложенная выдача 2 мин (delayed_history);
reported index = age/15 при age ≥ 2; скан vs stream: у скана все слоты,
у стрима только новейший.

## 12. Время и активация

```
epoch (алгоритм) = 2010-01-01 00:00:00 UTC = 1262304000
sensor_elapsed_seconds(minute):
  clock_days по wear: 10.36 / 14.5 / 15.54 / 21.75 / 31.07
  = minute · (clock_days·24·60 / clock_word) · 1.0075 · 60
activation_start = now - sensor_elapsed_seconds
factory activation:
  day = (unix_seconds/86400) - 15706        // дни от 2013-01-01, int16
  storage_days = max(0, act_day - factory_day)
  (act_day = int16-сужение unix-дня; factory_day = u16 из FRAM)
make_initial_state: стартовый конфиг из расшифрованного FRAM
  (factory data, warmup 60, low 70, high 240, feature_bits 14, …)
```

## 13. Релаксации JugglucoNG (отличия от «чистого» натива)

- Gen2 «plaintext»: приложение расшифровывает кадр, натив получает `plaintext=true`.
- Отказы по коже/скачкам/истории (skintemp [20,40], peak/average delta,
  история-скачок >10) — сохраняются, но флаг ставится ТОЛЬКО на свою запись
  (rate = unknown), а не валидирует всё окно.
- FAKE-слот = 2 (флаг открытого бэкендера).
- Эти релаксации — часть JugglucoNG, не «ошибки»; при порте решать,
  какие правила воспроизводить строго, а какие — по JugglucoNG.

## 14. Known-answer вектора (Libre2ManagedDriverTest.kt)

uid = `1122334455667788`
```
Speck-64/128 блок:
  key  = 0001020308090a0b1011121318191a1b
  in   = 2d4375747465723b
  out  = 8b024e4548a56f8c
sensorKey(slot 1, uid) = 91300e5485a4e889357eb96976adde47
  (uid[6..8) не учитывается: uid ..7788 == uid ..ffff дают тот же ключ)
crc16([0..22)) = 0x87D1 ; crc16([0x30..0x30+22)) = 0x2884
CTR wrap: key=0001..0f, nonce=ff00000000000000, 16B →
  второй блок == E(0000000000000000) (переноса нет)
BLE login request:
  provisioning = 0102030405060708090a0100   (10B, slot 1)
  challenge    = 101112131415161718191a1b1c1d
  random       = 00010203040506
  request      = 1f9721b451ec4de33dfdfdf3e2b4d8c669ead6
provisioning размеры: 10B → slot 1 (saved=null); 12B (..0100) → slot 1;
  12B (..0200) → slot 2; 12B (..0000) → slot 1; 12B (..0300) → null (unknown)
  11B → null; null → null
```
Важно (из заголовка теста): вектора синтетические (reverse-engineering
заметки + self-test шифра); Gen1-вектора — фикстуры vendor-библиотеки.
«Nothing here is evidence of interoperability with a physical sensor».

## 15. Портирование в ReXdripswift (Swift)

### 15.1 Что уже есть в проекте
- `CGMLibre2Transmitter` — BLE-слой: service FDE3, write F001, notify F002,
  CCC 2902; unlock payload (Libre2BLEUtilities.streamingUnlockPayload);
  MAC-derived имя для 7F-сенсоров.
- `Libre2FrameAssembler` — сборка 46B из 20/18/8 (с timeout'ом).
- `Libre1Calibrator`, `ConstantsLibre`, Libre2 Core Data.
Нет: Gen2-крипто/авторизации (Speck/KDF), FRAM-read, полного пайплайна
(если не в vendor-lib), persistent state в описанной форме.

### 15.2 Что портировать (модули, порядок)
1. **Crypto primitives** (чистые функции, без зависимостей):
   Speck64_128 (expandKey, encryptBlock), Ctr8, Crc16 (0x8408, odd-pad,
   bit-reverse), DoubleBlock. Тесты на §14-векторах.
2. **Gen2 keys**: deriveKey (KDF), sensorKey, sessionKey; nonces (auth/fram/ble).
3. **Gen1 classic** (если нет vendor-lib): Op/Round/Seed/Sig, CryptNfc (FRAM),
   enable/activation/unlock payloads, BleKeystream, DecryptBle.
4. **Gen2 NFC сессии**: rootSlot, challenge, command(activate/enable/auth),
   readBlocks (FRAM), provisioning-запись (10/12B).
5. **Gen2 BLE login**: answerChallenge (19B), onReplyPart (7/18), sessionKey,
   decryptFrame (46→44).
6. **FRAM 344 decode** (§8): CRC, pointers, rings, record unpack, factory footer,
   minute, raw-cache.
7. **BLE frame 46/44** (§9): 10 записей (lags), minute, CRC; plaintext-mode.
8. **Numeric pipeline** (§11): windows, calibrate (normalize/temp/temp-comp/
   factory), factory coeffs + lookup(1023), corrections, reference anchors,
   temporal projections, rate compress, scan_curve, rounding, warm-up, history.
9. **Persistent state MESS 13664** (§10): header, config offsets, CRC,
   PersistedResult, FAKE-слот 2.
10. **Time/activation** (§12): epoch 2010, sensor_elapsed_seconds,
    factory activation, make_initial_state.
11. **Интеграция**: встегать в CGMLibre2Transmitter (login вместо unlock при
    gen2), FRAM-read на скан, пайплайн → показания; watchdog/relink (§6.4).

### 15.3 RU-специфика
Отдельных RU-кодов НЕТ: тип сенсора (info[2]) сам выбирает поколение
(gen1 classic / gen2 Speck) и длительность. RU Libre 2 — обычно gen2
(0x39–0x3F / 0x79–0x7F) → основной путь: Gen2 Speck + BLE login + FRAM-read.
Перед финализацией прогнать РЕАЛЬНЫЙ RU-сенсор: slot → challenge → activate →
enable → BLE login → первый кадр; сверить keys/показания с LibreLink.

### 15.4 Риски
- Gen2-часть в JugglucoNG — reverse-engineered; JVM-вектора синтетические.
  Физическая интероперабельность НЕ доказана тестами → прогон на реальном
  сенсоре обязателен до того, как считать порт «живым».
- CRC-сходства: CRC16 Gen2 (0x8408 odd-pad bit-reverse) и Gen1-CRC — разные
  инстансы; не подменяйте друг на друга.
- Nonce-биты (FRAM vs BLE: bit7 в nonce[5]; ble-флаг в auth-nonce salt2) —
  тонкое место; сверить с §4.5/§5.3/§6.2 побайтово.
- Persistent state (13664B) — большой бинарный blob; при порте держать
  offsets (§10) и CRC ровно, иначе состояние несовместимо.
