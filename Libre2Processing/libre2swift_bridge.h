/*
 * libre2swift_bridge.h — C ABI for the Libre 2 Gen2 processing engine.
 *
 * The implementation (libre2swift_bridge.cpp) includes the JugglucoNG
 * libre2_imp/processing/ headers and exposes a minimal C interface so that
 * the Swift side can call into the reference C++ implementation without
 * needing a C++ bridging header.
 *
 * All functions are pure (no allocation) and thread-safe. The caller
 * allocates output buffers.
 */
#ifndef LIBRE2SWIFT_BRIDGE_H
#define LIBRE2SWIFT_BRIDGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Sizes (fixed) */
#define L2RU_STATE_SIZE   13664
#define L2RU_FRAM_SIZE    344
#define L2RU_FRAME_SIZE   46

/*
 * Build the initial MESS state from a 344-byte decrypted FRAM and 6-byte
 * sensor info (type byte = info[2]).
 *
 * out_state: caller-allocated buffer of L2RU_STATE_SIZE bytes.
 * Returns 1 on success (state written, CRC valid), 0 on failure.
 */
int l2ru_build_state(const uint8_t *fram,
                     const uint8_t *info,
                     uint8_t *out_state,
                     int32_t activation_day);

/*
 * Process one 46-byte decrypted BLE frame against a persisted state.
 *
 * frame:      46 bytes (2-byte seq in clear + 44-byte plaintext).
 * in_state:   L2RU_STATE_SIZE bytes (current MESS state).
 * out_state:  caller-allocated L2RU_STATE_SIZE buffer (updated state).
 * out_glucose: 16-bit mg/dL.
 * out_minute:  16-bit sensor minute.
 * Returns 1 on success, 0 on rejection.
 */
int l2ru_process_ble_frame(const uint8_t *frame,
                           const uint8_t *in_state,
                           uint8_t *out_state,
                           uint16_t *out_glucose,
                           uint16_t *out_minute,
                           int *out_past_wear);

/*
 * Process a 344-byte decrypted NFC FRAM scan against a persisted state.
 * Produces the backfilled history (all 31 history slots) and the current
 * glucose estimate.
 *
 * fram:       344 bytes (decrypted FRAM).
 * in_state:   L2RU_STATE_SIZE bytes.
 * out_state:  caller-allocated L2RU_STATE_SIZE buffer.
 * out_glucose: 16-bit mg/dL.
 * out_minute:  16-bit sensor minute.
 * Returns 1 on success, 0 on rejection.
 */
int l2ru_process_nfc_scan(const uint8_t *fram,
                          const uint8_t *in_state,
                          uint8_t *out_state,
                          uint16_t *out_glucose,
                          uint16_t *out_minute);

/*
 * Validate a persisted state (header + CRC).
 * Returns 1 if valid, 0 otherwise.
 */
int l2ru_valid_state(const uint8_t *state);

/*
 * Read the persisted result (current glucose + 31 history entries) from a
 * valid state.
 *
 * state:      L2RU_STATE_SIZE bytes.
 * out_glucose: 16-bit current glucose.
 * out_minute:  16-bit current minute.
 * out_rate_hundredths: int16 rate (mmol/L per 10 min, ×100).
 * out_history_glucose: caller-allocated 31×uint16_t.
 * out_history_minute:  caller-allocated 31×uint16_t.
 * out_history_quality: caller-allocated 31×uint16_t.
 * Returns 1 on success, 0 if state invalid.
 */
int l2ru_read_persisted_result(const uint8_t *state,
                               uint16_t *out_glucose,
                               uint16_t *out_minute,
                               int16_t *out_rate_hundredths,
                               uint16_t *out_history_glucose,
                               uint16_t *out_history_minute,
                               uint16_t *out_history_quality);

#ifdef __cplusplus
}
#endif

#endif /* LIBRE2SWIFT_BRIDGE_H */
