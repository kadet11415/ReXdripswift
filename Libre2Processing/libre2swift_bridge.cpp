/*
 * libre2swift_bridge.cpp — extern "C" wrapper around the JugglucoNG
 * libre2_imp/processing/ reference implementation.
 */
#include "libre2swift_bridge.h"

#include "activation.hpp"
#include "ble_processing.hpp"
#include "nfc_processing.hpp"
#include "persistent_state.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <span>

using namespace libre2_processing;

namespace {
inline std::span<const std::uint8_t, L2RU_FRAM_SIZE>
fram_span(const std::uint8_t *p) { return std::span<const std::uint8_t, L2RU_FRAM_SIZE>(p, L2RU_FRAM_SIZE); }
inline std::span<const std::uint8_t, L2RU_FRAME_SIZE>
frame_span(const std::uint8_t *p) { return std::span<const std::uint8_t, L2RU_FRAME_SIZE>(p, L2RU_FRAME_SIZE); }
inline std::span<const std::uint8_t, L2RU_STATE_SIZE>
state_span(const std::uint8_t *p) { return std::span<const std::uint8_t, L2RU_STATE_SIZE>(p, L2RU_STATE_SIZE); }
inline std::uint32_t now_since_2010() {
    constexpr std::int64_t epoch_2010 = 1262304000;
    const auto unix_now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return static_cast<std::uint32_t>(std::max<std::int64_t>(0, unix_now - epoch_2010));
}
}

extern "C" {
int l2ru_build_state(const std::uint8_t *fram, const std::uint8_t *info,
                     std::uint8_t *out_state, std::int32_t activation_day) {
    ActivationOptions options;
    if (info && info[2]) options.wear_minutes = nominal_wear_minutes(info[2]);
    auto initial = make_initial_state_eu(fram_span(fram), options);
    if (!initial.accepted) return 0;
    const auto now = activation_day > 0
        ? static_cast<std::uint32_t>(activation_day) * 86400u + 94694400u : 0;
    auto complete = activation_complete_eu(
        std::span<const std::uint8_t, L2RU_STATE_SIZE>(initial.state.data(), L2RU_STATE_SIZE),
        activation_day, now);
    if (!complete.accepted) return 0;
    std::copy(complete.state.begin(), complete.state.end(), out_state);
    return 1;
}

int l2ru_process_ble_frame(const std::uint8_t *frame, const std::uint8_t *in_state,
                           std::uint8_t *out_state, std::uint16_t *out_glucose,
                           std::uint16_t *out_minute, std::int32_t *out_past_wear) {
    auto result = process_active_ble_plain(frame_span(frame), state_span(in_state), now_since_2010());
    if (!result.accepted) return 0;
    std::copy(result.state.begin(), result.state.end(), out_state);
    if (out_glucose) *out_glucose = result.numeric.glucose;
    if (out_minute) *out_minute = result.numeric.state.minute;
    if (out_past_wear) *out_past_wear = result.past_wear ? 1 : 0;
    return 1;
}

int l2ru_process_nfc_scan(const std::uint8_t *fram, const std::uint8_t *in_state,
                          std::uint8_t *out_state, std::uint16_t *out_glucose,
                          std::uint16_t *out_minute) {
    auto result = process_active_nfc(fram_span(fram), state_span(in_state),
                                     now_since_2010(), NfcRecordFormat::libre2);
    if (!result.accepted) return 0;
    std::copy(result.state.begin(), result.state.end(), out_state);
    if (out_glucose) *out_glucose = result.numeric.glucose;
    if (out_minute) *out_minute = result.numeric.state.minute;
    return 1;
}

int l2ru_valid_state(const std::uint8_t *state) {
    return valid_state(state_span(state)) ? 1 : 0;
}

int l2ru_read_persisted_result(const std::uint8_t *state,
                               std::uint16_t *out_glucose, std::uint16_t *out_minute,
                               std::int16_t *out_rate_hundredths,
                               std::uint16_t *out_history_glucose,
                               std::uint16_t *out_history_minute,
                               std::uint16_t *out_history_quality) {
    if (!valid_state(state_span(state))) return 0;
    const auto result = read_persisted_result(state_span(state));
    if (out_glucose) *out_glucose = result.glucose;
    if (out_minute) *out_minute = result.minute;
    if (out_rate_hundredths) *out_rate_hundredths = result.rate_hundredths;
    for (std::size_t i = 0; i < 31; ++i) {
        if (out_history_glucose) out_history_glucose[i] = result.history[i].glucose;
        if (out_history_minute) out_history_minute[i] = result.history[i].minute;
        if (out_history_quality) out_history_quality[i] = result.history[i].quality;
    }
    return 1;
}
}
