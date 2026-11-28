// Libre2TemporalTypes.swift
//
// Port of Juggluco libre2_imp/processing/{temporal_components,temporal_current,
// temporal_history,numeric_pipeline,recovered_components,persistent_state}.hpp —
// the shared VALUE TYPES of the Libre 2 numeric pipeline (RU / Gen2 sensor).
//
// Faithful 1:1 port:
//   C++ `float` -> Swift `Float` (32-bit)
//   `std::uint16_t` -> `UInt16`, `std::uint32_t` -> `UInt32`, `std::int16_t` -> `Int16`,
//   `std::uint8_t` -> `UInt8`, `unsigned` -> `UInt32`
//   fixed `std::array<T,N>` -> Swift `[T]` sized to N (asserted at call sites)
//
// snake_case identifiers are kept to match the C++ source so the port can be
// diffed line-for-line. These are value types only; the math lives in the
// sibling Libre2*.swift files (recovered_components / numeric_pipeline / ...).

import Foundation

/// Sentinel used by the C++ pipeline: 0x100000000 (one past 32-bit), i.e. 2^32.
let libre2_sentinel: Float = 4294967296

// --- recovered_components.hpp -------------------------------------------------

/// Per-sensor factory calibration result (divisor / offset) from the 1023 table.
struct FactoryCoefficients {
    var divisor: Float = 0
    var offset: Float = 0
    init() {}
    init(divisor: Float, offset: Float) { self.divisor = divisor; self.offset = offset }
}

/// Temperature carried through a record, with a status mask.
struct RawTemperature {
    var temperature: Float = 0
    var status: UInt16 = 0
}

/// A calibrated signal value with a status mask.
struct CalibratedSignal {
    var signal: Float = 0
    var status: UInt16 = 0
}

/// Footer words decoded from the factory record (physical meaning not established).
struct FactoryFooter {
    var upper: Int16 = 0
    var lower: Int16 = 0
    var temperature_reference: UInt16 = 0
}

/// Metadata decoded from the 344-byte FRAM factory block.
struct FactoryMetadata {
    var references: FactoryFooter = FactoryFooter()
    var index: UInt16 = 0
    var factory_day: UInt16 = 0
    var correction_code: UInt8 = 0
    var average_delta: UInt8 = 0
    var peak_delta: UInt8 = 0
}

/// Calibration parameters supplied to `calibrate_raw_records` (Sh3).
struct CalibrationParameters {
    var adc_upper: Int16 = 0
    var adc_lower: Int16 = 0
    var temperature_coefficient_milli: UInt16 = 0
    var glucose: FactoryCoefficients = FactoryCoefficients()
    var signal_average_delta: UInt8 = 13
    var signal_peak_delta: UInt8 = 38
}

// --- persistent_state.hpp (MESS 13664) ---------------------------------------

/// One 15-minute historical sample persisted in the native state envelope.
struct PersistedHistory {
    var glucose: UInt16 = 0
    var quality: UInt16 = 0
    var minute: UInt16 = 0
    var filtered_glucose: Float = 0
    init() {}
    init(glucose: UInt16, quality: UInt16, minute: UInt16, filtered_glucose: Float) {
        self.glucose = glucose; self.quality = quality; self.minute = minute; self.filtered_glucose = filtered_glucose
    }
}

/// The persisted result block inside the configuration (read from / written to MESS).
struct PersistedResult {
    var minute: UInt16 = 0
    var glucose: UInt16 = 0
    var quality: UInt16 = 0
    var secondary_glucose: UInt16 = 0
    var rate_hundredths: Int16 = 0
    var history_count: UInt16 = 0
    var rate_quality: UInt16 = 0
    var filtered_glucose: Float = 0
    var filtered_slope: Float = 0
    var trend: UInt32 = 0
    var range_category: UInt32 = 0
    var temperature_tenths: UInt16 = 0
    var history: [PersistedHistory] = Array(repeating: PersistedHistory(), count: 31)
}

// --- temporal_components.hpp --------------------------------------------------

/// A least-squares fit over a history window (native 0x21c1f4).
struct TemporalFit {
    var slope: Float = 0
    var intercept: Float = 0
    var count: Int16 = 0
    var status: UInt16 = 0
    var sum_x: Float = 0
    var sum_xx: Float = 0
    var inverse_determinant: Float = 0
    var sum_y: Float = 0
    var sum_xy: Float = 0
    var weight: Float = 0
}

/// Blending weights between the previous and the current estimate (gap-based).
struct FilterWeights {
    var current: Float = 0
    var previous: Float = 0
}

/// A single projected sample (native 20-byte layout, fields preserved).
struct ProjectionResult {
    var status: UInt16 = 0
    var padding: UInt16 = 0
    var reserved: UInt32 = 0
    var glucose: Float = 0
    var reserved2: UInt32 = 0
    var reserved3: UInt32 = 0
}

/// A calibrated history sample: glucose value + status mask.
struct TemporalSample {
    var glucose: Float = 0
    var status: UInt16 = 0
    var reserved: UInt16 = 0
}

// --- temporal_current.hpp -----------------------------------------------------

/// Rate / quality qualification of the current projection.
struct CurrentQuality {
    var rate: [Float] = Array(repeating: 0, count: 4)
    var rate_status: [UInt16] = Array(repeating: 0, count: 4)
    var glucose_status: UInt16 = 0
    var rate_disagreement: UInt16 = 0
}

/// Combined current glucose / rate estimates before final quality gating.
struct CurrentEstimates {
    var projected_glucose: Float = 0
    var projected_rate: Float = 0
    var filtered_glucose: Float = 0
    var filtered_rate: Float = 0
    var reported_rate: Float = 0
}

// --- temporal_history.hpp -----------------------------------------------------

/// Report limits for the persisted history (warmup / wear / first elapsed).
struct HistoryReportLimits {
    var enabled: Bool = false
    var first_elapsed: Int64 = 0
    var warmup: UInt16 = 0
    var wear: UInt16 = 65535
}

// --- numeric_pipeline.hpp -----------------------------------------------------

/// Parameters driving `evaluate_numeric` (Sh5). Values mirror the C++ defaults.
struct NumericParameters {
    var calibration: CalibrationParameters = CalibrationParameters()
    var age: UInt16 = 0
    var history_first_index: UInt16 = 0
    var history_last_valid_index: UInt16 = 0
    var new_history_first_index: UInt16 = 0
    var history_source_offset: UInt16 = 0
    var current_trend_index: UInt8 = 15
    var current_history_index: UInt8 = 31
    var feature_bits: UInt8 = 14
    var is_scan: Bool = true
    var history_output_delay_minutes: UInt8 = 2
    var maximum: UInt16 = 500
    var minimum: UInt16 = 40
    var low: UInt16 = 70
    var high: UInt16 = 240
    /// Elapsed minutes use the activation/system clock; 0xFFFFFFFF = age-based.
    var elapsed_minutes: UInt32 = 0xFFFFFFFF
    var wear_minutes: UInt16 = 20160
    var warmup_minutes: UInt16 = 60
    var reference: [Float] = Array(repeating: libre2_sentinel, count: 3)
    var blend_previous_current: Bool = true
}

/// Carried state between evaluations (the "previous" estimate / history).
struct NumericState {
    var minute: UInt16 = 0
    var filtered_glucose: Float = 0
    var filtered_rate: Float = 0
    var rate_quality: UInt16 = 0
    var history: [PersistedHistory] = Array(repeating: PersistedHistory(), count: 31)
}

/// Full result of `evaluate_numeric`: raw/calibrated arrays + reported value.
struct NumericResult {
    var trend_raw: [UInt16] = Array(repeating: 0, count: 80)
    var history_raw: [UInt16] = Array(repeating: 0, count: 160)
    var trend_temperature: [Float] = Array(repeating: 0, count: 80)
    var history_temperature: [Float] = Array(repeating: 0, count: 160)
    var trend_glucose: [Float] = Array(repeating: 0, count: 16)
    var history_glucose: [Float] = Array(repeating: 0, count: 32)
    var history_correction: [Float] = Array(repeating: 0, count: 32)
    var history_source_status: [UInt16] = Array(repeating: 0, count: 32)
    var filtered_history: [TemporalSample] = Array(repeating: TemporalSample(), count: 32)
    var reference: [Float] = Array(repeating: 0, count: 3)
    var current_correction: Float = 0
    var current: CurrentEstimates = CurrentEstimates()
    var reported_glucose: Float = 0
    var reported_rate: Float = 0
    var glucose: UInt16 = 0
    var secondary_glucose: UInt16 = 0
    var history_count: UInt16 = 0
    var quality: UInt16 = 0
    var rate_quality: UInt16 = 0
    var temperature_tenths: UInt16 = 999
    var input_rejected: Bool = false
    var display_range_valid: Bool = false
    var arrow: UInt32 = 0
    var range_category: UInt32 = 0
    var rate_hundredths: Int16 = 0
    var state: NumericState = NumericState()
}
