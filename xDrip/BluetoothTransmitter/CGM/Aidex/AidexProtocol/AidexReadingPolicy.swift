import Foundation

/// Политики приёма показаний AiDEX (порт AidexKit/AidexReadingPolicy).
///
/// Решают, можно ли превращать декодированный F003/0x11-кадр в показание:
/// сенсор во время прогрева отдаёт «сырые»/нестабильные значения, которые
/// не должны попадать в BgReading, тренд и алерты.
enum AidexReadingPolicy {

    /// Показание принимается, только если сенсор уже прошёл прогрев:
    /// - `offsetMinutes` — минуты с момента активации из самого кадра (обязателен);
    /// - `sessionAge` — фактический возраст сессии по времени старта, если он известен
    ///   (`nil` — время старта ещё не получено; тогда решает только offset кадра).
    static func finishedWarmup(offsetMinutes: Int?, sessionAge: TimeInterval?) -> Bool {
        guard let offsetMinutes else { return false }
        guard Double(offsetMinutes) >= ConstantsAidex.warmupMinutes else { return false }
        if let sessionAge {
            return sessionAge >= ConstantsAidex.warmupMinutes * 60
        }
        return true
    }

    /// Время показания по времени старта сенсора и смещению кадра.
    /// `nil`, если старт неизвестен (не подменяем на `now`), смещение
    /// отрицательное или метка уехала в будущее дальше допустимого.
    static func timestamp(startTimeMs: Int64, offsetMinutes: Int, now: Date) -> Date? {
        guard startTimeMs > 0, offsetMinutes >= 0 else { return nil }
        let timestamp = Date(timeIntervalSince1970: Double(startTimeMs) / 1000 + Double(offsetMinutes) * 60)
        return accepts(timestamp: timestamp, now: now) ? timestamp : nil
    }

    /// Метка времени пригодна для записи: не в будущем дальше 10 минут.
    static func accepts(timestamp: Date, now: Date) -> Bool {
        let time = timestamp.timeIntervalSince1970
        return time.isFinite && time > 0 && timestamp <= now.addingTimeInterval(10 * 60)
    }
}
