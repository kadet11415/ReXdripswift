import Foundation

/// Разделяет имя BLE-рекламы и каноническую идентичность сенсора.
///
/// iOS-порт 1:1 от JugglucoNG `AiDexSerialIdentity`: префиксы продукта —
/// это рекламные метки, а не возможности протокола; они менялись между
/// партиями железа и никогда не должны решать, какая стратегия ключей
/// паринга использует сенсор. Приложение намеренно держит одно стабильное
/// пространство `X-` внутри, принимая любой однобуквенный generation-префикс
/// из рекламы (X-, F-, G-… — включая склеенные формы «IndiaX-…», «VitaTok-…»,
/// семейные слова AIDEX/LINX/LUMI/VISTA/SMART/INDIA/VITATOK и префикс RXC-).
enum AiDexSerialIdentity {

    static let canonicalPrefix = "X-"
    static let minSerialLength = 8
    static let maxSerialLength = 14

    /// Locale.ROOT-аналог: серийники регистронезависимы (турецкая «i» не ломает).
    private static let rootLocale = Locale(identifier: "en_US_POSIX")

    /// «AiDEX X-2222267V4E» / «F-22222KWPGG» / любой однобуквенный префикс.
    private static let generationPrefixed = try! NSRegularExpression(
        pattern: "(?:^|\\s)(?:AIDEX\\s+)?[A-Z]\\s*-\\s*([A-Z0-9]{8,14})(?=$|\\s)",
        options: [.caseInsensitive])

    /// Семейные слова; допускается склейка с generation-буквой («IndiaX-…»)
    /// или её отсутствие («VitaTok-…», «Lumi-…»). RXC- — отдельный префикс
    /// новых партий (JugglucoNG 0cdf202c7), без склейки.
    private static let familyPrefixed = try! NSRegularExpression(
        pattern: "(?:^|\\s)(?:RXC-|(?:AIDEX|LINX|LUMI|VISTA|SMART|INDIA|VITATOK)\\s*(?:[A-Z]\\s*-|[-_])?)\\s*([A-Z0-9]{8,14})(?=$|\\s)",
        options: [.caseInsensitive])

    /// Ребренды, чьё имя рекламирует продуктовую линейку (только для бейджа;
    /// идентичность и паринг этого не читают).
    private static let lumiBrand = try! NSRegularExpression(
        pattern: "^\\s*lumi(?:flex)?(?=$|[\\s_0-9-])",
        options: [.caseInsensitive])

    /// Бейдж бренда для рекламного имени («Lumi-2222258CUW» → «LUMI») или nil.
    static func productBrandFromAdvertisement(_ rawName: String?) -> String? {
        guard let rawName, !rawName.isEmpty else { return nil }
        let range = NSRange(rawName.startIndex..., in: rawName)
        return lumiBrand.firstMatch(in: rawName, range: range) != nil ? "LUMI" : nil
    }

    /// Канонический `X-<SERIAL>` из рекламного имени, либо nil.
    static func canonicalFromAdvertisement(_ rawName: String) -> String? {
        let trimmed = rawName.trimmingCharacters(in: .whitespaces)
        let range = NSRange(trimmed.startIndex..., in: trimmed)
        if let match = generationPrefixed.firstMatch(in: trimmed, range: range),
           let serial = captureGroup(match, index: 1, in: trimmed) {
            return canonicalPrefix + serial.uppercased(with: rootLocale)
        }
        if let match = familyPrefixed.firstMatch(in: trimmed, range: range),
           let serial = captureGroup(match, index: 1, in: trimmed) {
            return canonicalPrefix + serial.uppercased(with: rootLocale)
        }
        // Узкая bare-совместимость: ровно 11 alphanumeric-символов — серийник.
        let cleaned = trimmed.replacingOccurrences(of: " ", with: "")
        if cleaned.count == 11, cleaned.allSatisfy({ $0.isLetter || $0.isNumber }) {
            return canonicalPrefix + cleaned.uppercased(with: rootLocale)
        }
        return nil
    }

    /// Bare-серийник из рекламного имени или уже bare-строки.
    static func bareSerial(_ serialOrAdvertisementName: String) -> String {
        if let canonical = canonicalFromAdvertisement(serialOrAdvertisementName) {
            return String(canonical.dropFirst(canonicalPrefix.count))
        }
        let trimmed = serialOrAdvertisementName.trimmingCharacters(in: .whitespaces)
        if trimmed.count >= minSerialLength, trimmed.count <= maxSerialLength,
           trimmed.allSatisfy({ $0.isLetter || $0.isNumber }) {
            return trimmed.uppercased(with: rootLocale)
        }
        return trimmed
    }

    /// Детерминированная идентичность из MAC, когда имя нераспознано/nil.
    static func fallbackCanonicalFromAddress(_ address: String) -> String {
        canonicalPrefix + address.filter { $0.isLetter || $0.isNumber }.uppercased(with: rootLocale)
    }

    /// MAC-fallback: bare-серийник из рекламы, если stored id совпадает с
    /// каноническим из адреса (иначе nil).
    static func advertisedProtocolSerialForMacFallback(
        storedSensorId: String,
        address: String?,
        advertisedName: String?
    ) -> String? {
        guard let address, !address.isEmpty,
              let advertisedName, !advertisedName.isEmpty else { return nil }
        guard storedSensorId.caseInsensitiveCompare(fallbackCanonicalFromAddress(address)) == .orderedSame else { return nil }
        return canonicalFromAdvertisement(advertisedName).map { String($0.dropFirst(canonicalPrefix.count)) }
    }

    // MARK: - Helpers

    private static func captureGroup(_ match: NSTextCheckingResult, index: Int, in string: String) -> String? {
        guard index < match.numberOfRanges else { return nil }
        let range = match.range(at: index)
        guard range.location != NSNotFound, let swiftRange = Range(range, in: string) else { return nil }
        return String(string[swiftRange])
    }
}