// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from JugglucoNG SibionicsGs3Identity.kt.
//
// The GS3 protocol identity: a 6-byte MAC that goes into the auth packet and the
// REGISTERED_V3 IV. It is read from the sensor, never taken from the BLE address:
// the Device Information Serial Number String (0x2A25) first, then the advertisement
// (manufacturer data 0x55AA, or service data 0x5347). Without either the driver does
// not handshake at all.
import Foundation
import CoreBluetooth

enum GS3Identity {
    static let deviceInformationService = CBUUID(string: "0000180A-0000-1000-8000-00805F9B34FB")
    static let serialNumberString = CBUUID(string: "00002A25-0000-1000-8000-00805F9B34FB")
    static let manufacturerId = 0x55AA
    static let serviceDataUuid = CBUUID(string: "00005347-0000-1000-8000-00805F9B34FB")

    /// A MAC in text form: `AA:BB:CC:DD:EE:FF`, `AA-BB-...`, or twelve hex digits
    /// standing on their own (not adjacent to other hex digits).
    private static let macTextRegex: NSRegularExpression? = {
        try? NSRegularExpression(
            pattern: "(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12})(?![0-9A-Fa-f])"
        )
    }()

    /// The MAC in a Serial Number String value: `AA:BB:CC:DD:EE:FF`, `AA-BB-...`, or
    /// twelve hex digits standing on their own, possibly inside a longer label. A
    /// value of exactly six non-text bytes is taken as the MAC itself.
    static func macFromSerialNumber(value: Data?) -> [UInt8]? {
        guard let value, !value.isEmpty else { return nil }
        // ISO-8859-1: each byte maps to the Unicode scalar with the same value.
        let text = String(value.map { Character(UnicodeScalar($0)) })
        let trimmed = trimEdges(text) { $0 <= " " }
        let printable = !trimmed.isEmpty && trimmed.allSatisfy { $0 >= " " && $0 <= "~" }
        if printable {
            guard let match = findMacText(in: trimmed) else { return nil }
            return isUsable(match) ? match : nil
        }
        guard value.count == 6 else { return nil }
        let raw = [UInt8](value)
        return isUsable(raw) ? raw : nil
    }

    /// The first six bytes of the 0x55AA manufacturer payload (company id already
    /// removed, as Android's ScanRecord returns it), else of the 0x5347 service data.
    static func macFromAdvertisement(manufacturerData: Data?, serviceData: Data?) -> [UInt8]? {
        for payload in [manufacturerData, serviceData].compactMap({ $0 }) where payload.count >= 6 {
            let mac = [UInt8](payload.prefix(6))
            if isUsable(mac) { return mac }
        }
        return nil
    }

    static func format(mac: [UInt8]) -> String {
        mac.map { String(format: "%02X", Int($0)) }.joined(separator: ":")
    }

    /// Parses a MAC text ("AA:BB:CC:DD:EE:FF", "AA-BB-...", or 12 hex digits).
    static func parse(text: String?) -> [UInt8]? {
        guard let text else { return nil }
        let compact = text.uppercased().filter { $0 != ":" && $0 != "-" }
        guard compact.count == 12, let bytes = bytesFromHex(compact) else { return nil }
        return isUsable(bytes) ? bytes : nil
    }

    private static func findMacText(in text: String) -> [UInt8]? {
        guard let regex = macTextRegex else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              let macRange = Range(match.range(at: 1), in: text) else { return nil }
        let compact = String(text[macRange]).filter { $0 != ":" && $0 != "-" }
        return bytesFromHex(compact)
    }

    private static func trimEdges(_ text: String, where shouldTrim: (Character) -> Bool) -> String {
        var view = Substring(text)
        while let first = view.first, shouldTrim(first) { view = view.dropFirst() }
        while let last = view.last, shouldTrim(last) { view = view.dropLast() }
        return String(view)
    }

    private static func isUsable(_ mac: [UInt8]) -> Bool {
        mac.count == 6 && mac.contains { $0 != 0 } && mac.contains { $0 != 0xFF }
    }

    private static func bytesFromHex(_ hex: String) -> [UInt8]? {
        guard hex.count == 12 else { return nil }
        var out = [UInt8]()
        var index = hex.startIndex
        for _ in 0..<6 {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        return out
    }
}