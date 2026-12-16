//
//  OttaiApplicatorScan.swift
//  xDrip
//
//  WS-6 (в): applicator QR -> MAC and advertisement parsing for the BLE scan
//  pre-filter. The MAC form matches BLE discovery (12 uppercase hex digits),
//  the same normalization as the vendored SyaiApplicatorCode (SyaiKit, MIT,
//  Nightscout Foundation).
//

import Foundation

enum OttaiApplicatorScan {
    /// Donor wire format (SyaiBLECentral.advertisedMAC): manufacturer data is a
    /// 2-byte company ID followed by the 6 MAC bytes. Returns the discovery form
    /// (12 uppercase hex) or nil when the payload does not carry a MAC.
    static func mac(fromManufacturerData data: Data?) -> String? {
        guard let data, data.count > 2 else { return nil }
        let hex = data.dropFirst(2).map { String(format: "%02X", $0) }.joined()
        return SyaiApplicatorCode.mac(fromPayload: hex)
    }

    /// Fallback: some sensors carry the MAC in the advertisement name, either as
    /// the whole name or embedded with separators.
    static func mac(fromName name: String?) -> String? {
        guard let name else { return nil }
        if let mac = SyaiApplicatorCode.mac(fromPayload: name) { return mac }
        // Scan for a 12-hex-digit run; ':' and '-' act as transparent separators.
        var run = ""
        var candidate: String?
        for ch in name {
            if ch.isHexDigit {
                run.append(ch)
                if run.count == 12 {
                    candidate = String(run)
                    break
                }
            } else if ch == ":" || ch == "-" {
                continue
            } else {
                run = ""
            }
        }
        guard let candidate else { return nil }
        return SyaiApplicatorCode.mac(fromPayload: candidate)
    }

    /// Pre-filter predicate: does a discovery carry the applicator-scanned MAC?
    /// No scanned MAC = no filter (everything passes). Comparison is
    /// case-insensitive; the parsed forms are uppercase.
    static func matches(scannedMAC: String?, name: String?, manufacturerData: Data?) -> Bool {
        guard let scannedMAC else { return true }
        let target = scannedMAC.uppercased()
        return mac(fromName: name) == target || mac(fromManufacturerData: manufacturerData) == target
    }
}
