import XCTest
@testable import xdrip

/// WS-6 (в): applicator QR / advertisement parsing for the Ottai scan pre-filter.
final class OttaiApplicatorScanTests: XCTestCase {
    private func mfgData(_ bytes: [UInt8], companyID: UInt16 = 0x0059) -> Data {
        var data = Data()
        var id = companyID.littleEndian
        withUnsafeBytes(of: &id) { data.append(contentsOf: $0) }
        data.append(contentsOf: bytes)
        return data
    }

    func testManufacturerDataParsesDonorFormat() {
        let bytes: [UInt8] = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]
        XCTAssertEqual(OttaiApplicatorScan.mac(fromManufacturerData: mfgData(bytes)), "AABBCCDDEEFF")
    }

    func testManufacturerDataRejectsWrongLengthAndNil() {
        XCTAssertNil(OttaiApplicatorScan.mac(fromManufacturerData: nil))
        XCTAssertNil(OttaiApplicatorScan.mac(fromManufacturerData: Data()))
        XCTAssertNil(OttaiApplicatorScan.mac(fromManufacturerData: mfgData([0xAA, 0xBB])))
        XCTAssertNil(OttaiApplicatorScan.mac(fromManufacturerData: mfgData([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00])))
    }

    func testManufacturerDataIgnoresNonHexPayload() {
        // 6 bytes whose hex form is still 12 hex digits — valid by format.
        XCTAssertEqual(OttaiApplicatorScan.mac(fromManufacturerData: mfgData([0x01, 0x02, 0x03, 0x04, 0x05, 0x06])), "010203040506")
    }

    func testNameFallbackPlainAndSeparated() {
        XCTAssertEqual(OttaiApplicatorScan.mac(fromName: "AABBCCDDEEFF"), "AABBCCDDEEFF")
        XCTAssertEqual(OttaiApplicatorScan.mac(fromName: "AA:BB:CC:DD:EE:FF"), "AABBCCDDEEFF")
        XCTAssertEqual(OttaiApplicatorScan.mac(fromName: "aabbccddeeff"), "AABBCCDDEEFF")
    }

    func testNameFallbackEmbeddedRun() {
        XCTAssertEqual(OttaiApplicatorScan.mac(fromName: "OT-6CA04230E260-x"), "6CA04230E260")
        XCTAssertNil(OttaiApplicatorScan.mac(fromName: "SyaiSensor"))
        XCTAssertNil(OttaiApplicatorScan.mac(fromName: nil))
    }

    func testNameFallbackRejectsTooShortRuns() {
        XCTAssertNil(OttaiApplicatorScan.mac(fromName: "AABBCCDDEE")) // 10 hex — no 12-run
        XCTAssertNil(OttaiApplicatorScan.mac(fromName: "SyaiSensor"))
    }

    func testNameFallbackLongRunTakesFirstTwelve() {
        // Loose extraction: a longer hex run yields its first 12 digits. A false
        // positive is harmless here — it must still equal the scanned MAC.
        XCTAssertEqual(OttaiApplicatorScan.mac(fromName: "AABBCCDDEEFF00"), "AABBCCDDEEFF")
    }

    func testMatchesPredicate() {
        let mac = "AABBCCDDEEFF"
        let mfg = mfgData([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        // No scanned MAC -> no filter.
        XCTAssertTrue(OttaiApplicatorScan.matches(scannedMAC: nil, name: "anything", manufacturerData: mfg))
        // Manufacturer data match.
        XCTAssertTrue(OttaiApplicatorScan.matches(scannedMAC: mac, name: nil, manufacturerData: mfg))
        // Name match (no manufacturer data).
        XCTAssertTrue(OttaiApplicatorScan.matches(scannedMAC: mac, name: "AA:BB:CC:DD:EE:FF", manufacturerData: nil))
        // Mismatch on both channels.
        XCTAssertFalse(OttaiApplicatorScan.matches(scannedMAC: mac, name: "OtherDevice", manufacturerData: mfgData([0x01, 0x02, 0x03, 0x04, 0x05, 0x06])))
        // Case-insensitive scanned MAC.
        XCTAssertTrue(OttaiApplicatorScan.matches(scannedMAC: mac.lowercased(), name: nil, manufacturerData: mfg))
    }
}
