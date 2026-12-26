import XCTest
@testable import xdrip

/// KAT-тесты, портированные из JugglucoNG `SibionicsGs3IdentityTest.kt`.
/// Identity (MAC из DIS/advertisement) — вход во весь GS3-хендшейк.
final class SibionicsGS3IdentityTests: XCTestCase {
    private let expected: [UInt8] = [0xAA, 0xBB, 0xCC, 0x0D, 0x0E, 0x0F]

    private func serial(_ text: String) -> [UInt8]? {
        GS3Identity.macFromSerialNumber(value: Data(text.utf8))
    }

    func testSerialNumberStringForms() {
        XCTAssertEqual(expected, serial("AA:BB:CC:0D:0E:0F"))
        XCTAssertEqual(expected, serial("aa-bb-cc-0d-0e-0f"))
        XCTAssertEqual(expected, serial("AABBCC0D0E0F"))
        XCTAssertEqual(expected, serial("GS3 AABBCC0D0E0F\u{0000}"))
    }

    func testALongerHexRunIsNotAMac() {
        XCTAssertNil(serial("0123456789ABCDEF"))
        XCTAssertNil(serial("GS3-0001"))
    }

    func testSixBinaryBytesAreTheMacItself() {
        let raw: [UInt8] = [0x01, 0x92, 0xF3, 0x04, 0x85, 0x06]
        XCTAssertEqual(raw, GS3Identity.macFromSerialNumber(value: Data(raw)))
    }

    func testPlaceholderIdentitiesAreRefused() {
        XCTAssertNil(serial("00:00:00:00:00:00"))
        XCTAssertNil(serial("FFFFFFFFFFFF"))
        XCTAssertNil(GS3Identity.macFromSerialNumber(value: Data()))
        XCTAssertNil(GS3Identity.macFromSerialNumber(value: nil))
    }

    func testAdvertisementPrefersManufacturerDataThenServiceData() {
        let manufacturer = expected + [0x99, 0x98]
        let service: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
        XCTAssertEqual(expected, GS3Identity.macFromAdvertisement(manufacturerData: Data(manufacturer), serviceData: Data(service)))
        XCTAssertEqual(service, GS3Identity.macFromAdvertisement(manufacturerData: Data([0x01, 0x02]), serviceData: Data(service)))
        XCTAssertEqual(service, GS3Identity.macFromAdvertisement(manufacturerData: nil, serviceData: Data(service)))
        XCTAssertNil(GS3Identity.macFromAdvertisement(manufacturerData: nil, serviceData: Data([0x01, 0x02, 0x03])))
    }

    func testFormatAndParseRoundTrip() {
        XCTAssertEqual("AA:BB:CC:0D:0E:0F", GS3Identity.format(mac: expected))
        XCTAssertEqual(expected, GS3Identity.parse(text: "AA:BB:CC:0D:0E:0F"))
        XCTAssertNil(GS3Identity.parse(text: ""))
    }
}