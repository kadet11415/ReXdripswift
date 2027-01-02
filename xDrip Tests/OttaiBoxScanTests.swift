import XCTest
@testable import xdrip

/// GS1 box-label parsing and multi-barcode collapse for the Ottai sensor box scanner.
final class OttaiBoxScanTests: XCTestCase {
    private let id = "6CA04230E260"

    func testPlainAndGS1SensorIds() {
        XCTAssertEqual(OttaiConstants.sensorIdFromBox(id), id)
        XCTAssertEqual(OttaiConstants.sensorIdFromBox("6c:a0:42:30:e2:60"), id)
        XCTAssertEqual(OttaiConstants.sensorIdFromBox("]d2010123456789012321" + id), id)
        XCTAssertEqual(OttaiConstants.sensorIdFromBox("010123456789012321" + id), id)
        XCTAssertEqual(OttaiConstants.sensorIdFromBox("\u{1D}010123456789012321" + id), id)
        XCTAssertEqual(OttaiConstants.sensorIdFromBox("(01)01234567890123(21)" + id), id)
        XCTAssertEqual(OttaiConstants.sensorIdFromBox("  6ca04230e260\n"), id)
    }

    func testBoxLabelWithoutSensorSerialIsRejected() {
        XCTAssertNil(OttaiConstants.sensorIdFromBox("0101234567890123"))
        XCTAssertNil(OttaiConstants.sensorIdFromBox("(01)01234567890123"))
        XCTAssertNil(OttaiConstants.sensorIdFromBox("SyaiSensor"))
        XCTAssertNil(OttaiConstants.sensorIdFromBox(""))
    }

    func testBoxScanCollapsesDuplicatesAndFlagsAmbiguity() {
        XCTAssertEqual(OttaiBoxScan(labels: []), .searching)
        XCTAssertEqual(OttaiBoxScan(labels: ["0101234567890123"]), .unrecognized)
        XCTAssertEqual(OttaiBoxScan(labels: ["010123456789012321" + id, "(21)" + id]), .sensor(id))
        XCTAssertEqual(OttaiBoxScan(labels: ["(21)" + id, "(21)112233445566"]), .multiple)
    }
}
