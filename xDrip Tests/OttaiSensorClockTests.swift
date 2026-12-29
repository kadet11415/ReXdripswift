//
//  OttaiSensorClockTests.swift
//  xDripTests
//
//  Ported from JugglucoNG commit eb19d9913 (PR #1337): the 9-byte record carries
//  the sensor clock; the gate keeps only records whose elapsed seconds fit the
//  second minute after activation.
//

import XCTest
@testable import xdrip

final class OttaiSensorClockTests: XCTestCase {
    /// Header: version + front dataNo (LE at bytes 4..5) + zeros.
    private func payload(front: Int, body: [UInt8]) -> [UInt8] {
        var p: [UInt8] = [0x01, 0x00, 0x00, 0x00, UInt8(front & 0xFF), UInt8((front >> 8) & 0xFF), 0x00, 0x00]
        p.append(contentsOf: body)
        return p
    }

    /// One 9-byte record (current 2000, temp 30.00) + 7 padding bytes; clock
    /// bytes at body[4..6] carry `elapsed` (packed = elapsed << 2, LE, 3 bytes).
    /// Padding makes the 8-byte second record vendor-valid but runtime-insane,
    /// and the first 8-byte record is runtime-insane, as in a real live frame.
    private func body(elapsed: Int) -> [UInt8] {
        let packed = elapsed << 2
        return [
            0xD0, 0x07,          // current LE = 2000
            0x00, 0x00,          // unused
            UInt8(packed & 0xFF), UInt8((packed >> 8) & 0xFF), UInt8((packed >> 16) & 0xFF), // clock @ +4..+6
            0xB8, 0x0B,          // temp*100 = 3000 @ +7..+8
            0x10, 0x00, 0x00,    // pad: garbage runtime for the 8-byte second record
            0x00, 0x04, 0xB8, 0x0B, // 8-byte second record: current 1024, temp 30.00
        ]
    }

    func testParseFrameRecordExtractsSensorClockInsideGate() {
        // front=273, one record dataNo=273; elapsed=16464 -> delta=84 (inside [60,120)).
        let p = payload(front: 273, body: body(elapsed: 16464))
        let recs = OttaiParser.frameRecordsAtWidth(p, bleSize: OttaiParser.bleRecordSizeE12)
        XCTAssertEqual(recs.count, 1)
        let record = OttaiParser.parseFrameRecord(recs[0], payload: p, width: OttaiParser.bleRecordSizeE12)
        XCTAssertEqual(record.sensorElapsedSec, 16464)
        XCTAssertEqual(record.elapsedSec, 16464)
        XCTAssertEqual(record.gridOffsetMs, 84_000)
    }

    func testParseFrameRecordIgnoresClockOutsideGate() {
        // elapsed=16410 -> delta=30: outside the second minute, keep runtimeSec.
        let p = payload(front: 273, body: body(elapsed: 16410))
        let recs = OttaiParser.frameRecordsAtWidth(p, bleSize: OttaiParser.bleRecordSizeE12)
        let record = OttaiParser.parseFrameRecord(recs[0], payload: p, width: OttaiParser.bleRecordSizeE12)
        XCTAssertNil(record.sensorElapsedSec)
        XCTAssertEqual(record.elapsedSec, record.runtimeSec)
        XCTAssertEqual(record.gridOffsetMs, 0)
    }

    func testChooseRecordSizePrefersNineByteWhenClockFits() {
        // 16 body bytes: 9-byte read = 1 sane record; 8-byte read = 1 vendor-valid
        // record but no sane runtime. The sensor clock decides: E12.
        let p = payload(front: 273, body: body(elapsed: 16464))
        XCTAssertEqual(OttaiParser.chooseRecordSize(p, deviceVersion: ""), OttaiParser.bleRecordSizeE12)
    }

    func testChooseRecordSizeKeepsEightByteWhenClockOutsideGate() {
        let p = payload(front: 273, body: body(elapsed: 16410))
        XCTAssertEqual(OttaiParser.chooseRecordSize(p, deviceVersion: ""), OttaiParser.bleRecordSize)
    }

    func testToReadingUsesSensorClockForMonitorTime() {
        let p = payload(front: 273, body: body(elapsed: 16464))
        let recs = OttaiParser.frameRecordsAtWidth(p, bleSize: OttaiParser.bleRecordSizeE12)
        let record = OttaiParser.parseFrameRecord(recs[0], payload: p, width: OttaiParser.bleRecordSizeE12)
        let reading = OttaiParser.toReading(record, method: "", coefficients: [], activeTimeMs: 1_000)
        XCTAssertEqual(reading.monitorTimeMs, 1_000 + 16464 * 1000)
    }
}