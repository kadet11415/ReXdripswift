//
//  OttaiSafetyNumbersTests.swift
//  xdripTests
//
//  WS-1 safety-number pins (plan .hermes/plans/2026-12-15_syai-kit-gap-port.md).
//
//  Copyright (c) 2026 Nightscout Foundation.
//  Licensed under the MIT License.
//

import XCTest
@testable import xdrip

/// Pins the safety numbers at the junction of the two decode lines:
/// - target (ReXdripswift / JugglucoNG lineage): the RPN formula returns mmol/L
///   and `CGMOttaiTransmitter` converts to mg/dL exactly once via `mgdlPerMmoll`;
/// - donor (SyaiKit / Nightscout Foundation): the factor 18.01559 is embedded
///   verbatim as an RPN literal inside `SyaiGlucoseDecoder.glucoseProgram`.
///
/// If either line drifts, these tests fail instead of every mg/dL reading
/// silently shifting by ~0.087%.
final class OttaiSafetyNumbersTests: XCTestCase {

    // MARK: - mmol/L -> mg/dL conversion

    func testTargetConversionConstantIsBitIdenticalToDonorFactor() {
        let target = CGMOttaiTransmitter.mgdlPerMmoll
        let donor = SyaiGlucoseDecoder.mmolToMgDL
        XCTAssertEqual(target, 18.01559)
        XCTAssertEqual(target.bitPattern, donor.bitPattern)
    }

    /// The donor program embeds the factor as a literal; the target's standard
    /// method must NOT embed it — the target converts once, externally. A literal
    /// creeping into the target method text would double-convert every reading.
    func testFactorLivesOnlyOnTheDonorSideOfTheProgram() {
        XCTAssertTrue(SyaiGlucoseDecoder.glucoseProgram.contains("18.01559"))
        XCTAssertFalse(OttaiMethodDefaults.standard14CoeffMethod.contains("18.01559"))
    }

    // MARK: - firmware version mapping (donor semantics, WS-1)

    /// Donor mapping: anything containing "V1.7", "V1.8." or "V2.0." parses with
    /// the V1.7 nine-byte windows; containing "V1.6" uses the V1.6 eight-byte
    /// windows; everything else falls through to "V1.5", which is UNVERIFIED.
    /// Pinned against real firmware strings seen in the field, including the
    /// mapping's sharp edges: the match is case-sensitive, "V1.8."/"V2.0." need
    /// the trailing dot, and bare "V2.0"/"V1.9"/"V1.07" all land on V1.5.
    func testParseVersionMappingOnFieldStrings() {
        let cases: [(String, String)] = [
            ("E1.2.6(V1.7.SH2616.1),STDRD", "V1.7"),
            ("E1.2.7(V1.6.SH2500.1),STDRD", "V1.6"),
            ("E2.0.3(V1.8.SH2700.1),STDRD", "V1.7"),
            ("E1.1.4(V1.7.S2530.1)", "V1.7"),
            ("V1.7.SH2640.3", "V1.7"),
            ("v1.7.SH2640.3", "V1.5"), // case-sensitive: lowercase 'v' does not match
            ("V1.6.SH22523.3", "V1.6"),
            ("V2.0", "V1.5"),           // sharp edge: no trailing dot
            ("V2.0.", "V1.7"),
            ("V1.9.SH2700.1", "V1.5"),
            ("V1.07.SH2640.3", "V1.5"),
            ("V1.5.SH2500.1", "V1.5"),
            ("", "V1.5"),
            ("M8", "V1.5"),
        ]
        for (input, expected) in cases {
            XCTAssertEqual(SyaiFrameParser.parseVersion(forDeviceVersion: input), expected,
                           "parseVersion(forDeviceVersion: \"\(input)\")")
        }
    }

    /// Only V1.6 and V1.7 are hardware-verified; the donor line refuses all other
    /// versions (no readings) rather than decoding with unverified windows.
    func testIsVerifiedOnlyAcceptsVerifiedGenerations() {
        XCTAssertTrue(SyaiFrameParser.isVerified(parseVersion: "V1.6"))
        XCTAssertTrue(SyaiFrameParser.isVerified(parseVersion: "V1.7"))
        XCTAssertFalse(SyaiFrameParser.isVerified(parseVersion: "V1.5"))
    }

    // MARK: - WS-1 hybrid version gate (user decision 2026-12-16: the version
    // confirms the record size only when content evidence is weak; unverified
    // texts are logged once, readings are never dropped)

    func testVersionConfirmedRecordSizeFollowsDonorMapping() {
        XCTAssertEqual(OttaiParser.versionConfirmedRecordSize("E1.2.6(V1.7.SH2616.1),STDRD"), 9)
        XCTAssertEqual(OttaiParser.versionConfirmedRecordSize("V1.7.SH2640.3"), 9)
        XCTAssertEqual(OttaiParser.versionConfirmedRecordSize("E2.0.3(V1.8.SH2700.1),STDRD"), 9)
        XCTAssertEqual(OttaiParser.versionConfirmedRecordSize("V2.0."), 9)
        XCTAssertEqual(OttaiParser.versionConfirmedRecordSize("V1.6.SH2500.1"), 8)
        // Unverified texts: the version layer adds no confirmation.
        XCTAssertNil(OttaiParser.versionConfirmedRecordSize("V1.9.SH2700.1"))
        XCTAssertNil(OttaiParser.versionConfirmedRecordSize("V2.0"))
        XCTAssertNil(OttaiParser.versionConfirmedRecordSize("v1.7.SH2640.3"))
        XCTAssertNil(OttaiParser.versionConfirmedRecordSize("V1.07.SH2640.3"))
        XCTAssertNil(OttaiParser.versionConfirmedRecordSize(""))
    }

    func testChooseRecordSizeHybridVersionLayer() {
        // Weak content evidence (all-zero body): the version layer decides.
        let zeros = [UInt8](repeating: 0, count: OttaiParser.headerSize + 32)
        XCTAssertEqual(OttaiParser.chooseRecordSize(zeros, deviceVersion: "V1.7.SH2616.1"), 9)
        XCTAssertEqual(OttaiParser.chooseRecordSize(zeros, deviceVersion: "V2.0."), 9)
        XCTAssertEqual(OttaiParser.chooseRecordSize(zeros, deviceVersion: "V1.6.SH2500.1"), 8)
        // Unverified text: version layer stays out; the old data guess remains.
        XCTAssertEqual(OttaiParser.chooseRecordSize(zeros, deviceVersion: "V1.9.SH2700.1"), 8)
        XCTAssertEqual(OttaiParser.chooseRecordSize(zeros, deviceVersion: ""), 8)
        XCTAssertEqual(OttaiParser.decisiveRecordSize(zeros, deviceVersion: "V1.7.SH2616.1"), 9)
        XCTAssertNil(OttaiParser.decisiveRecordSize(zeros, deviceVersion: "V1.9.SH2700.1"))
    }

    func testContentEvidenceBeatsTheVersionLayer() {
        // Four well-formed 8-byte records (current 1000 LE at body+4..5, temp
        // 1.00 at body+6..7): content evidence decisively says 8 even though
        // the version layer says 9. Content must win — that is the hybrid.
        var payload = [UInt8](repeating: 0, count: OttaiParser.headerSize + 32)
        for i in 0..<4 {
            let off = OttaiParser.headerSize + i * 8
            payload[off + 4] = UInt8(1000 & 0xFF)
            payload[off + 5] = UInt8(1000 >> 8)
            payload[off + 6] = 100
            payload[off + 7] = 0
        }
        let (nine, eight) = OttaiParser.recordSizeEvidence(payload)
        XCTAssertEqual(nine, 0)
        XCTAssertEqual(eight, 4)
        XCTAssertEqual(OttaiParser.chooseRecordSize(payload, deviceVersion: "V1.7.SH2616.1"), 8)
        XCTAssertEqual(OttaiParser.decisiveRecordSize(payload, deviceVersion: "V1.7.SH2616.1"), 8)
    }
}