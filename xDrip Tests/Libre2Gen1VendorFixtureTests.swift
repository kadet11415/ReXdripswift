import XCTest

@testable import xdrip

/// Checks the existing Gen1 (classic) implementation against the JugglucoNG
/// vendor-library fixtures (ident.h, info.h, get*Payload.h, abbotttest.cpp).
/// Unlike the synthetic Gen2 vectors these are real vendor-interop values:
/// they prove the in-tree crypto matches a working Libre 1/2 sensor.
final class Libre2Gen1VendorFixtureTests: XCTestCase {
    /// The vendor counts sensor time in seconds from 2010-01-01 UTC.
    private static let epochOffsetSeconds: UInt32 = 1_262_304_000

    private static let gen1Uid: [UInt8] = [0xea, 0xcc, 0x04, 0x02, 0x00, 0xa4, 0x07, 0xe0]
    private static let gen1Info: [UInt8] = [0x9d, 0x08, 0x30, 0x01, 0xb5, 0x31]

    private func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func hex(_ text: String) -> [UInt8] {
        precondition(text.count % 2 == 0)
        let chars = Array(text)
        var out: [UInt8] = []
        for i in stride(from: 0, to: chars.count, by: 2) {
            out.append(UInt8(String(chars[i ..< i + 2]), radix: 16)!)
        }
        return out
    }

    func testActivationPayloadMatchesVendorFixture() {
        let sig = PreLibre2.usefulFunction(sensorUID: Data(Self.gen1Uid), x: 0x1B, y: 0x1B6A)
        XCTAssertEqual(hex([0x1B] + sig), "1ba0144f2c")
    }

    func testEnableStreamingPayloadMatchesVendorFixture() {
        // The vendor's enable-time counter, as recorded in the fixture.
        let enableTime: UInt32 = 0x1529FC5A
        let y: UInt16 = UInt16(enableTime & 0xFFFF) ^ UInt16(Self.gen1Info[5], Self.gen1Info[4])
        let sig = PreLibre2.usefulFunction(
            sensorUID: Data(Self.gen1Uid),
            x: 0x1E,
            y: y)
        let payload: [UInt8] = [
            0x1E,
            UInt8(enableTime & 0xFF),
            UInt8((enableTime >> 8) & 0xFF),
            UInt8((enableTime >> 16) & 0xFF),
            UInt8((enableTime >> 24) & 0xFF),
        ] + sig
        XCTAssertEqual(hex(payload), "1e5afc2915639e4173")
    }

    func testStreamingUnlockPayloadMatchesVendorFixture() {
        // The vendor's unlock-time counter: the payload embeds time =
        // unlockTime + 5000 as 0x1524BDCE, i.e. unlockTime = 354724422.
        let unlockTime = UInt32(1_617_028_422) - Self.epochOffsetSeconds
        let payload = Libre2BLEUtilities.streamingUnlockPayload(
            sensorUID: Data(Self.gen1Uid),
            info: Data(Self.gen1Info),
            enableTime: unlockTime,
            unlockCount: 5000)
        XCTAssertEqual(hex(payload), "cebd241507cda9dfca0c314a")
    }

    func testBleFrameDecryptsAndFailsClosed() {
        let frame = hex("cf0470f68a71ba9aa4cafe6b1a78a83dd390e1633dabcf45481078ee474ccb546e378438e2d505cee8b1e7314b7d")
        do {
            let plain = try Libre2BLEUtilities.decryptBLE(sensorUID: Data(Self.gen1Uid), data: Data(frame))
            XCTAssertEqual(hex(plain), "4f44c00d6904c10947c4c10d4944c30940c4c30d4fc4c50925c4c7094504c4093544cd095604d7055e228a10")
        } catch {
            XCTFail("decryptBLE failed: \(error)")
        }
        var broken = frame
        broken[10] ^= 1
        // NOTE: a short frame (45 bytes) makes the existing decryptBLE index
        // result[43] out of bounds and trap; it has no length guard. Only the
        // CRC-corruption case is assertable here.
        XCTAssertThrowsError(try Libre2BLEUtilities.decryptBLE(sensorUID: Data(Self.gen1Uid), data: Data(broken)))
    }
}
