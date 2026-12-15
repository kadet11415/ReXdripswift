import XCTest

@testable import xdrip

/// Known-answer tests for the Gen2 crypto port (JugglucoNG
/// `drivers/libre2/Libre2Gen2Crypto.kt`). The vectors are synthetic
/// (reverse-engineering notes plus Juggluco's cipher self test); they prove
/// the port matches the reference implementation, not a physical sensor.
final class Libre2Gen2CryptoTests: XCTestCase {
    private func hex(_ text: String) -> [UInt8] {
        precondition(text.count % 2 == 0)
        let chars = Array(text)
        var out: [UInt8] = []
        for i in stride(from: 0, to: chars.count, by: 2) {
            out.append(UInt8(String(chars[i ..< i + 2]), radix: 16)!)
        }
        return out
    }

    private func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private let uid: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]

    func testSpeckBlockMatchesSelfTestVector() {
        let roundKeys = Libre2Gen2Crypto.expandKey(hex("0001020308090a0b1011121318191a1b"))
        XCTAssertEqual(hex(Libre2Gen2Crypto.encryptBlock(roundKeys, hex("2d4375747465723b"))), "8b024e4548a56f8c")
    }

    func testSensorKeyUsesUidWithoutLastTwoBytes() {
        XCTAssertEqual(hex(Libre2Gen2Crypto.deriveSensorKey(1, uid)!), "91300e5485a4e889357eb96976adde47")
        XCTAssertEqual(hex(Libre2Gen2Crypto.deriveSensorKey(1, uid)!),
                       hex(Libre2Gen2Crypto.deriveSensorKey(1, hex("112233445566ffff"))!))
    }

    func testRootSlotsGiveDifferentKeysAndUnknownSlotsNone() {
        let slot1 = Libre2Gen2Crypto.deriveSensorKey(1, uid)!
        let slot2 = Libre2Gen2Crypto.deriveSensorKey(2, uid)!
        XCTAssertNotEqual(slot1, slot2)
        XCTAssertNil(Libre2Gen2Crypto.deriveSensorKey(0, uid))
        XCTAssertNil(Libre2Gen2Crypto.deriveSensorKey(3, uid))
        XCTAssertNil(Libre2Gen2Crypto.deriveSensorKey(1, [0x42]))
        XCTAssertNil(Libre2Gen2Crypto.deriveSessionKey(1, Array(repeating: 0, count: 15)))
    }

    func testCrcPadsOddLengthsAndReversesBits() {
        let first = (0..<23).map { UInt8($0) }
        XCTAssertEqual(Libre2Gen2Crypto.crc16(first), 0x87D1)
        let second = (0..<23).map { UInt8(0x30 + $0) }
        XCTAssertEqual(Libre2Gen2Crypto.crc16(second), 0x2884)
    }

    func testMatchesCrcValidatesTrailingLittleEndianCrc() {
        let payload = (0..<23).map { UInt8($0) }
        let crc = Libre2Gen2Crypto.crc16(payload)
        var frame = payload
        frame.append(contentsOf: [UInt8(crc & 0xFF), UInt8(crc >> 8)])
        XCTAssertTrue(Libre2Gen2Crypto.matchesCrc(frame, offset: 0, payloadLength: 23))
        frame[frame.count - 1] ^= 0x01
        XCTAssertFalse(Libre2Gen2Crypto.matchesCrc(frame, offset: 0, payloadLength: 23))
    }

    func testCtrCounterWrapsInByteZeroWithoutCarry() {
        let key = (0..<16).map { UInt8($0) }
        let nonce = hex("ff00000000000000")
        let zeros = [UInt8](repeating: 0, count: 16)
        let stream = Libre2Gen2Crypto.cryptCtr(key, nonce, zeros)
        let second = Libre2Gen2Crypto.encryptBlock(Libre2Gen2Crypto.expandKey(key), zeros)
        XCTAssertEqual(Array(stream[8..<16]), second)
        XCTAssertEqual(nonce, hex("ff00000000000000")) // nonce is not modified
    }

    func testCryptBlocksNumberBlocksInNonceByteOne() {
        let key = (0..<16).map { UInt8($0) }
        let nonce = hex("0000000000000000")
        let plain = (0..<16).map { UInt8($0) }
        let cipher = Libre2Gen2Crypto.cryptBlocks(key, nonce, firstBlock: 5, plain)
        // cryptBlocks returns plain XOR keystream, so fold the plain in.
        let keystream0 = Libre2Gen2Crypto.encryptBlock(Libre2Gen2Crypto.expandKey(key), hex("0005000000000000"))
        let keystream1 = Libre2Gen2Crypto.encryptBlock(Libre2Gen2Crypto.expandKey(key), hex("0006000000000000"))
        let expected = [
            (0..<8).map { plain[$0] ^ keystream0[$0] },
            (0..<8).map { plain[8 + $0] ^ keystream1[$0] },
        ]
        XCTAssertEqual(Array(cipher[0..<8]), expected[0])
        XCTAssertEqual(Array(cipher[8..<16]), expected[1])
        // the original nonce array must survive untouched
        XCTAssertEqual(nonce, hex("0000000000000000"))
    }
}
