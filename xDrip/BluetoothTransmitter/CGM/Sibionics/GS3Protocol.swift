// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from JugglucoNG SibionicsGs3Protocol.kt.
//
// Wire protocol of the Sibionics GS3 CN firmware (FF30 service, AES/RC4 framed).
// This is a different protocol from the GS1/Sibionics 2 V120 one in GS1Protocol:
// the sensor reports finished glucose values (mmol/L x 10), so there is no local
// algorithm.
//
// Plaintext frame:
//   byte 0      len   bytes before the CRC
//   byte 1      cmd
//   byte 2..    payload
//   byte len    crc8  (-sum(bytes[0..len-1])) & 0xFF
//
// The whole frame, length byte and CRC included, is encrypted as one buffer, so
// there is no visible length prefix on air. Every cipher here is a stream cipher
// (AES-128 in OFB mode, or RC4): the keystream depends only on the byte position,
// which is what lets a prefix of a ciphertext be decrypted on its own.
import Foundation
import CommonCrypto

/// GS3 trend decoded from V3 record byte-10 (`b10 & 7`), confirmed against an
/// 8-hour post-warm-up GS3 CN capture (SIBI:AAA263101PZ6, idx=232..709):
/// 0 falling rapidly, 1 falling, 2 stable, 3 rising, 4 rising rapidly; the
/// warm-up/invalid code 5 and any other value map to notDetermined.
enum GS3Trend: Equatable, Sendable {
    case fallingRapidly
    case falling
    case stable
    case rising
    case risingRapidly
    case notDetermined
}

enum GS3ProtocolError: Error, Equatable {
    case invalidKeySize
    case invalidMAC
    case frameTooLong
}

/// Shared Sibionics GS3 constants (ported from JugglucoNG SibionicsConstants.kt).
enum GS3Constants {
    static let mgdlPerMmol: Float = 18.0
    static let maxAlgorithmGlucoseMmol: Float = 50.0
    static let maxAlgorithmGlucoseMgdl: Float = maxAlgorithmGlucoseMmol * mgdlPerMmol
}

/// Wire protocol of the Sibionics GS3 CN firmware.
enum GS3Protocol {
    // MARK: - Command bytes (requests built by the client)
    static let cmdAuthV2: UInt8 = 0x01
    static let cmdTime: UInt8 = 0x03
    static let cmdActivate: UInt8 = 0x0F
    static let cmdIdBind: UInt8 = 0x13
    static let cmdGetDataV2: UInt8 = 0x14
    static let cmdBindIn: UInt8 = 0x35
    static let cmdGetDataV3: UInt8 = 0x39
    static let cmdAuthV3: UInt8 = 0xE2
    static let cmdSysInfo: UInt8 = 0xF0

    /// Sent by the sensor only; its ACK (0xC039) is handled like the BindIn ACK.
    static let cmdBindInAlt: UInt8 = 0x38

    // Glucose pages sent by the sensor.
    static let cmdDataLive: UInt8 = 0x32
    static let cmdDataHistory: UInt8 = 0x39

    // MARK: - SysInfo subtypes / result codes
    static let sysinfoV3Clock: UInt8 = 0x03
    static let sysinfoV3Ready: UInt8 = 0x0F
    static let sysinfoV2First: UInt8 = 0x01
    static let sysinfoV2Second: UInt8 = 0x07

    static let v3AckResultOk = 1
    static let idBindResultOk = 0
    static let idBindResultWrongAccount = 2

    // MARK: - Record layout
    static let recordSize = 16
    static let pageHeaderSize = 5
    /// Frame offset 9..10 for the first record.
    static let recordGlucoseOffset = 4

    /// Spacing between consecutive record indices. Ages are counted in records,
    /// and the Sibionics family reports one reading per minute.
    static let recordIntervalMs: Int64 = 60_000

    // MARK: - Keys
    /// AES-128 key for whole-frame encryption; also the RC4 key.
    static let authKey: [UInt8] = [
        0x01, 0x38, 0x0B, 0x9A, 0x00, 0x5B, 0x02, 0x5D,
        0xCD, 0x9E, 0xC3, 0x99, 0x09, 0x37, 0xAA, 0xE8,
    ]
    /// Second layer on the two glucose bytes of every record, used with a zero IV.
    static let glucoseKey: [UInt8] = [
        0x11, 0xB8, 0xAB, 0x00, 0x01, 0x4B, 0x2A, 0x5F,
        0xCB, 0x91, 0xF3, 0xAA, 0x99, 0x27, 0xBF, 0xE0,
    ]
    /// The 16-byte session key of the Chinese app (com.sisensing.sisensingcgm).
    /// It is what the CN registration key derives to; sent inside the auth payload.
    static let sessionKey: [UInt8] = Array("GKSHGDU0TYA456G4".utf8)
    /// Fixed, not random: the app sends the same nonce on every auth and bind.
    static let fixedNonce: [UInt8] = [
        0x1C, 0x7C, 0x8B, 0xDB, 0x4E, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
    static let zeroIv: [UInt8] = [UInt8](repeating: 0, count: 16)

    // MARK: - Frame cipher
    enum FrameCipher: Equatable, Sendable {
        case plain
        /// Default: AES-128 OFB, IV = identity MAC (6 bytes) + 10 zero bytes.
        case registeredV3
        /// Fallback: AES-128 OFB with an all-zero IV.
        case aesOfbZero
        /// V2 fallback: RC4 with authKey.
        case rc4
    }

    /// A decoded incoming notification: the cipher that validated it and its plaintext.
    struct Decoded: Equatable, Sendable {
        let cipher: FrameCipher
        let plain: [UInt8]
    }

    /// Maps a wire request/ACK command byte to the vendor native parser's internal
    /// `u16reply_ack_type`. On the wire, ACKs echo the request command byte itself
    /// (confirmed on hardware by `Ack(cmd=0xE2, result=1, arg=0)`).
    static func replyType(requestCmd: UInt8) -> Int {
        switch requestCmd {
        case cmdBindIn: return 0xC039
        case cmdBindInAlt: return 0xC045
        default: return (Int(requestCmd) | 0xC000) + 1
        }
    }

    // MARK: - Crypto

    /// AES-128 ECB single-block encryption (CommonCrypto), the OFB building block.
    private static func ecbEncryptBlock(_ block: [UInt8], key: [UInt8]) -> [UInt8] {
        precondition(block.count == 16, "ECB block must be exactly 16 bytes")
        precondition(key.count == 16, "AES-128 key must be 16 bytes")
        var out = [UInt8](repeating: 0, count: 16)
        var outLen = 0
        let status = block.withUnsafeBufferPointer { blockPtr in
            key.withUnsafeBufferPointer { keyPtr in
                out.withUnsafeMutableBufferPointer { outPtr in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress, 16,
                        nil,
                        blockPtr.baseAddress, 16,
                        outPtr.baseAddress, 16,
                        &outLen
                    )
                }
            }
        }
        precondition(status == kCCSuccess, "AES-128 ECB failed with status \(status)")
        return out
    }

    /// AES-128 ECB used as an OFB keystream: the IV is re-encrypted for every
    /// 16-byte block and XORed onto the input. Encryption and decryption are the
    /// same operation. Matches JCE `AES/OFB/NoPadding`.
    static func aesOfb(key: [UInt8], iv: [UInt8], input: [UInt8]) -> [UInt8]? {
        guard key.count == 16, iv.count == 16 else { return nil }
        var register = iv
        var out = [UInt8](repeating: 0, count: input.count)
        var offset = 0
        while offset < input.count {
            register = ecbEncryptBlock(register, key: key)
            let chunk = min(16, input.count - offset)
            for j in 0..<chunk {
                out[offset + j] = input[offset + j] ^ register[j]
            }
            offset += chunk
        }
        return out
    }

    /// RC4 stream cipher (standard KSA + PRGA); symmetric, so encrypt == decrypt.
    static func rc4(key: [UInt8], data: [UInt8]) -> [UInt8] {
        var s = [UInt8](0...255)
        var j = 0
        for i in 0..<256 {
            j = (j + Int(s[i]) + Int(key[i % key.count])) & 0xFF
            s.swapAt(i, j)
        }
        var i = 0
        j = 0
        var out = [UInt8](repeating: 0, count: data.count)
        for k in 0..<data.count {
            i = (i + 1) & 0xFF
            j = (j + Int(s[i])) & 0xFF
            s.swapAt(i, j)
            let stream = Int(s[(Int(s[i]) + Int(s[j])) & 0xFF])
            out[k] = data[k] ^ UInt8(stream)
        }
        return out
    }

    /// IV for the REGISTERED_V3 cipher: identity MAC (6 bytes) + 10 zero bytes.
    static func registeredIv(mac: [UInt8]) -> [UInt8]? {
        guard mac.count == 6 else { return nil }
        return mac + [UInt8](repeating: 0, count: 10)
    }

    /// Symmetric: applies the cipher's keystream. nil when the cipher needs a MAC
    /// and has none.
    static func applyCipher(_ cipher: FrameCipher, mac: [UInt8]?, input: [UInt8]) -> [UInt8]? {
        switch cipher {
        case .plain:
            return input
        case .registeredV3:
            guard let mac, mac.count == 6, let iv = registeredIv(mac: mac) else { return nil }
            return aesOfb(key: authKey, iv: iv, input: input)
        case .aesOfbZero:
            return aesOfb(key: authKey, iv: zeroIv, input: input)
        case .rc4:
            return rc4(key: authKey, data: input)
        }
    }

    // MARK: - Framing

    /// CRC8 = (-sum(bytes[0..count-1])) & 0xFF (two's complement of the byte sum).
    static func crc(_ bytes: [UInt8], count: Int) -> UInt8 {
        var sum: UInt8 = 0
        for i in 0..<count {
            sum = sum &+ bytes[i]
        }
        return 0 &- sum
    }

    /// Builds a plaintext frame: len, cmd, payload, crc.
    static func frame(cmd: UInt8, payload: [UInt8] = []) -> [UInt8]? {
        let len = 2 + payload.count
        guard len <= 0xFF else { return nil }
        var out = [UInt8](repeating: 0, count: len + 1)
        out[0] = UInt8(len)
        out[1] = cmd
        for i in 0..<payload.count { out[2 + i] = payload[i] }
        out[len] = crc(out, count: len)
        return out
    }

    /// Exactly one plaintext frame whose length byte and CRC agree.
    static func isValidFrame(_ plain: [UInt8]) -> Bool {
        guard plain.count >= 3 else { return false }
        let len = Int(plain[0])
        guard len >= 2, len + 1 == plain.count else { return false }
        return crc(plain, count: len) == plain[len]
    }

    /// Order in which an incoming notification is tried: plain, the session's
    /// current cipher, REGISTERED_V3, AES_OFB_ZERO, RC4. The first buffer passing
    /// the length/CRC check wins.
    static func incomingOrder(current: FrameCipher) -> [FrameCipher] {
        var order: [FrameCipher] = [.plain, current, .registeredV3, .aesOfbZero, .rc4]
        // distinct, preserving order
        var seen = Set<FrameCipher>()
        order = order.filter { seen.insert($0).inserted }
        return order
    }

    static func decodeIncoming(raw: [UInt8], current: FrameCipher, mac: [UInt8]?) -> Decoded? {
        for cipher in incomingOrder(current: current) {
            guard let plain = applyCipher(cipher, mac: mac, input: raw) else { continue }
            if isValidFrame(plain) { return Decoded(cipher: cipher, plain: plain) }
        }
        return nil
    }

    /// Whether raw could be the start of a longer frame under some cipher: the
    /// decrypted length byte announces more bytes than have arrived. Used to hold a
    /// fragment until the rest of a frame split over several notifications arrives.
    static func couldBeFramePrefix(raw: [UInt8], current: FrameCipher, mac: [UInt8]?) -> Bool {
        guard !raw.isEmpty else { return false }
        return incomingOrder(current: current).contains { cipher in
            guard let first = applyCipher(cipher, mac: mac, input: [raw[0]])?.first else { return false }
            let len = Int(first)
            return len >= 2 && len + 1 > raw.count
        }
    }

    static func encodeOutgoing(cipher: FrameCipher, mac: [UInt8]?, plain: [UInt8]) -> [UInt8]? {
        applyCipher(cipher, mac: mac, input: plain)
    }

    // MARK: - Request builders (plaintext; the session applies the frame cipher)

    static func buildAuthV3(mac: [UInt8], sessionKey: [UInt8] = GS3Protocol.sessionKey) -> [UInt8]? {
        guard mac.count == 6, sessionKey.count == 16 else { return nil }
        return frame(cmd: cmdAuthV3, payload: [0x00] + mac + sessionKey + fixedNonce)
    }

    static func buildAuthV2(mac: [UInt8], sessionKey: [UInt8] = GS3Protocol.sessionKey) -> [UInt8]? {
        guard mac.count == 6, sessionKey.count == 16 else { return nil }
        return frame(cmd: cmdAuthV2, payload: [0x00] + mac + sessionKey)
    }

    static func buildBindIn(unixSeconds: Int64) -> [UInt8] {
        frame(cmd: cmdBindIn, payload: u32Le(unixSeconds) + fixedNonce)!
    }

    static func buildSysInfo(subtype: UInt8) -> [UInt8] {
        frame(cmd: cmdSysInfo, payload: [subtype])!
    }

    static func buildIdBind(seq: UInt8) -> [UInt8] {
        frame(cmd: cmdIdBind, payload: [seq] + fixedNonce)!
    }

    static func buildActivate(unixSeconds: Int64) -> [UInt8] {
        frame(cmd: cmdActivate, payload: u32Le(unixSeconds))!
    }

    static func buildTime(unixSeconds: Int64) -> [UInt8] {
        frame(cmd: cmdTime, payload: u32Le(unixSeconds))!
    }

    static func buildGetDataV3(startIndex: Int) -> [UInt8] {
        frame(cmd: cmdGetDataV3, payload: u16Le(startIndex) + [0, 0])!
    }

    static func buildGetDataV2(startIndex: Int) -> [UInt8] {
        frame(cmd: cmdGetDataV2, payload: u16Le(startIndex) + [0, 0])!
    }

    /// `cursor == 0 ? 1 : cursor + 1`, kept inside the 16-bit request field.
    static func requestStartIndex(cursor: Int) -> Int {
        cursor <= 0 ? 1 : min(cursor + 1, 0xFFFF)
    }

    // MARK: - Incoming messages

    enum Message: Equatable, Sendable {
        /// `04 <cmd> <result> <arg> CRC`, or the 10-byte BindIn form.
        case ack(cmd: UInt8, result: Int, arg: Int)
        case sysInfo(subtype: UInt8, payload: [UInt8])
        case glucosePage(cmd: UInt8, startIndex: Int, trailer: Int, records: [GS3Record])
        case unknown(plain: [UInt8])
    }

    /// Parsed SysInfo subtype-3 clock payload.
    struct ClockInfo: Equatable, Sendable {
        let startover: Int
        let activationTimeSec: Int64
        let currentTimeSec: Int64
        let lastTimeSec: Int64
        let lastIndex: Int
    }

    /// Parses a SysInfo subtype-3 clock payload (`plain[3..len-1]`). The standard
    /// libcxm_protocol.so payload is 16 bytes; a 17+ byte form with a leading 0x03
    /// sub-opcode (observed in GS3 EU captures) is also accepted. Shorter payloads
    /// return nil so a truncated reply never fabricates activationTimeSec == 0.
    static func parseClock(payload: [UInt8]) -> ClockInfo? {
        var data = payload
        if payload.count >= 17, payload[0] == sysinfoV3Clock {
            data = Array(payload.dropFirst())
        }
        guard data.count >= 16 else { return nil }
        return ClockInfo(
            startover: u16Le(data, 0),
            activationTimeSec: u32Le(data, 2),
            currentTimeSec: u32Le(data, 6),
            lastTimeSec: u32Le(data, 10),
            lastIndex: u16Le(data, 14)
        )
    }

    /// Compact diagnostic view of all candidate 16-byte record fields for hardware
    /// validation.
    static func formatRecordDiagnostic(record: GS3Record) -> String {
        let r = record.raw
        guard r.count >= recordSize else { return "idx=\(record.index) raw=\(toHex(r))" }
        let off4Raw = u16Le(r, 4)
        let off6Plain = u16Le(r, 6)
        let off8Dec = u16Le(aesOfb(key: glucoseKey, iv: zeroIv, input: [r[8], r[9]])!, 0)
        let b10 = Int(r[10])
        let b11 = Int(r[11])
        let b14 = Int(r[14])
        return "idx=\(record.index) age=\(record.ageRecords) off4Dec=\(record.glucoseX10)" +
            "(raw=\(off4Raw)) off6=\(off6Plain) off8Dec=\(off8Dec) " +
            String(format: "b10=0x%02X(t=%d,p=%d,a=%d) b11=0x%02X(ts=%d,ds=%d) b14=0x%02X raw=%@",
                   b10, b10 & 7, (b10 >> 3) & 1, b10 >> 4,
                   b11, b11 & 3, (b11 >> 2) & 7,
                   b14, toHex(r))
    }

    /// V3 record byte-10 trend codes (`b10 & 7`).
    static func v3Trend(code: Int) -> GS3Trend {
        switch code & 0x07 {
        case 0: return .fallingRapidly
        case 1: return .falling
        case 2: return .stable
        case 3: return .rising
        case 4: return .risingRapidly
        default: return .notDetermined
        }
    }

    /// Parses a validated plaintext frame into a Message.
    static func parse(plain: [UInt8]) -> Message {
        guard isValidFrame(plain) else { return .unknown(plain: plain) }
        let cmd = plain[1]
        if (cmd == cmdDataLive || cmd == cmdDataHistory), plain.count >= pageHeaderSize + 3 {
            let count = Int(plain[2])
            if plain.count == count * recordSize + 8 {
                return parsePage(plain, cmd: cmd, count: count)
            }
        }
        // A SysInfo request (0xF0) is answered as 0xF1 by the ACK rule; accept either.
        if (cmd == cmdSysInfo || cmd == cmdSysInfo + 1), plain.count >= 4 {
            return .sysInfo(subtype: plain[2], payload: Array(plain[3..<(plain.count - 1)]))
        }
        if plain.count == 5 || plain.count == 10 {
            return .ack(cmd: cmd, result: Int(plain[2]), arg: Int(plain[3]))
        }
        return .unknown(plain: plain)
    }

    private static func parsePage(_ plain: [UInt8], cmd: UInt8, count: Int) -> Message {
        let start = u16Le(plain, 3)
        let trailer = u16Le(plain, pageHeaderSize + count * recordSize)
        var records = [GS3Record]()
        records.reserveCapacity(count)
        for i in 0..<count {
            let base = pageHeaderSize + i * recordSize
            let glucose = aesOfb(
                key: glucoseKey,
                iv: zeroIv,
                input: [plain[base + recordGlucoseOffset], plain[base + recordGlucoseOffset + 1]]
            )!
            let flagsA = Int(plain[base + 10])
            records.append(GS3Record(
                index: start + i,
                glucoseX10: u16Le(glucose, 0),
                trend: v3Trend(code: flagsA & 0x07),
                ageRecords: ageRecords(cmd: cmd, trailer: trailer, count: count, i: i),
                raw: Array(plain[base..<(base + recordSize)])
            ))
        }
        return .glucosePage(cmd: cmd, startIndex: start, trailer: trailer, records: records)
    }

    /// History pages (0x39): `(last + count - 1) - i`, i.e. the trailer counts the
    /// records the sensor holds beyond this page. Live pages (0x32) are current: the
    /// vendor code uses 0 for every record. A multi-record live page is spaced back
    /// from its newest record instead, so its readings do not all land on the same
    /// minute and overwrite each other.
    static func ageRecords(cmd: UInt8, trailer: Int, count: Int, i: Int) -> Int {
        cmd == cmdDataHistory ? (trailer + count - 1) - i : (count - 1) - i
    }

    // MARK: - Helpers

    static func toHex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02X", Int($0)) }.joined(separator: " ")
    }

    static func hex(_ string: String) -> [UInt8]? {
        guard string.count % 2 == 0 else { return nil }
        var out = [UInt8]()
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: 2)
            guard let byte = UInt8(string[index..<next], radix: 16) else { return nil }
            out.append(byte)
            index = next
        }
        return out
    }

    static func u16Le(_ value: Int) -> [UInt8] {
        [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF)]
    }

    static func u32Le(_ value: Int64) -> [UInt8] {
        [
            UInt8(value & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 24) & 0xFF),
        ]
    }

    static func u16Le(_ bytes: [UInt8], _ offset: Int) -> Int {
        Int(bytes[offset]) | (Int(bytes[offset + 1]) << 8)
    }

    static func u32Le(_ bytes: [UInt8], _ offset: Int) -> Int64 {
        Int64(bytes[offset])
            | (Int64(bytes[offset + 1]) << 8)
            | (Int64(bytes[offset + 2]) << 16)
            | (Int64(bytes[offset + 3]) << 24)
    }
}

extension GS3Protocol.Message {
    var replyType: Int {
        switch self {
        case .ack(let cmd, _, _): return GS3Protocol.replyType(requestCmd: cmd)
        default: return -1
        }
    }
    var isHistoryPage: Bool {
        if case .glucosePage(let cmd, _, _, _) = self { return cmd == GS3Protocol.cmdDataHistory }
        return false
    }
}

/// One 16-byte V3 glucose record (confirmed on GS3 CN hardware).
struct GS3Record: Equatable, Sendable {
    let index: Int
    let glucoseX10: Int
    let trend: GS3Trend
    /// Records between this one and the newest the sensor holds; 0 is current.
    let ageRecords: Int
    let raw: [UInt8]

    var mmol: Float { Float(glucoseX10) / 10.0 }
    var mgdl: Float { mmol * GS3Constants.mgdlPerMmol }
    var isPlausible: Bool { glucoseX10 > 0 && mmol <= GS3Constants.maxAlgorithmGlucoseMmol }
}