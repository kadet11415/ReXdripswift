import Foundation

/// Libre 2 Gen2 primitives: Speck-64/128, the CMAC-like counter KDF, the CTR
/// keystream and the sensor CRC-16.
///
/// 1:1 port of JugglucoNG `drivers/libre2/Libre2Gen2Crypto.kt` (see `l2ru.md` §4).
/// Pure functions with no platform dependencies, so every value here is
/// covered by known-answer tests (`Libre2Gen2CryptoTests`).
enum Libre2Gen2Crypto {
    static let keyBytes = 16
    private static let rounds = 27

    // MARK: - Roots and labels

    /// Sensor-key roots, root slots 1 and 2.
    private static let sensorRoots: [[UInt8]] = [
        [0xa1, 0xaa, 0x73, 0x8f, 0x0c, 0xf7, 0x58, 0x01, 0xa1, 0x6d, 0xd4, 0xf7, 0x90, 0x6e, 0x97, 0x2a],
        [0x3c, 0xe8, 0xbd, 0xbb, 0x8c, 0xb3, 0x0a, 0x48, 0xa7, 0xd6, 0x93, 0xf7, 0xb7, 0x2e, 0xec, 0x6c],
    ]
    /// Session-key roots, root slots 1 and 2.
    private static let sessionRoots: [[UInt8]] = [
        [0xe8, 0x2f, 0x8f, 0xc3, 0x21, 0x99, 0x56, 0x3c, 0xfd, 0xa8, 0x0c, 0x7f, 0x6c, 0x2a, 0x67, 0x21],
        [0x4e, 0x28, 0x73, 0xbd, 0x16, 0xc5, 0x4a, 0xdc, 0xe0, 0x38, 0xea, 0xd5, 0xb2, 0x5b, 0x68, 0xa3],
    ]
    /// The terminating zero separates label and context in the KDF.
    private static let sensorLabel: [UInt8] = Array("ADC_*SpeckPatch#".utf8) + [0x00]
    private static let sessionLabel: [UInt8] = Array("ADC_*SpecKpatch#".utf8) + [0x00]

    static func isSupportedRootSlot(_ rootSlot: Int) -> Bool {
        rootSlot == 1 || rootSlot == 2
    }

    /// Key that authenticates the phone to one sensor; context is the UID without its last two bytes.
    static func deriveSensorKey(_ rootSlot: Int, _ uid: [UInt8]) -> [UInt8]? {
        guard isSupportedRootSlot(rootSlot), uid.count >= 2 else { return nil }
        return deriveKey(root: sensorRoots[rootSlot - 1], label: sensorLabel, context: Array(uid.prefix(uid.count - 2)))
    }

    /// Key for FRAM blocks and BLE frames; context is 16 bytes of the sensor's decrypted reply.
    static func deriveSessionKey(_ rootSlot: Int, _ context: [UInt8]) -> [UInt8]? {
        guard isSupportedRootSlot(rootSlot), context.count == 16 else { return nil }
        return deriveKey(root: sessionRoots[rootSlot - 1], label: sessionLabel, context: context)
    }

    // MARK: - Speck-64/128

    /// Speck key schedule: 128-bit key -> 27 x 32-bit round keys.
    static func expandKey(_ key: [UInt8]) -> [UInt32] {
        precondition(key.count == keyBytes, "Speck key must be 16 bytes")
        var current = load32(key, 0)
        var oldest = load32(key, 4)
        var middle = load32(key, 8)
        var newest = load32(key, 12)
        var roundKeys = [UInt32](repeating: 0, count: rounds)
        for round in 0..<rounds {
            roundKeys[round] = current
            let next = (rotr(oldest, 8) &+ current) ^ UInt32(bitPattern: Int32(round))
            current = rotl(current, 3) ^ next
            oldest = middle
            middle = newest
            newest = next
        }
        return roundKeys
    }

    /// Encrypt one 64-bit block under the expanded key.
    static func encryptBlock(_ roundKeys: [UInt32], _ input: [UInt8], inputOffset: Int = 0) -> [UInt8] {
        var left = load32(input, inputOffset + 4)
        var right = load32(input, inputOffset)
        for roundKey in roundKeys {
            left = (rotr(left, 8) &+ right) ^ roundKey
            right = rotl(right, 3) ^ left
        }
        var output = [UInt8](repeating: 0, count: 8)
        store32(&output, 0, right)
        store32(&output, 4, left)
        return output
    }

    /// CTR over 8-byte blocks. The counter lives in nonce byte 0 and wraps
    /// without carry. `nonce` is not modified.
    static func cryptCtr(_ key: [UInt8], _ nonce: [UInt8], _ input: [UInt8], offset: Int = 0, length: Int? = nil) -> [UInt8] {
        precondition(nonce.count == 8)
        let count = length ?? input.count - offset
        let roundKeys = expandKey(key)
        var counter = nonce
        var output = [UInt8](repeating: 0, count: count)
        var done = 0
        while done < count {
            let keystream = encryptBlock(roundKeys, counter)
            let take = min(8, count - done)
            for i in 0..<take {
                output[done + i] = input[offset + done + i] ^ keystream[i]
            }
            counter[0] = counter[0] &+ 1
            done += take
        }
        return output
    }

    /// One keystream block per 8-byte FRAM block; the block number sits in nonce byte 1.
    static func cryptBlocks(_ key: [UInt8], _ nonce: [UInt8], firstBlock: Int, _ input: [UInt8]) -> [UInt8] {
        precondition(nonce.count == 8 && input.count % 8 == 0)
        let roundKeys = expandKey(key)
        var blockNonce = nonce
        var output = input
        for block in 0..<(input.count / 8) {
            blockNonce[1] = UInt8(truncatingIfNeeded: firstBlock + block)
            let keystream = encryptBlock(roundKeys, blockNonce)
            for i in 0..<8 {
                output[block * 8 + i] ^= keystream[i]
            }
        }
        return output
    }

    // MARK: - Sensor CRC-16

    /// Reflected 0x8408 CRC, initial 0xFFFF, one extra zero byte for an odd
    /// length, result bit-reversed. Not interchangeable with CRC16-CCITT.
    static func crc16(_ data: [UInt8], offset: Int = 0, length: Int? = nil) -> UInt16 {
        let count = length ?? data.count - offset
        var crc: UInt16 = 0xFFFF
        for i in 0..<count {
            crc = crcByte(crc, UInt16(data[offset + i]))
        }
        if count % 2 == 1 {
            crc = crcByte(crc, 0)
        }
        var reflected: UInt16 = 0
        for _ in 0..<16 {
            reflected = (reflected << 1) | (crc & 1)
            crc >>= 1
        }
        return reflected
    }

    /// True when the two bytes after `payloadLength` hold its CRC, little-endian.
    static func matchesCrc(_ frame: [UInt8], offset: Int, payloadLength: Int) -> Bool {
        if offset < 0 || frame.count < offset + payloadLength + 2 { return false }
        let stored = UInt16(frame[offset + payloadLength]) | (UInt16(frame[offset + payloadLength + 1]) << 8)
        return crc16(frame, offset: offset, length: payloadLength) == stored
    }

    // MARK: - KDF

    private static func deriveKey(root: [UInt8], label: [UInt8], context: [UInt8]) -> [UInt8] {
        let roundKeys = expandKey(root)
        var subkey = encryptBlock(roundKeys, [0, 0, 0, 0, 0, 0, 0, 0])
        doubleBlock(&subkey)
        let outputBits: [UInt8] = [0x80, 0x00]
        let messageLength = 1 + label.count + context.count + outputBits.count
        if messageLength % 8 != 0 {
            doubleBlock(&subkey)
        }

        var key = [UInt8](repeating: 0, count: keyBytes)
        for counter in 1...2 {
            let message: [UInt8] = [UInt8(counter & 0xFF)] + label + context + outputBits
            var block = [UInt8](repeating: 0, count: 8)
            var used = 0
            for byte in message {
                if used == 8 {
                    block = encryptBlock(roundKeys, block)
                    used = 0
                }
                block[used] ^= byte
                used += 1
            }
            if used < 8 {
                block[used] ^= 0x80
            }
            for i in 0..<8 {
                block[i] ^= subkey[i]
            }
            let encrypted = encryptBlock(roundKeys, block)
            key.replaceSubrange((8 * (counter - 1)) ..< (8 * counter), with: encrypted)
        }
        return key
    }

    /// GF(2^8) doubling of the big-endian 64-bit field: shift left by one bit,
    /// reducing with 0x1B in the last byte when the top bit overflowed.
    private static func doubleBlock(_ block: inout [UInt8]) {
        let carry = (block[0] & 0x80) != 0
        for i in 0..<7 {
            block[i] = (block[i] << 1) | (block[i + 1] >> 7)
        }
        block[7] = (block[7] << 1) ^ (carry ? 0x1B : 0)
    }

    // MARK: - 32-bit rotations (this toolchain's stdlib has no rotl/rotr)

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }

    private static func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x << n) | (x >> (32 - n))
    }

    private static func crcByte(_ crcIn: UInt16, _ byte: UInt16) -> UInt16 {
        var crc = crcIn ^ byte
        for _ in 0..<8 {
            crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0x8408 : 0)
        }
        return crc
    }

    // MARK: - Byte helpers

    static func load32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func store32(_ bytes: inout [UInt8], _ offset: Int, _ word: UInt32) {
        bytes[offset] = UInt8(word & 0xFF)
        bytes[offset + 1] = UInt8((word >> 8) & 0xFF)
        bytes[offset + 2] = UInt8((word >> 16) & 0xFF)
        bytes[offset + 3] = UInt8((word >> 24) & 0xFF)
    }
}
