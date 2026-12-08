import Foundation

/// What an NFC enable-streaming exchange leaves behind for later BLE logins.
struct Libre2Gen2Provisioning {
    let streamPrefix: [UInt8]
    let salt: [UInt8]
    let extra: [UInt8]
    /// Root slot as the sensor reported it; nil for records written before it was stored.
    let storedRootSlot: Int?

    /// Slot used for key derivation, or nil when the stored value has no known roots.
    var rootSlot: Int? {
        Libre2Gen2Protocol.usableRootSlot(storedRootSlot)
    }

    /// The 12-byte record the native sensor file keeps (`streamingAuthenticationData`).
    func toBytes() -> [UInt8] {
        guard let slot = storedRootSlot else {
            return streamPrefix + salt + extra
        }
        return streamPrefix + salt + extra + [UInt8(slot & 0xFF), UInt8((slot >> 8) & 0xFF)]
    }

    /// Accepts the 10-byte record (no root slot) and the 12-byte one; anything else is refused.
    static func parse(_ record: [UInt8]?) -> Libre2Gen2Provisioning? {
        guard let record, record.count == legacyBytes || record.count == bytes else {
            return nil
        }
        let slot: Int? = record.count == bytes
            ? Int(record[10]) | (Int(record[11]) << 8)
            : nil
        return Libre2Gen2Provisioning(
            streamPrefix: Array(record[0..<4]),
            salt: Array(record[4..<7]),
            extra: Array(record[7..<10]),
            storedRootSlot: slot)
    }

    static let legacyBytes = 10
    static let bytes = 12
}

/// Wire constants and the auth-nonce layout of the Libre 2 Gen2 protocol.
enum Libre2Gen2Protocol {
    static let randomBytes = 7
    static let authRequestBytes = 19
    static let nfcChallengeBytes = 25
    static let bleChallengeBytes = 14
    static let bleLoginReplyBytes = 25
    static let bleFrameBytes = 46
    static let blockBytes = 8
    /// Framing in front of the encrypted part of an NFC reply in Juggluco's
    /// transceive result (which includes the leading ISO15693 status byte).
    /// CoreNFC sendRequest returns Data without that status byte.
    static let nfcReplyHeaderBytes = 8
    static let authenticationResponseHeaderBytes = 8

    static let cmdActivate: UInt8 = 0x1B
    static let cmdEnableStreaming: UInt8 = 0x1E
    static let cmdAuthenticate: UInt8 = 0x1F
    static let cmdReadChallenge: UInt8 = 0x20
    static let cmdReadBlocks: UInt8 = 0x21
    static let cmdReadRootSlot: UInt8 = 0x22

    /// Roots exist for slots 1 and 2. A missing slot (10-byte record) and the
    /// values 0 and 0xFFFF, which the earlier vendor-library path used for
    /// "no slot", fall back to slot 1. Any other value has no known roots.
    static func usableRootSlot(_ stored: Int?) -> Int? {
        switch stored {
        case nil, 0, 0xFFFF, 1: return 1
        case 2: return 2
        default: return nil
        }
    }

    /// The readAttribute response does not report the root slot. Until the
    /// protocol exposes it in validated provisioning metadata, use Juggluco's
    /// documented fallback slot 1 for missing/legacy slot records.
    static let defaultRootSlot = 1

    /// Auth nonce: salt bytes, BLE flag bit in byte 3, then LE32(counter + step).
    static func authNonce(_ salt: [UInt8], counter: UInt32, ble: Bool, step: UInt32) -> [UInt8] {
        let value = counter &+ step
        var nonce = [UInt8](repeating: 0, count: 8)
        nonce[1] = salt[0]
        nonce[2] = salt[1]
        nonce[3] = (salt[2] & 0x7F) | (ble ? 0x80 : 0)
        nonce[4] = UInt8(value & 0xFF)
        nonce[5] = UInt8((value >> 8) & 0xFF)
        nonce[6] = UInt8((value >> 16) & 0xFF)
        nonce[7] = UInt8((value >> 24) & 0xFF)
        return nonce
    }
}

/// One challenge/response exchange with a sensor, over NFC or BLE. Holds the
/// sensor key and, after `acceptAuthentication`, the session key.
/// Not thread safe; confine it to one NFC transaction or one GATT link.
final class Libre2Gen2Exchange {
    let rootSlot: Int
    /// Challenge fields, readable after a `buildNfcRequest`/`buildBleRequest`.
    private(set) var salt: [UInt8] = [UInt8](repeating: 0, count: 3)
    private(set) var streamPrefix: [UInt8] = [UInt8](repeating: 0, count: 4)

    var authenticated: Bool { sessionKey != nil }

    /// Returns nil when the slot has no known roots or the UID is too short.
    /// The key is derived fresh every time.
    static func open(rootSlot: Int, uid: [UInt8], ble: Bool) -> Libre2Gen2Exchange? {
        guard let key = Libre2Gen2Crypto.deriveSensorKey(rootSlot, uid) else {
            return nil
        }
        precondition(key.count == Libre2Gen2Crypto.keyBytes)
        return Libre2Gen2Exchange(rootSlot: rootSlot, sensorKey: key, ble: ble)
    }

    /// 19-byte request as Juggluco transmits it (length prefix excluded from
    /// CoreNFC's sendRequest command/data arguments).
    func buildNfcRequest(command: UInt8, challenge: [UInt8], random: [UInt8]) -> [UInt8]? {
        precondition(!ble)
        guard challenge.count == Libre2Gen2Protocol.nfcChallengeBytes,
              random.count == Libre2Gen2Protocol.randomBytes,
              Libre2Gen2Crypto.matchesCrc(challenge, offset: 0, payloadLength: 23) else {
            return nil
        }
        sensorRandom = Array(challenge[0..<7])
        counter = Libre2Gen2Crypto.load32(challenge, 7)
        salt = Array(challenge[14..<17])
        streamPrefix = Array(challenge[17..<21])
        nfcEpoch = Array(challenge[21..<23])
        hostRandom = random
        sessionKey = nil
        let plain = random + [~command] + sensorRandom
        let encrypted = Libre2Gen2Crypto.cryptCtr(sensorKey, nonce(0), plain)
        requested = true
        return [2, 0xA1, 7, command] + encrypted
    }

    /// BLE login: `1F || 18 encrypted bytes` answering the 14-byte challenge.
    func buildBleRequest(provisioning: Libre2Gen2Provisioning, challenge: [UInt8], random: [UInt8]) -> [UInt8]? {
        precondition(ble)
        guard challenge.count == Libre2Gen2Protocol.bleChallengeBytes,
              random.count == Libre2Gen2Protocol.randomBytes else {
            return nil
        }
        streamPrefix = provisioning.streamPrefix
        salt = provisioning.salt
        sensorRandom = Array(challenge[0..<7])
        counter = Libre2Gen2Crypto.load32(challenge, 7)
        hostRandom = random
        sessionKey = nil
        let command = Libre2Gen2Protocol.cmdAuthenticate
        let plain = random + [~command] + provisioning.extra + sensorRandom
        let encrypted = Libre2Gen2Crypto.cryptCtr(sensorKey, nonce(0), plain)
        requested = true
        return [command] + encrypted
    }

    /// Checks the sensor's answer to an authenticate command and derives the
    /// session key from it. `response` is protocol response Data (CoreNFC keeps
    /// ISO15693 responseFlags separate). Over BLE the two trailing bytes are unknown.
    @discardableResult
    func acceptAuthentication(_ response: [UInt8]) -> Bool {
        // JugglucoNG: BLE replies carry no framing (header 0); NFC replies have
        // the 8 framing bytes. Android's transceive prepends a status byte that
        // CoreNFC separates into responseFlags, so the BLE case must not add it.
        let responseHeader = ble ? 0 : Libre2Gen2Protocol.authenticationResponseHeaderBytes
        guard requested, response.count == responseHeader + 23 + 2 else {
            return false
        }
        if !ble, !Libre2Gen2Crypto.matchesCrc(response, offset: responseHeader, payloadLength: 23) {
            return false
        }
        let responseNonce = nonce(1)
        let plain = Libre2Gen2Crypto.cryptCtr(sensorKey, responseNonce, response, offset: responseHeader, length: 23)
        if ble {
            // BLE reply plaintext: hostRandom[7] followed by the 16-byte context.
            guard Array(plain[0..<7]) == hostRandom else {
                NSLog("[GEN2-DIAG] BLE auth host-random echo mismatch")
                return false
            }
            sessionKey = Libre2Gen2Crypto.deriveSessionKey(rootSlot, Array(plain[7..<23]))
        } else {
            // JugglucoNG NFC auth reply echoes hostRandom in bytes 0..<7;
            // the 16-byte session context immediately follows in bytes 7..<23.
            guard Array(plain[0..<7]) == hostRandom else {
                NSLog("[GEN2-DIAG] NFC auth host-random echo mismatch")
                return false
            }
            sessionKey = Libre2Gen2Crypto.deriveSessionKey(rootSlot, Array(plain[7..<23]))
        }
        requested = false
        return sessionKey != nil
    }

    /// Decrypts the answer to an activate or enable-streaming command and
    /// returns its payload once both random echoes match. `response` excludes
    /// the NFC status byte.
    func readNfcCommandReply(_ response: [UInt8], payloadSize: Int) -> [UInt8]? {
        precondition(!ble)
        let header = Libre2Gen2Protocol.nfcReplyHeaderBytes
        let encryptedSize = payloadSize + 2 * Libre2Gen2Protocol.randomBytes
        guard requested, response.count == header + encryptedSize + 2 else {
            return nil
        }
        guard Libre2Gen2Crypto.matchesCrc(response, offset: header, payloadLength: encryptedSize) else {
            return nil
        }
        let plain = Libre2Gen2Crypto.cryptCtr(sensorKey, nonce(1), response, offset: header, length: encryptedSize)
        guard Array(plain[0..<7]) == sensorRandom,
              Array(plain[(7 + payloadSize) ..< (14 + payloadSize)]) == hostRandom else {
            return nil
        }
        requested = false
        return Array(plain[7 ..< 7 + payloadSize])
    }

    /// Decrypts whole 8-byte FRAM blocks read with the read-blocks command.
    func decryptNfcBlocks(firstBlock: Int, encrypted: [UInt8]) -> [UInt8]? {
        precondition(!ble)
        guard let key = sessionKey,
              !encrypted.isEmpty,
              encrypted.count % Libre2Gen2Protocol.blockBytes == 0 else {
            return nil
        }
        let nonce: [UInt8] = [0, 0, streamPrefix[0], streamPrefix[1], streamPrefix[2], streamPrefix[3] & 0x7F] + nfcEpoch
        return Libre2Gen2Crypto.cryptBlocks(key, nonce, firstBlock: firstBlock, encrypted)
    }

    /// Saved-key reconnect flow (JugglucoNG USE_SAVED_KEY): adopt a session key
    /// decrypted from the F002 BOND vector; no F001 exchange involved.
    func adoptExternalSessionKey(_ key: [UInt8], streamPrefix: [UInt8]) {
        precondition(ble)
        guard key.count == Libre2Gen2Crypto.keyBytes, streamPrefix.count == 4 else { return }
        sessionKey = key
        self.streamPrefix = streamPrefix
    }

    /// Decrypts one 46-byte BLE data frame; the two-byte sequence stays in clear.
    /// The result is raw sensor data, not a glucose value.
    func decryptBleFrame(_ frame: [UInt8]) -> [UInt8]? {
        precondition(ble)
        guard let key = sessionKey, frame.count == Libre2Gen2Protocol.bleFrameBytes else {
            return nil
        }
        let nonce: [UInt8] = [0, 0, streamPrefix[0], streamPrefix[1], streamPrefix[2], streamPrefix[3] | 0x80, frame[0], frame[1]]
        let cipher = Libre2Gen2Crypto.cryptCtr(key, nonce, frame, offset: 2, length: frame.count - 2)
        return Array(frame[0..<2]) + cipher
    }

    /// Wipes key material; the exchange is unusable afterwards.
    func close() {
        sensorKey = Array(repeating: 0, count: sensorKey.count)
        sessionKey = sessionKey.map { Array(repeating: 0, count: $0.count) }
        sessionKey = nil
        requested = false
    }

    private let ble: Bool
    private var sensorKey: [UInt8]
    private var sessionKey: [UInt8]?
    private var sensorRandom = [UInt8](repeating: 0, count: Libre2Gen2Protocol.randomBytes)
    private var hostRandom = [UInt8](repeating: 0, count: Libre2Gen2Protocol.randomBytes)
    private var counter: UInt32 = 0
    private var nfcEpoch = [UInt8](repeating: 0, count: 2)
    private var requested = false

    init(rootSlot: Int, sensorKey: [UInt8], ble: Bool) {
        self.rootSlot = rootSlot
        self.sensorKey = sensorKey
        self.ble = ble
    }

    private func nonce(_ step: UInt32) -> [UInt8] {
        Libre2Gen2Protocol.authNonce(salt, counter: counter, ble: ble, step: step)
    }
}

/// Gen2 BLE login and frame decryption for a single GATT link. Create one per
/// connection attempt and close it when the link ends, so a late notification
/// from an earlier link has nothing to act on.
final class Libre2Gen2BleLogin {
    enum Reply {
        case needMore
        case accepted
        case rejected
    }

    /// Why the last step failed, for the connection status line.
    private(set) var failure: String? = nil

    var authenticated: Bool {
        exchange?.authenticated == true
    }

    init(random: @escaping () -> [UInt8]?) {
        self.random = random
    }

    /// Answers the sensor's 14-byte challenge. `record` is the stored 10- or
    /// 12-byte provisioning record. Returns the 19 bytes to write, or nil.
    func answerChallenge(uid: [UInt8]?, record: [UInt8]?, challenge: [UInt8]) -> [UInt8]? {
        close()
        failure = nil
        guard let uid else {
            return failed("No ident")
        }
        guard let provisioning = Libre2Gen2Provisioning.parse(record) else {
            return failed("No Auth")
        }
        guard let rootSlot = provisioning.rootSlot else {
            return failed("Root slot \(provisioning.storedRootSlot.map { String($0) } ?? "-") unsupported")
        }
        guard let opened = Libre2Gen2Exchange.open(rootSlot: rootSlot, uid: uid, ble: true) else {
            return failed("No sensor key")
        }
        guard let hostRandom = random(), hostRandom.count == Libre2Gen2Protocol.randomBytes else {
            opened.close()
            return failed("Secure random generation failed")
        }
        guard let request = opened.buildBleRequest(provisioning: provisioning, challenge: challenge, random: hostRandom) else {
            opened.close()
            return failed("Bad challenge")
        }
        exchange = opened
        return request
    }

    /// Saved-key reconnect: builds an exchange around an externally decrypted
    /// session key (BOND vector), skipping the F001 challenge exchange.
    func adoptSavedSessionKey(key: [UInt8], streamPrefix: [UInt8], rootSlot: Int, uid: [UInt8]) -> Bool {
        close()
        guard let opened = Libre2Gen2Exchange.open(rootSlot: rootSlot, uid: uid, ble: true) else {
            return false
        }
        opened.adoptExternalSessionKey(key, streamPrefix: streamPrefix)
        exchange = opened
        return true
    }

    /// Feeds the 7- and 18-byte halves of the sensor's answer, in order.
    @discardableResult
    func onReplyPart(_ value: [UInt8]) -> Reply {
        guard let current = exchange, !current.authenticated else {
            return rejected("Unexpected login reply")
        }
        switch value.count {
        case 7:
            reply.replaceSubrange(0..<7, with: value)
            haveFirstPart = true
            return .needMore
        case 18:
            guard haveFirstPart else {
                return rejected("Login reply out of order")
            }
            reply.replaceSubrange(7..<25, with: value)
            haveFirstPart = false
            return current.acceptAuthentication(reply) ? .accepted : rejected("Sensor rejected login")
        default:
            return rejected("Login reply length \(value.count)")
        }
    }

    /// Decrypted 46-byte frame, or nil when not logged in or the size is wrong.
    func decryptFrame(_ frame: [UInt8]) -> [UInt8]? {
        exchange?.decryptBleFrame(frame)
    }

    /// Wipes the session.
    func close() {
        exchange?.close()
        exchange = nil
        haveFirstPart = false
        reply = Array(repeating: 0, count: reply.count)
    }

    private let random: () -> [UInt8]?
    private var exchange: Libre2Gen2Exchange?
    private var reply = [UInt8](repeating: 0, count: Libre2Gen2Protocol.bleLoginReplyBytes)
    private var haveFirstPart = false

    private func failed(_ reason: String) -> [UInt8]? {
        failure = reason
        return nil
    }

    private func rejected(_ reason: String) -> Reply {
        failure = reason
        return .rejected
    }
}
