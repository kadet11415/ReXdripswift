import Foundation

/// Result of enabling BLE streaming over NFC.
struct Libre2Gen2StreamingGrant {
    let provisioning: Libre2Gen2Provisioning
    let bleAddress: [UInt8]
}

///
/// Libre 2 Gen2 NFC transactions. Every call reads the sensor attribute and a
/// fresh challenge, so no key or session outlives the transaction.
///
/// `random` returns the seven host-random bytes; production passes
/// SecureRandom-derived bytes. The `nfc` transceiver is async because the
/// underlying CoreNFC `customCommand` is completion-based; it takes the raw
/// ISO 15693 frame and returns the response (status byte plus data).
final class Libre2Gen2Nfc {
    /// Why the last call returned nothing; for logs.
    private(set) var lastFailure: String? = nil

    private let nfc: ([UInt8]) async -> [UInt8]?
    private let random: () -> [UInt8]?
    private var reportedRootSlot: Int?
    private(set) var reportedSensorState: LibreSensorState = .unknown

    init(nfc: @escaping ([UInt8]) async -> [UInt8]?, random: @escaping () -> [UInt8]?) {
        self.nfc = nfc
        self.random = random
    }

    /// Reads the sensor state byte (root-slot attribute 0x22) without opening an
    /// authenticated session. Lets the scan flow decide, like JugglucoNG's
    /// ScanNfcV, whether a not-yet-started sensor needs the explicit start
    /// (activate) command before streaming is requested.
    func probeSensorState(_ uid: [UInt8]) async -> LibreSensorState {
        guard uid.count >= 8 else {
            return .unknown
        }
        guard let reply = await nfc([2, 0xA1, uid[6], Libre2Gen2Protocol.cmdReadRootSlot]),
              good(reply, command: Libre2Gen2Protocol.cmdReadRootSlot),
              let stateByte = reply.first else {
            return .unknown
        }
        let state = LibreSensorState(stateByte: stateByte)
        reportedSensorState = state
        NSLog("[GEN2-DIAG] probeSensorState stateByte=0x%02x state=%@", stateByte, state.description)
        return state
    }

    /// Gen2 activation of a new sensor.
    func activate(uid: [UInt8]) async -> Bool {
        await withExchange(uid: uid, command: Libre2Gen2Protocol.cmdActivate) { exchange, reply in
            exchange.readNfcCommandReply(reply, payloadSize: 5) != nil
        } == true
    }

    /// Gen2 enable-streaming. The grant carries the provisioning record and the
    /// sensor's BLE address; the caller persists both.
    func enableStreaming(uid: [UInt8]) async -> Libre2Gen2StreamingGrant? {
        await withExchange(uid: uid, command: Libre2Gen2Protocol.cmdEnableStreaming) { [weak self] exchange, reply in
            guard let payload = exchange.readNfcCommandReply(reply, payloadSize: 9) else {
                self?.fail("enable-streaming reply rejected")
                return nil
            }
            return Libre2Gen2StreamingGrant(
                provisioning: Libre2Gen2Provisioning(
                    streamPrefix: exchange.streamPrefix,
                    salt: exchange.salt,
                    extra: Array(payload[6..<9]),
                    storedRootSlot: self?.reportedRootSlot),
                bleAddress: Array(payload[0..<6]))
        }
    }

    /// Reads `length` decrypted FRAM bytes starting at byte `offset`.
    func readFram(uid: [UInt8], offset: Int, length: Int) async -> [UInt8]? {
        guard offset >= 0, length > 0 else {
            return nil
        }
        return await withExchange(uid: uid, command: Libre2Gen2Protocol.cmdAuthenticate) { [weak self] exchange, reply in
            guard exchange.acceptAuthentication(reply) else {
                NSLog("[GEN2-DIAG] FRAM authentication rejected: replyBytes=%d", reply.count)
                self?.fail("FRAM authentication rejected")
                return nil
            }
            guard let fram = await self?.readBlocks(exchange: exchange, offset: offset, length: length) else {
                let reason = self?.lastFailure ?? "FRAM block read/decrypt failed"
                NSLog("[GEN2-DIAG] FRAM read failed: offset=%d length=%d reason=%@", offset, length, reason)
                return nil
            }
            NSLog("[GEN2-DIAG] FRAM read succeeded: offset=%d length=%d", offset, fram.count)
            return fram
        }
    }

    // MARK: - Private

    /// The CoreNFC transceiver returns response Data separately from
    /// `responseFlags`, so `reply` contains protocol bytes, not ISO15693 flags.
    /// Command-specific parsers validate each payload (including challenge CRC).
    private func good(_ reply: [UInt8]?, command: UInt8) -> Bool {
        guard let reply, !reply.isEmpty else { return false }
        if command == Libre2Gen2Protocol.cmdReadRootSlot {
            // DiaBLE identifies 0x22's 6-byte payload as readAttribute and
            // decodes byte 0 as SensorState. It does not use this reply as a
            // root-slot value.
            return reply.count == 6
        }
        return !reply.isEmpty
    }

    @discardableResult
    private func fail(_ reason: String) -> Bool {
        if lastFailure == nil {
            lastFailure = reason
        }
        return false
    }

    /// attribute and a fresh challenge, then runs one authenticated
    /// command. `onReply` receives the protocol response Data unchanged.
    private func withExchange<T>(uid: [UInt8], command: UInt8, onReply: @escaping (Libre2Gen2Exchange, [UInt8]) async -> T?) async -> T? {
        lastFailure = nil
        guard uid.count >= 8 else {
            fail("short UID")
            return nil
        }
        guard let hostRandom = random(), hostRandom.count == Libre2Gen2Protocol.randomBytes else {
            fail("secure random generation failed")
            return nil
        }
        reportedRootSlot = nil
        let attributeReply = await nfc([2, 0xA1, uid[6], Libre2Gen2Protocol.cmdReadRootSlot])
        let attributeHex = attributeReply?.map { String(format: "%02x", $0) }.joined(separator: " ") ?? "<nil>"
        let attributeLength = attributeReply?.count ?? 0
        guard let attributeReply else {
            fail("read attribute failed")
            return nil
        }
        guard good(attributeReply, command: Libre2Gen2Protocol.cmdReadRootSlot), let stateByte = attributeReply.first else {
            NSLog("[GEN2-DIAG] readAttribute 0x22 invalid reply length=%d bytes=[%@]", attributeLength, attributeHex)
            fail("read attribute failed")
            return nil
        }
        reportedSensorState = LibreSensorState(stateByte: stateByte)
        NSLog("[GEN2-DIAG] readAttribute 0x22 bytes=%d raw=[%@] stateByte=0x%02x state=%@", attributeLength, attributeHex, stateByte, reportedSensorState.description)

        // Root-slot discovery is not defined by DiaBLE's experimental iOS
        // implementation. Do not decode the attribute response as a slot.
        let rootSlot = Libre2Gen2Protocol.defaultRootSlot
        reportedRootSlot = nil

        let challengeReply = await nfc([2, 0xA1, uid[6], Libre2Gen2Protocol.cmdReadChallenge])
        // Juggluco's transceiver returns the raw ISO15693 reply, including its
        // first transport status byte. CoreNFC's sendRequest callback returns
        // response Data after that status has been separated into responseFlags.
        // Therefore do not apply the Android [1...] slice to challenge bytes.
        guard good(challengeReply, command: Libre2Gen2Protocol.cmdReadChallenge), (challengeReply?.count ?? 0) == Libre2Gen2Protocol.nfcChallengeBytes else {
            fail("challenge read failed")
            return nil
        }
        guard let challenge = challengeReply else {
            fail("challenge read failed")
            return nil
        }
        guard let exchange = Libre2Gen2Exchange.open(rootSlot: rootSlot, uid: uid, ble: false) else {
            fail("no sensor key")
            return nil
        }
        defer {
            exchange.close()
        }
        guard let request = exchange.buildNfcRequest(command: command, challenge: challenge, random: hostRandom) else {
            fail("challenge rejected")
            return nil
        }
        let reply = await nfc(request)
        guard let reply, good(reply, command: command) else {
            fail("command 0x\(String(command, radix: 16)) got no reply")
            return nil
        }
        return await onReply(exchange, reply)
    }

    private func readBlocks(exchange: Libre2Gen2Exchange, offset: Int, length: Int) async -> [UInt8]? {
        let firstBlock = offset / Libre2Gen2Protocol.blockBytes
        let startInBlock = offset % Libre2Gen2Protocol.blockBytes
        let blockCount = (startInBlock + length + Libre2Gen2Protocol.blockBytes - 1) / Libre2Gen2Protocol.blockBytes
        guard firstBlock + blockCount <= 256 else {
            return nil
        }
        var encrypted = [UInt8](repeating: 0, count: blockCount * Libre2Gen2Protocol.blockBytes)
        var block = 0
        while block < blockCount {
            let count = min(3, blockCount - block)
            let bytes = count * Libre2Gen2Protocol.blockBytes
            let reply = await nfc([2, 0xA1, 7, Libre2Gen2Protocol.cmdReadBlocks,
                            UInt8((firstBlock + block) & 0xFF), UInt8((count - 1) & 0xFF)])
            // CoreNFC keeps the ISO15693 status byte in responseFlags, so the
            // reply Data carries only the same 8 framing bytes as other replies.
            let header = Libre2Gen2Protocol.nfcReplyHeaderBytes
            guard good(reply, command: Libre2Gen2Protocol.cmdReadBlocks), (reply?.count ?? 0) == header + bytes else {
                fail("read blocks \(firstBlock + block) failed")
                return nil
            }
            for i in 0..<bytes {
                encrypted[block * Libre2Gen2Protocol.blockBytes + i] = reply![header + i]
            }
            block += count
        }
        guard let fram = exchange.decryptNfcBlocks(firstBlock: firstBlock, encrypted: encrypted) else {
            return nil
        }
        return Array(fram[startInBlock ..< startInBlock + length])
    }
}
