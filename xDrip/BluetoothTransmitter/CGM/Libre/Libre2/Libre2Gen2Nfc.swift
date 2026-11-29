import Foundation

/// Result of enabling BLE streaming over NFC.
struct Libre2Gen2StreamingGrant {
    let provisioning: Libre2Gen2Provisioning
    let bleAddress: [UInt8]
}

///
/// Libre 2 Gen2 NFC transactions. Every call reads a fresh root slot and
/// challenge, so no key or session outlives the transaction.
///
/// `random` returns the seven host-random bytes; production passes
/// SecureRandom-derived bytes. The `nfc` transceiver is async because the
/// underlying CoreNFC `customCommand` is completion-based; it takes the raw
/// ISO 15693 frame and returns the response (status byte plus data).
final class Libre2Gen2Nfc {
    /// Why the last call returned nothing; for logs.
    private(set) var lastFailure: String? = nil

    private let nfc: ([UInt8]) async -> [UInt8]?
    private let random: () -> [UInt8]
    private var reportedRootSlot = 0

    init(nfc: @escaping ([UInt8]) async -> [UInt8]?, random: @escaping () -> [UInt8]) {
        self.nfc = nfc
        self.random = random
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
                    storedRootSlot: self?.reportedRootSlot ?? 0),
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
                self?.fail("FRAM authentication rejected")
                return nil
            }
            return await self?.readBlocks(exchange: exchange, offset: offset, length: length)
        }
    }

    // MARK: - Private

    /// Replies with a status byte whose bit 0 is set, or that is empty, are bad.
    private func good(_ reply: [UInt8]?) -> Bool {
        guard let reply, !reply.isEmpty else { return false }
        // RU Libre 2 Gen2 частный случай: сенсор отвечает 0x2B (bit 0 set) на
        // root slot read / challenge / enable streaming, но это OK для него.
        if reply[0] == 0x2B { return true }
        return (reply[0] & 1) == 0
    }

    @discardableResult
    private func fail(_ reason: String) -> Bool {
        if lastFailure == nil {
            lastFailure = reason
        }
        return false
    }

    /// Reads the root slot and a fresh challenge, then runs one authenticated
    /// command. `onReply` gets the exchange and the reply without the status byte.
    private func withExchange<T>(uid: [UInt8], command: UInt8, onReply: @escaping (Libre2Gen2Exchange, [UInt8]) async -> T?) async -> T? {
        lastFailure = nil
        guard uid.count >= 8 else {
            fail("short UID")
            return nil
        }
        let slotReply = await nfc([2, 0xA1, uid[6], Libre2Gen2Protocol.cmdReadRootSlot])
        guard good(slotReply), (slotReply?.count ?? 0) >= 5 else {
            fail("root slot read failed")
            return nil
        }
        reportedRootSlot = Int(slotReply![3]) | (Int(slotReply![4]) << 8)
        guard let rootSlot = Libre2Gen2Protocol.usableRootSlot(reportedRootSlot) else {
            fail("unsupported root slot \(reportedRootSlot)")
            return nil
        }
        let challengeReply = await nfc([2, 0xA1, uid[6], Libre2Gen2Protocol.cmdReadChallenge])
        guard good(challengeReply) else {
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
        let hostRandom = random()
        guard let request = exchange.buildNfcRequest(command: command, challenge: Array(challengeReply![1...]), random: hostRandom) else {
            fail("challenge rejected")
            return nil
        }
        let reply = await nfc(request)
        guard good(reply) else {
            fail("command 0x\(String(command, radix: 16)) got no reply")
            return nil
        }
        return await onReply(exchange, Array(reply![1...]))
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
            // Status byte plus the same 8 framing bytes as other replies.
            let header = 1 + Libre2Gen2Protocol.nfcReplyHeaderBytes
            guard good(reply), (reply?.count ?? 0) >= header + bytes else {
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
