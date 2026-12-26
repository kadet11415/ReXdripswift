// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from JugglucoNG SibionicsGs3Session.kt.
//
// One connection's GS3 handshake and streaming state, with no UIKit/CoreBluetooth
// dependency. The state machine:
//
//   V3: IDLE -> WAITING_AUTH -> WAITING_SYSINFO3 -> (WAITING_BIND_IN if factory-new)
//        -> WAITING_SYSINFO15 -> STREAMING
//   V2: IDLE -> WAITING_AUTH -> WAITING_ID_BIND -> WAITING_SYSINFO1 -> WAITING_SYSINFO7
//        -> WAITING_ACTIVATE -> WAITING_TIME -> STREAMING
//
// FAILED is terminal for the connection; a new connection starts a new session.
//
// Auth falls back in the vendor's order: V3 under REGISTERED_V3, the same V3 frame in
// PLAIN, then V2 under RC4. Each step is taken when the sensor's reply is not the expected
// ACK, when the reply cannot be decoded, or when no reply arrives (onStepTimeout).
import Foundation

final class GS3Session {
    // MARK: - State machine

    enum State: Equatable, Sendable {
        case idle
        case waitingAuth
        case waitingSysinfo3
        case waitingBindIn
        case waitingSysinfo15
        case waitingIdBind
        case waitingSysinfo1
        case waitingSysinfo7
        case waitingActivate
        case waitingTime
        case streaming
        case failed
    }

    enum AuthAttempt: Equatable, Sendable {
        case v3Registered
        case v3Plain
        case v2Rc4
    }

    /// An action for the transmitter to carry out.
    enum Action: Equatable, Sendable {
        /// `sensitive`: the frame carries the session key (auth); neither `plain` nor `wire`
        /// may be logged — in PLAIN the wire bytes are the key itself.
        case send(label: String, plain: [UInt8], wire: [UInt8], sensitive: Bool)
        case page(GS3Protocol.Message)
        case failed(reason: String)
        case note(text: String)
    }

    // MARK: - Stored state

    private let mac: [UInt8]
    private let nowMs: () -> Int64

    private(set) var state: State = .idle
    private(set) var cipher: GS3Protocol.FrameCipher = .registeredV3
    /// True on the V3 branch (`g` in the vendor driver); false once the V2 fallback is taken.
    private(set) var isV3: Bool = true
    private(set) var authAttempt: AuthAttempt?
    /// Highest record index stored contiguously; the next request the next request starts after it.
    private(set) var cursor: Int
    private(set) var lastReplyCipher: GS3Protocol.FrameCipher?
    /// Frames emitted so far. Changes only when a request actually goes out, so it tells a real
    /// new attempt (an IdBind retry, the next auth fallback) apart from a notification that was
    /// merely ignored.
    private(set) var sendCount: Int = 0

    private var idBindSeq = 1
    private var fragment: [UInt8]?
    private var fragmentAtMs: Int64 = 0

    var isAuthenticated: Bool {
        state != .idle && state != .waitingAuth && state != .failed
    }

    init(mac: [UInt8], initialCursor: Int, nowMs: @escaping () -> Int64) {
        precondition(mac.count == 6, "identity MAC must be 6 bytes")
        self.mac = mac
        self.nowMs = nowMs
        self.cursor = min(max(initialCursor, 0), 0xFFFF)
    }

    // MARK: - Public API

    func start() -> [Action] {
        precondition(state == .idle, "session already started")
        return beginAuth(.v3Registered)
    }

    func onNotification(raw: [UInt8]) -> [Action] {
        if state == .idle || state == .failed {
            return [.note(text: "notification in \(state) ignored")]
        }
        if raw.isEmpty { return [] }
        guard let decoded = reassemble(raw: raw) else {
            if let fragment {
                return [.note(text: "holding \(fragment.count)-byte fragment")]
            }
            if state == .waitingAuth {
                return authNotAccepted(reason: "undecodable reply \(GS3Protocol.toHex(raw))")
            }
            return [.note(text: "undecodable \(GS3Protocol.toHex(raw))")]
        }
        lastReplyCipher = decoded.cipher
        return onMessage(GS3Protocol.parse(plain: decoded.plain))
    }

    func onMessage(_ message: GS3Protocol.Message) -> [Action] {
        if state == .waitingAuth {
            return onAuthReply(message)
        }
        return onAuthenticated(message)
    }

    /// The step deadline passed with no usable reply.
    func onStepTimeout() -> [Action] {
        switch state {
        case .waitingAuth:
            return authNotAccepted(reason: "no reply")
        case .waitingSysinfo3:
            // Missing clock evidence must never trigger BindIn activation: attach read-only.
            state = .waitingSysinfo15
            return [
                .note(text: "sysinfo-3 timeout; attaching read-only"),
                send(label: "sysinfo-15", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV3Ready)),
            ]
        case .idle, .streaming, .failed:
            return []
        default:
            return fail(reason: "no reply in \(state)")
        }
    }

    /// The next page request, for the stale-data timer; nil outside STREAMING.
    func requestNextPage() -> Action? {
        if state != .streaming { return nil }
        return getDataRequest()
    }

    /// Persists `page` and advances `cursor` only when the page extends contiguous stored history.
    ///
    /// Unsolicited `0x32` live pushes can arrive while `0x39` backfill is still catching up; moving
    /// `cursor` straight to a non-contiguous live index would skip the unbacked gap on reconnect.
    func storePage(page: GS3Protocol.Message, store: (_ nextCursor: Int) -> Bool) -> Bool {
        guard case .glucosePage(_, let startIndex, _, let records) = page else { return true }
        if records.isEmpty { return true }
        let pageStart = min(max(startIndex, 0), 0xFFFF)
        let pageEnd = min(max(records.map(\.index).max() ?? startIndex, pageStart), 0xFFFF)
        let contiguous = page.isHistoryPage || startIndex <= GS3Protocol.requestStartIndex(cursor: cursor)
        let nextCursor = contiguous ? max(cursor, pageEnd) : cursor
        if !store(nextCursor) { return false }
        cursor = nextCursor
        return true
    }

    // MARK: - Auth

    private func beginAuth(_ attempt: AuthAttempt) -> [Action] {
        authAttempt = attempt
        state = .waitingAuth
        fragment = nil
        switch attempt {
        case .v3Registered:
            isV3 = true
            cipher = .registeredV3
            return [send(label: "auth-v3", plain: GS3Protocol.buildAuthV3(mac: mac)!, sensitive: true)]
        case .v3Plain:
            isV3 = true
            cipher = .plain
            return [send(label: "auth-v3-plain", plain: GS3Protocol.buildAuthV3(mac: mac)!, sensitive: true)]
        case .v2Rc4:
            isV3 = false
            cipher = .rc4
            return [send(label: "auth-v2", plain: GS3Protocol.buildAuthV2(mac: mac)!, sensitive: true)]
        }
    }

    private func authNotAccepted(reason: String) -> [Action] {
        guard let current = authAttempt else {
            return fail(reason: "auth not accepted (\(reason))")
        }
        let next: AuthAttempt
        switch current {
        case .v3Registered: next = .v3Plain
        case .v3Plain: next = .v2Rc4
        case .v2Rc4:
            return fail(reason: "auth not accepted (\(reason))")
        }
        let note = Action.note(text: "auth \(current.name) not accepted (\(reason)); trying \(next.name)")
        return [note] + beginAuth(next)
    }

    private func onAuthReply(_ message: GS3Protocol.Message) -> [Action] {
        let expectedCmd: UInt8 = isV3 ? GS3Protocol.cmdAuthV3 : GS3Protocol.cmdAuthV2
        switch message {
        case .ack(cmd: let cmd, result: let result, arg: let arg) where cmd == expectedCmd:
            if isV3, result != GS3Protocol.v3AckResultOk {
                return authNotAccepted(reason: "auth refused result=\(result) arg=\(arg)")
            }
            // Adopt the cipher that carried the accepted reply so a delayed REGISTERED_V3
            // reply arriving during V3_PLAIN cannot leave the session speaking PLAIN.
            if let lastReplyCipher { cipher = lastReplyCipher }
            let accepted = Action.note(
                text: "auth \(authAttempt?.name ?? "null") accepted result=\(result) arg=\(arg) "
                    + "reply cipher=\(lastReplyCipher?.name ?? "null")"
            )
            if isV3 {
                state = .waitingSysinfo3
                return [
                    accepted,
                    send(label: "sysinfo-3", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV3Clock)),
                ]
            } else {
                idBindSeq = 1
                state = .waitingIdBind
                return [accepted, send(label: "id-bind seq=1", plain: GS3Protocol.buildIdBind(seq: 1))]
            }
        case .glucosePage, .sysInfo:
            return [.note(text: "ignoring \(message) before auth")]
        default:
            return authNotAccepted(reason: "unexpected reply \(message)")
        }
    }

    // MARK: - After auth

    private func onAuthenticated(_ message: GS3Protocol.Message) -> [Action] {
        if case .glucosePage = message {
            return [.page(message)]
        }
        switch state {
        case .waitingSysinfo3:
            if case .sysInfo(let subtype, let payload) = message, subtype == GS3Protocol.sysinfoV3Clock {
                return onSysInfo3(payload: payload)
            }
            if case .ack(let cmd, _, _) = message, cmd == 0x00 || cmd == GS3Protocol.cmdSysInfo {
                state = .waitingSysinfo15
                return [
                    .note(text: "sysinfo-3 rejected (\(message)); attaching read-only"),
                    send(label: "sysinfo-15", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV3Ready)),
                ]
            }
        case .waitingBindIn:
            if case .ack(let cmd, let result, let arg) = message,
               cmd == GS3Protocol.cmdBindIn || cmd == GS3Protocol.cmdBindInAlt {
                if result != GS3Protocol.v3AckResultOk {
                    return fail(reason: "bind-in rejected result=\(result) arg=\(arg)")
                }
                state = .waitingSysinfo15
                return [
                    .note(text: "bind-in accepted result=\(result) arg=\(arg)"),
                    send(label: "sysinfo-15", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV3Ready)),
                ]
            }
        case .waitingSysinfo15:
            if case .sysInfo(let subtype, let payload) = message, subtype == GS3Protocol.sysinfoV3Ready {
                state = .streaming
                return [
                    .note(text: "sysinfo-15 payload=\(GS3Protocol.toHex(payload))"),
                    getDataRequest(),
                ]
            }
        case .waitingIdBind:
            if case .ack(let cmd, let result, let arg) = message, cmd == GS3Protocol.cmdIdBind {
                return onIdBindAck(result: result, arg: arg)
            }
        case .waitingSysinfo1:
            if case .sysInfo(let subtype, _) = message, subtype == GS3Protocol.sysinfoV2First {
                state = .waitingSysinfo7
                return [send(label: "sysinfo-7", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV2Second))]
            }
        case .waitingSysinfo7:
            if case .sysInfo(let subtype, _) = message, subtype == GS3Protocol.sysinfoV2Second {
                state = .waitingActivate
                return [send(label: "activate", plain: GS3Protocol.buildActivate(unixSeconds: nowSeconds()))]
            }
        case .waitingActivate:
            if case .ack(let cmd, _, _) = message, cmd == GS3Protocol.cmdActivate {
                state = .waitingTime
                return [send(label: "time", plain: GS3Protocol.buildTime(unixSeconds: nowSeconds()))]
            }
        case .waitingTime:
            if case .ack(let cmd, _, _) = message, cmd == GS3Protocol.cmdTime {
                state = .streaming
                return [getDataRequest()]
            }
        case .streaming:
            if case .ack(let cmd, let result, let arg) = message,
               cmd == GS3Protocol.cmdGetDataV3 || cmd == GS3Protocol.cmdGetDataV2 {
                let refused = isV3 && result != GS3Protocol.v3AckResultOk
                let verb = refused ? "refused" : "accepted"
                return [.note(text: "get-data \(verb) result=\(result) arg=\(arg)")]
            }
        case .idle, .waitingAuth, .failed:
            break
        }
        return [.note(text: "ignoring \(message) in \(state)")]
    }

    private func onSysInfo3(payload: [UInt8]) -> [Action] {
        let rawHex = GS3Protocol.toHex(payload)
        guard let clock = GS3Protocol.parseClock(payload: payload) else {
            state = .waitingSysinfo15
            return [
                .note(text: "sysinfo-3 unparsed payload=\(rawHex); attaching read-only"),
                send(label: "sysinfo-15", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV3Ready)),
            ]
        }
        let clockNote = Action.note(
            text: "sysinfo-3 startover=\(clock.startover) activation=\(clock.activationTimeSec) "
                + "current=\(clock.currentTimeSec) last=\(clock.lastTimeSec) lastIndex=\(clock.lastIndex) raw=\(rawHex)"
        )
        if clock.activationTimeSec == 0 {
            state = .waitingBindIn
            return [
                clockNote,
                .note(text: "factory-new sensor; sending bind-in"),
                send(label: "bind-in", plain: GS3Protocol.buildBindIn(unixSeconds: nowSeconds())),
            ]
        } else {
            state = .waitingSysinfo15
            return [
                clockNote,
                .note(text: "sensor already activated; skipping bind-in"),
                send(label: "sysinfo-15", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV3Ready)),
            ]
        }
    }

    private func onIdBindAck(result: Int, arg: Int) -> [Action] {
        switch result {
        case GS3Protocol.idBindResultWrongAccount:
            return fail(reason: "sensor is bound to another account (IdBind result 2)")
        case GS3Protocol.idBindResultOk:
            state = .waitingSysinfo1
            return [send(label: "sysinfo-1", plain: GS3Protocol.buildSysInfo(subtype: GS3Protocol.sysinfoV2First))]
        default:
            if idBindSeq == 1 {
                idBindSeq = 2
                return [
                    .note(text: "IdBind result=\(result); retrying with seq 2"),
                    send(label: "id-bind seq=2", plain: GS3Protocol.buildIdBind(seq: 2)),
                ]
            } else {
                return fail(reason: "IdBind rejected result=\(result) arg=\(arg)")
            }
        }
    }

    private func getDataRequest() -> Action {
        let start = GS3Protocol.requestStartIndex(cursor: cursor)
        if isV3 {
            return send(label: "get-data-v3 idx=\(start)", plain: GS3Protocol.buildGetDataV3(startIndex: start))
        } else {
            return send(label: "get-data-v2 idx=\(start)", plain: GS3Protocol.buildGetDataV2(startIndex: start))
        }
    }

    // MARK: - Framing

    /// A notification normally carries one whole frame. When the link is still on the default
    /// 23-byte ATT MTU a longer frame (any glucose page, the 38-byte V3 auth) arrives split
    /// over full 20-byte notifications. The ciphers are stream ciphers, so the concatenated
    /// fragments decrypt like the original buffer.
    private func reassemble(raw: [UInt8]) -> GS3Protocol.Decoded? {
        let now = nowMs()
        var pending: [UInt8]?
        if let fragment, now - fragmentAtMs <= GS3Session.fragmentWindowMs {
            pending = fragment
        }
        fragment = nil
        if let pending {
            let combined = pending + raw
            if let decoded = GS3Protocol.decodeIncoming(raw: combined, current: cipher, mac: mac) {
                return decoded
            }
            if combined.count < GS3Session.maxFrameSize,
               GS3Protocol.couldBeFramePrefix(raw: combined, current: cipher, mac: mac) {
                fragment = combined
                fragmentAtMs = now
                return nil
            }
        }
        if let decoded = GS3Protocol.decodeIncoming(raw: raw, current: cipher, mac: mac) {
            return decoded
        }
        // Only a notification that fills a default-MTU payload can be the head of a longer
        // frame; a shorter one that does not decode is simply not a frame.
        if raw.count >= GS3Session.defaultMtuPayload,
           GS3Protocol.couldBeFramePrefix(raw: raw, current: cipher, mac: mac) {
            fragment = raw
            fragmentAtMs = now
        }
        return nil
    }

    private func send(label: String, plain: [UInt8], sensitive: Bool = false) -> Action {
        sendCount += 1
        return .send(
            label: label,
            plain: plain,
            wire: GS3Protocol.encodeOutgoing(cipher: cipher, mac: mac, plain: plain) ?? plain,
            sensitive: sensitive
        )
    }

    private func fail(reason: String) -> [Action] {
        state = .failed
        fragment = nil
        return [.failed(reason: reason)]
    }

    private func nowSeconds() -> Int64 { nowMs() / 1000 }

    // MARK: - Constants

    private static let defaultMtuPayload = 20
    private static let maxFrameSize = 256
    private static let fragmentWindowMs: Int64 = 1_000
}

// MARK: - Log names (match the vendor enum constant names)

extension GS3Session.AuthAttempt {
    var name: String {
        switch self {
        case .v3Registered: return "V3_REGISTERED"
        case .v3Plain: return "V3_PLAIN"
        case .v2Rc4: return "V2_RC4"
        }
    }
}

extension GS3Protocol.FrameCipher {
    var name: String {
        switch self {
        case .plain: return "PLAIN"
        case .registeredV3: return "REGISTERED_V3"
        case .aesOfbZero: return "AES_OFB_ZERO"
        case .rc4: return "RC4"
        }
    }
}