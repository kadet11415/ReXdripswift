// SPDX-License-Identifier: GPL-3.0-or-later
// Regional port of JugglucoNG OttaiRegionalTransport.kt. CN phone routing from
// ctqvva/JugglucoNG@91fed63ffb83b5b002186a8574b4af696c3839f9 (merged CN secure transport PR #755).
// Syai retains its existing dedicated transport.
import Foundation

enum OttaiRegionalTransport {
    typealias Send = (String, String, String?, [String: String]) throws -> OttaiNetSecurity.Reply
    struct Route {
        let secureBase: String
        let exchangeURL: String
        let path: String
        let query: [String: String]
        let cn: Bool
        let globalPhone: Bool
    }

    static func route(_ url: String, headers: [String: String] = [:]) throws -> Route? {
        guard let parts = URLComponents(string: url) else { throw OttaiSecureTransportFailure(diagnostic: "secure_url") }
        let prefix = "/cgm/app/server"
        let host = parts.host?.lowercased() ?? ""
        let cn = host == "api.ottai.com" && headers["appName"] == "ottai" && headers["packageName"] == "com.ottai.tag"
        // Ottai Global 1.53.5 phone route (JugglucoNG 76bdeb6e0): the seas phone identity
        // carries its own version and cipher identity instead of the web-gateway fallback.
        let globalPhone = host == "seas.ottai.com" && headers["packageName"] == "com.ottai.seas"
        guard (host == "seas.ottai.com" || cn), parts.path.hasPrefix(prefix + "/") else { return nil }
        guard parts.scheme == "https", parts.port == nil, parts.user == nil, parts.password == nil,
              parts.fragment == nil, !parts.path.contains(".."), !parts.path.contains("?") else {
            throw OttaiSecureTransportFailure(diagnostic: "secure_url")
        }
        var query: [String: String] = [:]
        // Existing caller uses application/x-www-form-urlencoded query encoding.
        for item in (parts.percentEncodedQuery ?? "").split(separator: "&") {
            let pair = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            func decode(_ value: Substring) throws -> String {
                guard let decoded = value.replacingOccurrences(of: "+", with: " ").removingPercentEncoding else {
                    throw OttaiSecureTransportFailure(diagnostic: "secure_query")
                }
                return decoded
            }
            query[try decode(pair[0])] = pair.count == 2 ? try decode(pair[1]) : ""
        }
        let secureBase = "https://" + host + "/cgm/security/app/server"
        return Route(secureBase: secureBase, exchangeURL: secureBase + "/security/exchangeKey",
                     path: String(parts.path.dropFirst(prefix.count)), query: query, cn: cn, globalPhone: globalPhone)
    }

    /// Compatibility entry for callers that already resolved a route. It delegates
    /// to the same production codec; no second secure implementation is kept.
    typealias Reply = (status: Int, json: [String: Any])
    static func request(_ method: String, route: Route, body: String?, headers: [String: String],
                        send: @escaping (String, String, String?, [String: String]) throws -> Reply) throws -> Reply {
        let plainBase = route.secureBase.replacingOccurrences(of: "/cgm/security/app/server", with: "/cgm/app/server")
        guard var target = URLComponents(string: plainBase + route.path) else {
            throw OttaiSecureTransportFailure(diagnostic: "secure_url")
        }
        if !route.query.isEmpty {
            let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
            func encode(_ value: String) -> String { value.addingPercentEncoding(withAllowedCharacters: allowed)! }
            target.percentEncodedQuery = route.query.keys.sorted().map { encode($0) + "=" + encode(route.query[$0]!) }.joined(separator: "&")
        }
        guard let url = target.url?.absoluteString else { throw OttaiSecureTransportFailure(diagnostic: "secure_url") }
        let result = try request(method, url: url, body: body, headers: headers) { verb, target, payload, common in
            let reply = try send(verb, target, payload, common)
            return .init(status: reply.status, json: reply.json)
        }
        return (result.status, result.json ?? [:])
    }

    /// Actual production dispatcher; tests inject HTTP here, without an alternate codec.
    static func request(_ method: String, url: String, body: String?, headers: [String: String], send: @escaping Send) throws -> OttaiNetSecurity.Reply {
        guard let route = try route(url, headers: headers) else { return try send(method, url, body, headers) }
        guard let owner = headers["deviceId"], !owner.isEmpty else { throw OttaiSecureTransportFailure(diagnostic: "secure_identity") }
        var common = headers
        // Compatibility threshold from the official secure client: route and version change together.
        if route.cn {
            common["versionName"] = "1.63.0"
            common["versionCode"] = "264122"
        } else if route.globalPhone {
            common["versionName"] = "1.53.5"
            common["versionCode"] = "264626"
        } else {
            common["versionCode"] = "10000000"
            common["webDeviceId"] = owner
        }
        let codec = OttaiNetSecurity(owner: owner, exchange: { object in
            var h = common; h["Content-Type"] = "application/json;charset=UTF-8"
            return try send("POST", route.exchangeURL, OttaiNetSecurity.jsonString(object), h)
        }, send: { verb, path, cipherHeaders, query, payload in
            // CN and Global 1.53.5 authenticate with cipherUserId; the codec now emits it
            // directly, so no post-hoc header surgery is needed here.
            var h = common.merging(cipherHeaders) { _, new in new }
            if payload != nil { h["Content-Type"] = "application/json;charset=UTF-8" }
            var target = URLComponents(string: route.secureBase + path)!
            if !query.isEmpty {
                let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
                func encode(_ value: String) -> String { value.addingPercentEncoding(withAllowedCharacters: allowed)! }
                target.percentEncodedQuery = query.keys.sorted().map { encode($0) + "=" + encode(query[$0]!) }.joined(separator: "&")
            }
            guard let url = target.url?.absoluteString else { throw OttaiSecureTransportFailure(diagnostic: "secure_url") }
            return try send(verb, url, payload, h)
        }, identityHeader: (route.cn || route.globalPhone) ? "cipherUserId" : "webDeviceId",
           identityHeaders: route.globalPhone ? common : nil)
        defer { codec.close() }
        let reply = try codec.request(method: method, path: route.path, query: route.query, body: body)
        if (route.path.contains("deviceBind") || route.path.contains("validateDevice")) && OttaiNetSecurity.successful(reply) {
            NSLog("OTTAI-DEBUG-RAW ok-json path=%@ json=%@", route.path, String(describing: reply.json))
        }
        // Legacy callers sometimes parse data even after failure; never return that data from a failed gateway.
        if !OttaiNetSecurity.successful(reply) {
            var safe: [String: Any] = ["code": OttaiNetSecurity.string(reply.json?["code"])]
            if reply.origin == .authenticated {
                let message = ["message", "msg", "detailMessage"].compactMap { reply.json?[$0] as? String }.first { !$0.isEmpty } ?? ""
                // TEMP-DEBUG(ottai-bind): the sanitized message below swallows long version
                // strings; keep the server's raw words for one diagnosis round.
                if !message.isEmpty { NSLog("OTTAI-DEBUG-RAW code=\(OttaiNetSecurity.string(reply.json?["code"])) url=\(route.path) msg=\(message)") }
                if route.path.contains("deviceBind") || route.path.contains("validateDevice") {
                    NSLog("OTTAI-DEBUG-RAW full-json path=%@ json=%@", route.path, String(describing: reply.json))
                }
                if route.path.contains("composite/bind"), !Self.bindVariantsRan {
                    Self.bindVariantsRan = true
                    Self.runBindVariants(codec: codec, method: method, path: route.path, query: route.query, body: body,
                                          url: url, headers: headers, send: send)
                }
                let secrets = [headers["Authorization"], headers["deviceId"]].compactMap { $0 } + Array(route.query.values) + sensitiveStrings(body)
                let sanitized = sanitizedMessage(message, redacting: secrets)
                if !sanitized.isEmpty { safe["message"] = sanitized }
            }
            return .init(status: reply.status, json: safe, origin: reply.origin)
        }
        return reply
    }
    /// TEMP-DEBUG(ottai-bind): the server refuses the legacy composite/bind with
    /// AppDevice_Upgrade_Version for every version string we tried. Blindly probe body
    /// variants once per launch to find which field the server actually wants.
    private static var bindVariantsRan = false
    private static func runBindVariants(codec: OttaiNetSecurity, method: String, path: String,
                                        query: [String: String], body: String?,
                                        url: String, headers: [String: String], send: @escaping Send) {
        guard let body, let data = body.data(using: .utf8),
              var base = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
        func encoded(_ object: [String: Any]) -> String? {
            guard let d = try? JSONSerialization.data(withJSONObject: object) else { return nil }
            return String(data: d, encoding: .utf8)
        }
        var variants: [(String, [String: Any])] = [("base", base)]
        var withType = base; withType["newBindType"] = 2; variants.append(("bindType2", withType))
        withType = base; withType["newBindType"] = 1; variants.append(("bindType1", withType))
        if let dv = base["deviceVersion"] as? String {
            var noVariant = base
            noVariant["deviceVersion"] = dv.components(separatedBy: ",").first
            variants.append(("noVariantTag", noVariant))
            if let close = dv.firstIndex(of: ")") {
                var noTag = base
                noTag["deviceVersion"] = String(dv[dv.startIndex...close])
                variants.append(("noHardware", noTag))
            }
        }
        var noUser = base; noUser.removeValue(forKey: "userId"); variants.append(("noUserId", noUser))
        var future = base; future["deviceVersion"] = "E1.9.9(V1.9.SH9999.9),STDRD"; variants.append(("futureVersion", future))
        var ble = base; ble["deviceVersion"] = "V1.5.SH2446.1,STDRD"; variants.append(("bleString", ble))
        var empty = base; empty["deviceVersion"] = ""; variants.append(("emptyVersion", empty))
        var pastNov = base; pastNov["activeTime"] = 1795000000000; variants.append(("pastTimeNov", pastNov))
        var pastSep = base; pastSep["activeTime"] = 1785000000000; variants.append(("pastTimeSep", pastSep))
        var zero = base; zero["activeTime"] = 0; variants.append(("zeroTime", zero))
        var fakeMac = base; fakeMac["mac"] = "0011223344FF"; variants.append(("fakeMac", fakeMac))
        for (name, object) in variants {
            guard let payload = encoded(object) else { continue }
            let reply = try? codec.request(method: method, path: path, query: query, body: payload)
            NSLog("OTTAI-DEBUG-BINDVARIANT name=%@ code=%@", name,
                  reply.map { OttaiNetSecurity.string($0.json?["code"]) } ?? "nil")
        }
        // Header/route variants: every body probe failed, so the gate may live in the
        // identity headers or in the secure route itself. Raw sends hit the NON-secure
        // route with the caller's headers untouched by the transport overrides.
        func rawVariant(_ name: String, _ mutate: (inout [String: String]) -> Void) {
            var h = headers
            mutate(&h)
            if let reply = try? send(method, url, body, h) {
                NSLog("OTTAI-DEBUG-BINDHDR name=%@ code=%@", name, OttaiNetSecurity.string(reply.json?["code"]))
            } else {
                NSLog("OTTAI-DEBUG-BINDHDR name=%@ code=nil", name)
            }
        }
        rawVariant("plainSameHeaders") { _ in }
        rawVariant("plainNewerApp") { $0["versionName"] = "1.55.0"; $0["versionCode"] = "263121" }
        rawVariant("plainPhoneUA") { $0["ua"] = "Android" }
        rawVariant("plainAppTypeSeas") { $0["applicationType"] = "ottai_seas" }
        rawVariant("plainCNForward") {
            $0["X-Forwarded-For"] = OttaiConstants.cnForwardIp
            $0["X-Real-IP"] = OttaiConstants.cnForwardIp
            $0["CF-Connecting-IP"] = OttaiConstants.cnForwardIp
            $0["True-Client-IP"] = OttaiConstants.cnForwardIp
        }
        // Identity variants: the token may have been issued under a different session
        // identity than the headers currently claim. NG: a token only works under the
        // identity it was issued for.
        rawVariant("watchIdentity") {
            $0["appName"] = OttaiIdentity.watch.appName
            $0["packageName"] = OttaiIdentity.watch.packageName
            $0["versionName"] = OttaiIdentity.watch.versionName
            $0["versionCode"] = OttaiIdentity.watch.versionCode
            $0["ua"] = "Android_Watch_Ottai_Arc"
        }
        rawVariant("legacyPhoneIdentity") {
            $0["appName"] = OttaiIdentity.globalPhoneLegacy.appName
            $0["packageName"] = OttaiIdentity.globalPhoneLegacy.packageName
            $0["versionName"] = OttaiIdentity.globalPhoneLegacy.versionName
            $0["versionCode"] = OttaiIdentity.globalPhoneLegacy.versionCode
            $0["ua"] = "Android"
        }
        rawVariant("noAuth") { $0.removeValue(forKey: "Authorization") }
    }

    /// UI-only error detail from an authenticated response, never a response-body logger.
    static func sanitizedMessage(_ message: String, redacting secrets: [String]) -> String {
        var result = String(message.prefix(2000))
        for value in secrets.filter({ !$0.isEmpty }).sorted(by: { $0.count > $1.count }) {
            result = result.replacingOccurrences(of: value, with: "[redacted]")
        }
        for pattern in [
            #"https?://[^\s<>]+"#,
            #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#,
            #"(?i)(?:password|token|secret|signature|authorization|apiToken|keyA|keyB)\s*[:=]\s*[^\s,;]+"#,
            #"[A-Za-z0-9_+/=.-]{24,}"#
        ] {
            result = result.replacingOccurrences(of: pattern, with: "[redacted]", options: .regularExpression)
        }
        result = result.components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }.joined(separator: " ")
        return String(result.prefix(240))
    }
    private static func sensitiveStrings(_ body: String?) -> [String] {
        guard let body, let json = try? JSONSerialization.jsonObject(with: Data(body.utf8)) else { return [] }
        func strings(_ value: Any) -> [String] {
            if let string = value as? String { return [string] }
            if let dictionary = value as? [String: Any] { return dictionary.values.flatMap(strings) }
            if let array = value as? [Any] { return array.flatMap(strings) }
            return []
        }
        return strings(json)
    }

}
