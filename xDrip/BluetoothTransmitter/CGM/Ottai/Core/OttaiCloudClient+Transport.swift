//
//  OttaiCloudClient+Transport.swift
//  xdrip
//
//  WS-5 mechanical split of OttaiCloudClient.swift (no behavior change).
//  Static stored properties, nested types and the private String/CharacterSet
//  extensions stay in the main file; moved members are internal.
//
//  HTTP transport and JSON helpers.
//

import CryptoKit
import Foundation
import os

extension OttaiCloudClient {
    // MARK: - HTTP
    static func httpGet(_ base: String, _ query: [String: String], _ headers: [String: String]) -> [String: Any]? {
        let qs = query.map { "\(enc($0.key))=\(enc($0.value))" }.joined(separator: "&")
        let url = qs.isEmpty ? base : "\(base)?\(qs)"
        return request("GET", url: url, body: nil, headers: headers)
    }

    static func httpPostJsonResult(_ url: String, _ body: String, _ headers: [String: String]) -> RequestResult {
        var h = headers
        h["Content-Type"] = "application/json;charset=UTF-8"
        return requestResult("POST", url: url, body: body, headers: h)
    }

    static func httpPostJson(_ url: String, _ body: String, _ headers: [String: String], timeoutMs: Int = timeoutMs) -> [String: Any]? {
        var h = headers; h["Content-Type"] = "application/json;charset=UTF-8"
        return request("POST", url: url, body: body, headers: h, timeoutMs: timeoutMs)
    }

    static func httpPutJsonResult(_ url: String, _ body: String, _ headers: [String: String]) -> RequestResult {
        var h = headers; h["Content-Type"] = "application/json;charset=UTF-8"
        return requestResult("PUT", url: url, body: body, headers: h)
    }

    static func httpPutJson(_ url: String, _ body: String, _ headers: [String: String]) -> [String: Any]? {
        var h = headers; h["Content-Type"] = "application/json;charset=UTF-8"
        return request("PUT", url: url, body: body, headers: h)
    }

    static func httpGetResult(_ base: String, _ query: [String: String], _ headers: [String: String]) -> RequestResult {
        let qs = query.map { "\(enc($0.key))=\(enc($0.value))" }.joined(separator: "&")
        return requestResult("GET", url: qs.isEmpty ? base : "\(base)?\(qs)", body: nil, headers: headers)
    }

    static func request(_ method: String, url: String, body: String?, headers: [String: String], timeoutMs: Int = timeoutMs) -> [String: Any]? {
        let result = requestResult(method, url: url, body: body, headers: headers, timeoutMs: timeoutMs)
        lastFailure = result.failure
        return result.body
    }

    static func requestResult(_ method: String, url: String, body: String?, headers: [String: String], timeoutMs: Int = timeoutMs) -> RequestResult {
        do {
            let reply = try OttaiRegionalTransport.request(method, url: url, body: body, headers: headers) { verb, target, payload, common in
                try rawRequest(verb, url: target, body: payload, headers: common, timeoutMs: timeoutMs)
            }
            let result = decodeRequestResult(status: reply.status, body: reply.json)
            // TEMP-DEBUG(ottai-login): removed once the sign-in failure is diagnosed.
            if let json = result.body {
                let code = (json["code"] as? String) ?? ""
                let msg = (json["msg"] as? String) ?? (json["message"] as? String) ?? ""
                let line = "OTTAI-DEBUG status=\(reply.status) url=\(url) code=\(code) msg=\(msg)\n"
                NSLog(line)
                let fileURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("ottai_debug.log")
                do {
                    if !FileManager.default.fileExists(atPath: fileURL.path) {
                        try line.write(to: fileURL, atomically: true, encoding: .utf8)
                    } else {
                        let h = try FileHandle(forWritingTo: fileURL)
                        h.seekToEndOfFile()
                        try h.write(line.data(using: .utf8) ?? Data())
                    }
                } catch {}
            }
            return .init(body: result.body, failure: result.failure?.contextualized(stage: requestStage(url), origin: reply.origin.rawValue))
        } catch let error as OttaiSecureTransportFailure {
            return .init(body: nil, failure: CloudFailure(text: error.diagnostic, code: error.businessCode, httpStatus: error.httpStatus).contextualized(stage: requestStage(url), origin: "transport"))
        } catch let error as CloudFailure {
            return .init(body: nil, failure: error.contextualized(stage: requestStage(url)))
        } catch {
            return .init(body: nil, failure: CloudFailure(text: "Secure request failed.").contextualized(stage: requestStage(url)))
        }
    }

    static func requestStage(_ url: String) -> String {
        guard let components = URLComponents(string: url) else { return "Request" }
        let path = components.path
        let mobile = path.hasPrefix("/cgm/app/server/")
        if path.hasSuffix("/apiToken") { return mobile ? "Mobile API token" : "Web API token" }
        if path.hasSuffix("/thirdLoginByPassword") { return "Email sign-in" }
        if path.hasSuffix("/getUser") { return "Account profile" }
        if path.hasSuffix("/accountLogin") { return "Mobile sign-in" }
        if path.hasSuffix("/variousLogin") { return "Global sign-in" }
        if path.hasSuffix("/getBindDevice") { return "Current account sensor" }
        if path.hasSuffix("/unBindDevice") { return "Unlink previous sensor" }
        if path.hasSuffix("/deviceBind/list") { return "Account sensor history" }
        if path.hasSuffix("/validateDeviceByMacV3") { return "New sensor validation (V3)" }
        if path.hasSuffix("/validateDeviceByMacV2") { return "Sensor validation (V2)" }
        if path.hasSuffix("/cgmAuth/verify") { return "Sensor Bluetooth authentication" }
        if path.hasSuffix("/composite/bindV3") { return "New sensor credential binding (V3)" }
        if path.hasSuffix("/composite/bind") { return "Sensor account binding" }
        if path.hasSuffix("/authInfo") { return "Sensor Bluetooth credentials" }
        return "Account request"
    }

    static func rawRequest(_ method: String, url: String, body: String?, headers: [String: String], timeoutMs: Int) throws -> OttaiNetSecurity.Reply {
        if let target = URLComponents(string: url),
           ["seas.ottai.com", "api.ottai.com"].contains(target.host ?? ""),
           target.path.hasPrefix("/cgm/security/app/server/") {
            return try OttaiSecureHTTP.send(method, url: url, body: body, headers: headers, timeoutMs: timeoutMs)
        }
        guard let u = URL(string: url) else { throw CloudFailure(text: "bad url") }
        var req = URLRequest(url: u)
        req.httpMethod = method
        req.timeoutInterval = TimeInterval(timeoutMs) / 1000.0
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        if let body = body { req.httpBody = body.data(using: .utf8) }

        let sem = DispatchSemaphore(value: 0)
        var outData: Data?
        var outCode = -1
        var outErr: Error?
        let task = URLSession.shared.dataTask(with: req) { data, response, error in
            outData = data
            outErr = error
            if let http = response as? HTTPURLResponse { outCode = http.statusCode }
            sem.signal()
        }
        task.resume()
        guard sem.wait(timeout: .now() + .milliseconds(timeoutMs + 5_000)) == .success else {
            task.cancel()
            throw CloudFailure(text: "Network request timed out.")
        }
        if outErr != nil { throw CloudFailure(text: "Network request failed.") }
        let text = outData.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        let jsonObj = text.isEmpty ? nil : (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any]
        return .init(status: outCode, json: jsonObj)
    }

    /// Bounded machine-code filter for cloud failure text (JugglucoNG 76bdeb6e0): keeps
    /// identifiers and short signed numbers, drops free-form server text.
    static func sanitizeDiagnosticCode(_ code: String) -> String {
        code.range(of: "^(?:[A-Za-z][A-Za-z0-9_]{0,95}|-?[0-9]{1,10})$", options: .regularExpression) == nil ? "" : code
    }

    static func decodeRequestResult(status: Int, body jsonObj: [String: Any]?) -> RequestResult {
        let bizCode = anyToString(jsonObj?["code"])
        let bizMsg = anyToString(jsonObj?["message"]).nilIfEmpty ?? anyToString(jsonObj?["msg"]).nilIfEmpty ?? anyToString(jsonObj?["detailMessage"])
        let bizOk = bizCode.isEmpty || bizCode == "200" || bizCode.caseInsensitiveEquals("OK")
        let failure: CloudFailure? = !(200 ... 299).contains(status) || !bizOk
            ? CloudFailure(text: "http=\(status) biz=\(sanitizeDiagnosticCode(bizCode)) \(String(bizMsg.prefix(120)))".trimmingCharacters(in: .whitespaces), code: bizCode, httpStatus: status)
            : nil
        return RequestResult(body: jsonObj, failure: failure)
    }

    // MARK: - JSON helpers
    static func json(_ obj: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: []) else { return "{}" }
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    static func dataObject(_ resp: [String: Any]?) -> [String: Any]? {
        (resp?["data"] as? [String: Any]) ?? (resp?["result"] as? [String: Any])
    }

    static func str(_ dict: [String: Any]?, _ key: String) -> String {
        anyToString(dict?[key])
    }

    static func longLoose(_ dict: [String: Any]?, _ key: String) -> Int64 {
        guard let v = dict?[key] else { return 0 }
        if let n = v as? NSNumber { return n.int64Value }
        if let s = v as? String { return Int64(s) ?? 0 }
        return 0
    }

    static func anyToString(_ any: Any?) -> String {
        guard let any = any else { return "" }
        if let s = any as? String { return s == "null" ? "" : s }
        if let n = any as? NSNumber { return n.stringValue }
        return ""
    }

    static func enc(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .urlQueryValueAllowed) ?? s
    }
}
