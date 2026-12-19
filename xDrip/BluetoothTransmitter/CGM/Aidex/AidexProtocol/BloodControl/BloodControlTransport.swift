import Foundation

/// Ответ BloodControl (Kotlin `BloodControlResponse`): http-статус, байты тела,
/// заголовок подписи `X-BC-Server-Signature`.
struct BloodControlResponse {
    let status: Int
    let body: Data
    let signature: String?
}

/// Ошибка transport'а (Kotlin бросает IOException — здесь типизирована).
enum BloodControlTransportError: Error {
    case noRoute
    case network(String)
    case responseTooLarge
}

/// Транспорт BloodControl (Kotlin `BloodControlTransport` — fun interface).
protocol BloodControlTransport {
    func post(path: String, body: Data) -> Result<BloodControlResponse, Error>
}

/// Dedicated CA trust-anchor transport (Kotlin `BloodControlHttpsTransport`):
/// единственный trust-anchor — BloodControl Server CA (platform hostname
/// verification остаётся включённой), два маршрута по IP с fallback.
///
/// Отличие от Kotlin: URLSession не различает connect/read timeout
/// (`.timedOut` один на оба), поэтому `.timedOut` считается fallback-able —
/// иначе blackholed primary никогда не обходился бы (preferSecondaryUntil
/// ставится только успешным ответом secondary). Остальные маппинги 1:1:
/// ConnectException/NoRouteToHostException/SSLException → fallback;
/// успешный ответ secondary → preferSecondaryUntil = now + 15 мин.
final class BloodControlHttpsTransport: BloodControlTransport {

    private static let primaryRoute = "https://5.23.53.98"
    private static let secondaryRoute = "https://178.253.22.116"
    private static let maxBodyBytes = 1_048_576

    private let bearer: String
    private let now: () -> Int64
    private let injectedExchange: ((String, String, Data) throws -> BloodControlResponse)?
    private let session: URLSession?
    private let lock = NSLock()
    private var preferSecondaryUntil: Int64 = 0

    /// - Parameter exchange: инъекция для тестов (Kotlin — тот же приём).
    init(caPEM: String = BloodControlProtocol.caCertificatePEM,
         bearer: String,
         now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) },
         exchange: ((String, String, Data) throws -> BloodControlResponse)? = nil) {
        self.bearer = bearer
        self.now = now
        if let exchange {
            self.injectedExchange = exchange
            self.session = nil
        } else {
            self.injectedExchange = nil
            let configuration = URLSessionConfiguration.ephemeral
            configuration.timeoutIntervalForRequest = 12   // Kotlin readTimeout
            configuration.timeoutIntervalForResource = 30
            configuration.waitsForConnectivity = false
            // Delegate удерживается session'ом.
            self.session = URLSession(configuration: configuration,
                                      delegate: BloodControlTLSDelegate(caPEM: caPEM),
                                      delegateQueue: nil)
        }
    }

    // MARK: - Kotlin `post` (1:1)

    func post(path: String, body: Data) -> Result<BloodControlResponse, Error> {
        lock.lock()
        let routes: [String]
        if now() < preferSecondaryUntil {
            routes = [Self.secondaryRoute, Self.primaryRoute]
        } else {
            routes = [Self.primaryRoute, Self.secondaryRoute]
        }
        lock.unlock()

        var lastError: Error = BloodControlTransportError.noRoute
        for (index, route) in routes.enumerated() {
            do {
                let response: BloodControlResponse
                if let injectedExchange {
                    response = try injectedExchange(route, path, body)
                } else {
                    response = try performExchange(route: route, path: path, body: body)
                }
                // Reachable gateway can still fail independently of the other
                // route: 5xx на непоследнем маршруте — пробуем следующий.
                if (500...599).contains(response.status) {
                    if index != routes.count - 1 { continue }
                    lock.lock()
                    preferSecondaryUntil = 0
                    lock.unlock()
                    return .success(response)
                }
                lock.lock()
                preferSecondaryUntil = route == Self.secondaryRoute ? now() + 15 * 60_000 : 0
                lock.unlock()
                return .success(response)
            } catch {
                lastError = error
                if index == routes.count - 1 || !Self.canFallback(error) {
                    return .failure(error)
                }
            }
        }
        return .failure(lastError)
    }

    /// Kotlin `canFallback` — маппинг URLError (см. комментарий выше).
    static func canFallback(_ error: Error) -> Bool {
        guard let urlError = error as? URLError else { return false }
        switch urlError.code {
        case .timedOut, .cannotConnectToHost, .cannotFindHost, .dnsLookupFailed,
             .networkConnectionLost:
            return true
        default:
            // Отказ TLS-проверки (secure connection failed, -1200): сертификат
            // маршрута не подошёл — пробуем другой (Kotlin SSLException).
            // Отдельного имени в URLError.Code нет.
            return urlError.code.rawValue == -1200
        }
    }

    // MARK: - URLSession exchange (Kotlin `exchangeHttps`)

    fileprivate func performExchange(route: String, path: String, body: Data) throws -> BloodControlResponse {
        guard let session else {
            throw BloodControlTransportError.network("Session unavailable")
        }
        guard let url = URL(string: route + path) else {
            throw BloodControlTransportError.network("Invalid URL")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        request.httpBody = body

        let semaphore = DispatchSemaphore(value: 0)
        var result: Result<(Data, HTTPURLResponse), Error>?
        let task = session.dataTask(with: request) { data, response, error in
            defer { semaphore.signal() }
            if let error {
                result = .failure(error)
                return
            }
            guard let http = response as? HTTPURLResponse else {
                result = .failure(BloodControlTransportError.network("Not an HTTP response"))
                return
            }
            let payload = data ?? Data()
            if payload.count > Self.maxBodyBytes {
                result = .failure(BloodControlTransportError.responseTooLarge)
                return
            }
            result = .success((payload, http))
        }
        task.resume()
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            task.cancel()
            throw URLError(.timedOut)
        }
        switch result {
        case .failure(let error):
            throw error
        case .success(let payload, let http):
            return BloodControlResponse(
                status: http.statusCode,
                body: payload,
                signature: http.value(forHTTPHeaderField: "X-BC-Server-Signature"))
        case .none:
            throw BloodControlTransportError.network("No result")
        }
    }
}

// MARK: - TLS delegate (единственный trust-anchor — BloodControl CA)

/// Kotlin: KeyStore с единственным сертификатом + platform hostname
/// verification. iOS: SSL policy с hostname + anchor certificates = наш CA.
final class BloodControlTLSDelegate: NSObject, URLSessionDelegate {

    private let caPEM: String

    init(caPEM: String) {
        self.caPEM = caPEM
    }

    func urlSession(_ session: URLSession,
                    didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust,
              let caData = caPEM.data(using: .utf8),
              let caCertificate = SecCertificateCreateWithData(nil, caData as CFData) else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let policy = SecPolicyCreateSSL(true, challenge.protectionSpace.host as CFString)
        SecTrustSetPolicies(serverTrust, policy)
        SecTrustSetAnchorCertificates(serverTrust, [caCertificate] as CFArray)
        SecTrustSetAnchorCertificatesOnly(serverTrust, true)
        var trustResult: SecTrustResultType = .unspecified
        let status = SecTrustEvaluate(serverTrust, &trustResult)
        if status == errSecSuccess,
           trustResult == .unspecified || trustResult == .proceed {
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}