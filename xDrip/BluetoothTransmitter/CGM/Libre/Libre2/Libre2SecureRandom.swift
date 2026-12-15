import Foundation
import Security

enum Libre2SecureRandom {
    static func bytes(count: Int) -> [UInt8]? {
        guard count >= 0 else { return nil }
        guard count > 0 else { return [] }

        var output = [UInt8](repeating: 0, count: count)
        let status = output.withUnsafeMutableBytes { buffer in
            SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else { return nil }
        return output
    }
}
