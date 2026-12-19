import Foundation
import Security

/// Импорт RSA SecKey из DER для облачных клиентов AiDEX (CN-облак, BloodControl).
///
/// Два эмпирически подтверждённых свойства `SecKeyCreateWithData`
/// (проверено на iOS-симляторе, ключи 2048 бит):
/// 1. `kSecAttrKeyClass` обязателен (public/private) — без него ошибка
///    "Unsupported key class: (null)";
/// 2. приватный ключ принимается только в PKCS#1 (RSAPrivateKey) — PKCS#8
///    (PrivateKeyInfo) падает с "RSA private key creation from data failed",
///    поэтому PKCS#8 разворачивается в PKCS#1 перед импортом. Публичный ключ
///    X.509 (SubjectPublicKeyInfo) принимается как есть.
enum AidexSecKey {

    static func rsa(base64: String, isPublic: Bool) -> SecKey? {
        guard let der = Data(base64Encoded: base64) else { return nil }
        var keyData = der
        if !isPublic, let pkcs1 = pkcs1(fromPKCS8: der) {
            keyData = pkcs1
        }
        let attributes: [String: Any] = [
            String(kSecAttrKeyType): String(kSecAttrKeyTypeRSA),
            String(kSecAttrIsPermanent): false,
            String(kSecAttrKeyClass): isPublic ? String(kSecAttrKeyClassPublic) : String(kSecAttrKeyClassPrivate),
        ]
        return SecKeyCreateWithData(keyData as CFData, attributes as CFDictionary, nil)
    }

    /// PKCS#8 PrivateKeyInfo → PKCS#1 RSAPrivateKey:
    /// `SEQUENCE { INTEGER(version), SEQUENCE(OID+params), OCTET STRING(RSAPrivateKey) }`.
    /// На входе PKCS#1 возвращает nil (после version идёт modulus INTEGER, а не
    /// AlgorithmIdentifier SEQUENCE) — исходный DER используется как есть.
    static func pkcs1(fromPKCS8 data: Data) -> Data? {
        guard data.count > 2, data[0] == 0x30 else { return nil }
        var index = 1
        // Внешний SEQUENCE (тег уже проверен на data[0]).
        guard let outerLength = contentLength(of: data, at: &index),
              index + outerLength == data.count else { return nil }
        // INTEGER version — тег съедаем отдельно, потом длина.
        guard data[index] == 0x02 else { return nil }
        index += 1
        guard let versionLength = contentLength(of: data, at: &index) else { return nil }
        index += versionLength
        // SEQUENCE AlgorithmIdentifier.
        guard data[index] == 0x30 else { return nil }
        index += 1
        guard let algorithmLength = contentLength(of: data, at: &index) else { return nil }
        index += algorithmLength
        // OCTET STRING -> RSAPrivateKey (PKCS#1).
        guard data[index] == 0x04 else { return nil }
        index += 1
        guard let octetLength = contentLength(of: data, at: &index) else { return nil }
        guard index + octetLength <= data.count else { return nil }
        return data.subdata(in: index..<(index + octetLength))
    }

    /// Длина контента TLV (short/long form); двигает `index` за байты длины.
    private static func contentLength(of data: Data, at index: inout Int) -> Int? {
        guard index < data.count else { return nil }
        let first = data[index]
        index += 1
        if first < 0x80 { return Int(first) }
        let count = Int(first & 0x7F)
        guard count > 0, count <= 3, index + count <= data.count else { return nil }
        var length = 0
        for _ in 0..<count {
            length = (length << 8) + Int(data[index])
            index += 1
        }
        return length
    }
}