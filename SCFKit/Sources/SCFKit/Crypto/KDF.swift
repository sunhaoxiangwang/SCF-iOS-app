import CryptoKit
import Foundation

/// Key derivation functions matching the Rust `kdf` module.
public enum KDF {
    /// Derive session keys from a shared secret using HKDF-SHA256.
    ///
    /// Salt: "SCF_v1"
    /// Info labels: "client_key" + context, "server_key" + context, etc.
    public static func deriveSessionKeys(sharedSecret: Data, context: Data) -> SessionKeys {
        let salt = Data("SCF_v1".utf8)
        let ikm = SymmetricKey(data: sharedSecret)

        let clientKeyInfo = Data("client_key".utf8) + context
        let serverKeyInfo = Data("server_key".utf8) + context
        let clientIVInfo = Data("client_iv".utf8) + context
        let serverIVInfo = Data("server_iv".utf8) + context

        let clientKey = hkdfExpand(ikm: ikm, salt: salt, info: clientKeyInfo, outputByteCount: CryptoConstants.keySize)
        let serverKey = hkdfExpand(ikm: ikm, salt: salt, info: serverKeyInfo, outputByteCount: CryptoConstants.keySize)
        let clientIV = hkdfExpand(ikm: ikm, salt: salt, info: clientIVInfo, outputByteCount: CryptoConstants.nonceSize)
        let serverIV = hkdfExpand(ikm: ikm, salt: salt, info: serverIVInfo, outputByteCount: CryptoConstants.nonceSize)

        return SessionKeys(
            clientKey: clientKey,
            serverKey: serverKey,
            clientIV: clientIV,
            serverIV: serverIV
        )
    }

    /// HKDF-SHA256 expand.
    private static func hkdfExpand(ikm: SymmetricKey, salt: Data, info: Data, outputByteCount: Int) -> Data {
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: info,
            outputByteCount: outputByteCount
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    /// Compute HMAC-SHA256 auth tag (first 8 bytes).
    ///
    /// Matches Rust's `compute_auth_tag(shared_secret, client_random)`.
    public static func computeAuthTag(sharedSecret: Data, clientRandom: Data) -> [UInt8] {
        let key = SymmetricKey(data: sharedSecret)
        let mac = HMAC<SHA256>.authenticationCode(for: clientRandom, using: key)
        return Array(Array(mac).prefix(CryptoConstants.authTagSize))
    }

    /// XOR two equal-length byte arrays.
    public static func xorBytes(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        precondition(a.count == b.count)
        return zip(a, b).map { $0 ^ $1 }
    }
}

/// Session keys derived from the shared secret.
public struct SessionKeys {
    public let clientKey: Data
    public let serverKey: Data
    public let clientIV: Data
    public let serverIV: Data
}
