import CryptoKit
import Foundation

/// Constants matching the Rust implementation.
public enum CryptoConstants {
    public static let keySize = 32
    public static let nonceSize = 12
    public static let tagSize = 16
    public static let authTagSize = 8
    public static let authTagOffset = 24
    public static let shortIdSize = 8
}

/// Counter-based nonce for ChaCha20-Poly1305.
///
/// Layout: 4 zero bytes + 8-byte little-endian counter.
/// Matches the Rust `Nonce` implementation exactly.
public struct AEADNonce {
    private var bytes: [UInt8]
    private var counter: UInt64

    public init(counter: UInt64 = 0) {
        self.counter = counter
        self.bytes = [UInt8](repeating: 0, count: CryptoConstants.nonceSize)
        var le = counter.littleEndian
        withUnsafeBytes(of: &le) { src in
            for i in 0..<8 {
                self.bytes[4 + i] = src[i]
            }
        }
    }

    /// Get the raw 12-byte nonce for CryptoKit.
    public func cryptoKitNonce() throws -> ChaChaPoly.Nonce {
        try ChaChaPoly.Nonce(data: bytes)
    }

    /// Increment the counter.
    public mutating func increment() {
        counter = counter &+ 1
        var le = counter.littleEndian
        withUnsafeBytes(of: &le) { src in
            for i in 0..<8 {
                self.bytes[4 + i] = src[i]
            }
        }
    }
}

/// ChaCha20-Poly1305 AEAD cipher.
///
/// Mirrors the Rust `Aead` struct.
public struct AEADCipher {
    private let key: SymmetricKey

    public init(keyData: Data) {
        self.key = SymmetricKey(data: keyData)
    }

    /// Encrypt plaintext. Returns ciphertext + 16-byte tag (combined).
    public func encrypt(nonce: AEADNonce, plaintext: Data, aad: Data = Data()) throws -> Data {
        let ckNonce = try nonce.cryptoKitNonce()
        let sealed = try ChaChaPoly.seal(plaintext, using: key, nonce: ckNonce, authenticating: aad)
        // ChaChaPoly.SealedBox.combined = nonce(12) + ciphertext + tag(16)
        // We only want ciphertext + tag (no nonce prefix), matching Rust behavior.
        return sealed.ciphertext + sealed.tag
    }

    /// Decrypt ciphertext (which includes the 16-byte tag appended).
    public func decrypt(nonce: AEADNonce, ciphertext: Data, aad: Data = Data()) throws -> Data {
        let ckNonce = try nonce.cryptoKitNonce()
        guard ciphertext.count >= CryptoConstants.tagSize else {
            throw SCFError.bufferTooShort(expected: CryptoConstants.tagSize, actual: ciphertext.count)
        }
        let ct = ciphertext.prefix(ciphertext.count - CryptoConstants.tagSize)
        let tag = ciphertext.suffix(CryptoConstants.tagSize)
        let box_ = try ChaChaPoly.SealedBox(nonce: ckNonce, ciphertext: ct, tag: tag)
        return try ChaChaPoly.open(box_, using: key, authenticating: aad)
    }
}
