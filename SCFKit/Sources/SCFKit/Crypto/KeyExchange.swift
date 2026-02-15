import CryptoKit
import Foundation

/// X25519 key exchange using CryptoKit.
///
/// Maps to Rust's `StaticSecret` / `PublicKey` / `SharedSecret`.
public enum KeyExchange {
    /// Generate a new random X25519 private key.
    public static func generatePrivateKey() -> Curve25519.KeyAgreement.PrivateKey {
        Curve25519.KeyAgreement.PrivateKey()
    }

    /// Create a public key from raw 32-byte representation.
    public static func publicKey(from rawBytes: Data) throws -> Curve25519.KeyAgreement.PublicKey {
        try Curve25519.KeyAgreement.PublicKey(rawRepresentation: rawBytes)
    }

    /// Perform X25519 Diffie-Hellman key agreement.
    /// Returns the 32-byte shared secret.
    public static func sharedSecret(
        privateKey: Curve25519.KeyAgreement.PrivateKey,
        publicKey: Curve25519.KeyAgreement.PublicKey
    ) throws -> Data {
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
        return shared.withUnsafeBytes { Data($0) }
    }
}
