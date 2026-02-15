import CryptoKit
import Foundation

/// Builds a TLS 1.3 ClientHello with embedded REALITY authentication.
///
/// Byte-for-byte compatible with the Rust `ClientHelloBuilder`.
public struct ClientHelloBuilder {
    let sni: String
    let clientPublicKey: Curve25519.KeyAgreement.PublicKey
    let shortId: [UInt8]
    let alpn: [String]

    /// Create a new builder and generate a fresh keypair.
    ///
    /// Returns the builder and the private key (needed for DH twice: auth + session).
    public static func create(
        sni: String,
        serverPublicKey: Curve25519.KeyAgreement.PublicKey,
        shortId: [UInt8],
        alpn: [String]
    ) -> (ClientHelloBuilder, Curve25519.KeyAgreement.PrivateKey) {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let builder = ClientHelloBuilder(
            sni: sni,
            clientPublicKey: privateKey.publicKey,
            shortId: shortId,
            alpn: alpn
        )
        return (builder, privateKey)
    }

    /// Build the ClientHello bytes with embedded authentication.
    ///
    /// `sharedSecret` is the result of DH(client_private, server_static_public).
    public func build(sharedSecret: Data) -> Data {
        // Generate client_random with embedded auth
        var clientRandom = [UInt8](repeating: 0, count: 32)
        // Fill first 24 bytes with random
        var rng = SystemRandomNumberGenerator()
        for i in 0..<CryptoConstants.authTagOffset {
            clientRandom[i] = UInt8.random(in: 0...255, using: &rng)
        }

        // Compute auth tag: HMAC-SHA256(shared_secret, random[0..24]), take first 8 bytes
        let authTag = KDF.computeAuthTag(
            sharedSecret: sharedSecret,
            clientRandom: Data(clientRandom[0..<CryptoConstants.authTagOffset])
        )

        // XOR short_id with auth_tag → masked_id
        let maskedId = KDF.xorBytes(shortId, authTag)
        for i in 0..<CryptoConstants.shortIdSize {
            clientRandom[CryptoConstants.authTagOffset + i] = maskedId[i]
        }

        // Build handshake body
        let handshakeBody = buildClientHelloBody(clientRandom: clientRandom)

        // TLS record layer
        var buf = Data()
        buf.append(0x16) // ContentType::Handshake
        buf.appendUInt16(0x0303) // TLS 1.2 legacy
        buf.appendUInt16(UInt16(handshakeBody.count))
        buf.append(handshakeBody)

        return buf
    }

    private func buildClientHelloBody(clientRandom: [UInt8]) -> Data {
        var buf = Data()

        // Handshake type: ClientHello
        buf.append(0x01)
        // 3-byte length placeholder (will fill in after)
        let lengthPos = buf.count
        buf.append(contentsOf: [0, 0, 0])

        // Legacy version: TLS 1.2
        buf.appendUInt16(0x0303)

        // Client random (32 bytes with embedded auth)
        buf.append(contentsOf: clientRandom)

        // Legacy session ID: empty
        buf.append(0x00)

        // Cipher suites
        let cipherSuites = buildCipherSuites()
        buf.appendUInt16(UInt16(cipherSuites.count))
        buf.append(contentsOf: cipherSuites)

        // Compression methods: null only
        buf.append(0x01)
        buf.append(0x00)

        // Extensions
        let extensions = buildExtensions()
        buf.appendUInt16(UInt16(extensions.count))
        buf.append(extensions)

        // Fill in handshake length (3 bytes, big-endian)
        let totalLen = buf.count - 4
        buf[lengthPos] = UInt8((totalLen >> 16) & 0xFF)
        buf[lengthPos + 1] = UInt8((totalLen >> 8) & 0xFF)
        buf[lengthPos + 2] = UInt8(totalLen & 0xFF)

        return buf
    }

    private func buildCipherSuites() -> [UInt8] {
        [
            0x13, 0x01, // TLS_AES_128_GCM_SHA256
            0x13, 0x02, // TLS_AES_256_GCM_SHA384
            0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
            0xC0, 0x2B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC0, 0x2F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xC0, 0x2C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xC0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xCC, 0xA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xCC, 0xA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        ]
    }

    private func buildExtensions() -> Data {
        var buf = Data()
        writeSNIExtension(&buf)
        writeSupportedGroups(&buf)
        writeSignatureAlgorithms(&buf)
        if !alpn.isEmpty {
            writeALPNExtension(&buf)
        }
        writeSupportedVersions(&buf)
        writeKeyShare(&buf)
        return buf
    }

    // MARK: - Extension writers

    private func writeSNIExtension(_ buf: inout Data) {
        let sniBytes = Array(sni.utf8)
        let entryLen = 3 + sniBytes.count // type(1) + len(2) + name
        let listLen = entryLen
        let extLen = 2 + listLen

        buf.appendUInt16(0x0000) // ExtensionType::ServerName
        buf.appendUInt16(UInt16(extLen))
        buf.appendUInt16(UInt16(listLen))
        buf.append(0x00) // HostName type
        buf.appendUInt16(UInt16(sniBytes.count))
        buf.append(contentsOf: sniBytes)
    }

    private func writeSupportedGroups(_ buf: inout Data) {
        let groups: [UInt8] = [
            0x00, 0x1D, // x25519
            0x00, 0x17, // secp256r1
            0x00, 0x18, // secp384r1
        ]
        buf.appendUInt16(0x000A) // ExtensionType::SupportedGroups
        buf.appendUInt16(UInt16(2 + groups.count))
        buf.appendUInt16(UInt16(groups.count))
        buf.append(contentsOf: groups)
    }

    private func writeSignatureAlgorithms(_ buf: inout Data) {
        let algorithms: [UInt8] = [
            0x04, 0x03, // ecdsa_secp256r1_sha256
            0x08, 0x04, // rsa_pss_rsae_sha256
            0x04, 0x01, // rsa_pkcs1_sha256
            0x05, 0x03, // ecdsa_secp384r1_sha384
            0x08, 0x05, // rsa_pss_rsae_sha384
            0x05, 0x01, // rsa_pkcs1_sha384
            0x08, 0x06, // rsa_pss_rsae_sha512
            0x06, 0x01, // rsa_pkcs1_sha512
        ]
        buf.appendUInt16(0x000D) // ExtensionType::SignatureAlgorithms
        buf.appendUInt16(UInt16(2 + algorithms.count))
        buf.appendUInt16(UInt16(algorithms.count))
        buf.append(contentsOf: algorithms)
    }

    private func writeALPNExtension(_ buf: inout Data) {
        var alpnList = Data()
        for proto in alpn {
            let bytes = Array(proto.utf8)
            alpnList.append(UInt8(bytes.count))
            alpnList.append(contentsOf: bytes)
        }
        buf.appendUInt16(0x0010) // ExtensionType::ALPN
        buf.appendUInt16(UInt16(2 + alpnList.count))
        buf.appendUInt16(UInt16(alpnList.count))
        buf.append(alpnList)
    }

    private func writeSupportedVersions(_ buf: inout Data) {
        buf.appendUInt16(0x002B) // ExtensionType::SupportedVersions
        buf.appendUInt16(3) // Extension length
        buf.append(2) // List length
        buf.appendUInt16(0x0304) // TLS 1.3
    }

    private func writeKeyShare(_ buf: inout Data) {
        let keyBytes = clientPublicKey.rawRepresentation
        let entryLen = 2 + 2 + keyBytes.count // group(2) + len(2) + key

        buf.appendUInt16(0x0033) // ExtensionType::KeyShare
        buf.appendUInt16(UInt16(2 + entryLen))
        buf.appendUInt16(UInt16(entryLen))
        buf.appendUInt16(0x001D) // x25519
        buf.appendUInt16(UInt16(keyBytes.count))
        buf.append(keyBytes)
    }
}

// MARK: - Data helpers for big-endian writing

extension Data {
    mutating func appendUInt16(_ value: UInt16) {
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    func readUInt16(at offset: Int) -> UInt16 {
        UInt16(self[offset]) << 8 | UInt16(self[offset + 1])
    }
}
