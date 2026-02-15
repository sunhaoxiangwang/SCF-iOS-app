import CryptoKit
import Foundation

/// Parsed ServerHello result.
public struct ParsedServerHello {
    public let serverRandom: [UInt8]
    public let cipherSuite: UInt16
    public let serverPublicKey: Curve25519.KeyAgreement.PublicKey?
}

/// Parser for TLS ServerHello messages.
///
/// Extracts the server's ephemeral X25519 public key from the KeyShare extension.
public enum ServerHelloParser {

    public static func parse(_ data: Data) throws -> ParsedServerHello {
        guard data.count >= 5 else {
            throw SCFError.invalidMessage("ServerHello too short")
        }

        // Check record type = Handshake (0x16)
        guard data[0] == 0x16 else {
            throw SCFError.invalidMessage("Not a handshake message")
        }

        // Check legacy version = 0x0303
        let legacyVersion = data.readUInt16(at: 1)
        guard legacyVersion == 0x0303 else {
            throw SCFError.invalidMessage("Unexpected TLS version")
        }

        let recordLen = Int(data.readUInt16(at: 3))
        guard data.count >= 5 + recordLen else {
            throw SCFError.invalidMessage("Incomplete ServerHello")
        }

        let handshake = data.subdata(in: 5..<(5 + recordLen))

        // Check handshake type = ServerHello (0x02)
        guard handshake[0] == 0x02 else {
            throw SCFError.invalidMessage("Not a ServerHello")
        }

        let handshakeLen = (Int(handshake[1]) << 16) | (Int(handshake[2]) << 8) | Int(handshake[3])
        guard handshake.count >= 4 + handshakeLen else {
            throw SCFError.invalidMessage("Incomplete handshake")
        }

        let body = handshake.subdata(in: 4..<(4 + handshakeLen))
        guard body.count >= 2 + 32 + 1 else {
            throw SCFError.invalidMessage("ServerHello body too short")
        }

        // server_random at offset 2..34
        let serverRandom = Array(body[2..<34])

        // session_id_len at offset 34
        let sessionIdLen = Int(body[34])
        var pos = 35 + sessionIdLen

        guard body.count >= pos + 3 else {
            throw SCFError.invalidMessage("ServerHello truncated")
        }

        // cipher_suite
        let cipherSuite = UInt16(body[pos]) << 8 | UInt16(body[pos + 1])
        pos += 2

        // compression_method (skip)
        pos += 1

        // Parse extensions
        var serverPublicKey: Curve25519.KeyAgreement.PublicKey?

        if body.count > pos + 2 {
            let extensionsLen = Int(UInt16(body[pos]) << 8 | UInt16(body[pos + 1]))
            pos += 2

            let extensionsEnd = pos + extensionsLen
            while pos + 4 <= extensionsEnd {
                let extType = UInt16(body[pos]) << 8 | UInt16(body[pos + 1])
                let extLen = Int(UInt16(body[pos + 2]) << 8 | UInt16(body[pos + 3]))
                pos += 4

                guard pos + extLen <= extensionsEnd else { break }

                // KeyShare extension (type 51 = 0x0033)
                if extType == 0x0033, extLen >= 4 {
                    let group = UInt16(body[pos]) << 8 | UInt16(body[pos + 1])
                    let keyLen = Int(UInt16(body[pos + 2]) << 8 | UInt16(body[pos + 3]))

                    if group == 0x001D, keyLen == 32, extLen >= 4 + keyLen {
                        let keyBytes = body[(pos + 4)..<(pos + 4 + 32)]
                        serverPublicKey = try? Curve25519.KeyAgreement.PublicKey(
                            rawRepresentation: keyBytes
                        )
                    }
                }

                pos += extLen
            }
        }

        return ParsedServerHello(
            serverRandom: serverRandom,
            cipherSuite: cipherSuite,
            serverPublicKey: serverPublicKey
        )
    }
}
