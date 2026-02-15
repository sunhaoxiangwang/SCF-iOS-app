import CryptoKit
import Foundation

/// Client configuration for the REALITY protocol.
///
/// Matches the JSON format produced by `scf-server --add-client`.
public struct RealityConfig: Codable {
    /// Server's static X25519 public key (base64-encoded, 32 bytes)
    public let serverPublicKey: String

    /// Short ID for authentication (hex-encoded, 8 bytes)
    public let shortId: String

    /// SNI hostname to impersonate
    public let coverSni: String

    /// Actual server address
    public let serverAddr: String

    /// Server port (default 443)
    public let serverPort: UInt16

    /// ALPN protocols
    public let alpn: [String]

    enum CodingKeys: String, CodingKey {
        case serverPublicKey = "server_public_key"
        case shortId = "short_id"
        case coverSni = "cover_sni"
        case serverAddr = "server_addr"
        case serverPort = "server_port"
        case alpn
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverPublicKey = try c.decode(String.self, forKey: .serverPublicKey)
        shortId = try c.decode(String.self, forKey: .shortId)
        coverSni = try c.decode(String.self, forKey: .coverSni)
        serverAddr = try c.decode(String.self, forKey: .serverAddr)
        serverPort = try c.decodeIfPresent(UInt16.self, forKey: .serverPort) ?? 443
        alpn = try c.decodeIfPresent([String].self, forKey: .alpn) ?? ["h2", "http/1.1"]
    }

    public init(
        serverPublicKey: String,
        shortId: String,
        coverSni: String,
        serverAddr: String,
        serverPort: UInt16 = 443,
        alpn: [String] = ["h2", "http/1.1"]
    ) {
        self.serverPublicKey = serverPublicKey
        self.shortId = shortId
        self.coverSni = coverSni
        self.serverAddr = serverAddr
        self.serverPort = serverPort
        self.alpn = alpn
    }

    /// Decode the server public key from base64 to CryptoKit key.
    public func decodedServerPublicKey() throws -> Curve25519.KeyAgreement.PublicKey {
        guard let keyData = Data(base64Encoded: serverPublicKey), keyData.count == 32 else {
            throw SCFError.configError("Invalid server_public_key (expected 32 bytes base64)")
        }
        return try Curve25519.KeyAgreement.PublicKey(rawRepresentation: keyData)
    }

    /// Decode the short ID from hex to bytes.
    public func decodedShortId() throws -> [UInt8] {
        let hex = shortId
        guard hex.count == 16 else { // 8 bytes = 16 hex chars
            throw SCFError.configError("Invalid short_id (expected 16 hex chars)")
        }
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let nextIndex = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<nextIndex], radix: 16) else {
                throw SCFError.configError("Invalid hex in short_id")
            }
            bytes.append(byte)
            index = nextIndex
        }
        return bytes
    }

    /// Validate the config.
    public func validate() throws {
        _ = try decodedServerPublicKey()
        _ = try decodedShortId()
        guard !coverSni.isEmpty else { throw SCFError.configError("cover_sni cannot be empty") }
        guard !serverAddr.isEmpty else { throw SCFError.configError("server_addr cannot be empty") }
    }
}
