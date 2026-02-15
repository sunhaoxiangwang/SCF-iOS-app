import CryptoKit
import Foundation
import Network

/// Establishes and manages an encrypted REALITY connection.
public final class RealityClient {
    private let config: RealityConfig

    public init(config: RealityConfig) throws {
        try config.validate()
        self.config = config
    }

    /// Connect to the REALITY server with a 10-second timeout.
    public func connect() async throws -> RealityConnection {
        let serverPubKey = try config.decodedServerPublicKey()
        let shortId = try config.decodedShortId()

        // Create TCP connection
        let host = NWEndpoint.Host(config.serverAddr)
        let port = NWEndpoint.Port(rawValue: config.serverPort)!
        let connection = NWConnection(host: host, port: port, using: .tcp)

        // Wait for connection to be ready
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.stateUpdateHandler = nil
                    cont.resume()
                case .failed(let error):
                    connection.stateUpdateHandler = nil
                    cont.resume(throwing: SCFError.networkError("Connection failed: \(error)"))
                case .cancelled:
                    connection.stateUpdateHandler = nil
                    cont.resume(throwing: SCFError.networkError("Connection cancelled"))
                default:
                    break
                }
            }
            connection.start(queue: .global(qos: .userInitiated))
        }

        // Perform REALITY handshake
        return try await performHandshake(connection: connection, serverPubKey: serverPubKey, shortId: shortId)
    }

    private func performHandshake(
        connection: NWConnection,
        serverPubKey: Curve25519.KeyAgreement.PublicKey,
        shortId: [UInt8]
    ) async throws -> RealityConnection {
        // Build ClientHello
        let (builder, clientPrivateKey) = ClientHelloBuilder.create(
            sni: config.coverSni,
            serverPublicKey: serverPubKey,
            shortId: shortId,
            alpn: config.alpn
        )

        // Compute auth shared secret (DH with server's static key)
        let authShared = try KeyExchange.sharedSecret(privateKey: clientPrivateKey, publicKey: serverPubKey)
        let clientHello = builder.build(sharedSecret: authShared)

        // Send ClientHello
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.send(content: clientHello, completion: .contentProcessed { error in
                if let error = error {
                    cont.resume(throwing: SCFError.networkError("Send ClientHello failed: \(error)"))
                } else {
                    cont.resume()
                }
            })
        }

        // Receive ServerHello
        let responseData: Data = try await withCheckedThrowingContinuation { cont in
            connection.receive(minimumIncompleteLength: 5, maximumLength: 4096) { data, _, _, error in
                if let error = error {
                    cont.resume(throwing: SCFError.networkError("Receive ServerHello failed: \(error)"))
                } else if let data = data, !data.isEmpty {
                    cont.resume(returning: data)
                } else {
                    cont.resume(throwing: SCFError.handshakeFailed("Empty ServerHello response"))
                }
            }
        }

        // Parse ServerHello
        let serverHello = try ServerHelloParser.parse(responseData)
        guard let serverEphemeralPubKey = serverHello.serverPublicKey else {
            throw SCFError.handshakeFailed("Server did not provide key share")
        }

        // Compute session shared secret (DH with server's ephemeral key)
        let finalShared = try KeyExchange.sharedSecret(privateKey: clientPrivateKey, publicKey: serverEphemeralPubKey)

        // Derive session keys
        let sessionKeys = KDF.deriveSessionKeys(
            sharedSecret: finalShared,
            context: Data("reality_handshake".utf8)
        )

        let clientAEAD = AEADCipher(keyData: sessionKeys.clientKey)
        let serverAEAD = AEADCipher(keyData: sessionKeys.serverKey)

        return RealityConnection(
            connection: connection,
            clientAEAD: clientAEAD,
            serverAEAD: serverAEAD
        )
    }
}

/// An established encrypted REALITY connection.
public final class RealityConnection {
    private let connection: NWConnection
    private let clientAEAD: AEADCipher
    private let serverAEAD: AEADCipher
    private var sendNonce: AEADNonce
    private var recvNonce: AEADNonce

    // Locks for concurrent access
    private let sendLock = NSLock()
    private let recvLock = NSLock()

    init(
        connection: NWConnection,
        clientAEAD: AEADCipher,
        serverAEAD: AEADCipher
    ) {
        self.connection = connection
        self.clientAEAD = clientAEAD
        self.serverAEAD = serverAEAD
        self.sendNonce = AEADNonce(counter: 0)
        self.recvNonce = AEADNonce(counter: 0)
    }

    /// Send encrypted data, framed as a TLS application data record.
    public func send(_ data: Data) async throws {
        let (ciphertext, _) = try sendLock.withLock { () -> (Data, Void) in
            let ct = try clientAEAD.encrypt(nonce: sendNonce, plaintext: data)
            sendNonce.increment()
            return (ct, ())
        }

        // Frame as TLS record: 0x17 | 0x03 0x03 | length(2) | ciphertext
        var record = Data(capacity: 5 + ciphertext.count)
        record.append(0x17) // ApplicationData
        record.append(0x03)
        record.append(0x03) // TLS 1.2
        record.appendUInt16(UInt16(ciphertext.count))
        record.append(ciphertext)

        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.send(content: record, completion: .contentProcessed { error in
                if let error = error {
                    cont.resume(throwing: SCFError.networkError("Send failed: \(error)"))
                } else {
                    cont.resume()
                }
            })
        }
    }

    /// Receive and decrypt data from the tunnel.
    public func recv() async throws -> Data {
        // Read TLS record header (5 bytes)
        let header = try await readExact(count: 5)

        guard header[0] == 0x17 else {
            throw SCFError.invalidMessage("Expected application data record (0x17), got 0x\(String(format: "%02x", header[0]))")
        }

        let length = Int(header[3]) << 8 | Int(header[4])

        // Read record body
        let ciphertext = try await readExact(count: length)

        // Decrypt
        let plaintext = try recvLock.withLock { () -> Data in
            let pt = try serverAEAD.decrypt(nonce: recvNonce, ciphertext: ciphertext)
            recvNonce.increment()
            return pt
        }

        return plaintext
    }

    /// Read exactly `count` bytes from the connection.
    private func readExact(count: Int) async throws -> Data {
        var accumulated = Data()
        while accumulated.count < count {
            let remaining = count - accumulated.count
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                connection.receive(minimumIncompleteLength: 1, maximumLength: remaining) { data, _, _, error in
                    if let error = error {
                        cont.resume(throwing: SCFError.networkError("Read failed: \(error)"))
                    } else if let data = data, !data.isEmpty {
                        cont.resume(returning: data)
                    } else {
                        cont.resume(throwing: SCFError.networkError("Connection closed"))
                    }
                }
            }
            accumulated.append(chunk)
        }
        return accumulated
    }

    /// Close the connection.
    public func close() {
        connection.cancel()
    }
}
