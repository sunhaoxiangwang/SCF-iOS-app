import Foundation
import Network
import os.log

/// Local SOCKS5 proxy server that tunnels connections through MuxSession.
public final class SOCKS5Server {
    private let muxSession: MuxSession
    private var listener: NWListener?
    private var nextStreamId: UInt32 = 1
    private let idLock = NSLock()
    private let logger = Logger(subsystem: "com.scf.proxy", category: "socks5")

    /// The port the SOCKS5 server is listening on.
    public private(set) var port: UInt16 = 0

    public init(muxSession: MuxSession) {
        self.muxSession = muxSession
    }

    /// Start listening on 127.0.0.1 with a system-assigned port.
    /// Waits until the port is actually assigned before returning.
    public func start() async throws -> UInt16 {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
        let listener = try NWListener(using: params)

        let assignedPort: UInt16 = try await withCheckedThrowingContinuation { cont in
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let p = listener.port?.rawValue {
                        cont.resume(returning: p)
                    } else {
                        cont.resume(throwing: SCFError.networkError("Listener ready but no port"))
                    }
                case .failed(let error):
                    cont.resume(throwing: SCFError.networkError("Listener failed: \(error)"))
                case .cancelled:
                    cont.resume(throwing: SCFError.networkError("Listener cancelled"))
                default:
                    break
                }
            }

            listener.newConnectionHandler = { [weak self] connection in
                self?.handleNewConnection(connection)
            }

            listener.start(queue: .global(qos: .userInitiated))
        }

        self.listener = listener
        self.port = assignedPort
        logger.info("SOCKS5 listening on 127.0.0.1:\(assignedPort)")
        return assignedPort
    }

    /// Stop the SOCKS5 server.
    public func stop() {
        listener?.cancel()
        listener = nil
    }

    private func allocateStreamId() -> StreamId {
        idLock.withLock {
            let id = nextStreamId
            nextStreamId += 1
            return id
        }
    }

    private func handleNewConnection(_ connection: NWConnection) {
        connection.start(queue: .global(qos: .userInitiated))

        let streamId = allocateStreamId()

        Task {
            do {
                try await handleSOCKS5Client(connection: connection, streamId: streamId)
            } catch {
                logger.debug("SOCKS5 stream \(streamId) error: \(error.localizedDescription)")
                connection.cancel()
            }
        }
    }

    private func handleSOCKS5Client(connection: NWConnection, streamId: StreamId) async throws {
        // === SOCKS5 Greeting ===
        let greeting = try await readFromConnection(connection, maxLength: 258)
        guard greeting.count >= 2, greeting[0] == 0x05 else {
            throw SCFError.invalidMessage("Not SOCKS5")
        }

        // Reply: no authentication required
        try await writeToConnection(connection, data: Data([0x05, 0x00]))

        // === SOCKS5 CONNECT Request ===
        let req = try await readExactFromConnection(connection, count: 4)
        guard req[0] == 0x05, req[1] == 0x01 else {
            try await writeToConnection(connection, data: Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            throw SCFError.invalidMessage("Only CONNECT supported")
        }

        // Read target address
        let atyp = req[3]
        var addrPayload = Data()

        switch atyp {
        case 0x01: // IPv4
            addrPayload.append(0x01)
            let ipPort = try await readExactFromConnection(connection, count: 6)
            addrPayload.append(ipPort)

        case 0x03: // Domain
            let lenBuf = try await readExactFromConnection(connection, count: 1)
            let domainLen = Int(lenBuf[0])
            let domainPort = try await readExactFromConnection(connection, count: domainLen + 2)
            addrPayload.append(0x03)
            addrPayload.append(lenBuf[0])
            addrPayload.append(domainPort)

        case 0x04: // IPv6
            addrPayload.append(0x04)
            let ipPort = try await readExactFromConnection(connection, count: 18)
            addrPayload.append(ipPort)

        default:
            try await writeToConnection(connection, data: Data([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            throw SCFError.invalidMessage("Unsupported address type: 0x\(String(format: "%02x", atyp))")
        }

        // Register ONE stream for the entire lifecycle (ack + data)
        let incomingStream = muxSession.registerStream(streamId: streamId)

        // Send StreamOpen
        let openFrame = MuxFrame.streamOpen(streamId: streamId, addrPayload: addrPayload)
        try await muxSession.sendFrame(openFrame)

        // Wait for StreamOpenAck from the same stream
        var streamIterator = incomingStream.makeAsyncIterator()

        var ackReceived = false
        // Simple timeout: try for up to 10 seconds
        let ackTask = Task { () -> Bool in
            while let frame = await streamIterator.next() {
                if frame.frameType == .streamOpenAck {
                    return frame.payload.first == 0x00
                }
            }
            return false
        }

        let timeoutTask = Task {
            try await Task.sleep(nanoseconds: 10_000_000_000) // 10s
            ackTask.cancel()
        }

        ackReceived = await ackTask.value
        timeoutTask.cancel()

        guard ackReceived else {
            muxSession.unregisterStream(streamId: streamId)
            try await writeToConnection(connection, data: Data([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            throw SCFError.invalidMessage("Tunnel open failed or refused")
        }

        // Send SOCKS5 success reply
        try await writeToConnection(connection, data: Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))

        // === Bidirectional relay using the SAME stream iterator ===

        // Client → tunnel
        let clientToTunnel = Task {
            while !Task.isCancelled {
                do {
                    let data = try await readFromConnection(connection, maxLength: maxFramePayload)
                    if data.isEmpty { break }
                    try await muxSession.sendFrame(MuxFrame.streamData(streamId: streamId, data: data))
                } catch {
                    break
                }
            }
            try? await muxSession.sendFrame(MuxFrame.streamClose(streamId: streamId))
        }

        // Tunnel → client (continue using same iterator)
        let tunnelToClient = Task {
            while let frame = await streamIterator.next() {
                switch frame.frameType {
                case .streamData:
                    do {
                        try await writeToConnection(connection, data: frame.payload)
                    } catch {
                        return
                    }
                case .streamClose, .streamReset:
                    return
                default:
                    break
                }
            }
        }

        // Wait for both to finish
        await clientToTunnel.value
        tunnelToClient.cancel()
        muxSession.unregisterStream(streamId: streamId)
        connection.cancel()
    }

    // MARK: - NWConnection helpers

    private func readFromConnection(_ connection: NWConnection, maxLength: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            connection.receive(minimumIncompleteLength: 1, maximumLength: maxLength) { data, _, _, error in
                if let error = error {
                    cont.resume(throwing: SCFError.networkError("\(error)"))
                } else if let data = data, !data.isEmpty {
                    cont.resume(returning: data)
                } else {
                    cont.resume(returning: Data())
                }
            }
        }
    }

    private func readExactFromConnection(_ connection: NWConnection, count: Int) async throws -> Data {
        var accumulated = Data()
        while accumulated.count < count {
            let remaining = count - accumulated.count
            let chunk = try await readFromConnection(connection, maxLength: remaining)
            guard !chunk.isEmpty else {
                throw SCFError.networkError("Connection closed while reading")
            }
            accumulated.append(chunk)
        }
        return accumulated
    }

    private func writeToConnection(_ connection: NWConnection, data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error = error {
                    cont.resume(throwing: SCFError.networkError("\(error)"))
                } else {
                    cont.resume()
                }
            })
        }
    }
}
