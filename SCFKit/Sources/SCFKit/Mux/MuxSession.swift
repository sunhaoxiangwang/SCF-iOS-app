import Foundation
import os.log

/// Manages multiplexed streams over a single RealityConnection.
///
/// Reads incoming frames and dispatches them to per-stream handlers.
/// Serializes outgoing frames through the connection.
public final class MuxSession {
    private let connection: RealityConnection
    private let logger = Logger(subsystem: "com.scf.proxy", category: "mux")

    // Per-stream continuations waiting for frames
    private var streamHandlers: [StreamId: AsyncStream<MuxFrame>.Continuation] = [:]
    private let handlersLock = NSLock()

    // Send queue to serialize writes
    private let sendQueue = DispatchQueue(label: "com.scf.mux.send")
    private var readerTask: Task<Void, Never>?

    public init(connection: RealityConnection) {
        self.connection = connection
    }

    /// Start the background reader that dispatches incoming frames.
    public func startReader() {
        readerTask = Task { [weak self] in
            guard let self = self else { return }
            while !Task.isCancelled {
                do {
                    let data = try await self.connection.recv()
                    let frame = try MuxFrame.decode(data)
                    self.dispatch(frame)
                } catch {
                    self.logger.error("Tunnel read error: \(error.localizedDescription)")
                    break
                }
            }
            // Reader exited — close all streams
            self.handlersLock.withLock {
                for (_, cont) in self.streamHandlers {
                    cont.finish()
                }
                self.streamHandlers.removeAll()
            }
        }
    }

    /// Stop the session.
    public func stop() {
        readerTask?.cancel()
        connection.close()
    }

    /// Send a frame through the tunnel.
    public func sendFrame(_ frame: MuxFrame) async throws {
        let data = frame.encode()
        try await connection.send(data)
    }

    /// Register a stream and get an AsyncStream of incoming frames for it.
    public func registerStream(streamId: StreamId) -> AsyncStream<MuxFrame> {
        AsyncStream { continuation in
            handlersLock.withLock {
                streamHandlers[streamId] = continuation
            }
            continuation.onTermination = { [weak self] _ in
                self?.handlersLock.lock()
                self?.streamHandlers.removeValue(forKey: streamId)
                self?.handlersLock.unlock()
            }
        }
    }

    /// Unregister a stream.
    public func unregisterStream(streamId: StreamId) {
        handlersLock.withLock {
            streamHandlers[streamId]?.finish()
            streamHandlers.removeValue(forKey: streamId)
        }
    }

    /// Dispatch an incoming frame to the appropriate stream handler.
    private func dispatch(_ frame: MuxFrame) {
        handlersLock.withLock {
            if let cont = streamHandlers[frame.streamId] {
                cont.yield(frame)
            }
        }
    }
}
