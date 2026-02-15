import Foundation

/// Maximum payload per mux frame (stays within TLS record limits).
public let maxFramePayload = 15000

/// Frame header size: type(1) + stream_id(4) + payload_len(2).
public let frameHeaderSize = 7

/// Stream identifier type.
public typealias StreamId = UInt32

/// Mux frame types.
public enum FrameType: UInt8 {
    case streamOpen     = 0x01
    case streamOpenAck  = 0x02
    case streamData     = 0x03
    case streamClose    = 0x04
    case streamReset    = 0x05
}

/// A multiplexing frame.
public struct MuxFrame {
    public let frameType: FrameType
    public let streamId: StreamId
    public let payload: Data

    public init(frameType: FrameType, streamId: StreamId, payload: Data = Data()) {
        self.frameType = frameType
        self.streamId = streamId
        self.payload = payload
    }

    /// Encode the frame to bytes: type(1) + stream_id(4 BE) + len(2 BE) + payload.
    public func encode() -> Data {
        var buf = Data(capacity: frameHeaderSize + payload.count)
        buf.append(frameType.rawValue)
        buf.appendUInt32(streamId)
        buf.appendUInt16(UInt16(payload.count))
        buf.append(payload)
        return buf
    }

    /// Decode a frame from bytes.
    public static func decode(_ data: Data) throws -> MuxFrame {
        guard data.count >= frameHeaderSize else {
            throw SCFError.invalidMessage("Frame too short: \(data.count) bytes")
        }

        guard let type = FrameType(rawValue: data[0]) else {
            throw SCFError.invalidMessage("Unknown frame type: 0x\(String(format: "%02x", data[0]))")
        }

        let streamId = data.readUInt32(at: 1)
        let dataLen = Int(data.readUInt16(at: 5))

        guard data.count >= frameHeaderSize + dataLen else {
            throw SCFError.invalidMessage("Frame truncated: header says \(dataLen) bytes, got \(data.count - frameHeaderSize)")
        }

        let payload = data.subdata(in: frameHeaderSize..<(frameHeaderSize + dataLen))
        return MuxFrame(frameType: type, streamId: streamId, payload: payload)
    }

    // MARK: - Convenience constructors

    public static func streamOpen(streamId: StreamId, addrPayload: Data) -> MuxFrame {
        MuxFrame(frameType: .streamOpen, streamId: streamId, payload: addrPayload)
    }

    public static func streamOpenAck(streamId: StreamId, status: UInt8) -> MuxFrame {
        MuxFrame(frameType: .streamOpenAck, streamId: streamId, payload: Data([status]))
    }

    public static func streamData(streamId: StreamId, data: Data) -> MuxFrame {
        MuxFrame(frameType: .streamData, streamId: streamId, payload: data)
    }

    public static func streamClose(streamId: StreamId) -> MuxFrame {
        MuxFrame(frameType: .streamClose, streamId: streamId)
    }

    public static func streamReset(streamId: StreamId) -> MuxFrame {
        MuxFrame(frameType: .streamReset, streamId: streamId)
    }
}

// MARK: - Data helpers

extension Data {
    mutating func appendUInt32(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    func readUInt32(at offset: Int) -> UInt32 {
        UInt32(self[offset]) << 24
            | UInt32(self[offset + 1]) << 16
            | UInt32(self[offset + 2]) << 8
            | UInt32(self[offset + 3])
    }
}
