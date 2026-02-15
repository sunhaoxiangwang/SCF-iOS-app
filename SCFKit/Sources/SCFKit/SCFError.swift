import Foundation

/// Errors from SCFKit operations.
public enum SCFError: LocalizedError {
    case bufferTooShort(expected: Int, actual: Int)
    case invalidMessage(String)
    case handshakeFailed(String)
    case configError(String)
    case networkError(String)
    case timeout(milliseconds: UInt64)
    case cryptoError(String)

    public var errorDescription: String? {
        switch self {
        case .bufferTooShort(let expected, let actual):
            return "Buffer too short: expected \(expected), got \(actual)"
        case .invalidMessage(let msg):
            return "Invalid message: \(msg)"
        case .handshakeFailed(let msg):
            return "Handshake failed: \(msg)"
        case .configError(let msg):
            return "Config error: \(msg)"
        case .networkError(let msg):
            return "Network error: \(msg)"
        case .timeout(let ms):
            return "Timeout after \(ms)ms"
        case .cryptoError(let msg):
            return "Crypto error: \(msg)"
        }
    }
}
