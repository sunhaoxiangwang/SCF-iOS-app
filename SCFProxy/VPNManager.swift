import NetworkExtension
import Combine
import os.log

/// Manages the VPN tunnel lifecycle.
@MainActor
public final class VPNManager: ObservableObject {
    @Published public var status: NEVPNStatus = .disconnected
    @Published public var errorMessage: String?

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private let logger = Logger(subsystem: "com.scf.proxy", category: "vpn")

    public init() {
        observeStatusChanges()
    }

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    /// Load or create the VPN configuration.
    public func loadConfiguration() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                manager = existing
            } else {
                manager = NETunnelProviderManager()
            }
            status = manager?.connection.status ?? .disconnected
        } catch {
            logger.error("Failed to load VPN config: \(error.localizedDescription)")
            errorMessage = error.localizedDescription
        }
    }

    /// Save the configuration and connect.
    public func connect(config: String) async {
        guard let manager = manager else {
            errorMessage = "VPN manager not loaded"
            return
        }

        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "com.scf.proxy.PacketTunnel"
        proto.serverAddress = "SCF Proxy"
        proto.providerConfiguration = ["config": config]

        manager.protocolConfiguration = proto
        manager.localizedDescription = "SCF Proxy"
        manager.isEnabled = true

        do {
            try await manager.saveToPreferences()
            // Reload after save
            try await manager.loadFromPreferences()
            try manager.connection.startVPNTunnel()
            logger.info("VPN tunnel starting...")
        } catch {
            logger.error("Failed to start VPN: \(error.localizedDescription)")
            errorMessage = error.localizedDescription
        }
    }

    /// Disconnect the VPN.
    public func disconnect() {
        manager?.connection.stopVPNTunnel()
    }

    private func observeStatusChanges() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            Task { @MainActor in
                self?.status = connection.status
            }
        }
    }
}

extension NEVPNStatus {
    var displayText: String {
        switch self {
        case .invalid: return "Not Configured"
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting..."
        case .connected: return "Connected"
        case .reasserting: return "Reconnecting..."
        case .disconnecting: return "Disconnecting..."
        @unknown default: return "Unknown"
        }
    }

    var isActive: Bool {
        self == .connected
    }
}
