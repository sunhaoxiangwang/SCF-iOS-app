import NetworkExtension
import SCFKit
import os.log

class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "com.scf.proxy", category: "tunnel")
    private var muxSession: MuxSession?
    private var socks5Server: SOCKS5Server?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        logger.info("Starting SCF tunnel...")

        Task {
            do {
                // Load config from provider configuration
                let config = try loadConfig()

                // Establish REALITY connection
                let client = try RealityClient(config: config)
                let connection = try await client.connect()
                logger.info("REALITY connection established")

                // Start mux session
                let mux = MuxSession(connection: connection)
                mux.startReader()
                self.muxSession = mux

                // Start SOCKS5 server on localhost
                let socks5 = SOCKS5Server(muxSession: mux)
                let port = try await socks5.start()
                self.socks5Server = socks5
                logger.info("SOCKS5 server on port \(port)")

                // Configure tunnel network settings — proxy-only mode
                // (no IP packet capture; HTTP/HTTPS routed via SOCKS5 proxy)
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: config.serverAddr)

                // Minimal IPv4 — gives tunnel interface an address, but no traffic routing
                let ipv4 = NEIPv4Settings(addresses: ["10.0.0.1"], subnetMasks: ["255.255.255.0"])
                settings.ipv4Settings = ipv4

                // DNS — resolves via device's normal network (not tunneled)
                settings.dnsSettings = NEDNSSettings(servers: ["8.8.8.8", "8.8.4.4"])

                // Proxy — route all HTTP/HTTPS through local SOCKS5
                let proxySettings = NEProxySettings()
                proxySettings.autoProxyConfigurationEnabled = true
                proxySettings.proxyAutoConfigurationJavaScript = """
                function FindProxyForURL(url, host) {
                    if (host === "localhost" || host === "127.0.0.1") {
                        return "DIRECT";
                    }
                    return "SOCKS 127.0.0.1:\(port)";
                }
                """
                proxySettings.matchDomains = [""]
                proxySettings.excludeSimpleHostnames = true
                settings.proxySettings = proxySettings

                // Apply settings
                try await setTunnelNetworkSettings(settings)
                logger.info("Tunnel settings applied — proxy active")
                completionHandler(nil)

            } catch {
                logger.error("Failed to start tunnel: \(error.localizedDescription)")
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("Stopping SCF tunnel (reason: \(String(describing: reason)))")
        socks5Server?.stop()
        muxSession?.stop()
        socks5Server = nil
        muxSession = nil
        completionHandler()
    }

    private func loadConfig() throws -> RealityConfig {
        // Try loading from provider configuration (passed from app via protocolConfiguration)
        guard let providerConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration else {
            throw SCFError.configError("No provider configuration")
        }

        guard let jsonString = providerConfig["config"] as? String,
              let jsonData = jsonString.data(using: .utf8) else {
            throw SCFError.configError("Missing 'config' in provider configuration")
        }

        return try JSONDecoder().decode(RealityConfig.self, from: jsonData)
    }
}
