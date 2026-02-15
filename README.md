# SCF iOS App

A simple iOS app to route your internet traffic through an SCF proxy server. Tap Connect — all your HTTP/HTTPS traffic goes through your VPS. Tap Disconnect to stop.

## How It Works

```
iPhone                                    Your VPS              Internet
┌────────────┐   Encrypted Tunnel        ┌──────────┐          ┌────────┐
│ SCF Proxy  │──────────────────────────►│ SCF      │─────────►│ Target │
│ App        │  (looks like HTTPS)       │ Server   │          │  Site  │
└────────────┘                           └──────────┘          └────────┘
```

The tunnel uses the REALITY protocol — your traffic is indistinguishable from normal TLS 1.3 HTTPS. Multiple connections are multiplexed over a single encrypted tunnel.

## Prerequisites

- Xcode 15+
- Apple Developer account with Network Extension capability
- An SCF server running on a VPS — see [Obfuscated-Communication-Infrastructure](https://github.com/sunhaoxiangwang/Obfuscated-Communication-Infrastructure) for server setup

## Setup

1. **Get your server config** — on your VPS:

   ```bash
   sudo scf-server --add-client /etc/scf/server.toml
   sudo systemctl restart scf-server
   ```

2. **Edit** [SCFProxy/Config.swift](SCFProxy/Config.swift) — paste the values from step 1:

   ```swift
   static let clientJSON = """
   {
       "server_public_key": "YOUR_BASE64_KEY_HERE",
       "short_id": "YOUR_HEX_SHORT_ID",
       "cover_sni": "www.microsoft.com",
       "server_addr": "YOUR_SERVER_IP",
       "server_port": 443,
       "alpn": ["h2", "http/1.1"]
   }
   """
   ```

3. **Open** `SCFProxy.xcodeproj` in Xcode

4. **Set your Team** in Signing & Capabilities for both targets (`SCFProxy` and `PacketTunnel`)

5. **Enable Network Extensions** — in both targets, add the Network Extension capability with "Packet Tunnel" checked

6. **Build and run** on your physical device (simulator won't work)

## Architecture

| Component | Purpose |
|-----------|---------|
| **SCFProxy** | SwiftUI app — connect/disconnect button, status display |
| **PacketTunnel** | Network Extension (`NEPacketTunnelProvider`) — runs the tunnel |
| **SCFKit** | Swift Package — crypto, REALITY protocol, mux, SOCKS5 proxy |

Traffic flow: `App → SOCKS5 (localhost) → Mux → Encrypted Tunnel → VPS → Target`

## Project Structure

```
├── SCFProxy/                    # iOS App
│   ├── SCFProxyApp.swift        # App entry point
│   ├── ContentView.swift        # UI (connect/disconnect)
│   ├── VPNManager.swift         # NETunnelProviderManager wrapper
│   └── Config.swift             # Server connection config (edit this)
├── PacketTunnel/                # Network Extension
│   └── PacketTunnelProvider.swift  # Tunnel lifecycle + proxy setup
└── SCFKit/                      # Shared Swift Package
    └── Sources/SCFKit/
        ├── Crypto/              # X25519, ChaCha20-Poly1305, HKDF
        ├── Reality/             # REALITY protocol (TLS 1.3 mimicry)
        ├── Mux/                 # Stream multiplexing over single tunnel
        └── Proxy/               # Local SOCKS5 proxy server
```

## License

Copyright (c) 2025 [SUM INNOVATION INC](https://suminnovation.xyz). All rights reserved.

MIT OR Apache-2.0
