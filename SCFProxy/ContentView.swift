import SwiftUI
import NetworkExtension

struct ContentView: View {
    @StateObject private var vpnManager = VPNManager()

    var body: some View {
        VStack(spacing: 40) {
            Spacer()

            // Status icon
            Image(systemName: statusIcon)
                .font(.system(size: 80))
                .foregroundColor(statusColor)

            // Status text
            Text(vpnManager.status.displayText)
                .font(.title2)
                .fontWeight(.medium)
                .foregroundStyle(.secondary)

            // Connect/Disconnect button
            Button(action: toggleConnection) {
                Text(buttonText)
                    .font(.title3)
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)
                    .frame(width: 200, height: 56)
                    .background(buttonColor)
                    .clipShape(RoundedRectangle(cornerRadius: 16))
            }
            .disabled(vpnManager.status == .connecting || vpnManager.status == .disconnecting)

            // Error message
            if let error = vpnManager.errorMessage {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }

            Spacer()
        }
        .padding()
        .task {
            await vpnManager.loadConfiguration()
        }
    }

    private var statusIcon: String {
        switch vpnManager.status {
        case .connected: return "shield.checkered"
        case .connecting, .disconnecting, .reasserting: return "arrow.triangle.2.circlepath"
        default: return "shield.slash"
        }
    }

    private var statusColor: Color {
        switch vpnManager.status {
        case .connected: return .green
        case .connecting, .disconnecting, .reasserting: return .orange
        default: return .gray
        }
    }

    private var buttonText: String {
        vpnManager.status.isActive ? "Disconnect" : "Connect"
    }

    private var buttonColor: Color {
        vpnManager.status.isActive ? .red : .blue
    }

    private func toggleConnection() {
        if vpnManager.status.isActive {
            vpnManager.disconnect()
        } else {
            Task {
                await vpnManager.connect(config: AppConfig.clientJSON)
            }
        }
    }
}
