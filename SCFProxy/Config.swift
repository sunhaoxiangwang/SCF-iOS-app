import Foundation

/// Embedded client configuration.
///
/// Replace the JSON below with the output from `scf-server --add-client`.
enum AppConfig {
    static let clientJSON = """
    {
        "server_public_key": "REPLACE_WITH_BASE64_PUBLIC_KEY",
        "short_id": "REPLACE_WITH_HEX_SHORT_ID",
        "cover_sni": "www.microsoft.com",
        "server_addr": "REPLACE_WITH_YOUR_SERVER_IP",
        "server_port": 443,
        "alpn": ["h2", "http/1.1"]
    }
    """
}
