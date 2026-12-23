import NetworkExtension

/// Runs the local proxy and makes it the system's HTTP and HTTPS proxy. No
/// packets are routed here: apps that ignore the proxy connect as before.
@objc(PacketTunnelProvider)
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum Failure: LocalizedError {
        case noSharedFolder, noProxy

        var errorDescription: String? {
            switch self {
            case .noSharedFolder: return "The app group is missing from the signing profile."
            case .noProxy: return "The local proxy could not start."
            }
        }
    }

    /// The app's group: `group.` and the app's identifier, which is this
    /// extension's without its last part.
    private var logPath: String? {
        guard let id = Bundle.main.bundleIdentifier, let dot = id.lastIndex(of: ".") else { return nil }
        return FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.\(id[..<dot])")?
            .appendingPathComponent("bypass.log").path
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let logPath else { return completionHandler(Failure.noSharedFolder) }
        let port = Int(bypass_start(logPath))
        guard port != 0 else { return completionHandler(Failure.noProxy) }
        // The certificate's key stays on this device: not in backups either.
        var key = URL(fileURLWithPath: logPath).deletingLastPathComponent().appendingPathComponent("authority.key")
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? key.setResourceValues(values)

        let proxy = NEProxySettings()
        let server = NEProxyServer(address: "127.0.0.1", port: port)
        proxy.httpEnabled = true
        proxy.httpServer = server
        proxy.httpsEnabled = true
        proxy.httpsServer = server
        proxy.matchDomains = [""]
        proxy.excludeSimpleHostnames = true
        proxy.exceptionList = ["localhost", "127.0.0.1", "*.local", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.ipv4Settings = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.255"])
        settings.proxySettings = proxy
        setTunnelNetworkSettings(settings) { error in
            if error != nil { bypass_stop() }
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        bypass_stop()
        completionHandler()
    }
}
