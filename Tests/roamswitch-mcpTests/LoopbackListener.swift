// Mirrored from RoamSwitchTests/ — RoamSwitch 2.4.24 (build 264). Do not edit here; see SYNC.md.

import Network

extension NWParameters {
    /// 試験の待ち受けは、この Mac の中だけに開く。外に開くと、動いている本物のアプリが気づいて通知や遮断をする。
    static func loopbackOnly(_ base: NWParameters = .tcp) -> NWParameters {
        base.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        base.allowLocalEndpointReuse = false
        return base
    }
}
