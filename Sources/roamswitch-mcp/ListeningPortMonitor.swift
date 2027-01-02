// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.22 (build 262).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation
import Darwin

public struct ListeningPortInfo: Identifiable, Equatable, Hashable {
    public var id: String { "\(processName):\(port):\(pid)" }
    public let processName: String
    public let pid: Int
    public let port: Int
    public let isGloballyExposed: Bool
    public let executablePath: String?
    /// The address the socket is bound to as `lsof` prints it (`*`,
    /// `127.0.0.1`, `[fe80::1]`, `192.168.1.5`), empty when unknown.
    public var bindHost: String = ""
    /// `"tcp"` or `"udp"`.
    public var proto: String = "tcp"
    /// Owned by another user (a root daemon). The app's own user can't inspect
    /// these; they come from the privileged helper's `lsof` (see
    /// `HelperManager.listeningSocketsText`).
    public var otherUser: Bool = false

    /// Reachable from the network, not just this Mac: a wildcard bind
    /// **or a bind to any concrete non-loopback address**. A backdoor that
    /// binds straight to the LAN address (`192.168.1.5:4444`) is as exposed
    /// as one on `0.0.0.0` but is not `isGloballyExposed`.
    /// An address that is only an alias on the loopback interface `lo0` (a test setup that puts
    /// `203.0.113.5` on `lo0`) is not reachable from outside, whatever the address looks like.
    public var isNetworkReachable: Bool {
        isGloballyExposed || Self.isReachableBind(bindHost, loopbackInterfaceAddresses: Self.loopbackInterfaceAddressesIfNeeded(bindHost))
    }

    static func isReachableBind(_ host: String) -> Bool {
        isReachableBind(host, loopbackInterfaceAddresses: loopbackInterfaceAddressesIfNeeded(host))
    }

    /// `loopbackInterfaceAddresses` are the addresses configured on `lo0` (see `addresses(onInterface:)`), in the
    /// form `normalizedAddress` gives.
    static func isReachableBind(_ host: String, loopbackInterfaceAddresses: Set<String>) -> Bool {
        var h = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        if let zone = h.firstIndex(of: "%") { h = String(h[..<zone]) }
        if h.isEmpty || h == "localhost" || h == "::1" || h.hasPrefix("127.") { return false }
        if h.hasPrefix("::ffff:127.") { return false }
        if let normalized = normalizedAddress(h), normalized != "0.0.0.0", normalized != "::", loopbackInterfaceAddresses.contains(normalized) { return false }
        return true
    }

    /// Reads the interface list only for a host that would otherwise count as reachable.
    private static func loopbackInterfaceAddressesIfNeeded(_ host: String) -> Set<String> {
        let h = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        if h.isEmpty || h == "*" || h == "localhost" || h == "::1" || h.hasPrefix("127.") { return [] }
        return addresses(onInterface: "lo0")
    }

    /// An address in one spelling (`inet_pton` then `inet_ntop`), so `[2001:DB8::1]` and `2001:db8:0::1` compare equal.
    /// An IPv4-mapped IPv6 address is reduced to its IPv4 form. nil when `text` is not an address.
    static func normalizedAddress(_ text: String) -> String? {
        var t = text.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if let zone = t.firstIndex(of: "%") { t = String(t[..<zone]) }
        var v4 = in_addr()
        if inet_pton(AF_INET, t, &v4) == 1 {
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            return inet_ntop(AF_INET, &v4, &buf, socklen_t(buf.count)).map { String(cString: $0) }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, t, &v6) == 1 {
            let isMapped = withUnsafeBytes(of: &v6) { raw in
                raw.prefix(10).allSatisfy { $0 == 0 } && raw[10] == 0xff && raw[11] == 0xff
            }
            if isMapped {
                var mapped = in_addr()
                withUnsafeBytes(of: &v6) { raw in
                    withUnsafeMutableBytes(of: &mapped) { $0.copyMemory(from: UnsafeRawBufferPointer(rebasing: raw[12..<16])) }
                }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                return inet_ntop(AF_INET, &mapped, &buf, socklen_t(buf.count)).map { String(cString: $0) }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            return inet_ntop(AF_INET6, &v6, &buf, socklen_t(buf.count)).map { String(cString: $0) }
        }
        return nil
    }

    /// The IPv4 and IPv6 addresses configured on the interface named `name` (`getifaddrs`), normalized.
    static func addresses(onInterface name: String) -> Set<String> {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var out = Set<String>()
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard String(cString: entry.pointee.ifa_name) == name, let sa = entry.pointee.ifa_addr else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard sa.pointee.sa_family == UInt8(AF_INET) || sa.pointee.sa_family == UInt8(AF_INET6),
                  getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0,
                  let normalized = normalizedAddress(String(cString: host)) else { continue }
            out.insert(normalized)
        }
        return out
    }
}

final class ListeningPortMonitor {
    static let shared = ListeningPortMonitor()

    /// `lsof` を実行できなかった、または異常終了した。`[]`(= 本当にリスナーがない)とは区別する。
    struct ScanFailure: Error, Equatable {
        let reason: String
    }

    /// TCP の待ち受けポートを `lsof` で列挙する。`lsof` を起動できない・シグナルで落ちた・エラー終了して
    /// 何も出さなかった場合は空配列ではなく `ScanFailure` を投げる(呼び出し側が「公開ポートなし」と
    /// 「測れなかった」を取り違えないため)。
    ///
    /// 見えるのはこのプロセスのユーザーが調べられるリスナーだけで、root 所有のもの(リモート悪用の着地点に
    /// なりやすい)は非特権の `lsof` には出ない。特権ヘルパーを持つアプリ本体は `HelperManager` 経由で
    /// 補えるが、この関数自体はそれをしない。
    static let tcpListenArguments = ["-b", "-w", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-n", "-P"]
    static let udpArguments = ["-b", "-w", "+c", "0", "-iUDP", "-n", "-P"]

    func scanListeningPorts(runner: CommandRunner = SystemCommand.run) throws -> [ListeningPortInfo] {
        // stdout と stderr は同時に読む(片方を読み切るまでもう片方が詰まって lsof が止まるのを避ける)。
        // `-w`: `-b` はマウントごとに「avoiding stat」などの注意を stderr に出す。待ち受けが一つもないと終了コード 1 と
        // この注意だけになり、「取れなかった」と読まれて、ポートの防御はその周を丸ごと飛ばしていた(2026-12-21、VM:
        // 待ち受けのない隔離が外れなかった)。`-w` は注意だけを消し、本当のエラーは出たままになる。
        guard let out = runner("/usr/sbin/lsof", Self.tcpListenArguments) else {
            throw ScanFailure(reason: "launch: lsof could not be started")
        }
        return try interpretLsofResult(
            terminationStatus: out.status,
            signaled: out.status == -1,
            stdout: out.stdout,
            stderr: out.stderr
        )
    }

    /// `lsof` の終了結果の解釈(プロセスを起こさず検証できる純粋部分)。
    /// - 終了コード0: 取れた分を返す。
    /// - 終了コード1: stdout が空で stderr も空のときだけ「一致なし = リスナーなし」(lsof はこの形で終わる)。
    ///   stdout が空で stderr に何か出ていれば失敗。stdout に結果があれば、見えない行への警告つきで終わった
    ///   だけなので取れた分を返す。
    /// - それ以外(2, 127, シグナル終了など)は、出力が何であれ失敗として投げる。
    func interpretLsofResult(terminationStatus: Int32, signaled: Bool, stdout: String, stderr: String) throws -> [ListeningPortInfo] {
        if signaled {
            throw ScanFailure(reason: "lsof was terminated by a signal")
        }
        let stdoutEmpty = stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let stderrText = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        switch terminationStatus {
        case 0:
            return parseLsofOutput(stdout)
        case 1:
            if stdoutEmpty {
                if stderrText.isEmpty { return [] }
                throw ScanFailure(reason: "lsof exited 1: \(stderrText.prefix(200))")
            }
            return parseLsofOutput(stdout)
        default:
            throw ScanFailure(reason: "lsof exited \(terminationStatus): \(stderrText.prefix(200))")
        }
    }

    /// `lsof` を止めるまでの秒数。数百 ms から数秒で終わるので、これを超えたものは止まっている。
    static let lsofTimeout: TimeInterval = 20

    /// Bound (non-connected) UDP sockets. Kept separate from
    /// `scanListeningPorts()` so the many TCP-only consumers are unaffected.
    func scanUDPListeners() -> [ListeningPortInfo] {
        // 時間切れ(止まった lsof)は、起動できなかったときと同じ「取れなかった」(空)として返す。
        guard let r = TimedProcess.run("/usr/sbin/lsof", Self.udpArguments, timeout: Self.lsofTimeout), !r.timedOut else { return [] }
        return parseLsofOutput(r.stdoutText, proto: "udp")
    }

    /// The first non-flag argument on a process's command line — usually the
    /// script it's running when the process is an interpreter, e.g. `wsdd`
    /// for `python3 /usr/bin/wsdd --discovery`. Reads `KERN_PROCARGS2` via
    /// `sysctl`, which macOS restricts to the calling user's own processes
    /// (or root): `nil` for another user's process, one that has already
    /// exited, or one with no such argument (inline code, a bare REPL).
    static func firstCommandLineArgument(pid: Int) -> String? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, Int32(pid)]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }

        // Layout: argc (Int32), then the exec path (NUL-terminated) padded
        // with extra NULs to alignment, then argv[0]..argv[argc-1], each
        // NUL-terminated with no further padding, then envp.
        let argc = Int(buffer.withUnsafeBytes { $0.load(as: Int32.self) })
        guard argc > 0 else { return nil }
        var offset = MemoryLayout<Int32>.size
        while offset < size, buffer[offset] != 0 { offset += 1 }
        while offset < size, buffer[offset] == 0 { offset += 1 }

        var args: [String] = []
        var start = offset
        var i = offset
        while i < size, args.count < argc {
            if buffer[i] == 0 {
                args.append(String(decoding: buffer[start..<i], as: UTF8.self))
                start = i + 1
            }
            i += 1
        }

        let inlineFlags: Set<String> = ["-c", "-e", "-E", "-m", "-r", "-R", "-F", "--eval", "--print", "-p", "-i"]
        for arg in args.dropFirst() { // skip argv[0], the interpreter itself
            if inlineFlags.contains(arg) { return nil }
            if arg.hasPrefix("-") { continue }
            return arg
        }
        return nil
    }

    /// `ps -o etime= -p <pid>` — process uptime as macOS's own compact string
    /// (`MM:SS`, `HH:MM:SS`, or `DD-HH:MM:SS`), nil if the pid is gone or
    /// `ps` fails. Shared by the dangerous-port-exposure alert and
    /// `PortAnomalyGuard`'s TCP/UDP notices.
    static func processElapsedTime(pid: Int) -> String? {
        // 5 s: `ps` for one process answers from the kernel's table at once; one that does not is ended with what it started.
        guard let r = TimedProcess.run("/bin/ps", ["-o", "etime=", "-p", "\(pid)"], timeout: Self.psTimeout, outputLimit: 4096), r.succeeded else { return nil }
        let out = r.stdoutText.trimmingCharacters(in: .whitespacesAndNewlines)
        return out.isEmpty ? nil : out
    }

    static let psTimeout: TimeInterval = 5

    func getProcessPath(pid: Int) -> String? {
        // libproc first: no process spawn, so scanning every few seconds stays
        // cheap. Fails for other users' processes; `ps` below covers those.
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        if proc_pidpath(Int32(pid), &buffer, UInt32(buffer.count)) > 0 {
            return String(cString: buffer)
        }
        guard let r = TimedProcess.run("/bin/ps", ["-p", "\(pid)", "-o", "comm="], timeout: Self.psTimeout, outputLimit: 16 * 1024), !r.timedOut else { return nil }
        let output = r.stdoutText.trimmingCharacters(in: .whitespacesAndNewlines)
        return output.isEmpty ? nil : output
    }

    /// Parses `lsof -iTCP -sTCP:LISTEN -n -P` output. `internal` (not `private`)
    /// so the adversarial-input tests can feed it crafted text directly.
    func parseLsofOutput(_ output: String, proto: String = "tcp") -> [ListeningPortInfo] {
        var seenIDs: Set<String> = []
        var results: [ListeningPortInfo] = []
        let lines = output.components(separatedBy: .newlines)

        for line in lines.dropFirst() { // Skip header
            let parts = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            guard parts.count >= 9 else { continue }
            let command = parts[0]
            guard let pid = Int(parts[1]) else { continue }
            let nameField = parts[8] // e.g. "*:8080", "127.0.0.1:3000", "0.0.0.0:22"
            // A connected UDP socket (`a:1->b:2`) is a client, not a listener.
            if nameField.contains("->") { continue }

            if let colonIndex = nameField.lastIndex(of: ":") {
                let hostPart = String(nameField[..<colonIndex])
                let portStr = String(nameField[nameField.index(after: colonIndex)...])
                if let port = Int(portStr) {
                    let isGlobal = hostPart == "*" || hostPart == "0.0.0.0" || hostPart == "::"
                    let uniqueKey = "\(proto):\(command):\(port):\(pid)"
                    if !seenIDs.contains(uniqueKey) {
                        seenIDs.insert(uniqueKey)
                        let path = getProcessPath(pid: pid)
                        results.append(ListeningPortInfo(
                            processName: command,
                            pid: pid,
                            port: port,
                            isGloballyExposed: isGlobal,
                            executablePath: path,
                            bindHost: hostPart,
                            proto: proto
                        ))
                    }
                }
            }
        }
        return results
    }
}

// MARK: - libproc scan (no process spawn) and other users' listeners

extension ListeningPortMonitor {
    /// TCP listeners of every process this user may inspect, straight from
    /// libproc. Measured on this Mac: ~2 ms per scan against ~75 ms for
    /// `lsof -iTCP -sTCP:LISTEN`, with the same listener set. Other users'
    /// processes are not inspectable without root (292 of 773 pids here), so
    /// those come from the helper instead. Empty means "libproc gave nothing"
    /// (the caller falls back to `lsof`), not necessarily "no listeners".
    func scanListeningPortsFast() -> [ListeningPortInfo] {
        Self.recentScan(udp: false) { libprocSockets(udp: false) }
    }

    /// Bound, unconnected UDP sockets, same source and same trade-off.
    func scanUDPListenersFast() -> [ListeningPortInfo] {
        Self.recentScan(udp: true) { libprocSockets(udp: true) }
    }

    /// Several guards ask for this scan at about the same moment (one pass of the reverse-shell scan asks three times, the
    /// port guard, the timeline and the other scans ask on their own timers), and each walks every process and descriptor
    /// (a `sample` of the app showed the walk near the top). A result this young is handed to the next asker; it is short
    /// enough that a listener opened a moment ago is still seen by the scan that follows.
    private static let recentScanLock = NSLock()
    private static var recentScans: [Bool: (at: TimeInterval, result: [ListeningPortInfo])] = [:]
    private static let recentScanLifetime: TimeInterval = 0.3

    private static func recentScan(udp: Bool, _ scan: () -> [ListeningPortInfo]) -> [ListeningPortInfo] {
        recentScanLock.lock()
        if let hit = recentScans[udp], ProcessInfo.processInfo.systemUptime - hit.at < recentScanLifetime {
            recentScanLock.unlock()
            return hit.result
        }
        recentScanLock.unlock()
        let result = scan()
        recentScanLock.lock()
        recentScans[udp] = (ProcessInfo.processInfo.systemUptime, result)
        recentScanLock.unlock()
        return result
    }

    private func libprocSockets(udp: Bool) -> [ListeningPortInfo] {
        var count = proc_listallpids(nil, 0)
        guard count > 0 else { return [] }
        var pids = [Int32](repeating: 0, count: Int(count) + 64)
        count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        guard count > 0 else { return [] }

        var results: [ListeningPortInfo] = []
        var seen: Set<String> = []
        for pid in pids.prefix(Int(count)) where pid > 0 {
            let need = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard need > 0 else { continue }   // not ours to inspect
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(need) / MemoryLayout<proc_fdinfo>.size + 8)
            let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * MemoryLayout<proc_fdinfo>.size))
            guard got > 0 else { continue }

            var name: String?
            var path: String?
            for fd in fds.prefix(Int(got) / MemoryLayout<proc_fdinfo>.size) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
                var si = socket_fdinfo()
                let r = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, Int32(MemoryLayout<socket_fdinfo>.size))
                guard r == Int32(MemoryLayout<socket_fdinfo>.size) else { continue }

                guard let (port, host) = Self.listening(si, udp: udp) else { continue }

                if name == nil {
                    var nameBuf = [CChar](repeating: 0, count: 64)
                    _ = proc_name(pid, &nameBuf, UInt32(nameBuf.count))
                    name = String(cString: nameBuf)
                    var pathBuf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
                    if proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count)) > 0 { path = String(cString: pathBuf) }
                }
                let command = (name?.isEmpty == false ? name : path.map { ($0 as NSString).lastPathComponent }) ?? "unknown"
                let key = "\(udp ? "udp" : "tcp"):\(command):\(port):\(pid):\(host)"
                guard seen.insert(key).inserted else { continue }
                results.append(ListeningPortInfo(
                    processName: command,
                    pid: Int(pid),
                    port: port,
                    isGloballyExposed: host == "*",
                    executablePath: path,
                    bindHost: host,
                    proto: udp ? "udp" : "tcp"
                ))
            }
        }
        return results
    }

    /// 1 つのソケットの情報が待ち受けなら、そのポートとアドレス(`lsof` の書き方)。
    static func listening(_ si: socket_fdinfo, udp: Bool) -> (port: Int, host: String)? {
        let ini: in_sockinfo
        if udp {
            // A bound UDP socket is SOCKINFO_IN; a non-zero foreign port means connected (a client).
            guard si.psi.soi_kind == Int32(SOCKINFO_IN), si.psi.soi_protocol == Int32(IPPROTO_UDP) else { return nil }
            ini = si.psi.soi_proto.pri_in
            guard ini.insi_fport == 0 else { return nil }
        } else {
            guard si.psi.soi_kind == Int32(SOCKINFO_TCP),
                  si.psi.soi_proto.pri_tcp.tcpsi_state == Int32(TSI_S_LISTEN) else { return nil }
            ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
        }
        let port = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport)))
        guard port > 0 else { return nil }
        return (port, bindHost(of: ini))
    }

    /// The address as `lsof` prints it: `*` for a wildcard, `[::1]` for IPv6.
    private static func bindHost(of ini: in_sockinfo) -> String {
        if (ini.insi_vflag & UInt8(INI_IPV6)) != 0 {
            var addr = ini.insi_laddr.ina_6
            if withUnsafeBytes(of: &addr, { $0.allSatisfy { $0 == 0 } }) { return "*" }
            var buf = [CChar](repeating: 0, count: 64)
            inet_ntop(AF_INET6, &addr, &buf, 64)
            return "[" + String(cString: buf) + "]"
        }
        var addr = ini.insi_laddr.ina_46.i46a_addr4
        if addr.s_addr == 0 { return "*" }
        var buf = [CChar](repeating: 0, count: 32)
        inet_ntop(AF_INET, &addr, &buf, 32)
        return String(cString: buf)
    }

    /// `listeners` minus the pids in `ownPids`, the rest marked `otherUser`:
    /// what the helper's `lsof` (root) can see that the app's own scan cannot.
    static func markingOtherUsers(_ listeners: [ListeningPortInfo], excludingPids ownPids: Set<Int>) -> [ListeningPortInfo] {
        listeners
            .filter { !ownPids.contains($0.pid) }
            .map { info in
                var marked = info
                marked.otherUser = true
                return marked
            }
    }

    /// `lsof` text from the helper, reduced to the listeners the app's own scan
    /// could not see. `text` is plain `lsof` output, so the existing parser applies.
    func otherUserListeners(fromHelperLsof text: String, proto: String, excludingPids ownPids: Set<Int>) -> [ListeningPortInfo] {
        Self.markingOtherUsers(parseLsofOutput(text, proto: proto), excludingPids: ownPids)
    }
}

// MARK: - Ports launchd holds for a job (socket activation)

/// The launchd jobs that have launchd itself listen for them (`Sockets` in the job's plist) and start the program
/// when a connection comes. Remote Login is one: launchd (PID 1) holds port 22 for `com.openssh.sshd`, so the
/// listener's owner read as the bare `launchd` and did not say what listens. The counterpart of roamswitch-linux's
/// `name_socket_activated` (`systemd (ssh.socket)`). Used for display only; the port-anomaly baseline keeps the
/// listener's own name and path.
enum LaunchdSocketJobs {
    struct Listener: Equatable {
        let port: Int
        let proto: String
        let label: String
        let disabledInPlist: Bool
        /// The directory the plist was read from ("" when not known).
        var sourceDirectory: String = ""
    }

    static let directories = ["/System/Library/LaunchDaemons", "/Library/LaunchDaemons"]

    /// The TCP/UDP listeners one job plist declares. `SockServiceName` is a service name (`ssh`) or a number;
    /// `SockPathName` (a Unix socket) has no port and is skipped. `SockType` defaults to stream (TCP).
    static func listeners(inPlist plist: [String: Any], directory: String = "", servicePort: (String, String) -> Int? = servicePort) -> [Listener] {
        guard let label = plist["Label"] as? String, let sockets = plist["Sockets"] as? [String: Any] else { return [] }
        let disabled = plist["Disabled"] as? Bool ?? false
        var out: [Listener] = []
        for value in sockets.values {
            let entries: [[String: Any]] = (value as? [[String: Any]]) ?? ((value as? [String: Any]).map { [$0] } ?? [])
            for entry in entries where entry["SockPathName"] == nil {
                let proto = (entry["SockType"] as? String)?.lowercased() == "dgram" ? "udp" : "tcp"
                let service: String?
                if let s = entry["SockServiceName"] as? String { service = s } else if let n = entry["SockServiceName"] as? Int { service = String(n) } else { service = nil }
                guard let service else { continue }
                guard let port = Int(service) ?? servicePort(service, proto), (1...65535).contains(port) else { continue }
                out.append(Listener(port: port, proto: proto, label: label, disabledInPlist: disabled, sourceDirectory: directory))
            }
        }
        return out
    }

    /// `getservbyname` (the system's `/etc/services`): `ssh` → 22.
    static func servicePort(_ name: String, _ proto: String) -> Int? {
        guard let entry = getservbyname(name, proto) else { return nil }
        return Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: entry.pointee.s_port)))
    }

    /// The job for `port`: one whose plist does not disable it wins (an enabled override is not visible without
    /// root, so a plist marked `Disabled`, as Remote Login's is, still counts when nothing else claims the port).
    static func label(forPort port: Int, proto: String, in listeners: [Listener]) -> String? {
        let matching = listeners.filter { $0.port == port && $0.proto == proto }
        return (matching.first { !$0.disabledInPlist } ?? matching.sorted { $0.label < $1.label }.first)?.label
    }

    private static let lock = NSLock()
    private static var cached: [Listener]?

    /// Every job plist in `directories`, read once per process (the directories change only with an install).
    static func installed() -> [Listener] {
        lock.lock()
        defer { lock.unlock() }
        if let cached { return cached }
        var all: [Listener] = []
        let fm = FileManager.default
        for dir in directories {
            for name in ((try? fm.contentsOfDirectory(atPath: dir)) ?? []).sorted() where name.hasSuffix(".plist") {
                guard let data = fm.contents(atPath: dir + "/" + name),
                      let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { continue }
                all += listeners(inPlist: plist, directory: dir)
            }
        }
        cached = all
        return all
    }

    /// `launchd (com.openssh.sshd)` for a port launchd (PID 1) holds for a job; nil when the listener is not launchd's
    /// or no job declares the port.
    static func ownerName(processName: String, pid: Int, port: Int, proto: String, listeners: () -> [Listener] = installed) -> String? {
        guard pid == 1, processName == "launchd" else { return nil }
        return label(forPort: port, proto: proto, in: listeners()).map { "launchd (\($0))" }
    }

    // MARK: Apple's sharing services

    /// The SIP-protected directory Apple's own job plists are in; a plist here cannot be written by an app.
    static let appleDirectory = "/System/Library/LaunchDaemons"

    /// The services System Settings turns on that launchd listens for, by job label (Remote Login, File Sharing,
    /// Screen Sharing, legacy AFP, Remote Apple Events, Printer Sharing) and the name System Settings gives them.
    static let appleSharingServices: [String: String] = [
        "com.openssh.sshd": "リモートログイン",
        "com.apple.smbd": "ファイル共有",
        "com.apple.screensharing": "画面共有",
        "com.apple.AppleFileServer": "ファイル共有(AFP)",
        "com.apple.AEServer": "リモートAppleイベント",
        "org.cups.cupsd": "プリンタ共有",
    ]

    /// The job label when this listener is one of Apple's sharing services: the owner is launchd itself (PID 1, `/sbin/launchd`),
    /// the port is declared by a job of the list above, and every plist that declares it is in the SIP-protected
    /// `appleDirectory`. A plist of the same port under `/Library/LaunchDaemons` (an app can write one) makes it nil, as
    /// does any other label, so such a listener is judged like any unknown program.
    static func verifiedAppleSharingLabel(processName: String, pid: Int, executablePath: String?, port: Int, proto: String,
                                          listeners: () -> [Listener] = installed) -> String? {
        guard pid == 1, processName == "launchd", executablePath == "/sbin/launchd" else { return nil }
        let matching = listeners().filter { $0.port == port && $0.proto == proto }
        guard !matching.isEmpty, matching.allSatisfy({ $0.sourceDirectory == appleDirectory && appleSharingServices[$0.label] != nil }) else { return nil }
        return label(forPort: port, proto: proto, in: matching)
    }
}
