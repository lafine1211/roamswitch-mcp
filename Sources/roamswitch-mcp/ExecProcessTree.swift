// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

/// One process in a reconstructed tree. `depth` is negative for ancestors
/// (-1 = parent), 0 for the queried process, positive for descendants.
public struct ExecProcessNode: Codable, Equatable {
    public var pid: Int32
    public var ppid: Int32
    public var depth: Int
    public var time: Double
    public var path: String
    public var args: [String]?
    public var signingID: String?
    public var teamID: String?
    public var signature: ExecSignatureClass
}

public struct ExecProcessTree: Codable, Equatable {
    /// Root-most ancestor first, ending with the queried process's parent.
    public var ancestors: [ExecProcessNode]
    public var node: ExecProcessNode?
    /// Breadth-first order.
    public var descendants: [ExecProcessNode]
    public var truncated: Bool
}

/// Mac の起動をまたいだ記録の取り違えを防ぐ。プロセス番号は起動のたびに小さい番号から振り直されるので、前の起動の記録の番号は、
/// いま同じ番号を持つプロセスとは関係がない。
public enum ExecBoot {
    /// この Mac が起動した時刻(`kern.boottime`)。読めないときは nil。
    public static func time() -> Double? {
        var tv = timeval()
        var size = MemoryLayout<timeval>.size
        guard sysctlbyname("kern.boottime", &tv, &size, nil, 0) == 0, tv.tv_sec > 0 else { return nil }
        return Double(tv.tv_sec) + Double(tv.tv_usec) / 1_000_000
    }

    /// 2 つの時刻が、今回の起動の前と後に分かれていない。起動の時刻が分からないときは分けない。
    public static func same(_ a: Double, _ b: Double, boot: Double?) -> Bool {
        guard let boot else { return true }
        return (a >= boot) == (b >= boot)
    }
}

/// Rebuilds a process tree from recorded exec/fork events. Pure and
/// order-independent. Only what the recorder actually saw is known: a process
/// that started before recording began has no node (the chain just stops).
public enum ExecProcessTreeBuilder {
    public static func build(records: [ExecEventRecord], pid: Int32, at: Double? = nil, boot: Double? = ExecBoot.time(),
                             maxAncestors: Int = 16, maxNodes: Int = 200) -> ExecProcessTree {
        // Incarnations: fork/exec lines only. For a pid, exec supersedes the
        // fork line that came just before it (same process, new image).
        // A repeat line of the log stands for several processes: each run is one.
        let procs = ExecRepeat.expandAll(records).filter { $0.kind == "exec" || $0.kind == "fork" }.sorted { $0.time < $1.time }
        var byPid: [Int32: [ExecEventRecord]] = [:]
        var byPpid: [Int32: [ExecEventRecord]] = [:]
        // Exits mark where one holder of a pid ends: the number is handed to another process afterwards.
        var exitsByPid: [Int32: [Double]] = [:]
        for r in records where r.kind == "exit" { exitsByPid[r.pid, default: []].append(r.time) }
        for r in procs {
            byPid[r.pid, default: []].append(r)
            byPpid[r.ppid, default: []].append(r)
        }

        func latest(pid p: Int32, notAfter t: Double?) -> ExecEventRecord? {
            guard let list = byPid[p] else { return nil }
            let eligible = t.map { limit in list.filter { $0.time <= limit } } ?? list
            // 番号の持ち主は、起動をまたがない。基準の時刻がないときは、いちばん新しい記録の側だけを見る。
            guard let base = t ?? eligible.last?.time else { return nil }
            let sameBoot = eligible.filter { ExecBoot.same($0.time, base, boot: boot) }
            // Prefer the newest exec (final image), else the newest fork.
            return sameBoot.last(where: { $0.kind == "exec" }) ?? sameBoot.last
        }
        /// The final image of the process that `first` (its first record) started: the last exec of that number up to the point
        /// where the number changes hands (the process's own exit, or a later fork that is handed the same number). A pid is
        /// reused, so "the newest record of this pid" can be an unrelated process that started long after.
        func finalImage(of first: ExecEventRecord) -> ExecEventRecord {
            guard let list = byPid[first.pid] else { return first }
            let after = list.filter { ($0.time, $0.seq) > (first.time, first.seq) && ExecBoot.same($0.time, first.time, boot: boot) }
            let nextFork = after.first(where: { $0.kind == "fork" })?.time
            let exit = exitsByPid[first.pid]?.filter { $0 >= first.time }.min()
            let mine = after.filter { r in
                if let f = nextFork, r.time >= f { return false }
                if let e = exit, r.time > e { return false }
                return true
            }
            return mine.last(where: { $0.kind == "exec" }) ?? (first.kind == "fork" ? first : (mine.last ?? first))
        }
        func node(_ r: ExecEventRecord, depth: Int) -> ExecProcessNode {
            ExecProcessNode(pid: r.pid, ppid: r.ppid, depth: depth, time: r.time, path: r.path, args: r.args,
                            signingID: r.signingID, teamID: r.teamID, signature: r.signatureClass)
        }

        guard let start = latest(pid: pid, notAfter: at) else {
            return ExecProcessTree(ancestors: [], node: nil, descendants: [], truncated: false)
        }

        var ancestors: [ExecProcessNode] = []
        var seen: Set<Int32> = [start.pid]
        var cur = start
        var truncated = false
        while cur.ppid > 0, ancestors.count < maxAncestors {
            guard !seen.contains(cur.ppid), let p = latest(pid: cur.ppid, notAfter: cur.time) else { break }
            // The parent's number was handed to another process before this one started: this record is not its parent.
            if let exits = exitsByPid[p.pid], exits.contains(where: { $0 >= p.time && $0 < cur.time }) { break }
            seen.insert(p.pid)
            ancestors.append(node(p, depth: -(ancestors.count + 1)))
            cur = p
        }
        if cur.ppid > 0, ancestors.count >= maxAncestors { truncated = true }
        ancestors.reverse()

        var descendants: [ExecProcessNode] = []
        var queue: [(ExecEventRecord, Int)] = [(start, 0)]
        var visited: Set<Int32> = [start.pid]
        var qi = 0
        bfs: while qi < queue.count {
            let (parent, depth) = queue[qi]
            qi += 1
            let kids = (byPpid[parent.pid] ?? []).filter {
                $0.time >= parent.time && $0.pid != parent.pid && ExecBoot.same($0.time, parent.time, boot: boot)
            }
            // One entry per child pid: first sighting time, final (exec) image.
            var seenKids: Set<Int32> = []
            for k in kids where !seenKids.contains(k.pid) {
                seenKids.insert(k.pid)
                guard !visited.contains(k.pid) else { continue }
                let final = finalImage(of: k)
                visited.insert(k.pid)
                if descendants.count >= maxNodes { truncated = true; break bfs }
                descendants.append(node(final, depth: depth + 1))
                queue.append((final, depth + 1))
            }
        }
        return ExecProcessTree(ancestors: ancestors, node: node(start, depth: 0), descendants: descendants, truncated: truncated)
    }
}
