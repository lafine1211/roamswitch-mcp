// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.19 (build 255).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Darwin

/// 動いているプロセスの、親、持ち主、開始時刻、端末、状態。
///
/// `proc_pidinfo(PROC_PIDTBSDINFO)` は、一般の権限ではほかの利用者(root を含む)のプロセスを読めない。`sysctl(KERN_PROC_PID)` なら読める。
enum ProcessTableRead {
    /// ゾンビ(`SZOMB`)。終わったプロセスとして扱う。
    private static let zombie: Int8 = 5

    /// `proc_pidinfo` で読み、読めなければ `sysctl` で読む。どちらでも読めないか、もう終わっていれば nil。
    /// `sysctl` で読んだときに入るのは、pid、親の pid、プロセスグループ、実効と実の uid、開始時刻、端末、状態、名前だけ。
    static func info(pid: Int32) -> proc_bsdinfo? {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size { return info }
        return infoFromSysctl(pid: pid)
    }

    static func infoFromSysctl(pid: Int32) -> proc_bsdinfo? {
        guard pid > 0 else { return nil }
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var k = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        guard sysctl(&mib, 4, &k, &size, nil, 0) == 0, size > 0, k.kp_proc.p_pid == pid, k.kp_proc.p_stat != zombie else { return nil }
        let started = k.kp_proc.p_un.__p_starttime
        guard started.tv_sec > 0 else { return nil }
        var info = proc_bsdinfo()
        info.pbi_pid = UInt32(bitPattern: pid)
        info.pbi_ppid = UInt32(bitPattern: k.kp_eproc.e_ppid)
        info.pbi_pgid = UInt32(bitPattern: k.kp_eproc.e_pgid)
        info.pbi_uid = k.kp_eproc.e_ucred.cr_uid
        info.pbi_ruid = k.kp_eproc.e_pcred.p_ruid
        info.pbi_start_tvsec = UInt64(started.tv_sec)
        info.pbi_start_tvusec = UInt64(started.tv_usec)
        info.pbi_status = UInt32(k.kp_proc.p_stat)
        info.e_tdev = UInt32(bitPattern: k.kp_eproc.e_tdev)
        withUnsafeBytes(of: k.kp_proc.p_comm) { from in
            withUnsafeMutableBytes(of: &info.pbi_comm) { to in to.copyMemory(from: UnsafeRawBufferPointer(rebasing: from.prefix(to.count - 1))) }
        }
        return info
    }
}
