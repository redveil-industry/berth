#if os(macOS)
import Darwin

/// Per-process socket enumeration via libproc (what lsof does). Sees our own processes, or all of them as root.
/// Fallback for when netstat returns an empty table (ARCHITECTURE §2, §5).
public enum LibprocSockets {
    static let tcpStates = ["CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "CLOSE_WAIT",
                            "FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT"]

    public static func collect() -> MacCollector.Sockets {
        let n = proc_listallpids(nil, 0)
        var pids = [pid_t](repeating: 0, count: Int(max(n, 0)) + 128)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        var rows: [SocketRow] = []
        var seen = Set<String>()
        var hidden = 0
        for pid in pids.prefix(Int(max(count, 0))).sorted() where pid > 0 {
            let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard size > 0 else { if errno == EPERM { hidden += 1 }; continue }
            let stride = MemoryLayout<proc_fdinfo>.stride
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / stride)
            let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, size)
            guard got > 0 else { if errno == EPERM { hidden += 1 }; continue }
            for fd in fds.prefix(Int(got) / stride) where fd.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
                guard let row = socketRow(pid: pid, fd: fd.proc_fd) else { continue }
                let key = "\(row.proto)|\(row.family)|\(row.localHost).\(row.localPort)|\(row.remoteHost).\(row.remotePort ?? 0)"
                if seen.insert(key).inserted { rows.append(row) } // forked children share sockets; lowest PID wins
            }
        }
        return MacCollector.Sockets(rows: rows, source: .perProcess, hiddenProcesses: hidden)
    }

    static func socketRow(pid: pid_t, fd: Int32) -> SocketRow? {
        var si = socket_fdinfo()
        let size = Int32(MemoryLayout<socket_fdinfo>.size)
        guard proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &si, size) == size else { return nil }
        let s = si.psi
        guard s.soi_family == AF_INET || s.soi_family == AF_INET6 else { return nil }
        let ini: in_sockinfo, proto: Proto, state: String
        switch Int(s.soi_kind) {
        case SOCKINFO_TCP:
            ini = s.soi_proto.pri_tcp.tcpsi_ini
            proto = .tcp
            let st = Int(s.soi_proto.pri_tcp.tcpsi_state)
            state = tcpStates.indices.contains(st) ? tcpStates[st] : "UNKNOWN"
        case SOCKINFO_IN where s.soi_protocol == IPPROTO_UDP:
            ini = s.soi_proto.pri_in
            proto = .udp
            state = ""
        default:
            return nil
        }
        let lport = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport)))
        let fport = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport)))
        guard lport > 0 else { return nil }
        let v6 = ini.insi_vflag & UInt8(INI_IPV6) != 0
        let family = v6 ? (ini.insi_vflag & UInt8(INI_IPV4) != 0 ? "46" : "6") : "4"
        let local = address(ini.insi_laddr, v6: v6)
        let remote = address(ini.insi_faddr, v6: v6)
        let unconnected = fport == 0 && (remote == "0.0.0.0" || remote == "::")
        return SocketRow(proto: proto, family: family, localHost: local, localPort: lport,
                         remoteHost: unconnected ? "*" : remote, remotePort: unconnected ? nil : fport,
                         state: state, pid: pid, process: nil)
    }

    /// The address unions are distinct anonymous types per field, so read their raw bytes:
    /// in6_addr for IPv6, else the IPv4 address in the last 4 bytes (in4in6_addr).
    static func address<T>(_ a: T, v6: Bool) -> String {
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let ok = withUnsafeBytes(of: a) { raw in
            inet_ntop(v6 ? AF_INET6 : AF_INET, raw.baseAddress! + (v6 ? 0 : 12), &buf, socklen_t(buf.count)) != nil
        }
        return ok ? buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) } : "?"
    }
}
#endif
