#if os(macOS)
import Darwin

/// Reads the kernel socket table in-process (`net.inet.{tcp,udp}.pcblist_n`), as netstat does.
/// Verified 2026-11-28 on macOS 27.2: from an app bundle this returns every socket and PID without root,
/// while a spawned netstat is blanked. Record offsets were measured from live dumps
/// (pcblist_n dumps on macOS 27.2); the structs (xinpcb_n etc.) are private, not in the SDK.
public enum KernelPCB {
    enum Kind: UInt32 { case socket = 0x01, inpcb = 0x10, tcpcb = 0x20 }
    enum Off {
        static let fport = 16, lport = 18, vflag = 44, faddr = 48, laddr = 64 // xinpcb_n (packed)
        static let uid = 64, pid = 68                                       // xsocket_n
        static let tcpState = 36                                            // xtcpcb_n
    }

    public static func collect() -> [SocketRow]? {
        guard let tcp = fetch("net.inet.tcp.pcblist_n"), let udp = fetch("net.inet.udp.pcblist_n") else { return nil }
        let rows = parse(tcp, proto: .tcp) + parse(udp, proto: .udp)
        return rows.isEmpty ? nil : rows // an empty table means the kernel filtered it for this caller
    }

    static func fetch(_ name: String) -> [UInt8]? {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: size + 16_384) // headroom: sockets appear between the two calls
        size = buf.count
        guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return nil }
        return Array(buf.prefix(size))
    }

    /// Walks xinpgen → [xinpcb_n, xsocket_n, …, (xtcpcb_n)]* → xinpgen. Each record is 8-byte aligned.
    static func parse(_ b: [UInt8], proto: Proto) -> [SocketRow] {
        func u32(_ o: Int) -> UInt32 { b.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: o, as: UInt32.self) } }
        func be16(_ o: Int) -> Int { Int(b[o]) << 8 | Int(b[o + 1]) }
        guard b.count >= 8 else { return [] }

        var rows: [SocketRow] = []
        var pending: SocketRow?
        func flush() { if let p = pending, p.localPort > 0 { rows.append(p) }; pending = nil }

        var off = Int(u32(0))
        while off + 8 <= b.count {
            let len = Int(u32(off))
            guard len > 8, off + len <= b.count else { break } // trailing xinpgen or truncation
            switch Kind(rawValue: u32(off + 4)) {
            case .inpcb? where len >= Off.laddr + 16:
                flush()
                let vflag = b[off + Off.vflag]
                let v6 = vflag & 0x2 != 0
                let fport = be16(off + Off.fport)
                let remote = address(b, off + Off.faddr, v6: v6)
                let unconnected = fport == 0 && remote == "*"
                pending = SocketRow(proto: proto, family: v6 ? (vflag & 0x1 != 0 ? "46" : "6") : "4",
                                    localHost: address(b, off + Off.laddr, v6: v6), localPort: be16(off + Off.lport),
                                    remoteHost: unconnected ? "*" : remote, remotePort: unconnected ? nil : fport,
                                    state: "", pid: nil, process: nil)
            case .socket? where len >= Off.pid + 4:
                let pid = Int32(bitPattern: u32(off + Off.pid))
                if pid > 0 { pending?.pid = pid }
            case .tcpcb? where len >= Off.tcpState + 4:
                let st = Int(Int32(bitPattern: u32(off + Off.tcpState)))
                pending?.state = LibprocSockets.tcpStates.indices.contains(st) ? LibprocSockets.tcpStates[st] : "UNKNOWN"
            default:
                break
            }
            off += (len + 7) & ~7
        }
        flush()
        return rows
    }

    /// 16-byte address union: in6_addr, or IPv4 in the last 4 bytes. Unspecified → "*" (netstat's notation).
    static func address(_ b: [UInt8], _ o: Int, v6: Bool) -> String {
        let bytes = Array(b[(v6 ? o : o + 12)..<(o + 16)])
        if bytes.allSatisfy({ $0 == 0 }) { return "*" }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let ok = bytes.withUnsafeBytes { inet_ntop(v6 ? AF_INET6 : AF_INET, $0.baseAddress!, &buf, socklen_t(buf.count)) != nil }
        return ok ? buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) } : "?"
    }
}
#endif
