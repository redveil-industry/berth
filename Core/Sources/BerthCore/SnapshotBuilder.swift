import Foundation

public struct BuildOptions: Sendable {
    /// Ports configured at startup. `nil` = don't emit free entries.
    public var configuredPorts: [Int]?
    public var includeConnections: Bool
    public var platform: Platform

    public init(configuredPorts: [Int]? = nil, includeConnections: Bool = false, platform: Platform = .macos) {
        self.configuredPorts = configuredPorts; self.includeConnections = includeConnections; self.platform = platform
    }
}

/// Turns raw sockets + container mappings into UI entries (ARCHITECTURE §3.1, §3.8).
public enum SnapshotBuilder {
    public static let proxyProcesses = ["com.docker.backend", "com.docker.vpnkit", "vpnkit-bridge", "docker-proxy",
                                        "gvproxy", "OrbStack Helper", "rootlessport", "conmon"]

    static func isProxy(_ name: String?) -> Bool {
        guard let n = name else { return false }
        return proxyProcesses.contains { $0 == n || (n.count == 16 && $0.hasPrefix(n)) }
    }

    public static func build(rows: [SocketRow], published: [PublishedPort] = [], processes: [Int32: ProcInfo] = [:],
                             signatures: [String: Signature] = [:], kb: KnowledgeBase, options: BuildOptions) -> [PortEntry] {
        var shortName: [Int32: String] = [:]
        for r in rows { if let p = r.pid, let n = r.process, shortName[p] == nil { shortName[p] = n } }

        // Listeners: one entry per (port, proto).
        var byID: [String: Int] = [:]
        var entries: [PortEntry] = []
        for r in rows where r.isListen {
            let id = "listen:\(r.proto.rawValue):\(r.localPort)"
            let i = byID[id] ?? { entries.append(PortEntry(id: id, port: r.localPort, proto: r.proto, kind: .listen)); byID[id] = entries.count - 1; return entries.count - 1 }()
            if !entries[i].binds.contains(r.localHost) { entries[i].binds.append(r.localHost) }
            if let p = r.pid, !entries[i].pids.contains(p) { entries[i].pids.append(p) }
        }
        for i in entries.indices {
            entries[i].pids.sort()
            entries[i].reach = entries[i].binds.map(Reach.classify).max() ?? .local
            if let p = entries[i].pid {
                entries[i].proc = processes[p]
                entries[i].process = processes[p]?.name ?? shortName[p]
            }
        }

        // Containers: attach to the proxy's socket, else stand alone as "published".
        var groups: [(Int, Proto, [PublishedPort])] = []
        for p in published {
            if let g = groups.firstIndex(where: { $0.0 == p.hostPort && $0.1 == p.proto }) { groups[g].2.append(p) }
            else { groups.append((p.hostPort, p.proto, [p])) }
        }
        for (port, proto, items) in groups {
            let first = items[0]
            if let i = entries.firstIndex(where: { $0.port == port && $0.proto == proto &&
                ($0.pids.isEmpty || isProxy($0.process) || isProxy($0.pid.flatMap { shortName[$0] })) }) {
                entries[i].container = first.display
                entries[i].containerPort = first.containerPort
            } else {
                var e = PortEntry(id: "published:\(proto.rawValue):\(port)", port: port, proto: proto, kind: .published)
                e.binds = items.map(\.hostIP).reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
                e.reach = e.binds.map(Reach.classify).max() ?? .all
                e.container = first.display
                e.containerPort = first.containerPort
                e.process = first.runtime
                entries.append(e)
            }
        }

        for i in entries.indices { classify(&entries[i], signatures: signatures, kb: kb, platform: options.platform) }

        if let configured = options.configuredPorts {
            let used = Set(entries.map(\.port))
            for p in configured where !used.contains(p) {
                var e = PortEntry(id: "free:\(p)", port: p, proto: .tcp, kind: .listen)
                e.status = .free
                e.info = kb.lookup(process: nil, port: p, proto: .tcp)
                e.verdictMessage = "Nothing is listening. The port is available."
                entries.append(e)
            }
        }

        if options.includeConnections {
            for r in rows where r.isConnection {
                var e = PortEntry(id: "conn:\(r.proto.rawValue):\(r.localHost):\(r.localPort):\(r.remoteHost):\(r.remotePort ?? 0):\(r.pid ?? -1)",
                                  port: r.localPort, proto: r.proto, kind: .connection)
                e.binds = [r.localHost]
                e.reach = Reach.classify(r.localHost)
                e.pids = r.pid.map { [$0] } ?? []
                e.proc = r.pid.flatMap { processes[$0] }
                e.process = e.proc?.name ?? r.process
                e.remoteHost = r.remoteHost; e.remotePort = r.remotePort
                e.state = r.state.isEmpty ? nil : r.state
                e.rx = r.rx; e.tx = r.tx
                e.info = r.remotePort.flatMap { kb.lookup(process: nil, port: $0, proto: r.proto) } // describes the remote service
                e.status = options.platform.status(pid: e.pid, uid: e.proc?.uid, path: e.proc?.path, process: e.process, kb: kb)
                e.verdictMessage = "Outgoing connection. Its local port is ephemeral."
                entries.append(e)
            }
        }

        let kindOrder: [Kind: Int] = [.listen: 0, .published: 1, .connection: 2]
        return entries.sorted { ($0.port, $0.proto.rawValue, kindOrder[$0.kind]!, $0.id) < ($1.port, $1.proto.rawValue, kindOrder[$1.kind]!, $1.id) }
    }

    static func classify(_ e: inout PortEntry, signatures: [String: Signature], kb: KnowledgeBase, platform: Platform) {
        // Containers are described by their container port (5433→5432 is PostgreSQL), not by the proxy process.
        e.info = e.container != nil
            ? kb.lookup(process: nil, port: e.containerPort ?? e.port, proto: e.proto)
            : kb.lookup(process: e.process, port: e.port, proto: e.proto)
        e.signature = e.container == nil ? e.proc?.path.flatMap { signatures[$0] } : nil
        e.score = Risk.score(base: e.info?.risk ?? 2, reach: e.reach, signature: e.signature)
        e.level = Risk.level(e.score)
        e.status = e.kind == .published ? .occupied
            : platform.status(pid: e.pid, uid: e.proc?.uid, path: e.proc?.path, process: e.process, kb: kb)
        (e.verdict, e.verdictMessage) = Risk.verdict(info: e.info, reach: e.reach, level: e.level)
    }

    /// §3.7
    public static func exposed(_ entries: [PortEntry]) -> [PortEntry] {
        entries.filter { $0.kind != .connection && $0.status != .free && $0.reach >= .network }
            .sorted { $0.score != $1.score ? $0.score > $1.score : $0.port < $1.port }
    }
}
