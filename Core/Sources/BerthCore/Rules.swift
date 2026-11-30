import Foundation

// ARCHITECTURE §3 — the contract. Golden cases: shared/fixtures/expected.json.

public extension Reach {
    /// §3.2. IPv6 is classified by its first hextet so netstat's truncated addresses still classify.
    static func classify(_ raw: String) -> Reach {
        var h = raw.trimmingCharacters(in: .whitespaces).lowercased()
        h = h.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if let zone = h.firstIndex(of: "%") { h = String(h[..<zone]) }
        if h.isEmpty || h == "*" || h == "0.0.0.0" || h == "::" { return .all }
        if h == "localhost" || h == "::1" { return .local }
        if h.hasPrefix("::ffff:"), h.contains(".") { return classify(String(h.dropFirst(7))) }
        if h.contains(":") {
            let first = h.split(separator: ":", omittingEmptySubsequences: false).first ?? ""
            let v = Int(first, radix: 16) ?? 0
            return (v & 0xffc0 == 0xfe80 || v & 0xfe00 == 0xfc00) ? .network : .public
        }
        let o = h.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4 else { return .public }
        switch (o[0], o[1]) {
        case (127, _): return .local
        case (10, _), (172, 16...31), (192, 168), (169, 254), (100, 64...127): return .network
        default: return .public
        }
    }
}

public enum PortSpec {
    public struct Invalid: Error, LocalizedError {
        public let token: String
        public var errorDescription: String? { "Invalid port or range: “\(token)”. Use e.g. 3000-3005, 8080." }
    }
    public static let maxPorts = 4096

    /// §3.9: "3000-3005, 8080 9000" → sorted unique ports.
    public static func parse(_ spec: String) throws -> [Int] {
        var out = Set<Int>()
        for token in spec.split(whereSeparator: { $0 == "," || $0.isWhitespace }) {
            let bounds = token.split(separator: "-", omittingEmptySubsequences: false)
            guard (1...2).contains(bounds.count),
                  let lo = Int(bounds[0]), let hi = Int(bounds[bounds.count - 1]),
                  (1...65535).contains(lo), (1...65535).contains(hi), lo <= hi
            else { throw Invalid(token: String(token)) }
            out.formUnion(lo...hi)
            if out.count > maxPorts { throw Invalid(token: String(token)) }
        }
        return out.sorted()
    }

    public static func format(_ ports: [Int]) -> String {
        var parts: [String] = []
        var i = 0
        while i < ports.count {
            var j = i
            while j + 1 < ports.count, ports[j + 1] == ports[j] + 1 { j += 1 }
            parts.append(j - i >= 2 ? "\(ports[i])-\(ports[j])" : (i...j).map { String(ports[$0]) }.joined(separator: ", "))
            i = j + 1
        }
        return parts.joined(separator: ", ")
    }
}

public enum Risk {
    /// §3.5 — integer arithmetic only, so Swift and Python agree exactly.
    public static func score(base: Int, reach: Reach, signature: Signature?) -> Int {
        let factor = [20, 70, 100, 100][reach.rawValue]
        var s = base * 20 * factor / 100
        switch signature {
        case .unsigned?, .adhoc?: if reach >= .network { s += 15 }
        case .apple?: s -= 10
        default: break
        }
        return min(max(s, 0), 100)
    }

    public static func level(_ score: Int) -> Level {
        switch score {
        case 60...: .high
        case 35...: .medium
        case 1...: .low
        default: .info
        }
    }

    /// §3.6, first match wins.
    public static func verdict(info: PortInfo?, reach: Reach, level: Level) -> (Verdict, String) {
        if reach == .local { return (.ok, "Only reachable from this machine.") }
        if let info, info.expected == true { return (.expected, info.advice) }
        if level == .high { return (.close, info?.advice ?? "Bind it to 127.0.0.1 or block it in the firewall.") }
        guard let info else { return (.review, "Unknown service reachable from other machines. Identify it before trusting it.") }
        if level == .medium { return (.review, info.advice) }
        return (.ok, info.advice)
    }
}

public struct KnowledgeBase: Decodable, Sendable {
    public var version: Int
    public var common: [Int]
    public var ports: [String: PortInfo]
    public var processes: [String: PortInfo]

    private var index: [String: PortInfo] = [:]
    private var sortedKeys: [String] = []

    enum CodingKeys: String, CodingKey { case version, common, ports, processes }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        common = try c.decode([Int].self, forKey: .common)
        ports = try c.decode([String: PortInfo].self, forKey: .ports)
        processes = try c.decode([String: PortInfo].self, forKey: .processes)
        index = Dictionary(processes.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
        sortedKeys = index.keys.sorted()
    }

    public static func load(_ data: Data) throws -> KnowledgeBase { try JSONDecoder().decode(KnowledgeBase.self, from: data) }

    public func processEntry(_ name: String?) -> PortInfo? {
        guard let n = name?.lowercased(), !n.isEmpty else { return nil }
        if let e = index[n] { return e }
        guard n.count == 16 else { return nil } // netstat truncates names to 16 chars
        return sortedKeys.first(where: { $0.hasPrefix(n) }).flatMap { index[$0] }
    }

    public func portEntry(_ port: Int, _ proto: Proto) -> PortInfo? {
        guard let e = ports[String(port)] else { return nil }
        let p = e.proto ?? "tcp"
        return (p == "both" || p == proto.rawValue) ? e : nil
    }

    /// §3.4
    public func lookup(process: String?, port: Int, proto: Proto) -> PortInfo? {
        if let p = processEntry(process) {
            if let sub = p.ports?[String(port)] { return sub }
            if p.deferToPort == true, let pe = portEntry(port, proto) { return pe }
            return p
        }
        return portEntry(port, proto)
    }
}

public enum Platform: Sendable {
    case macos, linux
    public var systemUIDMax: Int { self == .macos ? 500 : 1000 }
    public static let systemPrefixes = ["/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/Library/Apple/", "/usr/lib/systemd/", "/lib/systemd/"]

    /// §3.3 (free is decided by the builder).
    public func status(pid: Int32?, uid: Int?, path: String?, process: String?, kb: KnowledgeBase) -> Status {
        if pid == 1 { return .system }
        if let uid, uid < systemUIDMax { return .system }
        if let path, Self.systemPrefixes.contains(where: path.hasPrefix) { return .system }
        if kb.processEntry(process)?.system == true { return .system }
        return .occupied
    }
}
