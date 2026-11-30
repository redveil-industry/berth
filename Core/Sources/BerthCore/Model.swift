import Foundation

public enum Proto: String, Codable, Sendable, CaseIterable, Comparable {
    case tcp, udp
    public static func < (a: Proto, b: Proto) -> Bool { a.rawValue < b.rawValue }
}

/// Bind scope (ARCHITECTURE §3.2). Not proven reachability.
public enum Reach: Int, Sendable, Comparable, CaseIterable {
    case local = 0, network, `public`, all
    public static func < (a: Reach, b: Reach) -> Bool { a.rawValue < b.rawValue }
    public var key: String { ["local", "network", "public", "all"][rawValue] }
    public var label: String { ["This machine", "Your network", "Public address", "All interfaces"][rawValue] }
    public init?(key: String) {
        guard let r = Reach.allCases.first(where: { $0.key == key }) else { return nil }
        self = r
    }
}

public enum Status: String, Sendable, CaseIterable { case free, occupied, system }
public enum Kind: String, Sendable { case listen, connection, published }

public enum Level: Int, Sendable, Comparable {
    case info = 0, low, medium, high
    public static func < (a: Level, b: Level) -> Bool { a.rawValue < b.rawValue }
    public var key: String { ["info", "low", "medium", "high"][rawValue] }
}

public enum Verdict: String, Sendable { case ok, expected, review, close }

public enum Signature: Hashable, Sendable {
    case apple, team(String), adhoc, unsigned

    public init?(key: String?) {
        switch key {
        case nil: return nil
        case "apple": self = .apple
        case "adhoc": self = .adhoc
        case "unsigned": self = .unsigned
        case let k? where k.hasPrefix("team:"): self = .team(String(k.dropFirst(5)))
        default: return nil
        }
    }

    public var label: String {
        switch self {
        case .apple: "Signed by Apple"
        case .team(let t): "Developer ID · \(t)"
        case .adhoc: "Ad-hoc signed (no developer identity)"
        case .unsigned: "Unsigned"
        }
    }
}

/// One knowledge-base entry (`shared/ports.json`).
public struct PortInfo: Decodable, Hashable, Sendable {
    public var name: String
    public var purpose: String
    public var risk: Int
    public var advice: String
    public var proto: String?
    public var expected: Bool?
    public var system: Bool?
    public var deferToPort: Bool?
    public var ports: [String: PortInfo]?

    enum CodingKeys: String, CodingKey {
        case name, purpose, risk, advice, proto, expected, system, ports
        case deferToPort = "defer_to_port"
    }
}

/// One socket as reported by the kernel (netstat row on macOS).
public struct SocketRow: Hashable, Sendable {
    public var proto: Proto
    public var family: String
    public var localHost: String
    public var localPort: Int
    public var remoteHost: String
    public var remotePort: Int?
    public var state: String
    public var pid: Int32?
    public var process: String?
    public var rx: Int64 = 0
    public var tx: Int64 = 0

    public init(proto: Proto, family: String = "4", localHost: String, localPort: Int, remoteHost: String = "*",
                remotePort: Int? = nil, state: String = "LISTEN", pid: Int32?, process: String?, rx: Int64 = 0, tx: Int64 = 0) {
        self.proto = proto; self.family = family; self.localHost = localHost; self.localPort = localPort
        self.remoteHost = remoteHost; self.remotePort = remotePort; self.state = state
        self.pid = pid; self.process = process; self.rx = rx; self.tx = tx
    }

    /// ARCHITECTURE §3.1
    public var isListen: Bool { proto == .tcp ? state == "LISTEN" : remoteHost == "*" }
    public var isConnection: Bool { !isListen && state != "TIME_WAIT" && state != "CLOSED" }
}

/// A container-published host port (§3.8).
public struct PublishedPort: Hashable, Sendable {
    public var runtime: String
    public var name: String
    public var image: String
    public var hostIP: String
    public var hostPort: Int
    public var containerPort: Int
    public var proto: Proto
    public var display: String { "\(name) (\(image))" }
}

/// What the resolver knows about a PID.
public struct ProcInfo: Hashable, Sendable {
    public var pid: Int32
    public var uid: Int
    public var user: String?
    public var path: String?
    public var name: String
    public var startTime: Int

    public init(pid: Int32, uid: Int, user: String?, path: String?, name: String, startTime: Int) {
        self.pid = pid; self.uid = uid; self.user = user; self.path = path; self.name = name; self.startTime = startTime
    }
}

/// One row in the UI: an aggregated listener, a published port, a free configured port, or a connection.
public struct PortEntry: Identifiable, Hashable, Sendable {
    public var id: String
    public var port: Int
    public var proto: Proto
    public var kind: Kind
    public var binds: [String] = []
    public var reach: Reach = .local
    public var pids: [Int32] = []
    public var process: String?
    public var proc: ProcInfo?
    public var signature: Signature?
    public var container: String?
    public var containerPort: Int?
    public var remoteHost: String?
    public var remotePort: Int?
    public var state: String?
    public var rx: Int64 = 0
    public var tx: Int64 = 0
    public var info: PortInfo?
    public var score = 0
    public var level: Level = .info
    public var status: Status = .occupied
    public var verdict: Verdict = .ok
    public var verdictMessage = ""

    public var pid: Int32? { pids.first }
    public var isListening: Bool { kind != .connection && status != .free }
    public var sortName: String { (container ?? process ?? "").lowercased() }
}
