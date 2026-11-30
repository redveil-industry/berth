import Foundation
import Testing
@testable import BerthCore

/// Runs every case in shared/fixtures/expected.json, the same file the Python suite runs.
enum Fixtures {
    static let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../../shared/fixtures").standardized
    static let sharedDir = dir.deletingLastPathComponent()

    static func text(_ name: String) throws -> String { try String(contentsOf: dir.appendingPathComponent(name), encoding: .utf8) }
    nonisolated(unsafe) static let expected: [String: Any] = {
        let data = try! Data(contentsOf: dir.appendingPathComponent("expected.json"))
        return try! JSONSerialization.jsonObject(with: data) as! [String: Any]
    }()
    static let kb: KnowledgeBase = try! KnowledgeBase.load(Data(contentsOf: sharedDir.appendingPathComponent("ports.json")))
    static func cases(_ key: String) -> [[String: Any]] { expected[key] as! [[String: Any]] }
}

private func int(_ v: Any?) -> Int? { (v as? NSNumber)?.intValue }

@Suite struct Golden {
    @Test func reach() {
        for c in Fixtures.expected["reach"] as! [[String]] {
            #expect(Reach.classify(c[0]).key == c[1], "\(c[0])")
        }
    }

    @Test func portSpec() {
        for c in Fixtures.expected["port_spec"] as! [[Any]] {
            let spec = c[0] as! String
            if let want = c[1] as? [Int] { #expect((try? PortSpec.parse(spec)) == want, "\(spec)") }
            else { #expect(throws: PortSpec.Invalid.self) { try PortSpec.parse(spec) } }
        }
    }

    @Test func risk() {
        for c in Fixtures.cases("risk") {
            let s = Risk.score(base: int(c["base"])!, reach: Reach(key: c["reach"] as! String)!,
                               signature: Signature(key: c["signature"] as? String))
            #expect(s == int(c["score"]), "\(c)")
            #expect(Risk.level(s).key == c["level"] as? String, "\(c)")
        }
    }

    @Test func lookup() {
        for c in Fixtures.cases("lookup") {
            let info = Fixtures.kb.lookup(process: c["process"] as? String, port: int(c["port"])!, proto: Proto(rawValue: c["proto"] as! String)!)
            #expect(info?.name == c["name"] as? String, "\(c)")
        }
    }

    @Test func status() {
        for c in Fixtures.cases("status") {
            let platform: Platform = c["platform"] as! String == "macos" ? .macos : .linux
            let s = platform.status(pid: int(c["pid"]).map(Int32.init), uid: int(c["uid"]), path: c["path"] as? String,
                                    process: c["process"] as? String, kb: Fixtures.kb)
            #expect(s.rawValue == c["status"] as? String, "\(c)")
        }
    }

    @Test func verdict() {
        for c in Fixtures.cases("verdict") {
            let reach = Reach(key: c["reach"] as! String)!
            let info = Fixtures.kb.lookup(process: c["process"] as? String, port: int(c["port"])!, proto: Proto(rawValue: c["proto"] as! String)!)
            let score = Risk.score(base: info?.risk ?? 2, reach: reach, signature: Signature(key: c["signature"] as? String))
            let level = Risk.level(score)
            #expect(score == int(c["score"]), "\(c)")
            #expect(level.key == c["level"] as? String, "\(c)")
            #expect(Risk.verdict(info: info, reach: reach, level: level).0.rawValue == c["verdict"] as? String, "\(c)")
        }
    }

    @Test func netstat() throws {
        let spec = Fixtures.expected["netstat"] as! [String: Any]
        let rows = NetstatParser.parse(try Fixtures.text(spec["tcp_file"] as! String)) + NetstatParser.parse(try Fixtures.text(spec["udp_file"] as! String))
        let entries = SnapshotBuilder.build(rows: rows, kb: Fixtures.kb, options: BuildOptions(includeConnections: true))
        let listen = entries.filter { $0.kind == .listen }, conns = entries.filter { $0.kind == .connection }

        for (proto, n) in spec["listen_count"] as! [String: Int] { #expect(listen.filter { $0.proto.rawValue == proto }.count == n, "listen \(proto)") }
        for (proto, n) in spec["connection_count"] as! [String: Int] { #expect(conns.filter { $0.proto.rawValue == proto }.count == n, "conn \(proto)") }

        for c in spec["listen"] as! [[String: Any]] {
            let e = listen.first { $0.port == int(c["port"]) && $0.proto.rawValue == c["proto"] as? String }
            #expect(e?.reach.key == c["reach"] as? String, "\(c)")
            #expect(e?.pids.map(Int.init) == c["pids"] as? [Int], "\(c)")
            #expect(e?.process == c["process"] as? String, "\(c)")
        }
        for a in spec["absent_listen"] as! [[Any]] {
            #expect(!listen.contains { $0.port == a[0] as? Int && $0.proto.rawValue == a[1] as? String }, "\(a)")
        }
        for c in spec["connections"] as! [[String: Any]] {
            let e = conns.first { $0.port == int(c["local_port"]) && $0.proto.rawValue == c["proto"] as? String }
            #expect(e?.remoteHost == c["remote_host"] as? String, "\(c)")
            #expect(e?.remotePort == int(c["remote_port"]), "\(c)")
            #expect((e?.state ?? "") == c["state"] as? String, "\(c)")
            #expect(e?.pid.map(Int.init) == int(c["pid"]), "\(c)")
            #expect(e?.process == c["process"] as? String, "\(c)")
            #expect(e?.rx == Int64(int(c["rx"])!) && e?.tx == Int64(int(c["tx"])!), "\(c)")
        }
    }

    @Test func containers() throws {
        let spec = Fixtures.expected["containers"] as! [String: Any]
        let published = ContainerParser.docker(try Fixtures.text(spec["docker_file"] as! String))
            + ContainerParser.podman(try Fixtures.text(spec["podman_file"] as! String))
        let want = (spec["published"] as! [[String: Any]]).map {
            PublishedPort(runtime: $0["runtime"] as! String, name: $0["name"] as! String, image: $0["image"] as! String,
                          hostIP: $0["host_ip"] as! String, hostPort: int($0["host_port"])!, containerPort: int($0["container_port"])!,
                          proto: Proto(rawValue: $0["proto"] as! String)!)
        }
        #expect(published == want)

        let merge = spec["merge"] as! [String: Any]
        let sockets = (merge["sockets"] as! [[String: Any]]).map {
            SocketRow(proto: Proto(rawValue: $0["proto"] as! String)!, localHost: $0["host"] as! String, localPort: int($0["port"])!,
                      pid: int($0["pid"]).map(Int32.init), process: $0["process"] as? String)
        }
        let docker = published.filter { $0.runtime == "docker" }
        let entries = SnapshotBuilder.build(rows: sockets, published: docker, kb: Fixtures.kb, options: BuildOptions())
        let expected = merge["entries"] as! [[String: Any]]
        #expect(entries.count == expected.count)
        for c in expected {
            let e = entries.first { $0.port == int(c["port"]) && $0.proto.rawValue == c["proto"] as? String && $0.kind.rawValue == c["kind"] as? String }
            #expect(e != nil, "\(c)")
            #expect(e?.container == c["container"] as? String, "\(c)")
            #expect(e?.reach.key == c["reach"] as? String, "\(c)")
        }
        // Container knowledge comes from the container port: db 5433→5432 is PostgreSQL.
        #expect(entries.first { $0.port == 5433 }?.info?.name == "PostgreSQL")
    }
}

@Suite struct Behaviour {
    @Test func freeConfiguredPorts() throws {
        let rows = NetstatParser.parse(try Fixtures.text("netstat_tcp.txt"))
        let entries = SnapshotBuilder.build(rows: rows, kb: Fixtures.kb, options: BuildOptions(configuredPorts: [5432, 3000]))
        #expect(entries.first { $0.port == 3000 }?.status == .free)
        #expect(entries.first { $0.port == 5432 }?.status == .occupied)
        #expect(entries.first { $0.port == 22 }?.status == .system) // launchd
        #expect(entries.first { $0.port == 22 }?.info?.name == "SSH")  // defer_to_port
    }

    @Test func exposedSortedByRisk() throws {
        let rows = NetstatParser.parse(try Fixtures.text("netstat_tcp.txt"))
        let exposed = SnapshotBuilder.exposed(SnapshotBuilder.build(rows: rows, kb: Fixtures.kb, options: BuildOptions()))
        #expect(!exposed.contains { $0.reach == .local })
        #expect(zip(exposed, exposed.dropFirst()).allSatisfy { $0.score >= $1.score })
    }

    @Test func specRoundTrip() throws {
        #expect(PortSpec.format([22, 80, 3000, 3001, 3002, 8080]) == "22, 80, 3000-3002, 8080")
        #expect(try PortSpec.parse(PortSpec.format(Fixtures.kb.common)) == Fixtures.kb.common)
    }

    @Test func killGuardRefusesProtectedPIDs() {
        for pid: Int32 in [0, 1, getpid()] {
            #expect(throws: Killer.Failure.protectedPID) {
                try Killer.guardTarget(.init(pid: pid, startTime: 0, port: 1, proto: .tcp, uid: 0))
            }
        }
    }

    @Test func killReverifyRejectsChangedProcess() {
        let t = Killer.Target(pid: 999_999, startTime: 1, port: 5432, proto: .tcp, uid: 501)
        let rows = [SocketRow(proto: .tcp, localHost: "127.0.0.1", localPort: 5432, pid: 999_999, process: "x")]
        #expect(throws: Killer.Failure.processChanged) { try Killer.reverify(t, rows: rows) }
    }

    @Test func elevatedScriptInterpolatesOnlyIntegers() {
        let s = Killer.elevatedScript(.init(pid: 4242, startTime: 0, port: 1, proto: .tcp, uid: 0), force: false)
        #expect(s == "do shell script \"/bin/kill -15 4242\" with administrator privileges")
    }

    /// The SwiftPM runner gets an empty table from netstat (as some app signatures do on macOS 27), so this
    /// exercises the libproc fallback. Either way the collector must return real sockets, never an empty all-clear.
    @Test func liveSocketsByAnySource() throws {
        let s = try #require(MacCollector.sockets())
        #expect(s.rows.contains { $0.isListen && $0.pid != nil })
        if s.source == .perProcess {
            let own = Int(getuid())
            let pids = Set(s.rows.compactMap(\.pid))
            #expect(pids.allSatisfy { ProcessTable.info($0).map { $0.uid == own } ?? true })
            print("liveSockets: source=perProcess rows=\(s.rows.count) hidden=\(s.hiddenProcesses)")
        }
    }

    /// Bytes captured from a live pcblist_n dump on macOS 27.2 (127.0.0.1:5432 LISTEN, postgres).
    @Test func kernelPCBParsesCapturedRecord() {
        func rec(_ len: Int, _ kind: UInt8, _ patch: [Int: [UInt8]] = [:]) -> [UInt8] {
            var r = [UInt8](repeating: 0, count: len)
            r[0] = UInt8(len); r[4] = kind
            for (o, v) in patch { r.replaceSubrange(o..<(o + v.count), with: v) }
            return r
        }
        let header = rec(24, 0)
        let inpcb = rec(104, 0x10, [18: [0x15, 0x38], 44: [0x01], 76: [0x7f, 0, 0, 1]])
        let inpcb6 = rec(104, 0x10, [18: [0x13, 0x88], 44: [0x02]])                  // *:5000 tcp6
        let sock = rec(96, 0x01, [64: [0xf5, 0x01, 0, 0], 68: [0xbe, 0x03, 0, 0]])   // uid 501, pid 958
        let sock2 = rec(96, 0x01, [68: [0xc4, 0x02, 0, 0]])                          // pid 708
        let tcpcb = rec(48, 0x20, [36: [1, 0, 0, 0]])                                // LISTEN
        let bytes = header + inpcb + sock + tcpcb + inpcb6 + sock2 + tcpcb + rec(24, 0)
        let rows = KernelPCB.parse(bytes, proto: .tcp)
        #expect(rows.count == 2)
        #expect(rows.first == SocketRow(proto: .tcp, family: "4", localHost: "127.0.0.1", localPort: 5432, pid: 958, process: nil))
        #expect(rows.last?.localHost == "*" && rows.last?.family == "6" && rows.last?.pid == 708 && rows.last?.isListen == true)
        #expect(KernelPCB.parse(header + rec(24, 0), proto: .tcp).isEmpty) // filtered table → empty → caller falls back
    }

    /// End-to-end kill path on a real listener we own: find → re-verify → SIGTERM → confirmed exit.
    @Test func killPathStopsOwnListener() async throws {
        let port = Int.random(in: 42000...42999)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        p.arguments = ["-c", "import socket,time;s=socket.socket();s.bind(('127.0.0.1',\(port)));s.listen();time.sleep(60)"]
        try p.run()
        defer { if p.isRunning { p.terminate() } }

        var rows: [SocketRow] = []
        for _ in 0..<50 where !rows.contains(where: { $0.localPort == port && $0.isListen }) {
            try await Task.sleep(for: .milliseconds(100))
            rows = MacCollector.sockets()?.rows ?? []
        }
        let row = try #require(rows.first { $0.localPort == port && $0.isListen })
        #expect(row.pid == p.processIdentifier)
        let info = try #require(ProcessTable.info(p.processIdentifier))
        let t = Killer.Target(pid: info.pid, startTime: info.startTime, port: port, proto: .tcp, uid: info.uid)

        #expect(throws: Killer.Failure.processChanged) {   // stale start time = different process → refuse
            try Killer.reverify(.init(pid: t.pid, startTime: t.startTime - 1, port: port, proto: .tcp, uid: t.uid), rows: rows)
        }
        try Killer.reverify(t, rows: rows)
        try Killer.signal(t, force: false)
        #expect(await Killer.waitForExit(t))
    }

    @Test func libprocSeesOwnListeners() {
        let s = LibprocSockets.collect()
        #expect(s.rows.contains { $0.isListen && $0.localPort > 0 })
        #expect(s.hiddenProcesses > 0 || Privileges.isRoot) // other users' processes are not inspectable without root
    }

    @Test func liveProcessIdentity() throws {
        let launchd = try #require(ProcessTable.info(1))
        #expect(launchd.uid == 0 && launchd.path == "/sbin/launchd")
        #expect(CodeSigning.signature(path: "/sbin/launchd") == .apple)
    }
}
