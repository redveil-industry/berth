#if os(macOS)
import Darwin
import Foundation
import Security

/// Runs an absolute-path binary without a shell, with a hard timeout (ARCHITECTURE §1 trust boundary 2).
public enum Shell {
    private final class Box: @unchecked Sendable { var data = Data() }

    public static func run(_ path: String, _ args: [String], timeout: TimeInterval = 2) -> String? {
        guard FileManager.default.isExecutableFile(atPath: path) else { return nil }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        let box = Box(), done = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .utility).async { box.data = out.fileHandleForReading.readDataToEndOfFile(); done.signal() }
        if done.wait(timeout: .now() + timeout) == .timedOut { p.terminate(); return nil }
        p.waitUntilExit()
        return p.terminationStatus == 0 ? String(decoding: box.data, as: UTF8.self) : nil
    }

    public static func firstExecutable(_ candidates: [String]) -> String? {
        candidates.map { NSString(string: $0).expandingTildeInPath }.first { FileManager.default.isExecutableFile(atPath: $0) }
    }
}

public enum ProcessTable {
    /// sysctl + proc_pidpath. Verified to work unprivileged for root-owned PIDs.
    public static func info(_ pid: Int32) -> ProcInfo? {
        var kp = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &kp, &size, nil, 0) == 0, size > 0, kp.kp_proc.p_pid == pid else { return nil }
        let uid = Int(kp.kp_eproc.e_ucred.cr_uid)
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        let path = n > 0 ? buf.withUnsafeBufferPointer { String(cString: $0.baseAddress!) } : nil
        let comm = withUnsafeBytes(of: kp.kp_proc.p_comm) { raw in
            String(decoding: raw.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
        return ProcInfo(pid: pid, uid: uid, user: userName(uid), path: path,
                        name: path.map { NSString(string: $0).lastPathComponent } ?? comm,
                        startTime: Int(kp.kp_proc.p_un.__p_starttime.tv_sec))
    }

    static func userName(_ uid: Int) -> String? {
        var pwd = passwd(), result: UnsafeMutablePointer<passwd>?
        var buf = [CChar](repeating: 0, count: 1024)
        guard getpwuid_r(uid_t(uid), &pwd, &buf, buf.count, &result) == 0, result != nil, let name = pwd.pw_name else { return nil }
        return String(cString: name)
    }

    public static func isAlive(_ pid: Int32, startTime: Int) -> Bool { info(pid)?.startTime == startTime }
}

public enum CodeSigning {
    /// Static signature check without hashing the executable (full validation is ~170 ms per binary).
    public static func signature(path: String) -> Signature {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return .unsigned }
        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources)
        var req: SecRequirement?
        if SecRequirementCreateWithString("anchor apple" as CFString, [], &req) == errSecSuccess, let req,
           SecStaticCodeCheckValidity(code, flags, req) == errSecSuccess { return .apple }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any], d[kSecCodeInfoIdentifier as String] != nil else { return .unsigned }
        if let team = d[kSecCodeInfoTeamIdentifier as String] as? String { return .team(team) }
        return .adhoc
    }
}

public enum Privileges {
    public static var isRoot: Bool { geteuid() == 0 }

    /// Member of the `admin` group, i.e. able to authenticate an elevation prompt.
    public static var isAdminMember: Bool {
        guard let user = ProcessTable.userName(Int(getuid())) else { return false }
        var count: Int32 = 128
        var groups = [Int32](repeating: 0, count: Int(count))
        guard getgrouplist(user, Int32(getgid()), &groups, &count) != -1 else { return false }
        return groups.prefix(Int(count)).contains(80) // gid 80 = admin
    }

    /// `true` / `false`, or `nil` if unknown. Context only: bind scope is not reachability (§3.2).
    public static func firewallEnabled() -> Bool? {
        guard let out = Shell.run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"]) else { return nil }
        if out.contains("State = 1") || out.contains("State = 2") { return true }
        return out.contains("State = 0") ? false : nil
    }
}

/// Collects a full snapshot. Owns the caches; one collection runs at a time (driven by Monitor's serial loop).
public final class MacCollector: @unchecked Sendable {
    public struct Result: Sendable {
        public var entries: [PortEntry]
        public var rows: [SocketRow]
        public var source: Source?
        public var hiddenProcesses = 0
        public var error: String?
    }

    private let lock = NSLock()
    private var signatures: [String: Signature] = [:]
    private var procCache: [Int32: ProcInfo] = [:]
    private var containers: [PublishedPort] = []
    private var containersAt = Date.distantPast
    public let kb: KnowledgeBase

    public init(kb: KnowledgeBase) { self.kb = kb }

    static let dockerPaths = ["/usr/local/bin/docker", "/opt/homebrew/bin/docker", "~/.docker/bin/docker",
                              "~/.orbstack/bin/docker", "/Applications/Docker.app/Contents/Resources/bin/docker"]
    static let podmanPaths = ["/opt/homebrew/bin/podman", "/usr/local/bin/podman", "/opt/podman/bin/podman"]

    /// Where the socket list came from. `perProcess` sees only processes we may inspect (own user, or all as root).
    public enum Source: String, Sendable { case kernel, netstat, perProcess }

    public struct Sockets: Sendable {
        public var rows: [SocketRow]
        public var source: Source
        /// PIDs whose sockets we could not read (EPERM). Non-zero means the view is incomplete.
        public var hiddenProcesses: Int
    }

    /// Source chain (ARCHITECTURE.md §2): the in-process kernel table works from an app bundle without root;
    /// a spawned netstat is blanked there but works from Apple-signed hosts; libproc sees only inspectable PIDs.
    /// `nil` means no source produced a single socket: on a live Mac that is a collection failure, never an all-clear.
    public static func sockets() -> Sockets? {
        if let rows = KernelPCB.collect() { return Sockets(rows: rows, source: .kernel, hiddenProcesses: 0) }
        if let tcp = Shell.run("/usr/sbin/netstat", ["-anv", "-p", "tcp"]),
           let udp = Shell.run("/usr/sbin/netstat", ["-anv", "-p", "udp"]) {
            let rows = NetstatParser.parse(tcp) + NetstatParser.parse(udp)
            if !rows.isEmpty { return Sockets(rows: rows, source: .netstat, hiddenProcesses: 0) }
        }
        let s = LibprocSockets.collect()
        return s.rows.isEmpty ? nil : s
    }

    public func collect(options: BuildOptions) -> Result {
        guard let sockets = Self.sockets() else {
            return Result(entries: [], rows: [], error: "Couldn't read the socket table (netstat and libproc both returned nothing).")
        }
        let rows = sockets.rows
        lock.lock(); defer { lock.unlock() }

        // Resolve every PID once; reuse while the start time is unchanged (no PID-reuse confusion).
        var procs: [Int32: ProcInfo] = [:]
        for pid in Set(rows.compactMap(\.pid)) {
            if let cached = procCache[pid], ProcessTable.isAlive(pid, startTime: cached.startTime) { procs[pid] = cached }
            else if let fresh = ProcessTable.info(pid) { procs[pid] = fresh }
        }
        procCache = procs
        for path in Set(procs.values.compactMap(\.path)) where signatures[path] == nil {
            signatures[path] = CodeSigning.signature(path: path)
        }

        if Date().timeIntervalSince(containersAt) > 5 {
            containersAt = Date()
            var found: [PublishedPort] = []
            if let d = Shell.firstExecutable(Self.dockerPaths), let out = Shell.run(d, ["ps", "--format", "{{json .}}"]) {
                found += ContainerParser.docker(out)
            }
            if let p = Shell.firstExecutable(Self.podmanPaths), let out = Shell.run(p, ["ps", "--format", "json"]) {
                found += ContainerParser.podman(out)
            }
            containers = found
        }

        let entries = SnapshotBuilder.build(rows: rows, published: containers, processes: procs,
                                            signatures: signatures, kb: kb, options: options)
        return Result(entries: entries, rows: rows, source: sockets.source, hiddenProcesses: sockets.hiddenProcesses, error: nil)
    }
}

/// The only state-changing code path (ARCHITECTURE §4). Hand-reviewed.
public enum Killer {
    public enum Failure: Error, Equatable, LocalizedError {
        case protectedPID, processChanged, needsAdmin, failed(Int32)
        public var errorDescription: String? {
            switch self {
            case .protectedPID: "Berth won't stop launchd, the kernel, or itself."
            case .processChanged: "The process changed since you looked at it (it exited, or the PID was reused). Nothing was stopped."
            case .needsAdmin: "This process belongs to another user. Administrator rights are needed."
            case .failed(let e): "kill failed: \(String(cString: strerror(e)))"
            }
        }
    }

    public struct Target: Sendable, Hashable {
        public var pid: Int32, startTime: Int, port: Int, proto: Proto, uid: Int
        public init(pid: Int32, startTime: Int, port: Int, proto: Proto, uid: Int) {
            self.pid = pid; self.startTime = startTime; self.port = port; self.proto = proto; self.uid = uid
        }
    }

    public static func guardTarget(_ t: Target, ownPID: Int32 = getpid()) throws {
        if t.pid <= 1 || t.pid == ownPID { throw Failure.protectedPID }
    }

    /// The PID must still hold the port and still be the same process (start time).
    public static func reverify(_ t: Target, rows: [SocketRow]) throws {
        try guardTarget(t)
        guard rows.contains(where: { $0.pid == t.pid && $0.localPort == t.port && $0.proto == t.proto }),
              ProcessTable.isAlive(t.pid, startTime: t.startTime) else { throw Failure.processChanged }
    }

    /// Sends the signal to a same-user process. Throws `.needsAdmin` on EPERM; the app then asks for elevation.
    public static func signal(_ t: Target, force: Bool) throws {
        try guardTarget(t)
        if Darwin.kill(t.pid, force ? SIGKILL : SIGTERM) != 0 {
            throw errno == EPERM ? Failure.needsAdmin : Failure.failed(errno)
        }
    }

    /// The `do shell script` source for elevation. Only integers are interpolated.
    public static func elevatedScript(_ t: Target, force: Bool) -> String {
        "do shell script \"/bin/kill -\(force ? SIGKILL : SIGTERM) \(Int(t.pid))\" with administrator privileges"
    }

    /// Polls up to `timeout` for the process to exit.
    public static func waitForExit(_ t: Target, timeout: TimeInterval = 3) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if !ProcessTable.isAlive(t.pid, startTime: t.startTime) { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return !ProcessTable.isAlive(t.pid, startTime: t.startTime)
    }
}
#endif
