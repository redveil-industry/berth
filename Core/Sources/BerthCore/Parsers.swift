import Foundation

public enum NetstatParser {
    /// Parses `netstat -anv -p tcp|udp` (ARCHITECTURE §2 row grammar). Deduplicates identical sockets.
    public static func parse(_ text: String) -> [SocketRow] {
        var rows: [SocketRow] = []
        var seen = Set<String>()
        for line in text.split(separator: "\n") {
            let t = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard t.count >= 10, let head = t.first, head.hasPrefix("tcp") || head.hasPrefix("udp") else { continue }
            let proto: Proto = head.hasPrefix("tcp") ? .tcp : .udp
            let (lh, lp) = splitAddress(t[3])
            guard let lp, lp > 0 else { continue } // "*.*" = unbound
            let (rh, rp) = splitAddress(t[4])
            var i = 5
            var state = ""
            if proto == .tcp { state = String(t[5]); i = 6 }
            guard t.count > i + 4 else { continue }
            let rx = Int64(t[i]) ?? 0, tx = Int64(t[i + 1]) ?? 0
            var name: String?, pid: Int32?
            var parts: [Substring] = []
            for tok in t[(i + 4)...] {
                parts.append(tok)
                if let colon = tok.lastIndex(of: ":"), colon != tok.startIndex,
                   let p = Int32(tok[tok.index(after: colon)...]) {
                    let joined = parts.joined(separator: " ")
                    let cut = joined.lastIndex(of: ":")!
                    name = String(joined[..<cut]); pid = p
                    break
                }
            }
            let key = "\(head)|\(t[3])|\(t[4])|\(pid.map(String.init) ?? "-")"
            guard seen.insert(key).inserted else { continue }
            rows.append(SocketRow(proto: proto, family: String(head.dropFirst(3)), localHost: lh, localPort: lp,
                                  remoteHost: rh, remotePort: rp, state: state, pid: pid, process: name, rx: rx, tx: tx))
        }
        return rows
    }

    /// "127.0.0.1.8000" → ("127.0.0.1", 8000); "*.*" → ("*", nil). Split on the last dot.
    static func splitAddress(_ s: Substring) -> (String, Int?) {
        guard let dot = s.lastIndex(of: ".") else { return (String(s), nil) }
        return (String(s[..<dot]), Int(s[s.index(after: dot)...]))
    }
}

public enum ContainerParser {
    /// `docker ps --format '{{json .}}'` — one JSON object per line.
    public static func docker(_ jsonl: String) -> [PublishedPort] {
        jsonl.split(separator: "\n").flatMap { line -> [PublishedPort] in
            guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                  let ports = obj["Ports"] as? String else { return [] }
            let name = (obj["Names"] as? String) ?? "?"
            let image = (obj["Image"] as? String) ?? "?"
            return ports.split(separator: ",").flatMap { dockerMapping($0.trimmingCharacters(in: .whitespaces), name: name, image: image) }
        }
    }

    /// "0.0.0.0:9000-9001->9000-9001/tcp", "[::]:5433->5432/tcp", ":::3000->3000/tcp". Unpublished "9100/tcp" yields nothing.
    static func dockerMapping(_ m: String, name: String, image: String) -> [PublishedPort] {
        guard let arrow = m.range(of: "->"), let slash = m.lastIndex(of: "/"),
              let proto = Proto(rawValue: String(m[m.index(after: slash)...])) else { return [] }
        let host = m[..<arrow.lowerBound]
        guard let colon = host.lastIndex(of: ":") else { return [] }
        // "[::]:5433" and old-style ":::5433" both yield "::"
        var ip = String(host[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if ip.isEmpty { ip = "0.0.0.0" }
        guard let hostRange = range(host[host.index(after: colon)...]),
              let ctrRange = range(m[arrow.upperBound..<slash]) else { return [] }
        return zip(hostRange, ctrRange).map {
            PublishedPort(runtime: "docker", name: name, image: image, hostIP: ip, hostPort: $0, containerPort: $1, proto: proto)
        }
    }

    private static func range(_ s: Substring) -> ClosedRange<Int>? {
        let b = s.split(separator: "-")
        guard let lo = b.first.flatMap({ Int($0) }), let hi = b.last.flatMap({ Int($0) }), lo <= hi else { return nil }
        return lo...hi
    }

    /// `podman ps --format json`
    public static func podman(_ json: String) -> [PublishedPort] {
        guard let arr = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[String: Any]] else { return [] }
        return arr.flatMap { c -> [PublishedPort] in
            let name = (c["Names"] as? [String])?.first ?? "?"
            let image = (c["Image"] as? String) ?? "?"
            return ((c["Ports"] as? [[String: Any]]) ?? []).flatMap { p -> [PublishedPort] in
                guard let hp = p["host_port"] as? Int, let cp = p["container_port"] as? Int,
                      let proto = Proto(rawValue: (p["protocol"] as? String) ?? "tcp") else { return [] }
                let n = max((p["range"] as? Int) ?? 1, 1)
                let ip = ((p["host_ip"] as? String).flatMap { $0.isEmpty ? nil : $0 }) ?? "0.0.0.0"
                return (0..<n).map { PublishedPort(runtime: "podman", name: name, image: image, hostIP: ip,
                                                hostPort: hp + $0, containerPort: cp + $0, proto: proto) }
            }
        }
    }
}
