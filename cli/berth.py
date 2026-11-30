#!/usr/bin/env python3
"""berth: who holds a port, how far it reaches, and should it be open.

Terminal version of Berth. Python 3.8+, stdlib only. Contract: ARCHITECTURE.md section 3.
"""
import argparse
import functools
import json
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import time

try:
    import curses
except ImportError:  # minimal Pythons ship without curses; only `live` needs it
    curses = None

_EMBEDDED_KB = None  # replaced by scripts/bundle_cli.py

PLATFORM = 'linux' if sys.platform.startswith('linux') else 'macos'
SYSTEM_UID_MAX = {'macos': 500, 'linux': 1000}
SYSTEM_PATHS = ('/System/', '/usr/libexec/', '/usr/sbin/', '/sbin/', '/Library/Apple/',
                '/usr/lib/systemd/', '/lib/systemd/')
PROXIES = ('com.docker.backend', 'com.docker.vpnkit', 'vpnkit-bridge', 'docker-proxy', 'gvproxy',
           'OrbStack Helper', 'rootlessport', 'conmon')
RANK = {'local': 0, 'network': 1, 'public': 2, 'all': 3}
LABEL = {'local': 'This machine', 'network': 'Your network', 'public': 'Public address',
         'all': 'All interfaces'}
DOCKER = ('/usr/bin/docker', '/usr/local/bin/docker', '/opt/homebrew/bin/docker', '~/.docker/bin/docker',
          '~/.orbstack/bin/docker', '/Applications/Docker.app/Contents/Resources/bin/docker')
PODMAN = ('/usr/bin/podman', '/usr/local/bin/podman', '/opt/homebrew/bin/podman', '/opt/podman/bin/podman')
TCP_STATES = {'01': 'ESTABLISHED', '02': 'SYN_SENT', '03': 'SYN_RECV', '04': 'FIN_WAIT1', '05': 'FIN_WAIT2',
              '08': 'CLOSE_WAIT', '09': 'LAST_ACK', '0B': 'CLOSING'}
HEADERS = ['PORT', 'PROTO', 'STATUS', 'REACH', 'RISK', 'PROCESS', 'CONTAINER']
FILTERS = ('all', 'free', 'occupied', 'system')
ANSI = {'high': '31', 'medium': '33', 'low': '32', 'info': '2', 'dim': '2'}


class CollectError(Exception):
    pass


# --- pure definitions (ARCHITECTURE.md section 3) ---------------------------------------------

def reach(host):
    h = host.strip().strip('[]').split('%')[0].lower()
    if h in ('', '*', '0.0.0.0', '::'):
        return 'all'
    if h == 'localhost':
        return 'local'
    if ':' in h:
        if h.startswith('::ffff:') and '.' in h:
            return reach(h[7:])
        if h == '::1':
            return 'local'
        try:
            first = int(h.split(':')[0], 16)
        except ValueError:
            return 'public'
        return 'network' if 0xfe80 <= first <= 0xfebf or 0xfc00 <= first <= 0xfdff else 'public'
    try:
        a, b = [int(x) for x in h.split('.')[:2]]
    except ValueError:
        return 'public'
    if a == 127:
        return 'local'
    if (a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
            or (a == 169 and b == 254) or (a == 100 and 64 <= b <= 127)):
        return 'network'
    return 'public'


def parse_port_spec(spec):
    ports = set()
    for tok in re.split(r'[,\s]+', spec.strip()):
        if not tok:
            continue
        m = re.fullmatch(r'(\d+)(?:-(\d+))?', tok)
        if not m:
            raise ValueError('bad token %r' % tok)
        a = int(m.group(1))
        b = int(m.group(2)) if m.group(2) else a
        if not 1 <= a <= b <= 65535:
            raise ValueError('bad range %r' % tok)
        if b - a >= 4096:
            raise ValueError('more than 4096 ports')
        ports.update(range(a, b + 1))
        if len(ports) > 4096:
            raise ValueError('more than 4096 ports')
    return sorted(ports)


def risk_score(base, rch, signature):
    s = base * 20 * {'local': 20, 'network': 70, 'public': 100, 'all': 100}[rch] // 100
    if signature in ('unsigned', 'adhoc') and RANK[rch] >= 1:
        s += 15
    if signature == 'apple':
        s -= 10
    return max(0, min(100, s))


def risk_level(score):
    return 'high' if score >= 60 else 'medium' if score >= 35 else 'low' if score >= 1 else 'info'


def _proc_entry(kb, name):
    if not name:
        return None
    n = name.lower()
    procs = kb['processes']
    for k, v in procs.items():
        if k.lower() == n:
            return v
    if len(name) == 16:  # netstat truncates names at 16 chars
        for k in sorted(procs):
            if k.lower().startswith(n):
                return procs[k]
    return None


def lookup(kb, process, port, proto='tcp'):
    p = _proc_entry(kb, process)
    sub = p.get('ports', {}).get(str(port)) if p else None
    if sub:
        return sub
    if p and not p.get('defer_to_port'):
        return p
    e = kb['ports'].get(str(port))
    if e and e.get('proto', 'tcp') in (proto, 'both'):
        return e
    return p


def classify_status(platform, pid, uid, path, process, kb):
    if (pid == 1 or (uid is not None and uid < SYSTEM_UID_MAX[platform])
            or (path and path.startswith(SYSTEM_PATHS))):
        return 'system'
    p = _proc_entry(kb, os.path.basename(path) if path else process)
    return 'system' if p and p.get('system') else 'occupied'


def verdict(info, rch, level):
    if rch == 'local':
        return 'ok', 'Only reachable from this machine.'
    if info and info.get('expected'):
        return 'expected', info.get('advice', '')
    if level == 'high':
        return 'close', (info and info.get('advice')) or 'Bind it to 127.0.0.1 or block it in the firewall.'
    if info is None:
        return 'review', 'Unknown service reachable from other machines. Identify it before trusting it.'
    if level == 'medium':
        return 'review', info.get('advice', '')
    return 'ok', info.get('advice', '')


# --- parsers ----------------------------------------------------------------------------------

def mkrow(**kw):
    r = dict(proto='tcp', family='', local_host='*', local_port=0, remote_host='*', remote_port=0,
             state='', kind='listen', pid=None, process='', path=None, rx=0, tx=0, uid=None, inode=None)
    r.update(kw)
    return r


def _addr(a):
    h, _, p = a.rpartition('.')
    return h, int(p) if p.isdigit() else 0


def parse_netstat(text):
    rows, seen = [], set()
    for line in text.splitlines():
        t = line.split()
        if len(t) < 9 or not t[0].startswith(('tcp', 'udp')) or t[3] == '*.*':
            continue
        proto = t[0][:3]
        state, i = (t[5], 6) if proto == 'tcp' else ('', 5)
        lh, lp = _addr(t[3])
        rh, rp = _addr(t[4])
        if proto == 'tcp':
            kind = 'listen' if state == 'LISTEN' else None if state in ('TIME_WAIT', 'CLOSED') else 'connection'
        else:
            kind = ('listen' if lp > 0 else None) if t[4] == '*.*' else 'connection'
        if kind is None or len(t) < i + 4:
            continue
        pid, name = None, ''
        for k in range(i + 4, len(t)):
            if re.search(r':\d+$', t[k]):
                name, _, p = ' '.join(t[i + 4:k + 1]).rpartition(':')
                pid = int(p)
                break
        key = (proto, t[3], t[4], pid)
        if key in seen:
            continue
        seen.add(key)
        rows.append(mkrow(proto=proto, family='ipv6' if '6' in t[0] else 'ipv4', local_host=lh, local_port=lp,
                          remote_host=rh, remote_port=rp, state=state, kind=kind, pid=pid, process=name,
                          rx=int(t[i]) if t[i].isdigit() else 0, tx=int(t[i + 1]) if t[i + 1].isdigit() else 0))
    return rows


def _hex_ip(h, v6):
    if v6:  # four little-endian 32-bit words
        return socket.inet_ntop(socket.AF_INET6, b''.join(bytes.fromhex(h[i:i + 8])[::-1] for i in range(0, 32, 8)))
    return socket.inet_ntop(socket.AF_INET, bytes.fromhex(h)[::-1])


def parse_proc_net(text, proto, ipv6):
    rows = []
    for line in text.splitlines()[1:]:
        t = line.split()
        if len(t) < 10:
            continue
        lh, _, lp = t[1].partition(':')
        rh, _, rp = t[2].partition(':')
        st = t[3].upper()
        if proto == 'tcp':
            if st == '0A':
                kind, state = 'listen', 'LISTEN'
            elif st in TCP_STATES:
                kind, state = 'connection', TCP_STATES[st]
            else:
                continue
        elif st == '07' and int(rh, 16) == 0 and int(rp, 16) == 0:
            kind, state = 'listen', ''
        elif st == '01':
            kind, state = 'connection', 'ESTABLISHED'
        else:
            continue
        rows.append(mkrow(proto=proto, family='ipv6' if ipv6 else 'ipv4', local_host=_hex_ip(lh, ipv6),
                          local_port=int(lp, 16), remote_host=_hex_ip(rh, ipv6), remote_port=int(rp, 16),
                          state=state, kind=kind, uid=int(t[7]), inode=int(t[9])))
    return rows


def parse_ps(text):
    out = {}
    for line in text.splitlines():
        t = line.split(None, 2)
        if len(t) == 3 and t[0].isdigit() and t[1].isdigit():
            out[int(t[0])] = (int(t[1]), t[2].strip())
    return out


def _span(s):
    a, _, b = s.partition('-')
    return range(int(a), int(b or a) + 1)


def parse_docker_ps(text):
    out = []
    for line in text.splitlines():
        try:
            c = json.loads(line)
        except ValueError:
            continue
        if not isinstance(c, dict):
            continue
        for part in (c.get('Ports') or '').split(','):
            m = re.match(r'^(.*):(\d+(?:-\d+)?)->(\d+(?:-\d+)?)/(\w+)$', part.strip())
            if not m:  # exposed but unpublished, e.g. "9100/tcp"
                continue
            hosts, cports = _span(m.group(2)), list(_span(m.group(3)))
            for i, hp in enumerate(hosts):
                out.append(dict(runtime='docker', name=(c.get('Names') or '').split(',')[0], image=c.get('Image', ''),
                                host_ip=m.group(1).strip('[]') or '0.0.0.0', host_port=hp,
                                container_port=cports[i] if len(cports) == len(hosts) else cports[0],
                                proto=m.group(4)))
    return out


def parse_podman_ps(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for c in data if isinstance(data, list) else []:
        names = c.get('Names') or ['']
        for p in c.get('Ports') or []:
            for i in range(p.get('range') or 1):
                out.append(dict(runtime='podman', name=names[0] if isinstance(names, list) else names,
                                image=c.get('Image', ''), host_ip=(p.get('host_ip') or '0.0.0.0').strip('[]'),
                                host_port=p['host_port'] + i, container_port=p['container_port'] + i,
                                proto=p.get('protocol', 'tcp')))
    return out


# --- entries ----------------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _user(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return 'uid:%d' % uid


def _is_proxy(name):
    n = (name or '').lower()
    return bool(n) and any(p.lower() == n or (len(name) == 16 and p.lower().startswith(n)) for p in PROXIES)


def _entry(kind, port, proto, rows, kb, platform, binds=None, container=None):
    binds = sorted(set(binds if binds is not None else (r['local_host'] for r in rows)))
    pids = sorted({r['pid'] for r in rows if r['pid'] is not None})
    uids = sorted({r['uid'] for r in rows if r['uid'] is not None})
    prim = min((r for r in rows if r['pid'] is not None), key=lambda r: r['pid'],
               default=rows[0] if rows else None)
    pid = prim['pid'] if prim else None
    path = prim['path'] if prim else None
    name = ((os.path.basename(path) if path else prim['process']) if prim else None) or None
    uid = prim['uid'] if prim and prim['uid'] is not None else (uids[0] if uids else None)
    e = dict(kind=kind, port=port, proto=proto, binds=binds, reach=max(map(reach, binds), key=RANK.get),
             pids=pids, uids=uids, inodes=sorted({r['inode'] for r in rows if r['inode'] is not None}), pid=pid,
             process=name, path=path, uid=uid, user=_user(uid) if uid is not None else None,
             status=classify_status(platform, pid, uid, path, name, kb))
    return _assess(e, kb, container)


def _assess(e, kb, container=None):
    # Containers are described by their container port (5433->5432 is PostgreSQL), not by the proxy process.
    e['container'] = _display(container) if container else None
    e['container_port'] = container['container_port'] if container else None
    e['info'] = (lookup(kb, None, container['container_port'], e['proto']) if container
                 else lookup(kb, e['process'], e['port'], e['proto']))
    e['score'] = risk_score(e['info']['risk'] if e['info'] else 2, e['reach'], None)
    e['level'] = risk_level(e['score'])
    e['verdict'], e['message'] = verdict(e['info'], e['reach'], e['level'])
    return e


def build_entries(rows, published, kb, platform=PLATFORM):
    listen, entries = {}, []
    for r in rows:
        if r['kind'] == 'listen':
            listen.setdefault((r['local_port'], r['proto']), []).append(r)
        else:
            e = _entry('connection', r['local_port'], r['proto'], [r], kb, platform)
            e.update(remote='%s:%d' % (r['remote_host'], r['remote_port']), state=r['state'])
            entries.append(e)
    pub = {}
    for p in published:
        pub.setdefault((p['host_port'], p['proto']), []).append(p)
    attached = set()
    for key, rs in listen.items():
        e = _entry('listen', key[0], key[1], rs, kb, platform)
        if key in pub and (not e['pids'] or _is_proxy(e['process'])):
            _assess(e, kb, pub[key][0])
            attached.add(key)
        entries.append(e)
    for key, ps in pub.items():
        if key not in attached:
            entries.append(_entry('published', key[0], key[1], [], kb, platform,
                                  binds=[p['host_ip'] for p in ps], container=ps[0]))
    entries.sort(key=lambda e: (e['port'], e['proto'], e['kind']))
    return entries


def _display(c):
    return '%s (%s)' % (c['name'], c['image'])


def free_entry(port):
    return dict(kind='free', port=port, proto=None, binds=[], reach=None, pids=[], uids=[], inodes=[], pid=None,
                process=None, path=None, uid=None, user=None, container=None, container_port=None, info=None,
                score=None, level=None,
                status='free', verdict=None, message='')


def exposed_view(entries):
    return sorted((e for e in entries if e['kind'] != 'connection' and RANK[e['reach']] >= 1),
                  key=lambda e: (-e['score'], e['port']))


def _match(e, q):
    if q.isdigit():
        return e['port'] == int(q)
    hay = ' '.join(str(e.get(k) or '') for k in ('process', 'container', 'user'))
    return q in (hay + ' ' + ((e.get('info') or {}).get('name') or '')).lower()


def view(entries, ports=None, status=None, search='', connections=False, exposed=False):
    if exposed:
        rows = exposed_view(entries)
    else:
        rows = [e for e in entries if e['kind'] != 'connection' or connections]
        if ports is not None:
            ps = set(ports)
            rows = [e for e in rows if e['port'] in ps]
            held = {e['port'] for e in rows if e['kind'] != 'connection'}
            rows += [free_entry(p) for p in sorted(ps - held)]
    if status:
        rows = [e for e in rows if e['status'] == status]
    q = search.strip().lower()
    if q:
        rows = [e for e in rows if _match(e, q)]
    return rows if exposed else sorted(rows, key=lambda e: (e['port'], e['proto'] or '', e['kind']))


# --- collectors -------------------------------------------------------------------------------

def _run(argv):
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2,
                           encoding='utf-8', errors='replace')
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def _slurp(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return None


def map_inodes(proc='/proc'):
    out = {}
    try:
        pids = sorted(int(d) for d in os.listdir(proc) if d.isdigit())
    except OSError:
        return out
    for pid in pids:  # ascending, so the lowest pid wins a shared socket
        fd = '%s/%d/fd' % (proc, pid)
        try:
            names = os.listdir(fd)
        except OSError:  # PermissionError, FileNotFoundError
            continue
        for n in names:
            try:
                t = os.readlink(fd + '/' + n)
            except OSError:
                continue
            if t.startswith('socket:['):
                out.setdefault(int(t[8:-1]), pid)
    return out


def _linux_proc(proc, pid):
    d = '%s/%d' % (proc, pid)
    try:
        path = os.readlink(d + '/exe')
    except OSError:
        path = None
    return (_slurp(d + '/comm') or '').strip(), path


def _linux_start(pid, proc='/proc'):
    s = _slurp('%s/%d/stat' % (proc, pid))
    return s[s.rindex(')') + 2:].split()[19] if s and ')' in s else None  # comm may contain spaces


def proc_start(pid):
    if PLATFORM == 'linux':
        return _linux_start(pid)
    out = _run(['/bin/ps', '-o', 'lstart=', '-p', str(pid)])
    return out.strip() or None if out else None


def collect_linux(proc='/proc'):
    rows, ok = [], False
    for proto, fn, v6 in (('tcp', 'tcp', False), ('tcp', 'tcp6', True), ('udp', 'udp', False), ('udp', 'udp6', True)):
        text = _slurp('%s/net/%s' % (proc, fn))
        if text is not None:
            ok = True
            rows += parse_proc_net(text, proto, v6)
    if not ok:
        raise CollectError('cannot read %s/net' % proc)
    inodes, cache = map_inodes(proc), {}
    for r in rows:
        pid = inodes.get(r['inode'])
        if pid is not None:
            r['pid'] = pid
            r['process'], r['path'] = cache.setdefault(pid, _linux_proc(proc, pid))
    return rows


def collect_macos():
    rows, ok = [], False
    for p in ('tcp', 'udp'):
        out = _run(['/usr/sbin/netstat', '-anv', '-p', p])
        if out is not None:
            ok = True
            rows += parse_netstat(out)
    if not ok:
        raise CollectError('netstat failed')
    if not rows:  # a live Mac always has sockets: empty means the kernel filtered the table, not an all-clear
        raise CollectError('netstat returned an empty socket table. On macOS 27 this happens when the Python '
                           'interpreter is not Apple-signed (pyenv, Homebrew); run with /usr/bin/python3.')
    ps = parse_ps(_run(['/bin/ps', '-axo', 'pid=,uid=,comm=']) or '')
    for r in rows:
        if r['pid'] in ps:
            r['uid'], comm = ps[r['pid']]
            if comm.startswith('/'):
                r['path'], r['process'] = comm, os.path.basename(comm)
    return rows


def _exe(cands):
    for c in cands:
        c = os.path.expanduser(c)
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def collect_containers():
    pub, failed = [], False
    for cands, args, parse in ((DOCKER, ['ps', '--format', '{{json .}}'], parse_docker_ps),
                               (PODMAN, ['ps', '--format', 'json'], parse_podman_ps)):
        exe = _exe(cands)
        if exe:
            out = _run([exe] + args)
            if out is None:
                failed = True
            else:
                pub += parse(out)
    return pub, failed


class Collector:
    def __init__(self, kb, warn=lambda m: print(m, file=sys.stderr)):
        self.kb, self.warn, self.warned = kb, warn, False
        self.pub, self.pub_at = [], 0.0

    def snapshot(self):
        rows = collect_linux() if PLATFORM == 'linux' else collect_macos()
        now = time.monotonic()
        if now >= self.pub_at:
            self.pub, failed = collect_containers()
            self.pub_at = now + (30 if failed else 5)  # back off while the daemon is down
        if (PLATFORM == 'linux' and not self.warned and os.geteuid() != 0
                and any(r['kind'] == 'listen' and r['pid'] is None for r in rows)):
            self.warned = True
            self.warn("berth: other users' processes show as uid:N; run with sudo for full attribution.")
        return build_entries(rows, self.pub, self.kb)


# --- kill path (ARCHITECTURE.md section 4) ----------------------------------------------------

def guard(pid):
    if pid <= 1:
        return 'refusing to signal pid %d' % pid
    if pid == os.getpid():
        return 'refusing to signal berth itself'
    return None


def pick_target(entries, port=None, pid=None, proto=None):
    held = [e for e in entries if e['kind'] != 'connection' and (port is None or e['port'] == port)
            and (pid is None or pid in e['pids']) and (proto is None or e['proto'] == proto)]
    if not held:
        return None, ('pid %d holds no listening port' % pid) if pid else 'nothing is listening on port %s' % port
    box = next((e['container'] for e in held if e['container']), None)
    if box:
        return None, 'port is held for container %s; stop the container with docker/podman instead' % box
    pids = sorted({p for e in held for p in e['pids'] if pid is None or p == pid})
    if not pids:
        return None, 'no attributable process (run with sudo)'
    if len(pids) > 1:
        return None, 'several pids hold port %s (%s); use --pid' % (port, ', '.join(map(str, pids)))
    e = next(e for e in held if pids[0] in e['pids'])
    start = proc_start(pids[0])
    if start is None:
        return None, 'cannot read start time of pid %d (gone, or no permission)' % pids[0]
    return dict(pid=pids[0], port=e['port'], proto=e['proto'], start=start, path=e['path'],
                process=e['process'], uid=e['uid'], user=e['user']), None


def _gone(pid, kill, sleep):
    for _ in range(30):
        try:
            kill(pid, 0)
        except ProcessLookupError:
            return True
        sleep(0.1)
    return False


def run_kill(t, collect, force=False, kill=os.kill, sleep=time.sleep):
    pid = t['pid']
    bad = guard(pid)
    if bad:
        return 1, bad
    now = [e for e in collect() if e['kind'] != 'connection' and e['port'] == t['port']
           and e['proto'] == t['proto'] and pid in e['pids']]
    if not now or proc_start(pid) != t['start']:
        return 1, 'process changed since confirmation; aborting'
    sig = signal.SIGTERM
    try:
        kill(pid, sig)
        if _gone(pid, kill, sleep):
            return 0, 'stopped pid %d' % pid
        if not force:
            return 1, 'pid %d still running after 3 s; re-run with --force to SIGKILL' % pid
        sig = signal.SIGKILL
        kill(pid, sig)
        if _gone(pid, kill, sleep):
            return 0, 'killed pid %d' % pid
        return 1, 'pid %d survived SIGKILL' % pid
    except ProcessLookupError:
        return 0, 'pid %d already exited' % pid
    except PermissionError:
        return 1, 'permission denied; run: sudo kill -%s %d' % ('TERM' if sig == signal.SIGTERM else 'KILL', pid)


# --- rendering --------------------------------------------------------------------------------

def proc_cell(e):
    if not e['pids']:
        return 'uid:%d' % e['uid'] if e['uid'] is not None else ''
    s = '%s (%d/%s)' % (e['process'] or '?', e['pid'], e['user'] or '?')
    return s + (' +%d' % (len(e['pids']) - 1) if len(e['pids']) > 1 else '')


def cells(e, remote=False):
    if e['kind'] == 'free':
        c = [str(e['port']), '-', 'free', '-', '-', '', '']
    else:
        c = [str(e['port']), e['proto'], e['status'], e['reach'], '%d %s' % (e['score'], e['level']),
             proc_cell(e), e['container'] or '']
    return c + [e.get('remote', '')] if remote else c


def style_of(e, col):
    if col == 'RISK':
        return e['level']
    if col == 'STATUS':
        return {'free': 'low', 'system': 'dim'}.get(e['status'])
    return None


def render(headers, items, color=False):
    w = [max([len(h)] + [len(c[i]) for _, c in items]) for i, h in enumerate(headers)]

    def line(cs, e=None):
        out = []
        for i, c in enumerate(cs):
            s = c if i == len(cs) - 1 else c.ljust(w[i])
            st = style_of(e, headers[i]) if e else None
            out.append('\x1b[%sm%s\x1b[0m' % (ANSI[st], s) if color and st else s)
        return '  '.join(out).rstrip()
    return [line(headers)] + [line(c, e) for e, c in items]


def _color():
    return sys.stdout.isatty() and 'NO_COLOR' not in os.environ


def table_lines(rows, color=False):
    rem = any(e['kind'] == 'connection' for e in rows)
    return render(HEADERS + (['REMOTE'] if rem else []), [(e, cells(e, rem)) for e in rows], color)


def why_lines(e):
    i = e['info']
    L = ['%d/%s  %s' % (e['port'], e['proto'], i['name'] if i else 'Unknown service'),
         'Purpose:   ' + (i.get('purpose', '') if i else 'Not in the knowledge base; Berth does not guess.'),
         'Reach:     %s (binds: %s)' % (LABEL[e['reach']], ', '.join(e['binds'])),
         'Risk:      %d %s   Status: %s   Kind: %s' % (e['score'], e['level'], e['status'], e['kind']),
         'Verdict:   %s - %s' % (e['verdict'], e['message'])]
    if i and i.get('advice') and i['advice'] != e['message']:
        L.append('Advice:    ' + i['advice'])
    L.append('Process:   ' + (proc_cell(e) or '(none: published, no host socket)'))
    if e['path']:
        L.append('Path:      ' + e['path'])
    if e['container']:
        L.append('Container: ' + e['container'])
    return L


# --- live view --------------------------------------------------------------------------------

def _put(scr, y, x, s, n, attr=0):
    if n > 0:
        try:
            scr.addnstr(y, x, s, n, attr)
        except curses.error:
            pass


class Live:
    def __init__(self, scr, kb, interval):
        self.scr, self.kb, self.ms = scr, kb, int(interval * 1000)
        self.col = Collector(kb, warn=self._note)
        self.q, self.filt, self.all, self.exposed, self.conn = '', 0, False, False, False
        self.sel, self.top, self.key, self.why = 0, 0, None, False
        self.entries, self.err, self.msg = [], None, ''
        self.attrs = {'dim': curses.A_DIM, 'high': curses.A_BOLD}
        if curses.has_colors() and 'NO_COLOR' not in os.environ:
            curses.start_color()
            curses.use_default_colors()
            for n, (name, c) in enumerate((('high', curses.COLOR_RED), ('medium', curses.COLOR_YELLOW),
                                           ('low', curses.COLOR_GREEN)), 1):
                curses.init_pair(n, c, -1)
                self.attrs[name] = curses.color_pair(n)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        scr.keypad(True)
        scr.timeout(self.ms)

    def _note(self, m):
        self.msg = m

    def refresh(self):
        old = (self.entries, self.err, self.msg)
        try:
            self.entries, self.err = self.col.snapshot(), None
        except CollectError as x:
            self.err = str(x)  # keep the last snapshot
        return old != (self.entries, self.err, self.msg)

    def rows(self):
        rows = view(self.entries, None if self.all else self.kb['common'], FILTERS[self.filt] if self.filt else None,
                    self.q, self.conn, self.exposed)
        keys = [(e['kind'], e['port'], e['proto'], e.get('remote')) for e in rows]
        self.sel = keys.index(self.key) if self.key in keys else max(0, min(self.sel, len(rows) - 1))
        self.key = keys[self.sel] if rows else None
        return rows

    def line_input(self, label, text='', single=False):
        self.scr.timeout(-1)
        try:
            while True:
                h, w = self.scr.getmaxyx()
                self.scr.move(h - 1, 0)
                self.scr.clrtoeol()
                _put(self.scr, h - 1, 0, label + text, w - 1, curses.A_BOLD)
                self.scr.refresh()
                k = self.scr.getch()
                if single:
                    return k in (ord('y'), ord('Y'))
                if k in (10, 13, curses.KEY_ENTER):
                    return text
                if k == 27:
                    return None
                if k in (8, 127, curses.KEY_BACKSPACE):
                    text = text[:-1]
                elif 32 <= k < 127:
                    text += chr(k)
        finally:
            self.scr.timeout(self.ms)

    def draw(self):
        scr = self.scr
        scr.erase()
        h, w = scr.getmaxyx()
        rows = self.rows()
        if h < 5 or w < 30:
            _put(scr, 0, 0, 'terminal too small', w - 1)
            scr.refresh()
            return
        scope = 'exposed' if self.exposed else 'all ports' if self.all else 'common ports'
        bar = ' Berth  %d shown | %s | filter:%s | conn:%s%s%s ' % (
            len(rows), scope, FILTERS[self.filt], 'on' if self.conn else 'off',
            ' | /' + self.q if self.q else '', ' | ERROR: ' + self.err if self.err else '')
        _put(scr, 0, 0, bar.ljust(w - 1), w - 1, curses.A_REVERSE)
        foot = self.msg or ' q quit  j/k move  / search  f filter  a common/all  e exposed  c conn  Enter why  x kill'
        _put(scr, h - 1, 0, foot, w - 1, curses.A_DIM)
        body = h - 3
        if self.why and rows:
            for i, l in enumerate(why_lines(rows[self.sel]) if rows[self.sel]['kind'] != 'free'
                                  else ['Port %d is free.' % rows[self.sel]['port']]):
                _put(scr, 2 + i, 1, l, w - 2)
                if i >= body - 1:
                    break
            scr.refresh()
            return
        rem = any(e['kind'] == 'connection' for e in rows)
        heads = HEADERS + (['REMOTE'] if rem else [])
        cs = [cells(e, rem) for e in rows]
        widths = [max([len(x)] + [len(c[i]) for c in cs]) for i, x in enumerate(heads)]
        xs = [sum(widths[:i]) + 2 * i for i in range(len(widths))]
        for i, x in enumerate(heads):
            _put(scr, 1, xs[i], x, w - xs[i] - 1, curses.A_BOLD)
        self.top = min(self.top, self.sel)
        if self.sel >= self.top + body:
            self.top = self.sel - body + 1
        for r in range(body):
            n = self.top + r
            if n >= len(rows):
                break
            sel = curses.A_REVERSE if n == self.sel else 0
            if sel:
                _put(scr, 2 + r, 0, ' ' * (w - 1), w - 1, sel)
            for i, c in enumerate(cs[n]):
                _put(scr, 2 + r, xs[i], c, min(widths[i], w - xs[i] - 1),
                     sel | self.attrs.get(style_of(rows[n], heads[i]) if i < 7 else None, 0))
        scr.refresh()

    def kill(self):
        rows = self.rows()
        e = rows[self.sel] if rows else None
        if not e or e['kind'] in ('free', 'connection'):
            self.msg = 'select a listening row to kill'
            return
        t, err = pick_target(self.entries, e['port'], e['pid'], e['proto'])
        if err:
            self.msg = err
            return
        note = '' if t['uid'] in (None, os.geteuid()) or os.geteuid() == 0 else ' [other user: needs sudo]'
        if self.line_input('Kill pid %d %s (%s) owner %s :%d?%s [y/N] ' % (
                t['pid'], t['process'], t['path'] or '?', t['user'], t['port'], note), single=True):
            self.msg = run_kill(t, self.col.snapshot)[1]
            self.refresh()

    def run(self):
        self.refresh()
        dirty = True
        while True:
            if dirty:
                self.draw()
                dirty = False
            k = self.scr.getch()
            if k == -1:
                dirty = self.refresh()
                continue
            dirty, self.msg = True, ''
            if self.why:
                self.why = False
            elif k == ord('q'):
                return 0
            elif k in (curses.KEY_UP, ord('k')):
                self.sel, self.key = max(0, self.sel - 1), None
            elif k in (curses.KEY_DOWN, ord('j')):
                self.sel, self.key = self.sel + 1, None
            elif k == curses.KEY_PPAGE:
                self.sel, self.key = max(0, self.sel - 10), None
            elif k == curses.KEY_NPAGE:
                self.sel, self.key = self.sel + 10, None
            elif k == ord('/'):
                q = self.line_input('/', self.q)
                if q is not None:
                    self.q = q
            elif k == ord('f'):
                self.filt = (self.filt + 1) % len(FILTERS)
            elif k == ord('a'):
                self.all = not self.all
            elif k == ord('e'):
                self.exposed = not self.exposed
            elif k == ord('c'):
                self.conn = not self.conn
            elif k in (10, 13, curses.KEY_ENTER, ord('w')):
                self.why = True
            elif k == ord('x'):
                self.kill()


# --- commands ---------------------------------------------------------------------------------

def die(msg):
    print('berth: %s' % msg, file=sys.stderr)
    return 2


def load_kb():
    here = os.path.dirname(os.path.abspath(__file__))
    for path, explicit in ((os.environ.get('BERTH_KB'), True), (os.path.join(here, '..', 'shared', 'ports.json'), False)):
        if path:
            try:
                with open(path, encoding='utf-8') as f:
                    return json.load(f)
            except (OSError, ValueError) as x:
                if explicit:
                    print('berth: BERTH_KB unreadable (%s); falling back' % x, file=sys.stderr)
    if _EMBEDDED_KB is None:
        raise SystemExit('berth: no knowledge base (set BERTH_KB or use dist/berth)')
    return _EMBEDDED_KB


def cmd_live(a, kb):
    if curses is None:
        return die('this Python has no curses module; use `berth list` or `berth audit`')
    if not sys.stdout.isatty():
        return die('live needs a terminal; use `berth list`')
    if a.interval <= 0:
        return die('--interval must be positive')
    return curses.wrapper(lambda scr: Live(scr, kb, a.interval).run())


def cmd_list(a, kb):
    spec = a.ports or os.environ.get('BERTH_PORTS')
    try:
        ports = parse_port_spec(spec) if spec else None
    except ValueError as x:
        return die('bad port list: %s' % x)
    if ports is not None and not ports:
        return die('empty port list')
    if ports is None and not a.all:
        ports = kb['common']
    rows = view(Collector(kb).snapshot(), ports, a.status, a.search or '', a.connections)
    if a.json:
        print(json.dumps(rows, indent=2))
    elif rows:
        print('\n'.join(table_lines(rows, _color())))
    else:
        print('(no ports match)')
    return 0


def cmd_exposed(a, kb):
    rows = exposed_view(Collector(kb).snapshot())
    if a.json:
        print(json.dumps(rows, indent=2))
    elif rows:
        print('\n'.join(table_lines(rows, _color())))
    else:
        print('Nothing is reachable beyond this machine.')
    return 0


def cmd_audit(a, kb):
    held = [e for e in Collector(kb).snapshot() if e['kind'] != 'connection']
    order = ('close', 'review', 'expected', 'ok')
    count = {v: sum(e['verdict'] == v for e in held) for v in order}
    code = 1 if count['close'] or (a.strict and count['review']) else 0
    if a.json:
        print(json.dumps({'summary': count, 'entries': held}, indent=2))
        return code
    cols = ['PORT', 'PROTO', 'REACH', 'RISK', 'PROCESS', 'NOTE']
    for v in order:
        grp = [e for e in held if e['verdict'] == v]
        if grp:
            print('%s (%d)' % (v.upper(), len(grp)))
            items = [(e, [str(e['port']), e['proto'], e['reach'], '%d %s' % (e['score'], e['level']),
                          proc_cell(e) + (' [%s]' % e['container'] if e['container'] else ''), e['message']])
                     for e in grp]
            print('\n'.join('  ' + l for l in render(cols, items, _color())) + '\n')
    print('audit: %d close, %d review, %d expected, %d ok' % tuple(count[v] for v in order))
    return code


def cmd_why(a, kb):
    mine = [e for e in Collector(kb).snapshot()
            if e['kind'] != 'connection' and e['port'] == a.port and (not a.proto or e['proto'] == a.proto)]
    if mine:
        print('\n\n'.join('\n'.join(why_lines(e)) for e in mine))
        return 0
    print('Port %d is free: nothing is listening or published on it.' % a.port)
    seen = []
    for pr in [a.proto] if a.proto else ['tcp', 'udp']:
        i = lookup(kb, None, a.port, pr)
        if i and i not in seen:
            seen.append(i)
            print('If something binds it, it is usually: %s. %s' % (i['name'], i.get('purpose', '')))
            if i.get('advice'):
                print('Advice: ' + i['advice'])
    return 0


def cmd_kill(a, kb):
    if (a.port is None) == (a.pid is None):
        return die('give exactly one of PORT or --pid')
    col = Collector(kb)
    t, err = pick_target(col.snapshot(), a.port, a.pid)
    if err:
        return die(err)
    bad = guard(t['pid'])
    if bad:
        return die(bad)
    print('Target: pid %d  %s  port %d/%s\n  path:  %s\n  owner: %s' % (
        t['pid'], t['process'], t['port'], t['proto'], t['path'] or '?', t['user']))
    if t['uid'] not in (None, os.geteuid()) and os.geteuid() != 0:
        print('  note:  owned by another user; killing it needs sudo.')
    if not a.yes:
        try:
            ok = input('Send SIGTERM? [y/N] ').strip().lower() == 'y'
        except EOFError:
            ok = False
        if not ok:
            print('aborted')
            return 1
    code, msg = run_kill(t, col.snapshot, a.force)
    print(msg, file=sys.stderr if code else sys.stdout)
    return code


def build_parser():
    ap = argparse.ArgumentParser(prog='berth', description='Who holds a port, how far it reaches, should it be open.')
    sub = ap.add_subparsers(dest='cmd')
    p = sub.add_parser('live', help='curses live view (default on a TTY)')
    p.add_argument('--interval', type=float, default=2.0)
    p = sub.add_parser('list', help='table of ports (default when piped)')
    p.add_argument('--all', action='store_true', help='every listening port, not just the common list')
    p.add_argument('--connections', action='store_true')
    p.add_argument('--ports', help='port list, e.g. "3000-3005, 8080" (overrides common list and BERTH_PORTS)')
    p.add_argument('--status', choices=('free', 'occupied', 'system'))
    p.add_argument('--search')
    p.add_argument('--json', action='store_true')
    p = sub.add_parser('exposed', help='listeners reachable beyond this machine')
    p.add_argument('--json', action='store_true')
    p = sub.add_parser('audit', help='verdict per listener; exit 1 on any "close"')
    p.add_argument('--json', action='store_true')
    p.add_argument('--strict', action='store_true', help='also exit 1 on "review"')
    p = sub.add_parser('why', help='why is this port open')
    p.add_argument('port', type=int)
    p.add_argument('--proto', choices=('tcp', 'udp'))
    p = sub.add_parser('kill', help='stop the process holding a port (SIGTERM)')
    p.add_argument('port', type=int, nargs='?')
    p.add_argument('--pid', type=int)
    p.add_argument('--force', action='store_true', help='SIGKILL if still alive after 3 s')
    p.add_argument('--yes', action='store_true', help='skip the confirmation prompt')
    return ap


CMDS = {'live': cmd_live, 'list': cmd_list, 'exposed': cmd_exposed, 'audit': cmd_audit, 'why': cmd_why,
        'kill': cmd_kill}


def main(argv=None):
    ap = build_parser()
    a = ap.parse_args(argv)
    if a.cmd is None:
        a = ap.parse_args(['live' if sys.stdout.isatty() else 'list'])
    kb = load_kb()
    try:
        return CMDS[a.cmd](a, kb)
    except CollectError as x:
        return die(str(x))
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


if __name__ == '__main__':
    sys.exit(main())
