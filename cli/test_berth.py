#!/usr/bin/env python3
"""Golden-fixture suite for berth.py. The same shared/fixtures/expected.json drives the Swift tests."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(ROOT, 'shared', 'fixtures')
sys.path.insert(0, HERE)
import berth  # noqa: E402

with open(os.path.join(FIX, 'expected.json')) as f:
    X = json.load(f)
with open(os.path.join(ROOT, 'shared', 'ports.json')) as f:
    KB = json.load(f)


def text(name):
    with open(os.path.join(FIX, name)) as f:
        return f.read()


def by_key(entries, kind=None):
    return {(e['port'], e['proto']): e for e in entries if kind is None or e['kind'] == kind}


class Golden(unittest.TestCase):
    def test_reach(self):
        for host, want in X['reach']:
            self.assertEqual(berth.reach(host), want, host)

    def test_port_spec(self):
        for spec, want in X['port_spec']:
            if want == 'error':
                with self.assertRaises(ValueError, msg=spec):
                    berth.parse_port_spec(spec)
            else:
                self.assertEqual(berth.parse_port_spec(spec), want, spec)

    def test_risk(self):
        for c in X['risk']:
            s = berth.risk_score(c['base'], c['reach'], c['signature'])
            self.assertEqual((s, berth.risk_level(s)), (c['score'], c['level']), c)

    def test_lookup(self):
        for c in X['lookup']:
            info = berth.lookup(KB, c['process'], c['port'], c['proto'])
            self.assertEqual(info['name'] if info else None, c['name'], c)

    def test_status(self):
        for c in X['status']:
            got = berth.classify_status(c['platform'], c['pid'], c['uid'], c['path'], c['process'], KB)
            self.assertEqual(got, c['status'], c)

    def test_verdict(self):
        for c in X['verdict']:
            info = berth.lookup(KB, c['process'], c['port'], c['proto'])
            s = berth.risk_score(info['risk'] if info else 2, c['reach'], c['signature'])
            lv = berth.risk_level(s)
            self.assertEqual((s, lv, berth.verdict(info, c['reach'], lv)[0]), (c['score'], c['level'], c['verdict']), c)

    def test_netstat(self):
        n = X['netstat']
        rows = berth.parse_netstat(text(n['tcp_file'])) + berth.parse_netstat(text(n['udp_file']))
        entries = berth.build_entries(rows, [], KB, 'macos')
        listen, conns = by_key(entries, 'listen'), [e for e in entries if e['kind'] == 'connection']
        for proto, cnt in n['listen_count'].items():
            self.assertEqual(sum(1 for k in listen if k[1] == proto), cnt, proto)
        for proto, cnt in n['connection_count'].items():
            self.assertEqual(sum(1 for e in conns if e['proto'] == proto), cnt, proto)
        for c in n['listen']:
            e = listen[(c['port'], c['proto'])]
            self.assertEqual((e['reach'], e['pids'], e['process']), (c['reach'], c['pids'], c['process']), c)
        for port, proto in n['absent_listen']:
            self.assertNotIn((port, proto), listen)
        rows_by_port = {(r['local_port'], r['proto']): r for r in rows if r['kind'] == 'connection'}
        for c in n['connections']:
            r = rows_by_port[(c['local_port'], c['proto'])]
            got = (r['remote_host'], r['remote_port'], r['state'], r['pid'], r['process'], r['rx'], r['tx'])
            self.assertEqual(got, (c['remote_host'], c['remote_port'], c['state'], c['pid'], c['process'], c['rx'], c['tx']), c)

    def test_proc_net(self):
        p = X['proc_net']
        rows = (berth.parse_proc_net(text(p['files']['tcp']), 'tcp', False)
                + berth.parse_proc_net(text(p['files']['tcp6']), 'tcp', True)
                + berth.parse_proc_net(text(p['files']['udp']), 'udp', False))
        entries = berth.build_entries(rows, [], KB, 'linux')
        listen = by_key(entries, 'listen')
        for proto, cnt in p['listen_count'].items():
            self.assertEqual(sum(1 for k in listen if k[1] == proto), cnt, proto)
        conns = [r for r in rows if r['kind'] == 'connection']
        for proto, cnt in p['connection_count'].items():
            self.assertEqual(sum(1 for r in conns if r['proto'] == proto), cnt, proto)
        for c in p['listen']:
            e = listen[(c['port'], c['proto'])]
            self.assertEqual((e['reach'], e['uids'], e['inodes']), (c['reach'], c['uids'], c['inodes']), c)
            if 'host' in c:
                self.assertIn(c['host'], e['binds'])
        for c in p['connections']:
            r = next(r for r in conns if r['local_port'] == c['local_port'] and r['proto'] == c['proto'])
            self.assertEqual((r['local_host'], r['remote_host'], r['remote_port'], r['state']),
                             (c['local_host'], c['remote_host'], c['remote_port'], c['state']), c)

    def test_containers(self):
        c = X['containers']
        pub = berth.parse_docker_ps(text(c['docker_file'])) + berth.parse_podman_ps(text(c['podman_file']))
        self.assertEqual(pub, c['published'])
        m = c['merge']
        rows = [berth.mkrow(proto=s['proto'], local_host=s['host'], local_port=s['port'], pid=s['pid'],
                            process=s['process'], kind='listen', state='LISTEN') for s in m['sockets']]
        entries = berth.build_entries(rows, [p for p in pub if p['runtime'] == 'docker'], KB, 'macos')
        got = {(e['port'], e['proto'], e['kind']): e for e in entries}
        self.assertEqual(len(entries), len(m['entries']))
        for w in m['entries']:
            e = got[(w['port'], w['proto'], w['kind'])]
            self.assertEqual((e['container'], e['reach']), (w['container'], w['reach']), w)
        self.assertEqual(got[(5433, 'tcp', 'listen')]['info']['name'], 'PostgreSQL')  # container port, not proxy


class Behaviour(unittest.TestCase):
    def test_inode_to_pid_from_fake_proc(self):
        with tempfile.TemporaryDirectory() as proc:
            for pid, inode in ((4242, 30111), (77, 30111), (900, 50002)):
                os.makedirs('%s/%d/fd' % (proc, pid))
                os.symlink('socket:[%d]' % inode, '%s/%d/fd/3' % (proc, pid))
                with open('%s/%d/comm' % (proc, pid), 'w') as f:
                    f.write('redis-server\n' if inode == 30111 else 'node\n')
            os.makedirs('%s/self' % proc)  # non-numeric entries are ignored
            self.assertEqual(berth.map_inodes(proc), {30111: 77, 50002: 900})  # lowest pid wins a shared socket
            self.assertEqual(berth._linux_proc(proc, 900)[0], 'node')

    def test_kill_guard_refuses_protected_pids(self):
        sent = []
        kill = lambda pid, sig: sent.append((pid, sig))  # noqa: E731
        for pid in (0, 1, os.getpid()):
            code, msg = berth.run_kill(dict(pid=pid, port=1, proto='tcp', start='x'), lambda: [], kill=kill)
            self.assertEqual(code, 1, msg)
        self.assertEqual(sent, [])

    def test_kill_aborts_when_process_changed(self):
        sent = []
        t = dict(pid=999999, port=5432, proto='tcp', start='never')
        code, msg = berth.run_kill(t, lambda: [], kill=lambda p, s: sent.append(p))
        self.assertEqual((code, sent), (1, []))
        self.assertIn('changed', msg)

    def test_bundle_runs_without_shared_kb(self):
        sys.path.insert(0, os.path.join(ROOT, 'scripts'))
        import bundle_cli
        with tempfile.TemporaryDirectory() as d:
            out = bundle_cli.bundle(ROOT, os.path.join(d, 'berth'))
            env = dict(os.environ)
            env.pop('BERTH_KB', None)
            # Load the bundle as a module (no live collection, so the result doesn't depend on the interpreter).
            probe = ('import importlib.machinery as m; b = m.SourceFileLoader("b", %r).load_module(); '
                     'print(b.lookup(b.load_kb(), None, 6379, "tcp")["name"])' % out)
            r = subprocess.run([sys.executable, '-I', '-c', probe], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=env, cwd=d, universal_newlines=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), 'Redis')


if __name__ == '__main__':
    unittest.main()
