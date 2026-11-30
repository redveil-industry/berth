#!/usr/bin/env python3
"""Inline shared/ports.json into cli/berth.py -> dist/berth (one file to scp to a server)."""
import json
import os
import sys

MARKER = '_EMBEDDED_KB = None  # replaced by scripts/bundle_cli.py'


def bundle(root, out):
    with open(os.path.join(root, 'cli', 'berth.py'), encoding='utf-8') as f:
        src = f.read()
    with open(os.path.join(root, 'shared', 'ports.json'), encoding='utf-8') as f:
        kb = json.load(f)
    if src.count(MARKER) != 1:
        raise SystemExit('bundle_cli: marker line not found exactly once in cli/berth.py')
    literal = json.dumps(kb, separators=(',', ':'), ensure_ascii=True)
    src = src.replace(MARKER, '_EMBEDDED_KB = json.loads(%r)  # bundled from shared/ports.json' % literal)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, 'w', encoding='utf-8') as f:
        f.write(src)
    os.chmod(out, 0o755)
    compile(src, out, 'exec')  # fail the build, not the server, on a syntax error
    return out


if __name__ == '__main__':
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    print(bundle(root, sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, 'dist', 'berth')))
