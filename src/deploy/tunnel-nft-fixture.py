#!/usr/bin/python3
"""Opt-in kernel nft parser/roundtrip tests; all nft invocations confined to new netns."""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).absolute()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--authorize-disposable-linux-netns', action='store_true')
    p.add_argument('--child')
    a = p.parse_args()
    if not a.authorize_disposable_linux_netns or sys.platform != 'linux' or os.geteuid() != 0:
        sys.exit('Explicit authorization on a disposable Linux VM is required.')
    ns = '/proc/self/ns/net'
    if a.child is None:
        subprocess.run(['/usr/bin/unshare', '--net', '--', '/usr/bin/python3', '-I', '-B', str(HERE),
                        '--authorize-disposable-linux-netns', '--child', str(os.stat(ns).st_ino)], check=True)
        return
    if os.stat(ns).st_ino in (int(a.child), os.stat('/proc/1/ns/net').st_ino):
        sys.exit('Refusing initial/caller network namespace.')
    spec = importlib.util.spec_from_file_location('tunnel_host', HERE.with_name('tunnel-host.py'))
    h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
    # Require a newly created empty namespace, never modify an existing ruleset.
    import json
    initial = json.loads(h.run([h.NFT, '-j', 'list', 'ruleset']))['nftables']
    if any(set(o) != {'metainfo'} for o in initial):
        sys.exit('Refusing nonempty namespace.')
    h.boot_guard(); h.boot_guard()
    peers = h.endpoints(b'{"server":"","targets":["10.8.1.1:8000"]}')
    expected = h.rules(peers, {'10.8.1.1': 'fake0'})
    h.replace_owned(h.guard(), expected)
    h.exact(expected); h.exact(expected)
    # Rules broken after two successes must not become the next trusted reference.
    h.nft_batch(f'insert rule inet {h.TABLE} runner_forward iifname "{h.BR}" accept\n')
    for _ in range(2):
        try:
            h.exact(expected)
        except ValueError:
            continue
        raise RuntimeError('unexpected rule trusted')
    print('PASS: native kernel parser, guard, atomic replacement, repeat checks, drift rejection')


if __name__ == '__main__':
    main()
