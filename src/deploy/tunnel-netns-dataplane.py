#!/usr/bin/env python3
"""Opt in: python3 tunnel-netns-dataplane.py --ssh-alias ALIAS (or --local-linux).

Only the SSH transport uses host networking. Ship this file and the adjacent helper
on stdin; no remote files, named namespaces, Docker, or production preflight.
A veth stands in for each routed interface; this is NOT a bridge/Docker boot test.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import socket
import subprocess as sp
import sys
import time
import types

IP = '/usr/sbin/ip'
NFT = '/usr/sbin/nft'
PY = '/usr/bin/python3'
UNSHARE = '/usr/bin/unshare'
NSENTER = '/usr/bin/nsenter'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/'}
SELF = '/proc/self/ns/net'
R, G, E, T, A = '10.245.31.2', '10.245.31.1', '10.245.32.1', '10.245.32.2', '10.245.33.1'
R6, G6, E6, T6 = 'fd42:da7a:1::2', 'fd42:da7a:1::1', 'fd42:da7a:2::1', 'fd42:da7a:2::2'
OK, OTHER = 41081, 41082


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(args, stdin=None):
    result = sp.run(args, input=stdin or '', text=True, capture_output=True, cwd='/', env=ENV, timeout=5)
    need(result.returncode == 0, f'{args[0]} exited {result.returncode}: {result.stderr.strip()}')
    return result.stdout


def fresh(prefix, forbidden):
    """Read-only gate before topology changes; check both address families/all tables."""
    ino = int(run([*prefix, '/usr/bin/stat', '-Lc', '%i', SELF]))
    need(ino not in forbidden, f'refusing reused namespace inode {ino}')
    links = json.loads(run([*prefix, IP, '-j', 'link', 'show']))
    need([i['ifname'] for i in links] == ['lo'] and 'UP' not in links[0]['flags'], 'not a fresh loopback-only namespace')
    for family in ('-4', '-6'):
        need(json.loads(run([*prefix, IP, '-j', family, 'route', 'show', 'table', 'all'])) == [], 'namespace already has routes')
    return ino


def modules():
    """Refuse to request missing kernel modules on a shared host (built-ins OK)."""
    path = Path('/lib/modules', os.uname().release, 'modules.builtin')
    builtin = {Path(line).stem for line in path.read_text().splitlines()} if path.is_file() else set()
    # The counter expression is part of nf_tables, not a separate nft_counter module.
    required = ('veth', 'ipv6', 'nf_tables', 'nf_conntrack', 'nft_ct', 'nf_nat', 'nft_chain_nat', 'nft_nat')
    missing = [name for name in required if not Path('/sys/module', name).is_dir() and name not in builtin]
    need(not missing, f'kernel facilities not already present (no modprobe): {missing}')


def stop(p):
    if p.poll() is None:
        p.kill()
    p.wait(timeout=2)


def namespace(stack, forbidden):
    """Keep an anonymous child alive and pin its netns fd; never open a named netns."""
    p = sp.Popen([UNSHARE, '-n', '--', '/usr/bin/sleep', '55'], cwd='/', env=ENV, stdin=sp.DEVNULL)
    stack.callback(stop, p)
    name = f'/proc/{p.pid}/ns/net'
    deadline = time.monotonic() + 2
    while os.stat(name).st_ino == os.stat(SELF).st_ino:
        need(time.monotonic() < deadline and p.poll() is None, 'child unshare failed')
        time.sleep(.01)
    fd = os.open(name, os.O_RDONLY)
    stack.callback(os.close, fd)
    prefix = [NSENTER, f'--net=/proc/{os.getpid()}/fd/{fd}', '--']
    ino = fresh(prefix, forbidden)
    need(ino == os.fstat(fd).st_ino, 'wrong child namespace')
    forbidden.add(ino)
    return p, prefix


SERVER = '''
import selectors, socket, sys
sel = selectors.DefaultSelector()
for spec in sys.argv[1:]:
    host, port = spec.rsplit(',', 1)
    s = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, socket.SOCK_STREAM)
    s.bind((host, int(port))); s.listen(4); sel.register(s, selectors.EVENT_READ)
print('ready', flush=True)
for _ in range(24):
    events = sel.select(45)
    if not events: break
    for key, _ in events:
        c, _ = key.fileobj.accept()
        with c:
            c.settimeout(2)
            if c.recv(1024).startswith(b'GET /fixture HTTP/1.0\\r\\n'):
                c.sendall(b'HTTP/1.0 200 OK\\r\\nContent-Length: 7\\r\\n\\r\\nfixture')
'''
CLIENT = '''
import socket, sys
host, port = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(1.2)
    try: s.connect((host, int(port)))
    except TimeoutError:
        print('connect timeout'); sys.exit(0)
    s.sendall(b'GET /fixture HTTP/1.0\\r\\n\\r\\n')
    with s.makefile('rb') as f: data = f.read(256)
    if data != b'HTTP/1.0 200 OK\\r\\nContent-Length: 7\\r\\n\\r\\nfixture': sys.exit('invalid HTTP response')
    print('HTTP 200 fixture')
'''


def serve(stack, prefix, endpoints):
    p = sp.Popen([*prefix, PY, '-IBu', '-c', SERVER, *[f'{a},{b}' for a, b in endpoints]],
                 cwd='/', env=ENV, stdin=sp.DEVNULL, stdout=sp.PIPE, text=True)
    stack.callback(p.stdout.close); stack.callback(stop, p)
    with selectors.DefaultSelector() as selector:
        selector.register(p.stdout, selectors.EVENT_READ)
        need(selector.select(3) and p.stdout.readline() == 'ready\n', 'dummy listener unavailable')


def wire(p, prefix, outer, inner, gateway, addr, gateway6, addr6, ipv6):
    """Create both ends within our namespaces, with no default route anywhere."""
    need(p.poll() is None, 'namespace holder exited')
    run([IP, 'link', 'add', outer, 'type', 'veth', 'peer', 'name', inner, 'netns', str(p.pid)])
    for ns, dev, four, six in [([], outer, gateway, gateway6), (prefix, inner, addr, addr6)]:
        run([*ns, IP, 'addr', 'add', four + '/30', 'dev', dev])
        if ipv6:
            run([*ns, IP, '-6', 'addr', 'add', six + '/64', 'dev', dev, 'nodad'])
        run([*ns, IP, 'link', 'set', dev, 'up'])


def observers(ipv6):
    """Observe only, immediately before/after the helper chains (priority -50)."""
    cases = [('allowed', T, OK, 'forward', f'ct original ip daddr {T} ip daddr {T} tcp dport {OK}'),
             ('port', T, OTHER, 'forward', f'ip daddr {T} tcp dport {OTHER}'),
             ('local', G, OK, 'input', f'ip daddr {G} tcp dport {OK}'),
             ('alias', A, OK, 'forward', f'ct status dnat ct original ip daddr {A} ip daddr {T} tcp dport {OK}')]
    if ipv6:
        cases.append(('ipv6', T6, OK, 'forward', f'ip6 daddr {T6} tcp dport {OK}'))
    lines = ['create table ip fx_nat',
             'add chain ip fx_nat pre { type nat hook prerouting priority dstnat; policy accept; }',
             f'add rule ip fx_nat pre iifname "fx_in" ip daddr {A} tcp dport {OK} dnat to {T}:{OK}',
             'create table inet fx_obs']
    for side, prio in [('before', -51), ('after', -49)]:
        for hook in ('input', 'forward'):
            lines.append(f'add chain inet fx_obs {hook}_{side} {{ type filter hook {hook} priority {prio}; policy accept; }}')
        for label, _, _, hook, match in cases:
            lines.append(f'add rule inet fx_obs {hook}_{side} iifname "fx_in" {match} counter comment "{label}_{side}"')
    run([NFT, '-f', '-'], '\n'.join(lines) + '\n')
    return cases


def counts():
    result = {}
    for obj in json.loads(run([NFT, '-j', 'list', 'table', 'inet', 'fx_obs']))['nftables']:
        if 'rule' in obj:
            r = obj['rule']; result[r['comment']] = next(e['counter']['packets'] for e in r['expr'] if 'counter' in e)
    return result


def probe(cases, client, enforcing):
    for label, addr, port, _, _ in cases:
        pre = counts()
        result = run([*client, PY, '-IB', '-c', CLIENT, addr, str(port)]).strip()
        post = counts()
        before, after = [post[label + '_' + side] - pre[label + '_' + side] for side in ('before', 'after')]
        allow = not enforcing or label == 'allowed'
        print(f'{"policy" if enforcing else "control"} {label}: {result}; hook packets before={before} after={after}', flush=True)
        need(before > 0 and (after > 0 if allow else after == 0), 'hook evidence mismatch: ' + label)
        need(result == ('HTTP 200 fixture' if allow else 'connect timeout'), 'unexpected socket outcome: ' + label)


def isolated(helper, caller):
    need(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root in a disposable network namespace required')
    forbidden = {caller, os.stat('/proc/1/ns/net').st_ino}
    outer = fresh([], forbidden); forbidden.add(outer)
    print(f'PASS fresh outer: caller={caller} outer={outer}; only lo (down); empty IPv4/IPv6 routes in all tables', flush=True)
    modules()
    initial = json.loads(run([NFT, '-j', 'list', 'ruleset']))['nftables']
    need(all(set(o) == {'metainfo'} for o in initial), 'nonempty outer nft ruleset')
    h = types.ModuleType('fixture_host'); exec(compile(helper, 'tunnel-host.py', 'exec'), h.__dict__)
    # Change only identity constants in memory. Compiler, parser, installer and verifier are original.
    h.BR, h.TABLE, h.OWNER, h.CIDR, h.RUNNER = 'fx_in', 'fx_policy', 'fixture-only', '10.245.31.0/30', R
    print(f'caller={caller} outer={outer} fresh lo only; no routes/rules; {run([NFT, "--version"]).strip()}; kernel={os.uname().release}; helper={hashlib.sha256(helper.encode()).hexdigest()}')
    with ExitStack() as stack:
        cp, client = namespace(stack, forbidden); tp, target = namespace(stack, forbidden)
        print(f'fresh child netns client={os.stat(f"/proc/{cp.pid}/ns/net").st_ino} target={os.stat(f"/proc/{tp.pid}/ns/net").st_ino}')
        ipv6 = Path('/proc/sys/net/ipv6/conf/default/disable_ipv6').is_file() and all(
            run([*ns, '/usr/sbin/sysctl', '-n', 'net.ipv6.conf.default.disable_ipv6']).strip() == '0' for ns in ([], client, target))
        if not ipv6: print('SKIP IPv6: disabled/unavailable in fresh namespace')
        wire(cp, client, h.BR, 'fx_client', G, R, G6, R6, ipv6)
        wire(tp, target, 'fx_out', 'fx_target', E, T, E6, T6, ipv6)
        run(['/usr/sbin/sysctl', '-qw', 'net.ipv4.ip_forward=1'])
        for addr in (T, A): run([*client, IP, 'route', 'add', addr + '/32', 'via', G])
        run([*target, IP, 'route', 'add', R + '/32', 'via', E])
        if ipv6:
            run(['/usr/sbin/sysctl', '-qw', 'net.ipv6.conf.all.forwarding=1'])
            run([*client, IP, '-6', 'route', 'add', T6 + '/128', 'via', G6])
            run([*target, IP, '-6', 'route', 'add', R6 + '/128', 'via', E6])
        serve(stack, target, [(T, OK), (T, OTHER)] + ([(T6, OK)] if ipv6 else []))
        serve(stack, [], [(G, OK)])
        if ipv6:
            # Link-local DAD can outlast the short HTTP timeout. Let all four veth
            # ends finish before using IPv6 neighbor discovery as a positive control.
            deadline = time.monotonic() + 6
            while True:
                pending = []
                for ns, dev in (([], h.BR), (client, 'fx_client'), ([], 'fx_out'), (target, 'fx_target')):
                    info = json.loads(run([*ns, IP, '-j', '-6', 'addr', 'show', 'dev', dev]))[0]['addr_info']
                    if not any(a['scope'] == 'link' and not a.get('tentative') and not a.get('dadfailed') for a in info):
                        pending.append(dev)
                if not pending: break
                need(time.monotonic() < deadline, 'IPv6 link-local addresses not ready: ' + ','.join(pending))
                time.sleep(.05)
        cases = observers(ipv6); probe(cases, client, False)
        peers = h.endpoints(json.dumps({'server': '', 'targets': [f'{T}:{OK}']}).encode())
        policy = h.rules(peers, {T: 'fx_out'})
        h.nft_batch(h.program(policy)); digest = h.exact(policy)
        print(f'PASS native check/install and independent namespace exact: {digest}')
        probe(cases, client, True)
        need(h.exact(policy) == digest, 'rules changed across traffic test')
    print('PASS isolated synthetic dataplane; exact repeated after traffic')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--ssh-alias', metavar='ALIAS', help='trusted SSH config alias; no default destination')
    choice.add_argument('--local-linux', action='store_true')
    args = parser.parse_args()
    if args.ssh_alias is not None and not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,127}', args.ssh_alias):
        parser.error('--ssh-alias must be a simple SSH config alias, not an address or SSH option')
    here = Path(__file__)
    payload = json.dumps([here.read_text(), here.with_name('tunnel-host.py').read_text()])
    bootstrap = ("import json,sys; f,h=json.load(sys.stdin); ns={'__name__':'fixture'}; "
                 "exec(compile(f,'netns-fixture','exec'),ns); ns['isolated'](h,int(sys.argv[1]))")
    cmd = ('set -eu; caller=$(/usr/bin/stat -Lc %i /proc/self/ns/net); '
           'exec /usr/bin/timeout -k 2s 50s /usr/bin/unshare -n -- /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin '
           f'LC_ALL=C HOME=/ {PY} -IBu -c {shlex.quote(bootstrap)} "$caller"')
    if args.ssh_alias is not None:
        command = ['/usr/bin/ssh', '-T', '-a', '-x', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes',
                   '-oUpdateHostKeys=no', '-oClearAllForwardings=yes', '-oControlMaster=no', '-oControlPath=none',
                   '-oPermitLocalCommand=no', '-oConnectTimeout=5', '-oConnectionAttempts=1',
                   '-oPreferredAuthentications=publickey', '--', args.ssh_alias, cmd]
    else:
        need(sys.platform == 'linux', '--local-linux requires Linux'); command = ['/bin/sh', '-c', cmd]
    sys.exit(sp.run(command, input=payload, text=True, timeout=65).returncode)


if __name__ == '__main__':
    main()
