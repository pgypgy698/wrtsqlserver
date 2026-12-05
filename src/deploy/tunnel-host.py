#!/usr/bin/python3
"""Manual Ubuntu-only sidecar isolation. No daemon, Docker mutations or global firewall edits."""
from contextlib import contextmanager
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

POLICY = Path('/run/db-relay-dev-tunnel-policy')
BR = 'br-dbtun-v1'
NETWORK = 'db-relay-tunnels-v1'
CIDR = '172.31.254.0/30'
RUNNER = '172.31.254.2'
TABLE = 'db_relay_tunnel_v1'
OWNER = 'db-relay-tunnels:exclusive:v1'
TTL = 30
DOCKER = ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock']
NFT = '/usr/sbin/nft'
IP = '/usr/sbin/ip'
RESERVED = tuple(map(ipaddress.ip_network, ['0.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4']))


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def run(args, data=None):
    return subprocess.run(args, input=data or '', cwd='/', text=True, check=True, timeout=10,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/'}).stdout.strip()


def trusted(path, directory=True):
    path = Path(path)
    need(path.is_absolute() and str(path) == os.path.normpath(path) and
         not any(s.startswith('.env') for s in path.parts), 'absolute trusted path required')
    for p in [*reversed(path.parents), path]:
        st = p.lstat()
        kind = stat.S_ISDIR if directory or p != path else stat.S_ISREG
        need(kind(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
             'untrusted path, owner or permissions')
        if kind == stat.S_ISREG:
            need(st.st_nlink == 1, 'linked policy file')
    return path


def unique(pairs):
    need(len(dict(pairs)) == len(pairs), 'duplicate policy key')
    return dict(pairs)


def parse_port(text, label):
    need(type(text) == str and re.fullmatch(r'[1-9][0-9]{0,4}', text), label + ' port required')
    port = int(text)
    need(port <= 65535 and port not in (6379, 16379, 18080), 'reserved address/service')
    return port


def endpoints(raw):
    """Exact IPv4 peers for nft/routes. Wildcard server (*:port) is returned via policy_spec."""
    peers, _, _ = policy_spec(raw)
    return peers


def policy_spec(raw):
    need(len(raw) <= 65536, 'oversized policy')
    row = json.loads(raw, object_pairs_hook=unique)
    need(type(row) == dict and set(row) == {'server', 'targets'} and type(row['targets']) == list
         and 1 <= len(row['targets']) <= 64, 'invalid policy schema')
    need(type(row['server']) is str, 'explicit server string required')
    lan_only = row['server'] == ''
    any_public_port = None
    private = tuple(map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
    result = []
    if not lan_only:
        if re.fullmatch(r'\*:[1-9][0-9]{0,4}', row['server']):
            any_public_port = parse_port(row['server'].split(':', 1)[1], 'wildcard server')
        else:
            need(re.fullmatch(r'[0-9.]+:[1-9][0-9]{0,4}', row['server']), 'literal IPv4:port required')
            host, port_text = row['server'].split(':', 1)
            ip, port = ipaddress.IPv4Address(host), parse_port(port_text, 'server')
            need(not any(ip in net for net in RESERVED) and ip not in ipaddress.ip_network(CIDR),
                 'reserved address/service')
            result.append((host, port))
    for text in row['targets']:
        need(type(text) == str and re.fullmatch(r'[0-9.]+:[1-9][0-9]{0,4}', text), 'literal IPv4:port required')
        host, port_text = text.split(':', 1)
        ip, port = ipaddress.IPv4Address(host), parse_port(port_text, 'target')
        need(not any(ip in net for net in RESERVED) and ip not in ipaddress.ip_network(CIDR),
             'reserved address/service')
        need(not lan_only or any(ip in net for net in private), 'local-only target must be RFC1918')
        need((host, port) not in result, 'duplicate endpoint')
        result.append((host, port))
    return result, lan_only, any_public_port


def field(kind, **kw):
    return {kind: kw}


def eq(left, right, op='=='):
    return field('match', op=op, left=left, right=right)


def rules(peers, interfaces, any_public_port=None):
    # Independent inet base chains: an ACCEPT in any earlier host chain cannot bypass our DROP;
    # RETURN from our own base chain still subjects approved traffic to normal host policy.
    common = dict(family='inet', table=TABLE)
    objects = [field('table', family='inet', name=TABLE, comment=OWNER)]
    for chain, hook in [('runner_input', 'input'), ('runner_forward', 'forward'), ('runner_output', 'output')]:
        objects.append(field('chain', **common, name=chain, type='filter', hook=hook, prio=-50, policy='accept'))
    def add(chain, expr, verdict):
        objects.append(field('rule', **common, chain='runner_' + chain, expr=[*expr, {verdict: None}]))
    ingress = eq(field('meta', key='iifname'), BR)
    egress = eq(field('meta', key='oifname'), BR)
    add('input', [ingress], 'drop')  # Host-local, including bridge/gateway and host service aliases.
    add('output', [egress], 'drop')  # No host-initiated connection to the runner.
    ip = lambda name: field('payload', protocol='ip', field=name)
    tcp = lambda name: field('payload', protocol='tcp', field=name)
    # DNAT is already resolved by the FORWARD hook. Reject translated tuples BEFORE allows.
    for interface in (ingress, egress):
        add('forward', [interface, eq(field('ct', key='status'), 'dnat', 'in')], 'drop')
    for host, port in peers:
        add('forward', [ingress, eq(field('meta', key='oifname'), interfaces[host]),
                        eq(ip('saddr'), RUNNER), eq(ip('daddr'), host), eq(tcp('dport'), port),
                        eq(field('ct', key='direction'), 'original')], 'return')
        add('forward', [egress, eq(field('meta', key='iifname'), interfaces[host]),
                        eq(ip('daddr'), RUNNER), eq(ip('saddr'), host), eq(tcp('sport'), port),
                        eq(field('ct', key='direction'), 'reply'), eq(field('ct', key='state'), 'established', 'in')], 'return')
    if any_public_port is not None:
        # *:port — pin only egress iface + frps port; admin UI chooses the concrete VPS IPv4.
        need('*' in interfaces, 'wildcard egress interface required')
        dev = interfaces['*']
        add('forward', [ingress, eq(field('meta', key='oifname'), dev),
                        eq(ip('saddr'), RUNNER), eq(tcp('dport'), any_public_port),
                        eq(field('ct', key='direction'), 'original')], 'return')
        add('forward', [egress, eq(field('meta', key='iifname'), dev),
                        eq(ip('daddr'), RUNNER), eq(tcp('sport'), any_public_port),
                        eq(field('ct', key='direction'), 'reply'), eq(field('ct', key='state'), 'established', 'in')], 'return')
    for interface in (ingress, egress):
        add('forward', [interface], 'drop')  # Includes IPv6, DNS/UDP and every unrelated established flow.
    return objects


def normalized(obj):
    need(type(obj) is dict and len(obj) == 1, 'invalid nft JSON object')
    k, v = next(iter(obj.items()))
    need(k in ('table', 'chain', 'rule') and type(v) is dict, 'unexpected object in owned table')
    return {k: {a: b for a, b in v.items() if a != 'handle'}}


def signature(objects):
    # nft dumps rules grouped by chain; preserve intra-chain order, not global serialization order.
    groups = {}
    for obj in objects:
        if type(obj) is dict and set(obj) == {'metainfo'}:
            continue
        obj = normalized(obj)
        key = next(iter(obj))
        group = (key, obj[key].get('chain', obj[key].get('name', '')))
        groups.setdefault(group, []).append(obj)
    return groups


def native(obj):
    # Only emit our finite policy grammar, never text from a rule dump or shell.
    kind, value = next(iter(obj.items()))
    if kind == 'table':
        return f'create table inet {TABLE} {{ comment "{OWNER}"; }}'
    if kind == 'chain':
        return (f'add chain inet {TABLE} {value["name"]} {{ type filter hook {value["hook"]} '
                f'priority -50; policy accept; }}')
    words = []
    for expr in value['expr']:
        if expr in ({'drop': None}, {'return': None}):
            words.append(next(iter(expr)))
            continue
        m = expr['match']; kind, spec = next(iter(m['left'].items())); rhs = m['right']
        if kind == 'meta':
            need(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', rhs), 'invalid interface')
            words.extend([spec['key'], json.dumps(rhs)])
        elif kind == 'payload':
            words.extend([spec['protocol'], spec['field'], str(rhs)])
        else:
            need(kind == 'ct' and rhs in ('original', 'reply', 'dnat', 'established'), 'invalid ct match')
            words.extend(['ct', spec['key'], rhs])
    return f'add rule inet {TABLE} {value["chain"]} ' + ' '.join(words)


def program(expected):
    return '\n'.join(map(native, expected)) + '\n'


def current_rules():
    dump = json.loads(run([NFT, '-j', '-y', '-p', 'list', 'table', 'inet', TABLE]), object_pairs_hook=unique)
    need(set(dump) == {'nftables'} and type(dump['nftables']) is list, 'invalid nft response')
    return dump['nftables']


def reference(expected):
    # Independently compile the intended native rules in a NEW empty kernel netns.
    # nft JSON decompilation varies by nft/kernel version, especially ct bitmasks and
    # implicit l4proto. Never learn/copy an expected fingerprint from the live table.
    args = ['/usr/bin/unshare', '--net', '--', '/bin/sh', '-ec',
            f'{NFT} -f -; exec {NFT} -j -y -p list table inet {TABLE}']
    return json.loads(run(args, program(expected)), object_pairs_hook=unique)['nftables']


def exact(expected):
    need(any('table' in o for o in expected) and any('rule' in o for o in expected), 'empty rule specification')
    baseline = reference(expected)
    expected_objects = [(k, o[k].get('chain', o[k].get('name'))) for o in expected for k in o]
    actual_objects = [(k, o[k].get('chain', o[k].get('name'))) for o in baseline for k in o if k != 'metainfo']
    need(sorted(expected_objects) == sorted(actual_objects), 'kernel reference is incomplete')
    intended, actual = signature(baseline), signature(current_rules())
    # JSON serialization is type-strict (Python's False == 0 / True == 1 is not).
    need(intended.keys() == actual.keys() and all(json.dumps(actual[k], sort_keys=True) ==
         json.dumps(v, sort_keys=True) for k, v in intended.items()), 'owned rules/order differ; proof withheld')
    return object_digest(baseline)


def object_digest(objects):
    # Canonical grouping preserves chain-local ordering and types; discard ONLY handles/metainfo.
    canonical = sorted((list(key), group) for key, group in signature(objects).items())
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def nft_batch(payload):
    run([NFT, '--check', '-f', '-'], payload)
    run([NFT, '-f', '-'], payload)


def guard():
    return rules([], {})


def require_boot_guard():
    run(['/usr/bin/systemctl', 'is-enabled', '--quiet', 'db-relay-tunnel-guard.service'])
    run(['/usr/bin/systemctl', 'is-active', '--quiet', 'db-relay-tunnel-guard.service'])


def boot_guard():
    tables = json.loads(run([NFT, '-j', 'list', 'tables']), object_pairs_hook=unique)['nftables']
    if any(t.get('table', {}).get('family') == 'inet' and t['table'].get('name') == TABLE for t in tables):
        exact(guard())  # Never adopt, delete, or overwrite a preexisting table.
    else:
        nft_batch(program(guard()))
        exact(guard())


def replace_owned(previous, desired):
    exact(previous)
    nft_batch(f'delete table inet {TABLE}\n' + program(desired))
    exact(desired)


def ids(project, service):
    return run(DOCKER + ['ps', '-a', '-q', '--no-trunc', '--filter', 'label=com.docker.compose.project=' + project,
                         '--filter', 'label=com.docker.compose.service=' + service]).split()


def only_id(project, service):
    found = ids(project, service)
    need(len(found) == 1 and re.fullmatch('[0-9a-f]{64}', found[0]), 'missing/ambiguous container identity')
    return found[0]


def inspect(ident, template, kind='container'):
    return run(DOCKER + [kind, 'inspect', '--format', template, ident])


def label(key):
    return '{{index .Config.Labels "' + key + '"}}'


def mounts(ident):
    rows = json.loads(inspect(ident, '{{json .Mounts}}'))
    return sorted((m['Type'], m['Source'], m['Destination'], m['RW']) for m in rows if m['Type'] != 'tmpfs')


def clean_project(project):
    # Same ancestry gate as ubuntu-update.trusted(..., directory=True); never
    # resolve/follow a symlink to make an otherwise untrusted deployment pass.
    return trusted(project)


def preflight(project, version, relay_image):
    need(re.fullmatch(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)', version) and
         re.fullmatch(r'sha256:[a-f0-9]{64}', relay_image), 'supply release-approved version and image ID')
    clean_project(project)
    run_dir = trusted(project / 'data/updater/run')
    ident = only_id('db-relay', 'db-relay')
    fmt_workdir = '{{json (index .Config.Labels "com.docker.compose.project.working_dir")}}'
    need(json.loads(inspect(ident, fmt_workdir)) == str(project), 'relay project root mismatch')
    fmt = '|'.join([label('io.db-relay.deploy.managed'),
                    label('io.db-relay.runtime'), label('org.opencontainers.image.version'), '{{.Image}}',
                    '{{.HostConfig.NetworkMode}}', '{{.Config.User}}', '{{.State.Health.Status}}', '{{.State.Running}}'])
    need(inspect(ident, fmt).split('|') == ['relay-ubuntu-v1', 'portable-v1', version, relay_image,
                                           'host', '10001:10001', 'healthy', 'true'], 'managed relay identity/health mismatch')
    need(mounts(ident) == sorted([('bind', str(project / 'data/relay'), '/data', True),
                                  ('bind', str(project / 'data/secrets/admin_password'), '/run/secrets/admin_password', False),
                                  ('bind', str(run_dir), '/run/relay-updater', False)]), 'unexpected managed relay mounts')
    run(['/usr/bin/systemctl', 'is-active', '--quiet', 'db-relay-updater.service'])
    sock = run_dir / 'control.sock'
    st = sock.lstat()
    need(stat.S_ISSOCK(st.st_mode) and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (0, 10001, 0o660),
         'invalid updater socket')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect(str(sock))
        s.sendall(b'GET /status HTTP/1.0\r\nHost: localhost\r\n\r\n')
        need(re.match(rb'HTTP/1\.[01] 200 ', s.makefile('rb').readline(64)), 'updater unavailable')
    need(not (project / 'data/updater/transaction').exists(), 'pending updater transaction; stop here')
    return run_dir


def routes(peers, local_only=False, any_public_port=None):
    # No policy-selected Docker destinations, host addresses, virtual interfaces or host Redis ports.
    nets = []
    for nid in run(DOCKER + ['network', 'ls', '-q', '--no-trunc']).split():
        need(re.fullmatch('[a-f0-9]{64}', nid), 'unexpected network ID')
        for cidr in inspect(nid, '{{range .IPAM.Config}}{{println .Subnet}}{{end}}', 'network').split():
            nets.append(ipaddress.ip_network(cidr))
    interfaces = {}
    for host, _ in peers:
        addr = ipaddress.ip_address(host)
        need(not any(addr in n for n in nets), 'Docker destination denied')
        # Independently verify kernel-reported next hop/egress as FORWARDED traffic
        # (not just a host-originated route, which policy routing may treat differently).
        result = json.loads(run([IP, '-j', '-4', 'route', 'get', host, 'from', RUNNER, 'iif', BR]))
        need(len(result) == 1 and result[0].get('type', 'unicast') == 'unicast' and
             'local' not in result[0].get('flags', []), 'non-unicast or host-local destination')
        dev = result[0].get('dev', '')
        need(not local_only or not any(k in result[0] for k in ('gateway', 'via', 'encap', 'nhid')),
             'LAN-only target requires an on-link route without a gateway')
        need(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', dev) and Path('/sys/class/net', dev, 'device').exists(),
             'require a directly routed physical egress interface')
        interfaces[host] = dev
    if any_public_port is not None:
        need(not local_only, 'wildcard server incompatible with LAN-only')
        # Probe the default public path; concrete VPS IPs share this egress iface.
        result = json.loads(run([IP, '-j', '-4', 'route', 'get', '1.1.1.1', 'from', RUNNER, 'iif', BR]))
        need(len(result) == 1 and result[0].get('type', 'unicast') == 'unicast' and
             'local' not in result[0].get('flags', []), 'non-unicast or host-local destination')
        need(any(k in result[0] for k in ('gateway', 'via', 'encap', 'nhid')),
             'wildcard server requires a gateway egress path')
        dev = result[0].get('dev', '')
        need(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', dev) and Path('/sys/class/net', dev, 'device').exists(),
             'require a directly routed physical egress interface')
        interfaces['*'] = dev
    # Flowtable offload can bypass subsequent FORWARD checks. Refuse any configured flowtable.
    flow = json.loads(run([NFT, '-j', '-s', 'list', 'ruleset']))['nftables']
    need(not any('flowtable' in o for o in flow), 'flowtable offload unsupported')
    return interfaces


def runner(project, image, live):
    need(re.fullmatch(r'sha256:[a-f0-9]{64}', image), 'approved runner image ID required')
    rid = only_id('db-relay-tunnels', 'tunnel-runner')
    fmt_workdir = '{{json (index .Config.Labels "com.docker.compose.project.working_dir")}}'
    need(json.loads(inspect(rid, fmt_workdir)) == str(project), 'runner project root mismatch')
    fmt = '|'.join(['{{.Image}}', label('io.db-relay.tunnels'), label('io.db-relay.frpc.version'),
                    '{{.State.Status}}', '{{.Config.User}}',
                    '{{.HostConfig.ReadonlyRootfs}}', '{{.HostConfig.Privileged}}', '{{.HostConfig.RestartPolicy.Name}}',
                    '{{len .HostConfig.PortBindings}}',
                    '{{if .HostConfig.CapAdd}}{{len .HostConfig.CapAdd}}{{else}}0{{end}}', '{{json .HostConfig.CapDrop}}',
                    '{{json .HostConfig.SecurityOpt}}', '{{len .NetworkSettings.Networks}}', '{{.HostConfig.NetworkMode}}',
                    '{{.Path}}', '{{len .Args}}',
                    '{{if .HostConfig.Devices}}{{len .HostConfig.Devices}}{{else}}0{{end}}',
                    '{{if .HostConfig.DeviceRequests}}{{len .HostConfig.DeviceRequests}}{{else}}0{{end}}',
                    '{{index .HostConfig.Sysctls "net.ipv6.conf.all.disable_ipv6"}}',
                    '{{index .HostConfig.Sysctls "net.ipv6.conf.default.disable_ipv6"}}', '{{json .HostConfig.Dns}}'])
    meta = inspect(rid, fmt).split('|')
    if len(meta) > 11 and meta[11] in ('["no-new-privileges"]', '["no-new-privileges=true"]'):
        meta[11] = '["no-new-privileges:true"]'
    need(meta[:3] == [image, 'runner-v1', '0.65.0'] and
         meta[3] in (('running',) if live else ('created', 'exited')) and
         meta[4:] == ['10001:10001', 'true', 'false', 'no', '0', '0', '["ALL"]', '["no-new-privileges:true"]',
                      '1', NETWORK, '/usr/local/bin/tunnel-runner', '0', '0', '0', '1', '1', '["127.0.0.1"]'],
         'unexpected runner isolation, attachment, state or image')
    need(mounts(rid) == sorted([('bind', str(POLICY), '/policy', False),
                                ('bind', str(project / 'data/updater/run/dev-tunnel'), '/run/dev-tunnel', True)]), 'unexpected runner mounts')
    fields = inspect(NETWORK, '|'.join(['{{.Driver}}', '{{.Scope}}', '{{.EnableIPv6}}',
                     '{{index .Options "com.docker.network.bridge.name"}}',
                     '{{index .Options "com.docker.network.bridge.enable_icc"}}',
                     '{{len .IPAM.Config}}', '{{range .IPAM.Config}}{{.Subnet}}|{{.Gateway}}{{end}}',
                     '{{range $id, $_ := .Containers}}{{$id}} {{end}}']), 'network').split('|')
    need(fields[:7] == ['bridge', 'local', 'false', BR, 'false', '1', CIDR] and fields[7] == '172.31.254.1'
         and fields[8].split() == ([rid] if live else []), 'private bridge mismatch/additional member')
    if live:
        need(inspect(rid, '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}') == RUNNER, 'unexpected runner IP')
        pid = inspect(rid, '{{.State.Pid}}')
        need(re.fullmatch('[1-9][0-9]*', pid), 'invalid runner PID')
        root = Path('/proc', pid, 'root')
        need(os.path.samefile(root / 'policy', POLICY) and
             os.path.samefile(root / 'run/dev-tunnel', project / 'data/updater/run/dev-tunnel'),
             'runner bind source replaced since container startup')
        # Compare the live effective credentials, not just the Docker create-time template.
        status = dict(line.split(':', 1) for line in Path('/proc', pid, 'status').read_text().splitlines() if ':' in line)
        need(status['Uid'].split() == ['10001'] * 4 and status['Gid'].split() == ['10001'] * 4 and
             status['NoNewPrivs'].strip() == '1' and all(int(status[k], 16) == 0 for k in
             ['CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb']), 'live runner credentials differ')
        addrs = json.loads(run(['/usr/bin/nsenter', '-t', pid, '-n', IP, '-j', '-6', 'addr', 'show']))
        need(not any(row.get('addr_info') for row in addrs), 'IPv6 addresses active')
        for name in ['all', 'default', 'eth0']:
            need(run(['/usr/bin/nsenter', '-t', pid, '-n', '/usr/sbin/sysctl', '-n',
                      f'net.ipv6.conf.{name}.disable_ipv6']) == '1', 'IPv6 not disabled')
    return rid


def maintenance_baseline(raw, expected, previous):
    # Only read kernel rules. The privileged, independent reference compilation
    # already happened during the explicit manual renew that produced this seal.
    path = trusted(POLICY / 'manual-baseline.json', False)
    need(path.stat().st_size <= 1024, 'invalid manual approval seal')
    mark = json.loads(path.read_bytes(), object_pairs_hook=unique)
    need(type(mark) == dict and set(mark) == {'policy', 'program', 'rules'} and
         mark['policy'] == hashlib.sha256(raw).hexdigest() and
         mark['program'] == hashlib.sha256(program(expected).encode()).hexdigest() and
         mark['rules'] == object_digest(current_rules()), 'manual baseline no longer matches live isolation')
    need(proof_expiry(mark['policy']) == previous, 'prior approval interrupted')


def atomic_record(name, record):
    with tempfile.NamedTemporaryFile(dir=POLICY, delete=False) as stream:
        path = Path(stream.name)
        try:
            stream.write(json.dumps(record).encode('ascii'))
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
            os.replace(path, POLICY / name)
        finally:
            path.unlink(missing_ok=True)


def atomic_proof(raw):
    atomic_record('verified.json', {'sha256': hashlib.sha256(raw).hexdigest(), 'expiresAt': int(time.time()) + TTL})


def proof_expiry(digest):
    path = trusted(POLICY / 'verified.json', False)
    need(path.stat().st_size <= 1024, 'invalid existing proof')
    row = json.loads(path.read_bytes(), object_pairs_hook=unique)
    need(type(row) == dict and set(row) == {'sha256', 'expiresAt'} and row['sha256'] == digest
         and type(row['expiresAt']) == int and time.time() < row['expiresAt'] <= int(time.time()) + TTL,
         'approval missing, expired or changed; manual renewal required')
    return row['expiresAt']


def _maintain_hard_failure(exc):
    """True when standing mode must revoke: policy/nft drift, never transient Docker blips."""
    msg = str(exc)
    markers = (
        'owned rules/order differ', 'approval missing', 'approved policy bytes changed',
        'policy changed during verification', 'invalid policy', 'invalid existing proof',
        'invalid manual approval seal', 'maintenance stopped',
    )
    return any(marker in msg for marker in markers)


def maintenance(a):
    """Extend an existing unbroken approval; never bootstrap a proof or repair host rules.

    --minutes 1..180: bounded window. --minutes 0: standing session until SIGTERM/stop
    (or host reboot; /run proofs are volatile). Continuous nft/policy checks still apply.
    Standing mode retries transient Docker/runner timeouts instead of immediately revoking.
    """
    need(a.minutes is not None and 0 <= a.minutes <= 180 and re.fullmatch('[0-9a-f]{64}', a.policy_sha256 or ''),
         'maintenance duration (0=until stop, or 1–180) and exact operator-approved policy digest required')

    class Stopped(Exception):
        pass

    class CheckTimeout(Exception):
        pass

    def on_signal(signum, frame):
        if signum == signal.SIGTERM:
            raise Stopped('maintenance stopped')
        raise CheckTimeout('check timed out')

    for sig in (signal.SIGTERM, signal.SIGALRM):
        signal.signal(sig, on_signal)
    standing = a.minutes == 0
    deadline = None if standing else time.monotonic() + 60 * a.minutes
    digest = a.policy_sha256
    # Exclusive, nonblocking directory lock for the complete window. Manual stop before doing other mutations.
    with directory_lock():
        try:
            print('Started proof maintenance for a standing session (until stop).' if standing else
                  'Started proof maintenance for a bounded operator-approved window.', flush=True)
            failures = 0
            while standing or time.monotonic() < deadline:
                signal.alarm(30 if standing else 15)
                try:
                    previous = proof_expiry(digest)
                    verify_action(a, 'maintain', previous)
                    failures = 0
                except Stopped:
                    raise
                except (CheckTimeout, ValueError, OSError, FileNotFoundError, subprocess.SubprocessError, TypeError, KeyError) as exc:
                    if not standing or _maintain_hard_failure(exc):
                        raise ValueError(str(exc) if str(exc) else type(exc).__name__) from None
                    failures += 1
                    print(f'Transient maintain check failed ({failures}/45): {type(exc).__name__}: {exc}', flush=True)
                    if failures >= 45:  # ~6 minutes of consecutive blips
                        raise ValueError('standing proof abandoned after repeated transient failures') from None
                finally:
                    signal.alarm(0)
                if standing:
                    time.sleep(8)
                else:
                    time.sleep(min(8, max(0, deadline - time.monotonic())))
        finally:
            signal.alarm(0)
            (POLICY / 'verified.json').unlink(missing_ok=True)
    print('Approval window ended; isolation proof revoked.', flush=True)


def main():
    if sys.argv[1:] == ['boot-deny']:
        need(sys.platform == 'linux' and os.geteuid() == 0, 'Linux host root required')
        boot_guard()  # No Docker, no policy.json, never creates a proof or permits an endpoint.
        return
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=['preflight', 'check', 'install', 'renew', 'remove', 'maintain'])
    ap.add_argument('--policy-sha256')
    ap.add_argument('--minutes', type=int)
    ap.add_argument('--project', type=Path, required=True)
    ap.add_argument('--relay-version', required=True)
    ap.add_argument('--relay-image', required=True)
    ap.add_argument('--runner-image')
    ap.add_argument('--approve', action='store_true')
    a = ap.parse_args()
    need(sys.platform == 'linux' and os.geteuid() == 0, 'Linux host root required')
    if a.action == 'preflight':
        preflight(a.project, a.relay_version, a.relay_image)
        print('Managed relay identity, three mounts and updater socket verified; no changes.')
        return
    mutate = a.action != 'check'
    need(not mutate or a.approve, 'explicit operator approval required')
    trusted(POLICY)
    need(run(['/usr/bin/findmnt', '-n', '-o', 'FSTYPE', '-T', str(POLICY)]) == 'tmpfs', 'policy must be on volatile /run')
    if a.action == 'maintain':
        maintenance(a)
        return
    with directory_lock(mutate):
        verify_action(a, a.action)
    print('Completed:', a.action)


def verify_action(a, action, previous=None):
    require_boot_guard()
    if action not in ('renew', 'check', 'maintain'):
        (POLICY / 'verified.json').unlink(missing_ok=True)
    runtime = preflight(a.project, a.relay_version, a.relay_image) / 'dev-tunnel'
    st = runtime.lstat()
    need(stat.S_ISDIR(st.st_mode) and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (10001, 10001, 0o700),
         'private socket directory invalid')
    path = trusted(POLICY / 'policy.json', False)
    need(path.stat().st_size <= 65536, 'oversized policy')
    raw = path.read_bytes()
    if a.policy_sha256 is not None:
        need(re.fullmatch('[0-9a-f]{64}', a.policy_sha256) and hashlib.sha256(raw).hexdigest() == a.policy_sha256,
             'approved policy bytes changed')
    peers, lan_only, any_public_port = policy_spec(raw)
    runner(a.project, a.runner_image, action in ('renew', 'check', 'maintain'))
    expected = rules(peers, routes(peers, local_only=lan_only, any_public_port=any_public_port),
                     any_public_port=any_public_port)
    if action == 'install':
        replace_owned(guard(), expected)
    elif action == 'remove':
        replace_owned(expected, guard())
    else:
        if action == 'maintain':
            maintenance_baseline(raw, expected, previous)
        else:
            rules_digest = exact(expected)
            if action == 'renew':
                atomic_record('manual-baseline.json', {'policy': hashlib.sha256(raw).hexdigest(),
                              'program': hashlib.sha256(program(expected).encode()).hexdigest(), 'rules': rules_digest})
        need(raw == path.read_bytes(), 'policy changed during verification')
        if action in ('renew', 'maintain'):
            atomic_proof(raw)


@contextmanager
def directory_lock(revoke_on_failure=True):
    fd = os.open(POLICY, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        except Exception:
            if revoke_on_failure:
                (POLICY / 'verified.json').unlink(missing_ok=True)
            raise
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as e:
        sys.exit('Tunnel host check failed: ' + (str(e) if type(e) == ValueError else type(e).__name__))
