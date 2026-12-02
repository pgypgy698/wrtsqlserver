#!/usr/bin/python3
"""Release launcher for one Ubuntu amd64 db-relay host. Run the verified release copy as root."""
import argparse
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

# Filled by the publication workflow AFTER the immutable image and host bundle exist.
VERSION = '@RELEASE_VERSION@'
BUNDLE_SHA = '@BUNDLE_SHA256@'
IMAGE_DIGEST = '@IMAGE_DIGEST@'
PROJECT = Path('/www/wwwroot/db-relay')
BASE_URL = 'https://github.com/XManCodeing/wrtsqlserver/releases/download'
FILES = {'ubuntu-install.py', 'ubuntu-update.py', 'ubuntu-fresh.py', 'relay-updater', 'compose.ubuntu.yaml',
         'install-ubuntu-firewall.sh', 'ubuntu-firewall.py', 'db-relay-firewall.service',
         'db-relay-firewall.path', 'db-relay-firewall.timer'}
LIMIT = 64 * 1024 * 1024
DOCKER = ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock']


def check(condition, message):
    """Reject a failed precondition using a non-secret operator diagnostic."""
    if not condition:
        raise RuntimeError(message)


def run(argv, timeout=180):
    """Execute fixed host arguments and return stdout, never log sensitive arguments or output."""
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=False, timeout=timeout)
    check(result.returncode == 0, f'{Path(argv[0]).name} failed (exit {result.returncode})')
    return result.stdout.decode()


def unpack(archive, destination, digest):
    """Check pinned digest before extracting only unique, bounded regular release files."""
    check(archive.stat().st_size <= LIMIT, 'release bundle too large')
    with archive.open('rb') as stream:
        hasher = hashlib.sha256()
        for block in iter(lambda: stream.read(65536), b''):
            hasher.update(block)
        check(hasher.hexdigest() == digest, 'release bundle checksum mismatch')
    seen, total = set(), 0
    with tarfile.open(archive, mode='r|gz') as package:
        for member in package:
            check(member.name in FILES - seen and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                  and 0 < member.size <= LIMIT - total, 'invalid release bundle member')
            seen.add(member.name)
            total += member.size
            with package.extractfile(member) as source, (destination / member.name).open('xb') as target:
                shutil.copyfileobj(source, target)
    check(seen == FILES, 'release bundle incomplete')


def module(path):
    """Import a root-private helper only after archive verification and path filtering."""
    spec = importlib.util.spec_from_file_location(path.stem.replace('-', '_'), path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def select_ip(override):
    """Select one private global IPv4 from active host interfaces, ignoring Docker bridges."""
    interfaces = json.loads(run(['/usr/sbin/ip', '-j', '-4', 'address', 'show', 'up']))
    blocks = tuple(map(ipaddress.IPv4Network, ('192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12')))
    choices = {entry['local'] for link in interfaces if not link['ifname'].startswith(('docker', 'br-', 'veth', 'lo'))
               for entry in link.get('addr_info', []) if entry.get('scope') == 'global'
               and any(ipaddress.IPv4Address(entry['local']) in block for block in blocks)}
    if override:
        check(override in choices, '--lan-ip must match an active private LAN address')
        return override
    check(len(choices) == 1, 'LAN interface is ambiguous; specify --lan-ip')
    return choices.pop()


def enable_management(bundle, address, network):
    """Permit fresh-host LAN administration only; reuse UFW locking and preserve existing rules."""
    firewall = module(bundle / 'ubuntu-firewall.py')
    key = (ipaddress.IPv4Address(address), 18080, network)
    with firewall.firewall_session() as session:
        # Inventory by canonical tuple under the native lock; never retag manual allow/deny.
        rows = [row for row in session.rules() if firewall.rule_key(row) == key]
        if rows:
            check(len(rows) == 1 and rows[0].action == 'allow' and not rows[0].logtype,
                  'existing management firewall policy conflicts; manual rule left unchanged')
            return
        tag = 'db-relay-admin-v1'
        session.mutate(key, tag, False)
        check(any(firewall.rule_key(row) == key and row.comment == firewall.rule_marker(tag, key).encode().hex()
                  for row in session.rules()), 'LAN management rule verification failed')


def reconcile(bundle, lan_ip):
    """Prepare an empty host or verify an existing relay; enable missing host capabilities only."""
    install = module(bundle / 'ubuntu-install.py')
    if PROJECT.exists() or PROJECT.is_symlink():
        install.UPDATE.trusted(PROJECT, True)
    if not PROJECT.exists() or not any(PROJECT.iterdir()):
        check(not os.path.lexists(install.UNIT), 'an updater already exists; refusing a new relay')
        image = 'ghcr.io/xmancodeing/wrtsqlserver@' + IMAGE_DIGEST
        address = select_ip(lan_ip)
        run(DOCKER + ['pull', '--platform', 'linux/amd64', image], 600)
        fresh = module(bundle / 'ubuntu-fresh.py')
        fresh.prepare(PROJECT, bundle, VERSION, image, address)
        install.UPDATE.durable(PROJECT / 'data/setup-admin-pending', address.encode('ascii'))
    variables = install.UPDATE.trusted(PROJECT / 'data/ubuntu.vars')
    if lan_ip:
        check(f'LAN_BIND_IP={lan_ip}' in variables.read_text().splitlines(), 'existing LAN address differs')
    args = argparse.Namespace(project_dir=str(PROJECT), compose_file=str(PROJECT / 'compose.ubuntu.yaml'),
                              project='db-relay', service='db-relay', initial_version=VERSION)
    adapter = install.UPDATE.Adapter(args)
    version = adapter.current()
    check(install.UPDATE.current_version_parts(version)[0] >= (1, 2, 4), 'upgrade relay to v1.2.4 or newer first')
    check(not install.UPDATE.release_newer(version, VERSION), 'use the setup launcher from the running or a newer release')
    container = adapter.container()
    check(container['Config'].get('Labels', {}).get('org.opencontainers.image.version') == version,
          'running image must declare its release version')
    env = container['Config']['Env']
    sockets = [value.partition('=')[2] for value in env if value.startswith('ONLINE_UPDATE_SOCKET=')]
    if os.path.lexists(install.UNIT):
        check(sockets == [install.SOCKET], 'existing updater not connected; inspect partial installation')
        install.UPDATE.trusted(install.UNIT)
        config = install.UPDATE.read_json(adapter.root / 'config.json')
        check(isinstance(config, dict) and all(config.get(key) == expected for key, expected in {
            'hostMode': 'ubuntu', 'projectDir': str(PROJECT), 'composeFile': args.compose_file,
            'composeProject': args.project, 'relayService': args.service,
            'deployDir': str(adapter.root / 'bin')}.items()), 'existing updater belongs to another deployment')
        install.wait_ready(adapter.root)
    else:
        check(sockets in ([], ['']), 'relay configured for a missing updater; inspect prior installation')
        print('Enabling online updates for db-relay only', flush=True)
        run(['/usr/bin/python3', '-I', '-B', str(bundle / 'ubuntu-install.py'), '--enable-online',
             '--project-dir', str(PROJECT), '--compose-file', args.compose_file, '--project', args.project,
             '--service', args.service, '--binary', str(bundle / 'relay-updater'), '--initial-version', version], 600)
    print('Synchronizing Ubuntu LAN firewall service', flush=True)
    run(['/bin/sh', str(bundle / 'install-ubuntu-firewall.sh')])
    for suffix in ('path', 'timer'):
        run(['/usr/bin/systemctl', 'is-active', '--quiet', 'db-relay-firewall.' + suffix])
    pending = PROJECT / 'data/setup-admin-pending'
    if os.path.lexists(pending):
        address = install.UPDATE.trusted(pending).read_text()
        check(variables.read_text().splitlines().count('LAN_BIND_IP=' + address) == 1,
              'pending management address differs from deployment')
        fresh = module(bundle / 'ubuntu-fresh.py')
        network = fresh.lan_network(address)
        fresh.check_ingress(address, network)
        enable_management(bundle, address, network)
        pending.unlink()
        print(f'Management: http://{address}:18080/ ; password file: {PROJECT}/data/secrets/admin_password')


def main():
    """Download pinned assets under a root-controlled directory, serialize setup and verify readiness."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lan-ip', help='private IPv4 for a new host with multiple interfaces')
    args = parser.parse_args()
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME='/root', LC_ALL='C')
    check(os.geteuid() == 0 and sys.platform == 'linux' and os.uname().machine == 'x86_64', 'Ubuntu amd64 root required')
    check(re.fullmatch(r'\d+\.\d+\.\d+', VERSION) and re.fullmatch('[a-f0-9]{64}', BUNDLE_SHA)
          and re.fullmatch('sha256:[a-f0-9]{64}', IMAGE_DIGEST), 'use the launcher from a published release')
    check('Status: active' in run(['/usr/sbin/ufw', 'status']).splitlines(), 'UFW must already be active')
    run(DOCKER + ['compose', 'version'])
    with os.fdopen(os.open('/run/db-relay-setup.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600), 'r+') as lock:
        check(stat.S_ISREG(os.fstat(lock.fileno()).st_mode), 'invalid setup lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix='db-relay-setup-', dir='/root') as directory:
            bundle = Path(directory)
            archive = bundle / 'bundle.tar.gz'
            url = f'{BASE_URL}/v{VERSION}/db-relay-ubuntu-{VERSION}.tar.gz'
            run(['/usr/bin/curl', '--proto', '=https', '--proto-redir', '=https', '-fsSL', '--retry', '2',
                 '--max-time', '120', '--max-filesize', str(LIMIT), '-o', str(archive), url], 400)
            unpack(archive, bundle, BUNDLE_SHA)
            reconcile(bundle, args.lan_ip)
    print('Online updates and LAN firewall supervision ready.')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError) as error:
        sys.exit(f'Ubuntu setup stopped: {error}')
