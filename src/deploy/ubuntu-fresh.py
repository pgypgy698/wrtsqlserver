#!/usr/bin/python3
"""Cold-start a verified Ubuntu relay only. Never pull, build, deploy Redis or edit UFW."""
from contextlib import contextmanager
import fcntl
import importlib.util
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess

SPEC = importlib.util.spec_from_file_location('ubuntu_update', Path(__file__).with_name('ubuntu-update.py'))
UPDATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(UPDATE)
require = UPDATE.require
PROJECT = Path('/www/wwwroot/db-relay')
NAME = 'db-relay'
MANIFEST = 'compose.ubuntu.yaml'
PORT = 18080
PRIVATE = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
RECOVERY = ('保留现场；检查 db-relay 项目的全部容器（含已停止）、健康状态及项目文件。'
            '请先备份并人工核对归属，仅在项目目录为空且同项目无容器后重试；不要执行 down -v。')


def command(arguments):
    """Run fixed local argv, ignoring inherited Docker/Compose/relay variables; return stdout."""
    result = subprocess.run(arguments, cwd='/', env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                            'HOME': '/root', 'LC_ALL': 'C', 'COMPOSE_DISABLE_ENV_FILE': '1'},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=110, check=False)
    require(result.returncode == 0, f'宿主命令失败：{Path(arguments[0]).name}；请检查本机工具和服务')
    return result.stdout.decode('utf-8')


def verified_image(image, version):
    """Inspect the already-present digest, architecture and contract labels; return its local image ID."""
    inspected, = json.loads(command(UPDATE.DOCKER + ['image', 'inspect', image]))
    labels = inspected['Config'].get('Labels') or {}
    require(image in inspected.get('RepoDigests', []) and inspected.get('Os') == 'linux'
            and inspected.get('Architecture') == 'amd64' and labels.get('io.db-relay.runtime') == UPDATE.CONTRACT
            and labels.get('io.db-relay.network.host') == 'v1' and labels.get('org.opencontainers.image.version') == version
            and re.fullmatch(r'sha256:[0-9a-f]{64}', inspected['Id']), '本地镜像摘要、版本、平台或运行契约不匹配')
    return inspected['Id']


def lan_network(lan_ip):
    """Return the unique live RFC1918 subnet for the operator-selected unicast IPv4 address."""
    address = ipaddress.IPv4Address(lan_ip)
    require(any(address in block for block in PRIVATE), '管理地址必须是 RFC1918 私网 IPv4')
    interfaces = json.loads(command(['/usr/sbin/ip', '-j', '-4', 'address', 'show', 'up']))
    networks = [ipaddress.IPv4Network((address, entry['prefixlen']), strict=False)
                for interface in interfaces if 'LOOPBACK' not in interface['flags']
                and not re.match(r'^(?:docker\d+|br-[0-9a-f]{12}|veth.*)$', interface['ifname'])
                for entry in interface.get('addr_info', []) if entry.get('local') == lan_ip
                and entry.get('scope') == 'global']
    require(len(networks) == 1 and any(networks[0].subnet_of(block) for block in PRIVATE)
            and (networks[0].prefixlen >= 31 or address not in (networks[0].network_address,
                 networks[0].broadcast_address)), '指定地址不属于唯一启用的私网 LAN 接口')
    return networks[0]


def check_ingress(lan_ip, network):
    """Accept an explicit non-LAN guard or a restricted default-deny UFW configuration."""
    # Binding a private destination alone does not reject routed, non-LAN sources. Accept one
    # easily audited guard only: later broad/manual allow rules must never precede this drop.
    guard = f'! -s {network} -d {lan_ip}/32 -p tcp -m tcp --dport {PORT} -j DROP'
    rules = command(['/usr/sbin/iptables', '-w', '3', '-S', 'INPUT']).splitlines()
    first = next((row for row in rules if not row.startswith('-P INPUT ')), '')
    if first == '-A INPUT ' + guard:
        return
    # Stock Ubuntu does not need a custom raw INPUT rule. Accept its active default-deny
    # policy unless an incoming allow could already expose this port beyond our LAN.
    require(all(not line.startswith('-A INPUT ') or
                re.fullmatch(r'-A INPUT -j ufw-[a-z0-9-]+', line) for line in rules),
            '无法确认自定义 INPUT 规则使管理口仅限 LAN；请先检查手工规则')
    policy = command(['/usr/sbin/ufw', 'status', 'verbose']).splitlines()
    require('Status: active' in policy and any(line.startswith('Default: deny (incoming),') for line in policy),
            '需要已启用且默认拒绝入站的 UFW；不会自动修改默认策略')
    for raw_row in policy:
        # Comments are operator text, never part of the address family or access policy.
        row = raw_row.partition('#')[0].rstrip()
        if row.endswith('(v6)') or '(v6)' in row.partition('ALLOW IN')[0]:
            continue
        match = re.match(r'^(.+?)\s+(?:ALLOW|LIMIT) IN\s+(.+?)\s*$', row)
        if not match:
            continue
        destination, source = match.groups()
        source = source.partition('#')[0].strip()
        try:
            if ipaddress.ip_network(source, strict=False).subnet_of(network):
                continue
        except (TypeError, ValueError):
            pass
        # Accept unambiguous single-port rules for *other* services (e.g. SSH).
        ports = re.fullmatch(r'(?:(?:[0-9.]+|Anywhere)\s+)?([0-9]+)(?:/(tcp|udp))?', destination.strip())
        require(ports and (int(ports[1]) != PORT or ports[2] == 'udp'),
                '已有手工放行可能覆盖管理端口；请限制来源后重试，不会修改该规则')


def free_endpoint(lan_ip):
    """Test a TCP bind on exactly the relay endpoint; close probe before Docker starts."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((lan_ip, PORT))
        except OSError as error:
            raise RuntimeError(f'无法绑定管理口 {lan_ip}:{PORT}；检查端口冲突及网卡') from error


def ensure_directory(path):
    """Validate existing ancestors first, creating only absent directories; return None."""
    if not os.path.lexists(path):
        ensure_directory(path.parent)
        # Do not make newly created shared /www or /www/wwwroot private to this application.
        path.mkdir(mode=0o700 if path == PROJECT else 0o755, exist_ok=True)
    UPDATE.trusted(path, directory=True)


@contextmanager
def empty_project(project):
    """Lock the trusted project directory inode and reject every pre-existing entry; yield once."""
    ensure_directory(project)
    descriptor = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError('初始化锁被占用；请等待当前初始化结束') from error
        require(not any(project.iterdir()), '项目非空，不覆盖已有或中断的安装。' + RECOVERY)
        yield
    finally:
        os.close(descriptor)


def create_file(path, content, mode=0o600, group=0):
    """Create one exclusive root-owned file with given private content, mode and group; sync it."""
    descriptor = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_EXCL | os.O_CREAT, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(content)
        stream.flush()
        os.fchown(descriptor, 0, group)
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)
    UPDATE.sync_directory(path.parent)


def create_state(project, manifest, image, version, lan_ip):
    """Create fresh relay bind paths, credential and Compose variables; never initialize Redis."""
    data = project / 'data'
    for directory, uid, gid, mode in ((data, 0, 0, 0o700), (data / 'secrets', 0, 0, 0o700),
            (data / 'updater', 0, 0, 0o700), (data / 'updater/run', 0, 10001, 0o750),
            (data / 'relay', 10001, 10001, 0o700)):
        directory.mkdir(mode=0o700)
        os.chown(directory, uid, gid)
        os.chmod(directory, mode)
        UPDATE.sync_directory(directory.parent)
    create_file(data / 'secrets/admin_password', (secrets.token_urlsafe(32) + '\n').encode(), 0o440, 10001)
    variables = f'LAN_BIND_IP={lan_ip}\nRELAY_IMAGE={image}\nRELAY_VERSION={version}\nONLINE_UPDATE_SOCKET=\n'
    create_file(data / 'ubuntu.vars', variables.encode())
    create_file(project / MANIFEST, manifest.read_bytes())


def project_ids():
    """Return stopped and running container IDs for the fixed Compose project, including Redis."""
    return command(UPDATE.DOCKER + ['ps', '-aq', '--no-trunc', '--filter',
                                     'label=com.docker.compose.project=' + NAME]).split()


def start(project, image_id, lan_ip, network):
    """Start only the fresh relay and verify its actual identity and health; return None."""
    compose = UPDATE.DOCKER + ['compose', '--project-directory', str(project), '--env-file',
                               str(project / 'data/ubuntu.vars'), '-p', NAME, '-f', str(project / MANIFEST)]
    check_ingress(lan_ip, network)
    free_endpoint(lan_ip)
    require(not project_ids(), '同名 Compose 项目已有容器，不接管或覆盖')
    command(compose + ['up', '-d', '--no-deps', '--no-build', '--no-recreate', '--pull', 'never',
                       '--wait', '--wait-timeout', '90', NAME])
    identifiers = project_ids()
    require(len(identifiers) == 1 and re.fullmatch('[0-9a-f]{64}', identifiers[0]), '未找到唯一的新 relay 容器')
    container, = json.loads(command(UPDATE.DOCKER + ['inspect', '--type', 'container', identifiers[0]]))
    labels = container['Config']['Labels']
    require(container['Image'] == image_id and container['State']['Running'] is True
            and container['State'].get('Health', {}).get('Status') == 'healthy'
            and labels.get('com.docker.compose.project') == NAME and labels.get('com.docker.compose.service') == NAME
            and labels.get('com.docker.compose.project.working_dir') == str(project), '启动后的 relay 身份或健康检查不符')


def prepare(project: Path, bundle: Path, version: str, image: str, lan_ip: str) -> None:
    """Initialize fixed empty project from authenticated bundle directory and local digest; return None.

    version is a stable release >=1.2.4; lan_ip must be an explicit active RFC1918 address.
    Ingress must be guarded explicitly or by the checked default-deny UFW configuration.
    A failed/interrupted installation is never cleaned up or overwritten automatically.
    """
    require(os.geteuid() == 0 and project == PROJECT, '需要宿主 root 和固定项目 /www/wwwroot/db-relay')
    require(isinstance(version, str) and len(version) <= 62 and UPDATE.VERSION.fullmatch(version)
            and UPDATE.current_version_parts(version)[0] >= (1, 2, 4), '需要不低于 1.2.4 的稳定版本')
    require(isinstance(image, str) and re.fullmatch(r'ghcr\.io/xmancodeing/wrtsqlserver@sha256:[0-9a-f]{64}', image),
            '需要指定仓库的不可变 SHA256 镜像摘要')
    require(isinstance(lan_ip, str), '需要指定 LAN IPv4')
    manifest = UPDATE.trusted(UPDATE.trusted(bundle, directory=True) / MANIFEST)
    with empty_project(project):
        require(not project_ids(), '同名 Compose 项目已有容器，不接管或覆盖')
        image_id = verified_image(image, version)
        network = lan_network(lan_ip)
        check_ingress(lan_ip, network)
        free_endpoint(lan_ip)
        try:
            logging.info('正在初始化 db-relay；不操作 Redis、UFW 或在线更新服务')
            create_state(project, manifest, image, version, lan_ip)
            start(project, image_id, lan_ip, network)
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt) as error:
            raise RuntimeError('初始化中断或失败。' + RECOVERY) from error
    logging.info('db-relay 已健康运行；Redis 未变动，在线更新未启用')
