"""Mock Ubuntu cold-start host tools; exercise real filesystem, permissions and directory locks."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('ubuntu_fresh', Path(__file__).parents[1] / 'ubuntu-fresh.py')
FRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FRESH)
IMAGE = 'ghcr.io/xmancodeing/wrtsqlserver@sha256:' + '1' * 64
LOCAL = 'sha256:' + '2' * 64
LAN = '192.168.9.10'
GUARD = '-A INPUT ! -s 192.168.9.0/24 -d 192.168.9.10/32 -p tcp -m tcp --dport 18080 -j DROP'


class FreshTests(unittest.TestCase):
    """Check cold-start contracts without running Docker, changing a firewall or requiring root."""

    def setUp(self):
        """Set up an isolated project, actual release manifest, and deterministic host responses."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.project = Path(temporary.name) / 'www/wwwroot/db-relay'
        self.bundle = Path(__file__).parents[2]
        self.state = {'Running': True, 'Health': {'Status': 'healthy'}}
        self.labels = {'io.db-relay.runtime': 'portable-v1', 'org.opencontainers.image.version': '1.2.4',
                       'io.db-relay.network.host': 'v1'}
        self.interface = {'flags': ['UP'], 'ifname': 'ens3', 'addr_info': [
            {'local': LAN, 'scope': 'global', 'prefixlen': 24}]}
        self.rules = '-P INPUT DROP\n' + GUARD + '\n'
        self.ids = ''
        self.commands = self.use_patch(FRESH, 'command', side_effect=self.host)
        self.use_patch(FRESH, 'PROJECT', self.project)
        self.use_patch(os, 'geteuid', return_value=0)
        self.ownership = self.use_patch(os, 'chown')
        self.file_ownership = self.use_patch(os, 'fchown')
        self.probe = self.use_patch(FRESH, 'free_endpoint')
        self.use_patch(FRESH.UPDATE, 'trusted', side_effect=self.trusted)

    def use_patch(self, target, name, *args, **options):
        """Patch target.name with the supplied options until cleanup; return its replacement."""
        active = patch.object(target, name, *args, **options)
        self.addCleanup(active.stop)
        return active.start()

    def trusted(self, path, directory=False):
        """Model the shared Ubuntu trust check under an unprivileged temporary workspace."""
        self.assertTrue(path.is_absolute())
        if any(entry.is_symlink() for entry in [path, *path.parents] if self.project.parent.parent.parent in entry.parents):
            raise RuntimeError('untrusted path')
        self.assertTrue(path.is_dir() if directory else path.is_file())
        return path

    def host(self, argv):
        """Return fake local command responses, rejecting any unexpected executable or Docker action."""
        if argv[0] == '/usr/sbin/ip':
            return json.dumps([self.interface])
        if argv[0] == '/usr/sbin/iptables':
            self.assertEqual(argv[1:], ['-w', '3', '-S', 'INPUT'])
            return self.rules
        self.assertEqual(argv[:3], FRESH.UPDATE.DOCKER)
        if argv[3] == 'ps':
            self.assertEqual(argv[4:], ['-aq', '--no-trunc', '--filter', 'label=com.docker.compose.project=db-relay'])
            return self.ids
        if argv[3:5] == ['image', 'inspect']:
            self.assertEqual(argv[5:], [IMAGE])
            return json.dumps([{'Id': LOCAL, 'Os': 'linux', 'Architecture': 'amd64', 'RepoDigests': [IMAGE],
                                'Config': {'Labels': self.labels}}])
        if argv[3] == 'compose':
            self.assertEqual(argv[4:], ['--project-directory', str(self.project), '--env-file',
                             str(self.project / 'data/ubuntu.vars'), '-p', 'db-relay', '-f',
                             str(self.project / 'compose.ubuntu.yaml'), 'up', '-d', '--no-deps', '--no-build',
                             '--no-recreate', '--pull', 'never', '--wait', '--wait-timeout', '90', 'db-relay'])
            self.ids = '3' * 64
            return ''
        self.assertEqual(argv[3:], ['inspect', '--type', 'container', self.ids])
        labels = {'com.docker.compose.project': 'db-relay', 'com.docker.compose.service': 'db-relay',
                  'com.docker.compose.project.working_dir': str(self.project)}
        return json.dumps([{'Image': LOCAL, 'Config': {'Labels': labels}, 'State': self.state}])

    def prepare(self, **overrides):
        """Run the public function with valid defaults except the supplied overrides; return its result."""
        args = dict(project=self.project, bundle=self.bundle, version='1.2.4', image=IMAGE, lan_ip=LAN)
        return FRESH.prepare(**(args | overrides))

    def test_stock_ufw_admission_ignores_comments(self):
        """Accept LAN-only rules and reject broad management access regardless of comment text."""
        import ipaddress
        network = ipaddress.IPv4Network('192.168.9.0/24')
        chain = '-P INPUT DROP\n-A INPUT -j ufw-before-input'
        status = 'Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n'
        with patch.object(FRESH, 'command', side_effect=[chain, status + '18080/tcp  ALLOW IN  192.168.9.0/24']):
            FRESH.check_ingress(LAN, network)
        with patch.object(FRESH, 'command', side_effect=[chain, status + '18080/tcp  ALLOW IN  Anywhere  # note (v6)']):
            with self.assertRaisesRegex(RuntimeError, '管理端口'):
                FRESH.check_ingress(LAN, network)

    def test_complete_cold_start(self):
        """Verify exclusive state, actual file modes, entropy, bind ownership, flags and offline socket."""
        self.assertIsNone(self.prepare())
        data = self.project / 'data'
        self.assertEqual((self.project / FRESH.MANIFEST).read_bytes(), (self.bundle / FRESH.MANIFEST).read_bytes())
        variables = (data / 'ubuntu.vars').read_text()
        password = (data / 'secrets/admin_password').read_text().strip()
        self.assertRegex(password, r'^[a-zA-Z0-9_-]{43}$')
        self.assertNotIn(password, variables)
        self.assertNotIn(password, repr(self.commands.call_args_list))
        self.assertEqual(variables.splitlines(), [f'LAN_BIND_IP={LAN}', 'RELAY_IMAGE=' + IMAGE,
                         'RELAY_VERSION=1.2.4', 'ONLINE_UPDATE_SOCKET='])
        for path, mode in [('relay', 0o700), ('secrets', 0o700), ('secrets/admin_password', 0o440),
                           ('updater/run', 0o750), ('ubuntu.vars', 0o600)]:
            self.assertEqual(stat.S_IMODE((data / path).stat().st_mode), mode)
        self.ownership.assert_any_call(data / 'relay', 10001, 10001)
        self.ownership.assert_any_call(data / 'updater/run', 0, 10001)
        self.assertIn((0, 10001), [call.args[1:] for call in self.file_ownership.call_args_list])
        self.assertFalse((data / 'redis').exists())

    def test_inputs_fail_before_host_changes(self):
        """Reject wrong roots, repositories, tags/digests, prereleases and legacy versions."""
        for kwargs in ({'project': self.project.parent}, {'image': IMAGE.upper()}, {'image': IMAGE + '\n'},
                       {'image': IMAGE.replace('xmancodeing', 'other')}, {'image': IMAGE.split('@')[0] + ':latest'},
                       {'version': '1.2.4-rc1'}, {'version': '1.2.3-ubuntu'}, {'version': '1.2.3'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(RuntimeError):
                self.prepare(**kwargs)
        self.assertFalse(self.project.exists())
        self.commands.assert_not_called()

    def test_nonempty_symlink_and_active_lock_are_refused(self):
        """Keep hidden files, existing installations and symlink targets intact; do not await a lock."""
        self.project.mkdir(parents=True)
        with FRESH.empty_project(self.project), self.assertRaisesRegex(RuntimeError, '锁'):
            self.prepare()
        hidden = self.project / '.partial'
        hidden.touch()
        with self.assertRaisesRegex(RuntimeError, '不覆盖'):
            self.prepare()
        self.assertTrue(hidden.exists())
        self.project.rename(self.project.with_name('existing'))
        self.project.symlink_to(self.project.with_name('existing'), target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, 'untrusted'):
            self.prepare()
        self.commands.assert_not_called()

    def test_project_container_before_or_during_initialization(self):
        """Reject even stopped/Redis project members, including arrivals immediately before start."""
        self.ids = '4' * 64
        with self.assertRaisesRegex(RuntimeError, '已有容器'):
            self.prepare()
        self.assertFalse(any(self.project.iterdir()))
        with patch.object(FRESH, 'project_ids', side_effect=[[], [self.ids]]), self.assertRaisesRegex(RuntimeError, '保留现场'):
            self.prepare()
        self.assertTrue((self.project / 'data/ubuntu.vars').exists())
        self.assertFalse(any('up' in call.args[0] and 'compose' in call.args[0] for call in self.commands.call_args_list))

    def test_network_and_firewall_fail_closed(self):
        """Public, virtual, absent or mixed subnets and ineffective rule ordering cannot start relay."""
        for ip in ('8.8.8.8', '127.0.0.1', '192.168.9.11'):
            with self.subTest(ip=ip), self.assertRaises(RuntimeError):
                self.prepare(lan_ip=ip)
        self.interface['ifname'] = 'docker0'
        with self.assertRaises(RuntimeError):
            self.prepare()
        self.interface['ifname'] = 'ens3'
        self.interface['addr_info'][0]['prefixlen'] = 8
        with self.assertRaises(RuntimeError):
            self.prepare()
        self.interface['addr_info'][0]['prefixlen'] = 24
        self.rules = '-P INPUT DROP\n-A INPUT -j ACCEPT\n' + GUARD
        with self.assertRaisesRegex(RuntimeError, '仅限 LAN'):
            self.prepare()
        self.assertFalse(any(self.project.iterdir()))

    def test_port_conflict_or_wrong_release_prevents_writes(self):
        """Occupancy on 18080 and incorrect local image metadata fail before creating credentials."""
        self.probe.side_effect = RuntimeError('端口冲突')
        with self.assertRaisesRegex(RuntimeError, '端口冲突'):
            self.prepare()
        self.labels['org.opencontainers.image.version'] = '1.2.5'
        with self.assertRaisesRegex(RuntimeError, '版本'):
            self.prepare()
        self.assertFalse(any(self.project.iterdir()))

    def test_unhealthy_installation_is_retained_and_not_overwritten(self):
        """Preserve credentials and state for manual recovery even after Compose reports success."""
        self.state['Health']['Status'] = 'unhealthy'
        with self.assertRaisesRegex(RuntimeError, '保留现场'):
            self.prepare()
        path = self.project / 'data/secrets/admin_password'
        retained = path.read_bytes()
        self.commands.reset_mock()
        with self.assertRaisesRegex(RuntimeError, '不覆盖'):
            self.prepare()
        self.assertEqual(path.read_bytes(), retained)
        self.commands.assert_not_called()

    def test_process_ignores_inherited_compose_overrides(self):
        """Never let an invoking shell redirect the Docker endpoint, manifest interpolation or behavior."""
        with patch.dict(os.environ, {'COMPOSE_REMOVE_ORPHANS': '1', 'RELAY_IMAGE': 'bad'}), patch.object(
                FRESH.subprocess, 'run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b'ok'
            self.assertEqual(REAL_COMMAND(['test']), 'ok')
            environment = run.call_args.kwargs['env']
            self.assertNotIn('COMPOSE_REMOVE_ORPHANS', environment)
            self.assertNotIn('RELAY_IMAGE', environment)
            self.assertEqual(environment['COMPOSE_DISABLE_ENV_FILE'], '1')


REAL_COMMAND = FRESH.command

if __name__ == '__main__':
    unittest.main()
