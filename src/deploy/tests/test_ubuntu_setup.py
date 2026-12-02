"""Exercise release-pinned setup and repair without touching Docker, UFW or systemd."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

DEPLOY = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('setup_ubuntu', DEPLOY / 'setup-ubuntu.py')
SETUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SETUP)


class SetupTests(unittest.TestCase):
    """Model first installation, repair, and rejected ambiguous host state."""

    def setUp(self):
        """Create isolated release and project directories and simulated host adapters."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.project = self.base / 'project'
        self.bundle = self.base / 'bundle'
        self.bundle.mkdir()
        self.install, self.fresh = Mock(), Mock()
        self.install.UNIT = self.base / 'updater.service'
        self.install.SOCKET = '/run/relay-updater/control.sock'
        self.install.UPDATE.current_version_parts.return_value = ((1, 2, 4), False)
        self.install.UPDATE.release_newer.return_value = False
        self.host = self.install.UPDATE.Adapter.return_value
        self.host.root = self.project / 'data/updater'
        self.install.UPDATE.read_json.return_value = {'hostMode': 'ubuntu', 'projectDir': str(self.project),
            'composeFile': str(self.project / 'compose.ubuntu.yaml'), 'composeProject': 'db-relay',
            'relayService': 'db-relay', 'deployDir': str(self.host.root / 'bin')}
        self.host.current.return_value = '1.2.4'
        self.host.container.return_value = {'Config': {'Labels': {'org.opencontainers.image.version': '1.2.4'}, 'Env': ['ONLINE_UPDATE_SOCKET=']}}
        for change in (patch.object(SETUP, 'PROJECT', self.project), patch.object(SETUP, 'VERSION', '1.2.5'),
                       patch.object(SETUP, 'module', side_effect=lambda p: self.fresh if 'fresh' in p.name else self.install)):
            change.start()
            self.addCleanup(change.stop)

    def test_fresh(self):
        """A fresh host prepares relay, then connects updater and installs firewall."""
        with patch.object(SETUP, 'run') as run, patch.object(SETUP, 'select_ip', return_value='192.168.1.2'):
            SETUP.reconcile(self.bundle, None)
        self.fresh.prepare.assert_called_once()
        self.assertIn('pull', run.call_args_list[0].args[0])
        self.assertIn('--enable-online', run.call_args_list[1].args[0])
        self.assertEqual(run.call_args_list[2].args[0], ['/bin/sh', str(self.bundle / 'install-ubuntu-firewall.sh')])

    def test_repair_does_not_restart_running_relay(self):
        """An already wired updater is health-checked without reactivating relay or touching Redis."""
        self.project.mkdir()
        (self.project / 'data').mkdir()
        self.install.UNIT.touch()
        self.host.container.return_value = {'Config': {'Labels': {'org.opencontainers.image.version': '1.2.4'}, 'Env': ['ONLINE_UPDATE_SOCKET=' + self.install.SOCKET]}}
        with patch.object(SETUP, 'run') as run:
            SETUP.reconcile(self.bundle, None)
        self.fresh.prepare.assert_not_called()
        self.install.wait_ready.assert_called_once()
        self.assertEqual(run.call_count, 3)
        self.assertEqual(run.call_args_list[0].args[0][0], '/bin/sh')

    def test_inconsistent_install_refused(self):
        """Refuse a leftover systemd service; never silently replace its deployment."""
        self.install.UNIT.touch()
        with self.assertRaisesRegex(RuntimeError, 'already exists'), patch.object(SETUP, 'run') as run:
            SETUP.reconcile(self.bundle, None)
        run.assert_not_called()
        self.fresh.prepare.assert_not_called()

    def test_management_rule_is_lan_only_and_preserves_manual_rules(self):
        """Only fresh installs add a management rule; conflicting or matching manual rules stay intact."""
        import ipaddress
        from types import SimpleNamespace
        from contextlib import nullcontext
        fw, session = Mock(), Mock()
        address, network = '192.168.10.10', ipaddress.IPv4Network('192.168.10.0/24')
        key = (ipaddress.IPv4Address(address), 18080, network)
        fw.firewall_session.side_effect = lambda: nullcontext(session)
        fw.rule_key.return_value = key
        fw.rule_marker.return_value = 'marker'
        manual = SimpleNamespace(action='allow', logtype='', comment='')
        owned = SimpleNamespace(action='allow', logtype='', comment=b'marker'.hex())
        with patch.object(SETUP, 'module', return_value=fw):
            session.rules.return_value = [manual]
            SETUP.enable_management(self.bundle, address, network)
            session.mutate.assert_not_called()
            manual.action = 'deny'
            with self.assertRaisesRegex(RuntimeError, 'conflicts'):
                SETUP.enable_management(self.bundle, address, network)
            session.mutate.assert_not_called()
            session.rules.side_effect = [[], [owned]]
            SETUP.enable_management(self.bundle, address, network)
            session.mutate.assert_called_once_with(key, 'db-relay-admin-v1', False)

    def test_interface_selection(self):
        """Ignore bridge addresses and require a choice on a multihomed host."""
        import json
        links = [{'ifname': name, 'addr_info': [{'scope': 'global', 'local': address}]} for name, address in
                 [('eno0', '192.168.10.10'), ('docker0', '172.17.0.1'), ('eno1', '10.0.0.1')]]
        with patch.object(SETUP, 'run', return_value=json.dumps(links)):
            with self.assertRaisesRegex(RuntimeError, 'ambiguous'):
                SETUP.select_ip(None)
            self.assertEqual(SETUP.select_ip('192.168.10.10'), '192.168.10.10')

    def test_release_inventory_matches_extractor(self):
        """Publishing must package exactly the flat helper files allowed by the bootstrap."""
        import shlex
        workflow = (DEPLOY.parents[1] / '.github/workflows/publish.yml').read_text()
        command = next(line for line in workflow.splitlines() if '"release/db-relay-ubuntu-$VERSION.tar.gz" -C' in line)
        words = shlex.split(command)
        members = words[words.index('src/deploy') + 1:]
        self.assertEqual({name for name in members if name not in ('-C', '..')}, SETUP.FILES)
        self.assertIn("release/setup-ubuntu.py release/relay-release.json", workflow)

    def test_archive_policy(self):
        """Validate hash, allowlisted complete inventory and traversal rejection before execution."""
        for case, names in [('good', SETUP.FILES), ('traversal', ['../escape']), ('incomplete', ['relay-updater'])]:
            archive, destination = self.base / (case + '.gz'), self.base / case
            destination.mkdir()
            with tarfile.open(archive, 'w:gz') as tar:
                for name in names:
                    item = tarfile.TarInfo(name)
                    item.size = 1
                    tar.addfile(item, io.BytesIO(b'x'))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(RuntimeError, 'checksum'):
                SETUP.unpack(archive, destination, '0' * 64)
            if case == 'good':
                SETUP.unpack(archive, destination, digest)
                self.assertEqual({p.name for p in destination.iterdir()}, SETUP.FILES)
            else:
                with self.assertRaises(RuntimeError):
                    SETUP.unpack(archive, destination, digest)
                self.assertFalse((self.base / 'escape').exists())
