#!/usr/bin/python3
"""Offline deployment contracts. No Docker daemon, network, host policy, secrets or project data."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
SPEC = importlib.util.spec_from_file_location('tunnel_host', HERE / 'tunnel-host.py')
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)
PEERS = [('10.31.1.2', 7000), ('10.31.1.3', 8000)]
RAW = b'{"server":"10.31.1.2:7000", "targets":["10.31.1.3:8000"]}\n'


class Contract(unittest.TestCase):
    def test_compose(self):
        text = (HERE.parent / 'compose.tunnels.yaml').read_text()
        for forbidden in ('ports:', 'network_mode:', 'privileged:', 'cap_add:', 'docker.sock', 'env_file:',
                          'io.db-relay.deploy.managed', 'secrets:', 'depends_on:', '/run/relay-updater', 'build:'):
            self.assertNotIn(forbidden, text)
        for required in ['restart: "no"', 'user: "10001:10001"', 'read_only: true', 'cap_drop: [ALL]',
                         'no-new-privileges:true', 'enable_ipv6: false', 'disable_ipv6: "1"', h.NETWORK, h.BR,
                         h.CIDR, h.RUNNER, '/policy', 'pull_policy: never', 'dns: [127.0.0.1]']:
            self.assertIn(required, text)
        self.assertEqual(text.count('create_host_path: false'), 2)
        self.assertEqual([s.strip() for s in text.splitlines() if s.strip().startswith('source:')],
                         ['source: ./data/updater/run/dev-tunnel', 'source: ' + str(h.POLICY)])

    def test_image(self):
        text = (HERE.parent / 'Dockerfile.tunnels').read_text()
        for needle in ('GOSUMDB=sum.golang.org', 'github.com/fatedier/frp@v0.65.0', 'go mod verify',
                       './cmd/tunnel-runner', 'FROM scratch AS production', '/usr/local/bin/frpc', 'USER 10001:10001', 'COPY --from=runner'):
            self.assertIn(needle, text)
        self.assertNotIn('frps', text.split('FROM scratch AS production')[1])
        self.assertNotIn('COPY .', text)

    def test_policy_parsing(self):
        self.assertEqual(h.endpoints(RAW), PEERS)
        lan = b'{"server":"","targets":["10.31.1.3:8000"]}'
        self.assertEqual(h.endpoints(lan), PEERS[1:])
        self.assertNotIn('7000', h.program(h.rules(h.endpoints(lan), {'10.31.1.3':'eth1'})))
        wild = b'{"server":"*:17001","targets":["10.31.1.3:8000"]}'
        self.assertEqual(h.policy_spec(wild), ([('10.31.1.3', 8000)], False, 17001))
        wild_prog = h.program(h.rules([('10.31.1.3', 8000)], {'10.31.1.3': 'eth1', '*': 'eth0'}, any_public_port=17001))
        self.assertIn('tcp dport 17001', wild_prog)
        self.assertIn('oifname "eth0"', wild_prog)
        for bad in [lan.replace(b'"server":"",', b''), lan.replace(b'"server":""', b'"server":null'),
                    lan.replace(b'10.31.1.3', b'9.9.9.9'), lan.replace(b'8000', b'6379'),
                    b'{"server":"*:6379","targets":["10.31.1.3:8000"]}',
                    b'{"server":"*:017001","targets":["10.31.1.3:8000"]}']:
            with self.assertRaises(ValueError):
                h.endpoints(bad)
        for value in ('127.0.0.1:8000', '169.254.169.254:80', '172.31.254.1:22', '172.31.254.2:8000',
                      'redis:6379', '10.31.1.3:6379', '10.31.1.3:18080', '10.31.1.3:65536', '::1:80',
                      '0.1.2.3:80', '224.1.2.3:80', '10.31.1.2:7000', '10.31.1.3:08000'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                h.endpoints(json.dumps({'server': '10.31.1.2:7000', 'targets': [value]}).encode())
        with self.assertRaises(ValueError):
            h.endpoints(RAW.replace(b'"server":', b'"server":null,"server":'))

    def test_forwarding(self):
        objects = h.rules(PEERS, {host: 'eth1' for host, _ in PEERS})
        chains = {o['chain']['hook']: o['chain']['prio'] for o in objects if 'chain' in o}
        self.assertEqual(chains, {'input': -50, 'forward': -50, 'output': -50})
        rule_list = [o['rule'] for o in objects if 'rule' in o]
        def verdict(hook, **p):
            for rule in rule_list:
                if rule['chain'] != 'runner_' + hook:
                    continue
                for expr in rule['expr']:
                    if 'match' not in expr:
                        return next(iter(expr))
                    m = expr['match']; left = m['left']; k, details = next(iter(left.items()))
                    key = details['key'] if k in ('meta', 'ct') else details['protocol'] + '_' + details['field']
                    if p.get(key) != m['right']:
                        break
            return 'host policy'
        outgoing = dict(iifname=h.BR, oifname='eth1', ip_saddr=h.RUNNER, ip_daddr=PEERS[0][0],
                        tcp_dport=PEERS[0][1], direction='original')
        reply = dict(oifname=h.BR, iifname='eth1', ip_daddr=h.RUNNER, ip_saddr=PEERS[0][0],
                     tcp_sport=PEERS[0][1], direction='reply', state='established')
        self.assertEqual(verdict('input', **outgoing), 'drop')
        self.assertEqual(verdict('output', **reply), 'drop')
        self.assertEqual(verdict('forward', **outgoing), 'return')
        self.assertEqual(verdict('forward', **reply), 'return')
        for update in [dict(ip_daddr='172.20.0.5'), dict(oifname='docker0'), dict(status='dnat'), dict(tcp_dport=6379),
                       dict(ip_saddr='172.31.254.3'), dict(tcp_dport=None, udp_dport=53), dict(ip_daddr='fe80::1')]:
            self.assertEqual(verdict('forward', **{**outgoing, **update}), 'drop')
        for update in [dict(status='dnat'), dict(state='new'), dict(direction='original')]:
            self.assertEqual(verdict('forward', **{**reply, **update}), 'drop')
        for hook in chains:
            self.assertEqual(verdict(hook, iifname='eth5', oifname='eth6'), 'host policy')

    def test_reject_changed_order_or_foreign_rules(self):
        expected = h.rules(PEERS, {host: 'eth1' for host, _ in PEERS})
        with patch.object(h, 'reference', return_value=expected):
            for variant in [expected[:-1], [*expected, expected[-1]], [*expected[:-2], expected[-1], expected[-2]],
                            [{'metainfo': {}, 'rule': {}}, *expected], [{'set': {}}, *expected],
                            [{**expected[0], 'chain': {}}, *expected[1:]]]:
                with patch.object(h, 'current_rules', return_value=variant), self.assertRaises(ValueError):
                    h.exact(expected)
            with patch.object(h, 'current_rules', return_value=[{'metainfo': {}}, *expected]):
                h.exact(expected)

    def test_native_guard_and_reference(self):
        guard = h.program(h.guard())
        self.assertNotIn('return', guard)
        self.assertIn(f'create table inet {h.TABLE}', guard)
        self.assertIn('ct status dnat drop', guard)
        self.assertIn('hook forward priority -50; policy accept;', guard)
        self.assertIn(f'iifname "{h.BR}" drop', guard)
        unit = (HERE / 'tunnel-guard.service').read_text()
        self.assertIn('Before=docker.service', unit)
        self.assertIn('boot-deny', unit)
        with patch.object(h, 'run', return_value='{"nftables":[]}') as op:
            self.assertEqual(h.reference(h.guard()), [])
        self.assertEqual(op.call_args.args[0][:2], ['/usr/bin/unshare', '--net'])
        self.assertEqual(op.call_args.args[1], guard)

    def test_lan_only_refuses_gateway(self):
        with patch.object(h, 'run', side_effect=['', '[{"dev":"eth0","gateway":"10.1.1.1"}]']), self.assertRaises(ValueError):
            h.routes(PEERS[1:], local_only=True)

    def test_host_and_docker_route_cannot_be_approved(self):
        for output in [('a' * 64, '10.31.1.0/24'), ('', json.dumps([{'type':'local','dev':'lo'}]))]:
            with patch.object(h, 'run', side_effect=output), self.assertRaises(ValueError):
                h.routes(PEERS)

    def test_local_check_renew_authority(self):
        # Feed a synthetic running deployment through the SAME dispatch as root CLI.
        import stat
        from contextlib import ExitStack
        from types import SimpleNamespace
        raw = b'{"server":"","targets":["10.31.1.3:8000"]}\n'
        expected = h.rules(PEERS[1:], {'10.31.1.3':'eth1'})
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            (root / 'policy.json').write_bytes(raw)
            for attr, value in [('POLICY',root), ('trusted',lambda p,*a:p), ('require_boot_guard',lambda:None),
                                ('preflight',lambda *a:root), ('runner',lambda *a:None), ('run',lambda *a:'tmpfs'),
                                ('routes',lambda peers, local_only=False, any_public_port=None: {'10.31.1.3':'eth1'} if local_only and peers==PEERS[1:] and any_public_port is None else {}),
                                ('current_rules',lambda:expected), ('reference',lambda r:r)]:
                stack.enter_context(patch.object(h, attr, value))
            stack.enter_context(patch.object(h.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(h.sys, 'platform', 'linux'))
            stack.enter_context(patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o700,st_uid=10001,st_gid=10001)))
            args = ['--project',str(root),'--relay-version','1.0.0','--relay-image','fixture','--runner-image','fake']
            def invoke(action, approved, extra=()):
                with patch.object(sys, 'argv', ['helper',action,*args,*extra,*(['--approve'] if approved else [])]):
                    h.main()
            proof = root / 'verified.json'
            invoke('check',False); self.assertFalse(proof.exists())
            invoke('renew',True); self.assertEqual(json.loads(proof.read_bytes())['sha256'],hashlib.sha256(raw).hexdigest())
            digest = hashlib.sha256(raw).hexdigest()
            extras = ['--policy-sha256',digest,'--minutes','120']
            with patch.object(h.signal, 'signal'), patch.object(h.signal,'alarm'), patch.object(h.time,'sleep'), \
                 patch.object(h.time,'monotonic',side_effect=[0,1,2,7200]), \
                 patch.object(h,'reference',side_effect=AssertionError('no native compilation in worker')), \
                 patch.object(h,'nft_batch',side_effect=AssertionError('no firewall mutations')), \
                 patch.object(h,'atomic_proof',wraps=h.atomic_proof) as issue:
                invoke('maintain',True,extras); issue.assert_called_once_with(raw)
            self.assertFalse(proof.exists(), 'must revoke on window end')
            invoke('renew',True)
            with patch.object(h.signal, 'signal'), patch.object(h.signal, 'alarm'), \
                 patch.object(h.time, 'sleep', side_effect=ValueError('maintenance stopped or check timed out')), \
                 patch.object(h, 'proof_expiry', return_value=1), patch.object(h, 'verify_action') as verify:
                with self.assertRaises(ValueError):
                    invoke('maintain', True, ['--policy-sha256', digest, '--minutes', '0'])
                verify.assert_called()
            self.assertFalse(proof.exists(), 'standing stop must revoke proof')
            for kind in ['missing', 'stale', 'policy', 'baseline', 'rules']:
                invoke('renew',True)
                if kind=='missing': proof.unlink()
                if kind=='stale': proof.write_text(json.dumps({'sha256':digest,'expiresAt':0}))
                if kind=='policy': (root/'policy.json').write_bytes(raw+b' ')
                if kind=='baseline': (root/'manual-baseline.json').write_bytes(b'{}')
                actual = h.guard() if kind=='rules' else expected
                with patch.object(h.signal,'signal'), patch.object(h.signal,'alarm'), \
                     patch.object(h,'atomic_proof',side_effect=AssertionError('must never reauthorize')), \
                     patch.object(h,'current_rules',return_value=actual), self.assertRaises((ValueError, FileNotFoundError)):
                    invoke('maintain',True,extras)
                self.assertFalse(proof.exists()); (root/'policy.json').write_bytes(raw)
            invoke('renew',True)
            with patch.object(h,'current_rules',return_value=h.guard()):
                with self.assertRaises(ValueError): invoke('check',False)
                self.assertTrue(proof.exists())
                with self.assertRaises(ValueError): invoke('renew',True)
                self.assertFalse(proof.exists())

    def test_proof_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(h, 'POLICY', Path(tmp)), patch.object(h.time, 'time', return_value=100):
            h.atomic_proof(RAW)
            proof = Path(tmp, 'verified.json')
            self.assertEqual(json.loads(proof.read_bytes()), {'sha256': hashlib.sha256(RAW).hexdigest(), 'expiresAt': 130})
            self.assertEqual(proof.stat().st_mode & 0o777, 0o644)
            with self.assertRaises(ValueError), h.directory_lock():
                h.need(False, 'simulated isolation failure')
            self.assertFalse(proof.exists())

    def test_trusted_ancestry(self):
        import stat
        from types import SimpleNamespace
        root = Path('/srv/运维 项目/db-relay')
        def meta(uid, mode):
            return SimpleNamespace(st_uid=uid, st_mode=mode, st_nlink=1)
        good = meta(0,stat.S_IFDIR|0o755)
        for bad in (meta(10001,stat.S_IFDIR|0o755), meta(0,stat.S_IFDIR|0o775),
                    meta(0,stat.S_IFDIR|0o1777), meta(0,stat.S_IFLNK|0o755)):
            with patch.object(Path, 'lstat', autospec=True, side_effect=lambda p: bad if p == root.parent else good), self.assertRaises(ValueError):
                h.clean_project(root)
        with patch.object(Path, 'lstat', return_value=good):
            self.assertEqual(h.clean_project(root), root)
        with patch.object(Path, 'lstat', side_effect=AssertionError('no filesystem access')):
            for unsafe in ['/srv/../srv', 'relative/path', '/srv/.env.test/relay']:
                with self.assertRaises(ValueError): h.clean_project(Path(unsafe))

    def test_preflight_readonly(self):
        text = (HERE / 'tunnel-host.py').read_text()
        for word in ('.Config.Env', 'compose config', 'flush ruleset', 'iptables-restore', 'docker exec'):
            self.assertNotIn(word, text)
        ast.parse((HERE / 'tunnel-fixture.py').read_text())
        ast.parse((HERE / 'tunnel-nft-fixture.py').read_text())


if __name__ == '__main__':
    unittest.main()
