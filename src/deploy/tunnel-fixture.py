#!/usr/bin/python3
"""Opt-in full API/runner/frps fixture; only local immutable images and synthetic resources."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack

D = ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock']
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/'}


def call(args, *, body=None):
    return subprocess.run(args, check=True, env=ENV, cwd='/', timeout=20, input=body or '',
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout.strip()


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


# The API driver is executed with only the *network* namespace changed, never in
# host network mode. read credentials from stdin; no secrets in docker exec/argv.
DRIVER = '''import http.client,json,sys
q=json.load(sys.stdin); h=http.client.HTTPConnection('127.0.0.1',8080,timeout=10)
h.request(q['method'],q['path'],q['body'],q['headers']); r=h.getresponse()
print(json.dumps([r.status,r.getheader('Set-Cookie','').split(';')[0],r.read(65536).decode()]))'''


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('runner', 'frps', 'python', 'relay'):
        ap.add_argument('--' + name + '-image', required=True)
    ap.add_argument('--i-authorize-an-isolated-disposable-linux-vm', action='store_true')
    a = ap.parse_args()
    require(a.i_authorize_an_isolated_disposable_linux_vm and sys.platform == 'linux' and os.getuid() == 0,
            'manual isolated Linux VM authorization and root required')
    for image in (a.runner_image, a.frps_image, a.python_image, a.relay_image):
        require(re.fullmatch('sha256:[a-f0-9]{64}', image), 'only immutable local image IDs accepted')
        require(call(D + ['image', 'inspect', '--format', '{{.Id}}', image]) == image, 'local image missing')
    with tempfile.TemporaryDirectory(prefix='tunnel-synthetic-', dir='/run') as tmp, ExitStack() as cleanup:
        root = Path(tmp)
        conf, policy, ipc, data = [root / s for s in ('frps', 'policy', 'ipc', 'data')]
        for directory in (conf, policy, ipc, data):
            directory.mkdir(); directory.chmod(0o755)
        sockdir = ipc / 'dev-tunnel'
        sockdir.mkdir()
        for directory in (data, sockdir):
            os.chown(directory, 10001, 10001); directory.chmod(0o700)
        net = 'dbtun-fixture-' + secrets.token_hex(6)
        nid = call(D + ['network', 'create', '--internal', '--driver', 'bridge', '--subnet', '172.29.251.0/29', net])
        cleanup.callback(call, D + ['network', 'rm', nid])
        require(call(D + ['network', 'inspect', '--format', '{{.Internal}}|{{.EnableIPv6}}', nid]) == 'true|false',
                'fixture requires private IPv4-only internal bridge')
        def start(image, ip, mappings=(), command=(), extra=()):
            args = ['run', '-d', '--pull=never', '--network', net, '--ip', ip, '--user', '10001:10001',
                    '--cap-drop=ALL', '--read-only', '--security-opt', 'no-new-privileges=true', '--log-driver', 'none',
                    '--restart=no', '--dns', '127.0.0.1', '--sysctl', 'net.ipv6.conf.all.disable_ipv6=1', *extra]
            for src, dst, ro in mappings:
                args += ['--mount', f'type=bind,src={src},dst={dst}' + (',readonly' if ro else '')]
            cid = call(D + args + [image, *command])
            cleanup.callback(call, D + ['rm', '-f', cid])
            return cid
        def private(path, text):
            path.write_text(text); os.chown(path, 10001, 10001); path.chmod(0o400)
        target, server = '172.29.251.3:8000', '172.29.251.2:7000'
        def fixture_policy(srv):
            # Fabricated fixture-only proof (not a firewall test). Never call the production helper.
            raw = json.dumps({'server': srv, 'targets': [target]}).encode()
            (policy / 'policy.json').write_bytes(raw); (policy / 'policy.json').chmod(0o644)
            new = policy / 'pending'
            new.write_text(json.dumps({'sha256': hashlib.sha256(raw).hexdigest(), 'expiresAt': int(time.time()) + 30}))
            new.chmod(0o644); new.replace(policy / 'verified.json')
        fixture_policy('')
        # No frps exists until after the complete authenticated target-only test.
        handler = "from http.server import BaseHTTPRequestHandler as H,HTTPServer as S\nclass Test(H):\n def do_GET(self):\n  self.send_response(200);self.end_headers();self.wfile.write(b'fixture-only')\nS(('',8000),Test).serve_forever()"
        client = start(a.python_image, '172.29.251.3', command=['python3', '-B', '-c', handler])
        start(a.runner_image, '172.29.251.4', [(sockdir, '/run/dev-tunnel', False), (policy, '/policy', True)])
        password = secrets.token_hex(24)
        private(root / 'fixture-password', password)
        relay = start(a.relay_image, '172.29.251.5', [(ipc, '/run/relay-updater', True), (data, '/data', False),
                      (root / 'fixture-password', '/run/fixture-password', True)], extra=['-e','LISTEN_ADDR=127.0.0.1:8080',
                      '-e','APP_DATA_DIR=/data','-e','ADMIN_PASSWORD_FILE=/run/fixture-password','-e','REDIS_ADDR=',
                      '-e','ONLINE_UPDATE_SOCKET=','-e','RELAY_NETWORK_MODE=bridge'])
        pid = call(D + ['container', 'inspect', '--format', '{{.State.Pid}}', relay])
        require(re.fullmatch('[1-9][0-9]*', pid), 'missing fixture relay PID')
        # Pin namespace fd path to this exact container. Refuse the host namespace in all cases.
        ns_file = open('/proc/' + pid + '/ns/net', 'rb', buffering=0); cleanup.callback(ns_file.close)
        require(os.fstat(ns_file.fileno()).st_ino != os.stat('/proc/self/ns/net').st_ino, 'refusing host namespace')
        ns = f'/proc/{os.getpid()}/fd/{ns_file.fileno()}'
        headers = {'Content-Type':'application/json'}
        def api(path, body=None, allowed=(200,)):
            q = dict(method='GET' if body is None else 'POST', path=path, headers=headers,
                     body=None if body is None else json.dumps(body))
            code, cookie, result = json.loads(call(['/usr/bin/nsenter', '--net='+ns, '/usr/bin/python3', '-I','-B','-c',DRIVER],
                                                     body=json.dumps(q)))
            require(code in allowed, f'fixture API failed: {path} HTTP {code}')
            if cookie:
                headers['Cookie'] = cookie
            return json.loads(result)
        base = '/api/dev-tunnels'
        deadline = time.monotonic() + 12
        while True:
            try:
                api('/api/session'); break
            except subprocess.CalledProcessError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.2)
        headers['X-CSRF-Token'] = api('/api/login', {'password': password})['csrfToken']
        fixture_policy('')
        for _ in range(30):
            state = api(base)
            if state['isolated'] and state['runnerAvailable']:
                break
            time.sleep(.2)
        require(state['isolated'] and not state['enabled'], 'expected disabled isolated session')
        draft = dict(name='fixture', domain='', target=target, durationMinutes=1)
        project = api(base+'/save-project', draft)['projects'][0]['id']
        action = lambda op, **kw: api(base+'/'+op, kw)
        state = action('probe', id=project)
        require(not state['enabled'] and state['projects'][0]['state'] == 'closed', 'local probe registered a tunnel')
        api(base+'/open', {'id':project}, allowed=(403,409))
        action('cert-generate')
        certs = action('cert-export', confirm=True)  # real API, direct loopback, fixture-only key material
        private(conf/'cert.pem', certs['serverCert']); private(conf/'key.pem', certs['serverKey'])
        token = secrets.token_hex(24)
        private(conf/'frps.toml', f'bindAddr="0.0.0.0"\nbindPort=7000\nvhostHTTPPort=8080\nauth.token="{token}"\n'
                'transport.tls.force=true\ntransport.tls.certFile="/fixture/cert.pem"\ntransport.tls.keyFile="/fixture/key.pem"\n')
        start(a.frps_image, '172.29.251.2', [(conf,'/fixture',True)], ['-c','/fixture/frps.toml'])
        action('save-server', server=server, token=token)
        action('save-project', **{**draft, 'id':project, 'domain':'fixture.test'})
        fixture_policy(server)
        action('enable')
        result = action('open', id=project)
        require(result['projects'][0]['state'] == 'open', 'registration not confirmed')
        req = "import http.client;c=http.client.HTTPConnection('172.29.251.2',8080,timeout=3);c.request('GET','/',headers={'Host':'fixture.test'});r=c.getresponse();assert r.status==200 and r.read()==b'fixture-only'"
        call(D + ['exec',client,'python3','-B','-c',req])
        (policy/'verified.json').unlink()
        for _ in range(30):
            state = api(base)
            if not state['isolated'] and not state['enabled'] and state['projects'][0]['state'] == 'closed':
                break
            time.sleep(.1)
        else:
            raise RuntimeError('revocation not observed')
        print('PASS: real authenticated backend, LAN-only draft probe, private FRP TLS/HTTP and revocation')


if __name__ == '__main__':
    try:
        main()
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError, KeyError) as exc:
        sys.exit('Fixture failed: ' + (str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__))
