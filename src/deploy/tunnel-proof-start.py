#!/usr/bin/python3
"""Restore durable tunnel policy into /run, renew proof, then maintain until stop.

Expects:
  <project>/data/updater/tunnel-policy.json   exact approved policy bytes
  <project>/data/updater/tunnel-standing.json seal with policySha256 + service names
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

PROJECT = Path('/www/wwwroot/db-relay')
SEAL = PROJECT / 'data/updater/tunnel-standing.json'
POLICY_SRC = PROJECT / 'data/updater/tunnel-policy.json'
POLICY_DIR = Path('/run/db-relay-dev-tunnel-policy')
HOST = Path('/usr/local/libexec/db-relay-tunnel-host.py')
DOCKER = ['/usr/bin/docker', '--host', 'unix:///var/run/docker.sock']


def run(args: list[str], check: bool = True) -> str:
    out = subprocess.run(args, check=check, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return (out.stdout or '').strip()


def main() -> int:
    if os.geteuid() != 0:
        print('root required', file=sys.stderr)
        return 1
    seal = json.loads(SEAL.read_text())
    digest = seal.get('policySha256', '')
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        print('invalid policy digest in seal', file=sys.stderr)
        return 1
    raw = POLICY_SRC.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        print('durable policy.json digest mismatch', file=sys.stderr)
        return 1

    project = Path(seal.get('project') or PROJECT)
    POLICY_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = POLICY_DIR / 'policy.json.tmp'
    tmp.write_bytes(raw)
    os.chown(tmp, 0, 0)
    tmp.chmod(0o644)
    tmp.replace(POLICY_DIR / 'policy.json')

    relay = seal.get('relayService', 'db-relay-db-relay-1')
    runner = seal.get('runnerService', 'db-relay-tunnels-tunnel-runner-1')
    for _ in range(40):
        if run(DOCKER + ['inspect', '--format', '{{.State.Status}}', relay], check=False) == 'running':
            break
        time.sleep(2)
    else:
        print('relay not running', file=sys.stderr)
        return 1

    relay_version = run(DOCKER + [
        'inspect', '--format', '{{index .Config.Labels "org.opencontainers.image.version"}}', relay])
    relay_image = run(DOCKER + ['inspect', '--format', '{{.Image}}', relay])
    runner_image = run(DOCKER + ['inspect', '--format', '{{.Image}}', runner], check=False) or seal.get('runnerImage', '')
    if not runner_image:
        print('runner image unknown', file=sys.stderr)
        return 1

    compose = project / 'compose.tunnels.yaml'
    side = None
    if compose.is_file():
        side = DOCKER + ['compose', '--env-file', '/dev/null', '--project-directory', str(project),
                         '-p', 'db-relay-tunnels', '-f', str(compose)]
        env = {**os.environ, 'COMPOSE_DISABLE_ENV_FILE': '1', 'TUNNEL_IMAGE': runner_image}
        subprocess.run(side + ['start', 'tunnel-runner'], check=False, env=env)

    common = [
        sys.executable, '-I', '-B', str(HOST),
        '--project', str(project),
        '--relay-version', relay_version,
        '--relay-image', relay_image,
        '--runner-image', runner_image,
        '--policy-sha256', digest,
        '--approve',
    ]

    def invoke(action: str) -> int:
        cmd = [common[0], common[1], common[2], common[3], action, *common[4:]]
        print('+', ' '.join(cmd), flush=True)
        return subprocess.run(cmd, check=False).returncode

    if invoke('renew') != 0:
        # Allow rules missing/drifted: reinstall from durable policy then renew.
        if invoke('install') != 0:
            return 1
        if side is not None:
            env = {**os.environ, 'COMPOSE_DISABLE_ENV_FILE': '1', 'TUNNEL_IMAGE': runner_image}
            subprocess.run(side + ['start', 'tunnel-runner'], check=False, env=env)
        if invoke('renew') != 0:
            return 1

    maintain = [
        sys.executable, '-I', '-B', str(HOST), 'maintain',
        '--project', str(project),
        '--relay-version', relay_version,
        '--relay-image', relay_image,
        '--runner-image', runner_image,
        '--policy-sha256', digest,
        '--minutes', '0',
        '--approve',
    ]
    os.execv(sys.executable, maintain)


if __name__ == '__main__':
    sys.exit(main())
