#!/usr/bin/env python3
"""Cross-platform fixture runner. Requires Python 3, Docker Compose, and Cargo."""
import argparse
import os
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('action', choices=['up', 'test', 'test-linux', 'down'])
args = parser.parse_args()
directory = Path(__file__).resolve().parent
project = directory.parent.parent
compose = ['docker', 'compose', '-f', str(directory/'compose.yml')]

if args.action == 'up':
    (directory/'artifacts').mkdir(exist_ok=True)
    subprocess.run(compose + ['up', '-d', '--build', '--wait', '--wait-timeout', '240'], check=True)
elif args.action == 'down':
    subprocess.run(compose + ['down', '--volumes', '--remove-orphans'], check=True)
elif args.action == 'test':
    environment = os.environ.copy()
    environment['RUSTSNAFF_LIVE'] = '1'
    environment['RUSTSNAFF_FIXTURES'] = str(directory/'artifacts')
    subprocess.run(
        ['cargo', 'test', '--locked', '--test', 'network_live', '--', '--ignored', '--test-threads=1'],
        cwd=project, env=environment, check=True,
    )
else:
    dc = subprocess.check_output(compose + ['ps', '-q', 'dc'], text=True).strip()
    guest = subprocess.check_output(compose + ['ps', '-q', 'guest'], text=True).strip()
    if not dc or not guest:
        raise SystemExit('start the fixture with run.py up first')
    guest_ip = subprocess.check_output([
        'docker', 'inspect', '--format', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', guest,
    ], text=True).strip()
    # Share only the fixture DC's network namespace. localhost then reaches its
    # unforwarded ports, retaining the same service principal and TLS SAN.
    command = [
        'docker', 'run', '--rm', '--network', 'container:' + dc,
        '--mount', f'type=bind,source={project},target=/workspace,readonly',
        '--mount', 'type=volume,source=rustsnaff-linux-cargo,target=/usr/local/cargo',
        '--mount', 'type=volume,source=rustsnaff-linux-target,target=/tmp/target',
        '-e', 'CARGO_TARGET_DIR=/tmp/target',
        '-e', 'RUSTSNAFF_LIVE=1',
        '-e', 'RUSTSNAFF_FIXTURES=/workspace/test-support/samba/artifacts',
        '-e', 'RUSTSNAFF_TEST_SMB_PORT=445',
        '-e', 'RUSTSNAFF_TEST_KDC=tcp://127.0.0.1:88',
        '-e', 'RUSTSNAFF_TEST_LDAP_URL=ldap://127.0.0.1:389',
        '-e', 'RUSTSNAFF_TEST_LDAPS_URL=ldaps://127.0.0.1:636',
        '-e', 'RUSTSNAFF_TEST_GUEST_HOST=' + guest_ip,
        '-e', 'RUSTSNAFF_TEST_GUEST_PORT=445',
        '-w', '/workspace',
        'rust:1.100-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc',
    ]
    for arguments in [
        ['cargo', 'test', '--locked', '--all-targets'],
        ['cargo', 'test', '--locked', '--test', 'network_live', '--', '--ignored', '--test-threads=1'],
    ]:
        subprocess.run(command + arguments, check=True)

