"""Create synthetic, disposable test credentials from the fixture DC only."""
import json
from pathlib import Path
import struct
import subprocess
import time

root = Path('/artifacts')
data = (root / 'scanner.keytab').read_bytes()
if data[:2] != b'\x05\x02':
    raise ValueError('fixture requires a MIT v2 keytab')
offset = 2
keys = {}
while offset < len(data):
    length, = struct.unpack_from('>i', data, offset)
    offset += 4
    if length <= 0:
        offset += -length
        continue
    record = memoryview(data)[offset:offset + length]
    offset += length
    components, = struct.unpack_from('>H', record)
    pos = 2
    for _ in range(components + 1):
        n, = struct.unpack_from('>H', record, pos)
        pos += 2 + n
    pos += 4 + 4 + 1  # name type, timestamp, kvno8
    enctype, size = struct.unpack_from('>HH', record, pos)
    keys[enctype] = bytes(record[pos + 4:pos + 4 + size]).hex()

if 18 not in keys or 23 not in keys:
    raise ValueError(f'expected AES256 and NT/RC4 fixture keys, got {list(keys)}')
for _ in range(90):
    result = subprocess.run(
        ['kinit', '-k', '-t', str(root/'scanner.keytab'), 'scanner@RUSTSNAFF.TEST'],
        capture_output=True,
    )
    if result.returncode == 0:
        break
    time.sleep(1)
else:
    raise RuntimeError('fixture KDC failed to start: ' + result.stderr.decode(errors='replace'))

# Prove that the fixture's PKINIT certificate mappings and trust chain work
# independently of RustSnaff before running native-client interoperability tests.
subprocess.run([
    'kinit', '-c', 'FILE:/artifacts/pkinit-reference.ccache',
    '-X', 'X509_user_identity=FILE:/var/lib/samba/private/tls/pkinit-client.pem,/var/lib/samba/private/tls/pkinit-client-key.pem',
    '-X', 'X509_anchors=FILE:/var/lib/samba/private/tls/ca.pem',
    'scanner@RUSTSNAFF.TEST',
], check=True)

(root/'credentials.json').write_text(json.dumps({
    'username': 'scanner',
    'password': 'Scanner-Passw0rd!2026',
    'domain': 'RUSTSNAFF.TEST',
    'netbios_domain': 'RUSTSNAFF',
    'nt_hash': keys[23],
    'aes_key': keys[18],
}, indent=2) + '\n')
for name in ('scanner.keytab', 'scanner.ccache', 'credentials.json', 'ca.pem'):
    # Synthetic fixtures must be readable by the invoking developer / CI runner.
    (root/name).chmod(0o644)
(root/'ready').write_text('ready\n')

