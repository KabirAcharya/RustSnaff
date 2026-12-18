#!/bin/sh
# Deliberately public synthetic credentials. This container is not a deployment.
set -eu
umask 077
if test -f /var/lib/samba/private/sam.ldb; then
    exec samba --interactive --no-process-group --debuglevel=1
fi
mkdir -p /artifacts /srv/fixture/nested /srv/empty /srv/dfs
rm -f /artifacts/ready /artifacts/scanner.keytab /artifacts/scanner.ccache
rm -f /etc/samba/smb.conf
samba-tool domain provision \
    --realm=RUSTSNAFF.TEST --domain=RUSTSNAFF --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --use-rfc2307 \
    --adminpass='Administrator-Test-Only!2026' \
    --option='posix:eadb = /var/lib/samba/private/eadb.tdb'

openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
    -keyout /var/lib/samba/private/tls/ca-key.pem \
    -out /var/lib/samba/private/tls/ca.pem \
    -subj '/CN=RustSnaff Disposable Fixture CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -new -newkey rsa:2048 -nodes \
    -keyout /var/lib/samba/private/tls/key.pem \
    -out /var/lib/samba/private/tls/server.csr \
    -subj '/CN=dc.rustsnaff.test'
cat > /var/lib/samba/private/tls/extensions.cnf <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:dc.rustsnaff.test,IP:127.0.0.1
EOF
openssl x509 -req -days 7 \
    -in /var/lib/samba/private/tls/server.csr \
    -CA /var/lib/samba/private/tls/ca.pem \
    -CAkey /var/lib/samba/private/tls/ca-key.pem -CAcreateserial \
    -extfile /var/lib/samba/private/tls/extensions.cnf \
    -out /var/lib/samba/private/tls/cert.pem
cp /var/lib/samba/private/tls/ca.pem /artifacts/ca.pem

python3 - <<'PY'
from pathlib import Path
p=Path('/etc/samba/smb.conf')
text=p.read_text().replace('[global]', '''[global]
    server min protocol = SMB2_02
    server signing = mandatory
    server smb encrypt = if_required
    ldap server require strong auth = yes
    tls enabled = yes
    tls keyfile = /var/lib/samba/private/tls/key.pem
    tls certfile = /var/lib/samba/private/tls/cert.pem
    tls cafile = /var/lib/samba/private/tls/ca.pem
''')
text+='''
[fixture]
    path = /srv/fixture
    read only = yes
    guest ok = no
[encrypted]
    path = /srv/fixture
    read only = yes
    guest ok = no
    smb encrypt = required
[empty]
    path = /srv/empty
    read only = yes
    guest ok = no
[dfs]
    path = /srv/dfs
    msdfs root = yes
    read only = yes
    guest ok = no
'''
p.write_text(text)
PY

samba-tool user create scanner 'Scanner-Passw0rd!2026'
samba-tool user create svc_backup 'Service-Test-Only!2026'
samba-tool user setexpiry scanner --noexpiry
# Explicit IP SPNs make host-side tests independent of /etc/hosts and host DNS.
samba-tool spn add cifs/127.0.0.1 'DC$'
samba-tool spn add ldap/127.0.0.1 'DC$'
# Tickets for this address are encrypted for another account, so the server
# cannot accept them, as with a stale machine key or a duplicate SPN.
samba-tool spn add cifs/127.0.0.2 svc_backup
samba-tool domain exportkeytab /artifacts/scanner.keytab --principal=scanner
python3 /usr/local/bin/dfs-fixture.py

cat > /etc/krb5.conf <<'EOF'
[libdefaults]
 default_realm = RUSTSNAFF.TEST
 dns_lookup_kdc = false
 dns_lookup_realm = false
 rdns = false
 udp_preference_limit = 1
 default_ccache_name = FILE:/artifacts/scanner.ccache
[realms]
 RUSTSNAFF.TEST = {
  kdc = 127.0.0.1
 }
EOF
sh /usr/local/bin/configure-pkinit.sh
printf '%s\n' 'rustsnaff integration fixture' > /srv/fixture/fixture.txt
printf '%s\n' 'password=synthetic-test-credential' > /srv/fixture/nested/secrets.config
printf '%s\n' 'synthetic id_rsa test fixture (not a key)' > /srv/fixture/id_rsa
ln -s 'msdfs:127.0.0.1\fixture\nested' /srv/dfs/documents
ln -s 'msdfs:127.0.0.1\dfs' /srv/dfs/cycle
chmod -R a+rX /srv/fixture /srv/empty /srv/dfs

# Wait for the KDC in a separate helper while Samba remains PID 1 under tini.
python3 /usr/local/bin/export-fixtures.py &
exec samba --interactive --no-process-group --debuglevel=1

