#!/bin/sh
set -eu
mkdir -p /srv/fixture
printf '%s\n' 'rustsnaff integration fixture' > /srv/fixture/fixture.txt
chmod -R a+rX /srv/fixture
cat > /etc/samba/smb.conf <<'EOF'
[global]
    server role = standalone server
    workgroup = RUSTSNAFF
    security = user
    map to guest = Bad User
    server min protocol = SMB2_02
    server signing = auto
    server smb encrypt = if_required
[fixture]
    path = /srv/fixture
    guest ok = yes
    guest only = yes
    read only = yes
EOF
exec smbd --foreground --no-process-group --debug-stdout

