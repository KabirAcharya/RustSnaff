#!/bin/sh
# Executed only inside the disposable fixture DC.
set -eu
umask 077
tls=/var/lib/samba/private/tls

cat > "$tls/pkinit-kdc.cnf" <<'EOF'
[extensions]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=1.3.6.1.5.2.3.5,serverAuth
subjectAltName=@san
[san]
DNS.1=dc.rustsnaff.test
IP.1=127.0.0.1
otherName.1=1.3.6.1.5.2.2;SEQUENCE:krb5_principal
[krb5_principal]
realm=EXPLICIT:0,GeneralString:RUSTSNAFF.TEST
principal_name=EXPLICIT:1,SEQUENCE:principal_name
[principal_name]
name_type=EXPLICIT:0,INTEGER:2
name_string=EXPLICIT:1,SEQUENCE:principal_parts
[principal_parts]
part1=GeneralString:krbtgt
part2=GeneralString:RUSTSNAFF.TEST
EOF
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=RustSnaff Fixture KDC' \
    -keyout "$tls/pkinit-kdc-key.pem" -out "$tls/pkinit-kdc.csr"
openssl x509 -req -days 7 -in "$tls/pkinit-kdc.csr" \
    -CA "$tls/ca.pem" -CAkey "$tls/ca-key.pem" -CAcreateserial \
    -extfile "$tls/pkinit-kdc.cnf" -extensions extensions \
    -out "$tls/pkinit-kdc.pem"

cat > "$tls/pkinit-client.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth,1.3.6.1.5.2.3.4,1.3.6.1.4.1.311.20.2.2
subjectAltName=otherName:1.3.6.1.4.1.311.20.2.3;UTF8:scanner@RUSTSNAFF.TEST
EOF
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=scanner' \
    -keyout "$tls/pkinit-client-key.pem" -out "$tls/pkinit-client.csr"
openssl x509 -req -days 7 -in "$tls/pkinit-client.csr" \
    -CA "$tls/ca.pem" -CAkey "$tls/ca-key.pem" -CAcreateserial \
    -extfile "$tls/pkinit-client.cnf" -out "$tls/pkinit-client.pem"
openssl pkcs12 -export -inkey "$tls/pkinit-client-key.pem" \
    -in "$tls/pkinit-client.pem" -certfile "$tls/ca.pem" \
    -name scanner -passout 'pass:Pkinit-Test-Only!2026' -out /artifacts/pkinit.pfx
chmod 0644 /artifacts/pkinit.pfx
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=scanner' \
    -keyout "$tls/pkinit-p256-key.pem" -out "$tls/pkinit-p256.csr"
openssl x509 -req -days 7 -in "$tls/pkinit-p256.csr" \
    -CA "$tls/ca.pem" -CAkey "$tls/ca-key.pem" -CAcreateserial \
    -extfile "$tls/pkinit-client.cnf" -out "$tls/pkinit-p256.pem"
openssl pkcs12 -export -inkey "$tls/pkinit-p256-key.pem" \
    -in "$tls/pkinit-p256.pem" -certfile "$tls/ca.pem" \
    -name scanner -passout 'pass:Pkinit-Test-Only!2026' -out /artifacts/pkinit-p256.pfx
chmod 0644 /artifacts/pkinit-p256.pfx
openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
    -keyout "$tls/untrusted-ca-key.pem" -out /artifacts/untrusted-ca.pem \
    -subj '/CN=Untrusted RustSnaff Fixture CA' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign'
chmod 0644 /artifacts/untrusted-ca.pem

cat >> /etc/krb5.conf <<'EOF'
[kdc]
 enable-pkinit = yes
 pkinit_identity = FILE:/var/lib/samba/private/tls/pkinit-kdc.pem,/var/lib/samba/private/tls/pkinit-kdc-key.pem
 pkinit_anchors = FILE:/var/lib/samba/private/tls/ca.pem
 pkinit_principal_in_certificate = yes
 pkinit_win2k_require_binding = yes
[appdefaults]
 pkinit_anchors = FILE:/var/lib/samba/private/tls/ca.pem
EOF

