FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    samba-ad-dc samba-ad-provision smbclient krb5-user krb5-pkinit ldap-utils \
    openssl python3 acl attr tini && rm -rf /var/lib/apt/lists/*

COPY provision.sh guest.sh configure-pkinit.sh export-fixtures.py dfs-fixture.py /usr/local/bin/
RUN chmod 0755 /usr/local/bin/provision.sh /usr/local/bin/guest.sh

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/local/bin/provision.sh"]

