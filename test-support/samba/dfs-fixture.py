"""Schema-valid synthetic AD DFSv2 records; no external target or referral."""
import datetime
import uuid

from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB

lp = LoadParm()
lp.load('/etc/samba/smb.conf')
db = SamDB(url='/var/lib/samba/private/sam.ldb', session_info=system_session(), lp=lp)
base = 'CN=Dfs-Configuration,CN=System,DC=rustsnaff,DC=test'
anchor = 'CN=fixture-anchor,' + base
namespace = 'CN=fixture,' + anchor
identity = uuid.UUID('494aa733-1134-45f8-a9f0-46c60b2d8e02').bytes_le
modified = datetime.datetime.now(datetime.UTC).strftime('%Y%m%d%H%M%S.0Z')

def target_list(target):
    xml = f'<targets><target state="online">{target}</target></targets>'
    return b'\x03\x00' + xml.encode('utf-16le')

db.add({
    'dn': anchor,
    'objectClass': 'msDFS-NamespaceAnchor',
    'msDFS-SchemaMajorVersion': '2',
})
common = {
    'msDFS-Propertiesv2': '<properties/>',
    'msDFS-Ttlv2': '300',
    'msDFS-LastModifiedv2': modified,
    'msDFS-NamespaceIdentityGUIDv2': identity,
    'msDFS-GenerationGUIDv2': identity,
}
db.add({
    **common,
    'dn': namespace,
    'objectClass': 'msDFS-Namespacev2',
    'msDFS-SchemaMajorVersion': '2',
    'msDFS-SchemaMinorVersion': '0',
    'msDFS-TargetListv2': target_list(r'\\127.0.0.1\fixture'),
})
db.add({
    **common,
    'dn': 'CN=documents,' + namespace,
    'objectClass': 'msDFS-Linkv2',
    'msDFS-LinkIdentityGUIDv2': identity,
    'msDFS-LinkPathv2': r'\documents',
    'msDFS-TargetListv2': target_list(r'\\127.0.0.1\fixture\nested'),
})

