//! Bounds-checked readers for MIT FILE ccache v3/v4 and keytab v2.
//! Format references: https://web.mit.edu/kerberos/krb5-1.21/doc/formats/

use crate::error::{Error, Result};
use picky_krb::crypto::CipherSuite;
use sspi::{KeytabIdentity, Username, kerberos::cached_ticket::CachedTicket};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_CREDENTIAL_FILE: u64 = 16 * 1024 * 1024;

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(n).ok_or_else(invalid)?;
        let value = self.bytes.get(self.position..end).ok_or_else(invalid)?;
        self.position = end;
        Ok(value)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| invalid())?,
        ))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| invalid())?,
        ))
    }
    fn bytes32(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string32(&mut self) -> Result<String> {
        String::from_utf8(self.bytes32()?.to_vec()).map_err(|_| invalid())
    }
    fn string16(&mut self) -> Result<String> {
        let n = self.u16()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| invalid())
    }
}
fn invalid() -> Error {
    Error::Config("malformed or truncated Kerberos credential file".into())
}
fn read_bounded(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_CREDENTIAL_FILE {
        return Err(Error::Limit(
            "Kerberos credential file exceeds 16 MiB".into(),
        ));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_CREDENTIAL_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CREDENTIAL_FILE {
        return Err(Error::Limit(
            "Kerberos credential file exceeds 16 MiB".into(),
        ));
    }
    Ok(bytes)
}

struct Principal {
    name_type: u32,
    realm: String,
    names: Vec<String>,
}
fn principal(reader: &mut Reader<'_>) -> Result<Principal> {
    let name_type = reader.u32()?;
    let count = reader.u32()?;
    if count > 64 {
        return Err(invalid());
    }
    let realm = reader.string32()?;
    let mut names = Vec::new();
    for _ in 0..count {
        names.push(reader.string32()?);
    }
    Ok(Principal {
        name_type,
        realm,
        names,
    })
}
fn matches_principal(names: &[String], realm: &str, requested: Option<&str>) -> bool {
    let Some(requested) = requested else {
        return true;
    };
    if let Some((domain, user)) = requested.split_once('\\') {
        return names.join("/").eq_ignore_ascii_case(user) && realm.eq_ignore_ascii_case(domain);
    }
    if let Some((user, domain)) = requested.rsplit_once('@') {
        return names.join("/").eq_ignore_ascii_case(user) && realm.eq_ignore_ascii_case(domain);
    }
    names.join("/").eq_ignore_ascii_case(requested)
}

pub(super) fn read_ccache(path: &Path, requested: Option<&str>) -> Result<Vec<CachedTicket>> {
    parse_ccache(&read_bounded(path)?, requested)
}
fn parse_ccache(bytes: &[u8], requested: Option<&str>) -> Result<Vec<CachedTicket>> {
    let mut reader = Reader::new(bytes);
    let version = reader.u16()?;
    if !matches!(version, 0x0503 | 0x0504) {
        return Err(Error::Config(
            "credential cache must use FILE format version 3 or 4".into(),
        ));
    }
    if version == 0x0504 {
        let length = reader.u16()? as usize;
        reader.take(length)?;
    }
    let default = principal(&mut reader)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs();
    let mut tickets = Vec::new();
    while reader.remaining() > 0 {
        let client = principal(&mut reader)?;
        let server = principal(&mut reader)?;
        let enctype = reader.u16()?;
        if version == 0x0503 {
            reader.u16()?;
        }
        let key = zeroize::Zeroizing::new(reader.bytes32()?.to_vec());
        reader.u32()?;
        let start_time = reader.u32()?;
        let end_time = reader.u32()?;
        reader.u32()?;
        reader.u8()?;
        reader.u32()?;
        for _ in 0..2 {
            let count = reader.u32()?;
            if count > 65536 {
                return Err(invalid());
            }
            for _ in 0..count {
                reader.u16()?;
                reader.bytes32()?;
            }
        }
        let ticket = reader.bytes32()?.to_vec();
        reader.bytes32()?;
        if server.realm == "X-CACHECONF:"
            || !matches_principal(&client.names, &client.realm, requested)
            || end_time as u64 <= now
        {
            continue;
        }
        // A cache may contain credentials for multiple clients. With no explicit
        // principal, honor its designated primary principal, never an arbitrary one.
        if requested.is_none() && (client.names != default.names || client.realm != default.realm) {
            continue;
        }
        let cipher = match enctype {
            17 if key.len() == 16 => CipherSuite::Aes128CtsHmacSha196,
            18 if key.len() == 32 => CipherSuite::Aes256CtsHmacSha196,
            _ => continue,
        };
        tickets.push(CachedTicket {
            client_name_type: client.name_type,
            client_name: client.names,
            client_realm: client.realm,
            service_name: server.names,
            service_realm: server.realm,
            ticket,
            session_key: key.to_vec().into(),
            key_type: cipher,
            start_time,
            end_time,
        });
    }
    if tickets.is_empty() {
        return Err(Error::Config(
            "cache contains no unexpired AES ticket for the selected principal".into(),
        ));
    }
    Ok(tickets)
}

pub(super) fn read_keytab(
    path: &Path,
    requested: Option<&str>,
    domain: Option<&str>,
) -> Result<KeytabIdentity> {
    parse_keytab(&read_bounded(path)?, requested, domain)
}
fn parse_keytab(
    bytes: &[u8],
    requested: Option<&str>,
    domain: Option<&str>,
) -> Result<KeytabIdentity> {
    let mut reader = Reader::new(bytes);
    if reader.u16()? != 0x0502 {
        return Err(Error::Config(
            "keytab must use portable version 2 format".into(),
        ));
    }
    let mut best: Option<(u32, u16, KeytabIdentity)> = None;
    let mut principals = std::collections::BTreeSet::new();
    while reader.remaining() > 0 {
        let length = reader.u32()? as i32;
        if length == 0 {
            break;
        }
        if length < 0 {
            reader.take(length.unsigned_abs() as usize)?;
            continue;
        }
        let mut record = Reader::new(reader.take(length as usize)?);
        let count = record.u16()?;
        if count == 0 || count > 64 {
            return Err(invalid());
        }
        let realm = record.string16()?;
        let mut names = Vec::new();
        for _ in 0..count {
            names.push(record.string16()?);
        }
        record.u32()?;
        record.u32()?;
        let mut kvno = record.u8()? as u32;
        let enctype = record.u16()?;
        let keylen = record.u16()? as usize;
        let key = zeroize::Zeroizing::new(record.take(keylen)?.to_vec());
        if record.remaining() >= 4 {
            let extended = record.u32()?;
            if extended != 0 {
                kvno = extended;
            }
        }
        if !matches_principal(&names, &realm, requested)
            || domain.is_some_and(|d| !d.eq_ignore_ascii_case(&realm))
        {
            continue;
        }
        let cipher = match enctype {
            17 if key.len() == 16 => CipherSuite::Aes128CtsHmacSha196,
            18 if key.len() == 32 => CipherSuite::Aes256CtsHmacSha196,
            _ => continue,
        };
        let principal = format!("{}@{}", names.join("/"), realm);
        principals.insert(principal.clone());
        if best
            .as_ref()
            .is_none_or(|(old_kvno, old_enctype, _)| (kvno, enctype) > (*old_kvno, *old_enctype))
        {
            best = Some((
                kvno,
                enctype,
                KeytabIdentity {
                    principal: Username::parse(&principal).map_err(|_| invalid())?,
                    key: key.to_vec().into(),
                    key_enctype: cipher,
                },
            ));
        }
    }
    if principals.len() > 1 && requested.is_none() {
        return Err(Error::Config(
            "keytab contains multiple principals; specify username".into(),
        ));
    }
    best.map(|(_, _, id)| id).ok_or_else(|| {
        Error::Config("keytab contains no AES key for the selected principal".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn str16(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u16).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    fn entry(kvno: u8, enctype: u16, key: &[u8]) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&1u16.to_be_bytes());
        str16(&mut e, "EXAMPLE.COM");
        str16(&mut e, "user");
        e.extend_from_slice(&1u32.to_be_bytes());
        e.extend_from_slice(&0u32.to_be_bytes());
        e.push(kvno);
        e.extend_from_slice(&enctype.to_be_bytes());
        e.extend_from_slice(&(key.len() as u16).to_be_bytes());
        e.extend_from_slice(key);
        let mut out = (e.len() as i32).to_be_bytes().to_vec();
        out.extend(e);
        out
    }
    #[test]
    fn select_newest_keytab_version_then_aes256() {
        use secrecy::ExposeSecret;
        let mut bytes = vec![5, 2];
        bytes.extend(entry(2, 18, &[1; 32]));
        bytes.extend(entry(3, 17, &[2; 16]));
        bytes.extend(entry(3, 18, &[3; 32]));
        let key = parse_keytab(&bytes, Some("user"), None).unwrap();
        assert_eq!(key.key.expose_secret(), &[3; 32]);
    }
    #[test]
    fn tolerate_deleted_keytab_records() {
        let mut bytes = vec![5, 2];
        bytes.extend_from_slice(&(-3i32).to_be_bytes());
        bytes.extend_from_slice(&[0; 3]);
        bytes.extend(entry(1, 18, &[7; 32]));
        assert!(parse_keytab(&bytes, None, None).is_ok());
    }
    #[test]
    fn malformed_inputs_are_bounded() {
        for n in 0..256 {
            let input = vec![0xff; n];
            assert!(parse_keytab(&input, None, None).is_err());
            assert!(parse_ccache(&input, None).is_err());
        }
    }
    #[test]
    fn every_keytab_truncation_is_an_error() {
        let mut bytes = vec![5, 2];
        bytes.extend(entry(1, 18, &[7; 32]));
        for n in 0..bytes.len() {
            assert!(parse_keytab(&bytes[..n], None, None).is_err());
        }
    }
}
