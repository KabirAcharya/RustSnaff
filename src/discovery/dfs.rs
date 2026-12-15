//! Bounded parsers for the AD DFS v1 PKT blob and v2 target XML.
//!
//! Field layout: MS-DFSNM 2.3.3 and its domainv1 worked example:
//! <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsnm/04712fee-aefb-48aa-8b85-8a5821d05fa7>.

use super::{DiscoveryError, DiscoveryResult};
use serde::{Deserialize, Serialize};

const MAX_DFS_BLOB: usize = 16 * 1024 * 1024;
const MAX_DFS_ELEMENTS: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DfsTarget {
    pub namespace: String,
    /// Actual target UNC path, including any target subdirectory.
    pub target: String,
}
impl DfsTarget {
    pub fn new(namespace: String, target: String) -> DiscoveryResult<Self> {
        let namespace = normalize_unc(&namespace)?;
        let target = normalize_unc(&target)?;
        Ok(Self { namespace, target })
    }
    /// The target path under both its short and fully qualified server names.
    pub fn aliases(&self, domain: &str) -> Vec<String> {
        let parts: Vec<_> = self.target.trim_start_matches('\\').split('\\').collect();
        let mut aliases = vec![self.target.clone()];
        let host = parts[0];
        let remainder = parts[1..].join("\\");
        if !domain.is_empty() {
            let suffix = format!(".{}", domain.to_lowercase());
            if host.to_lowercase().ends_with(&suffix) {
                aliases.push(format!(
                    r"\\{}\{}",
                    &host[..host.len() - suffix.len()],
                    remainder
                ));
            } else if !host.contains('.') && host.parse::<std::net::IpAddr>().is_err() {
                aliases.push(format!(r"\\{}.{}\{}", host, domain, remainder));
            }
        }
        aliases
    }
}

fn normalize_unc(path: &str) -> DiscoveryResult<String> {
    let normalized = path.trim().trim_end_matches('\0').replace('/', "\\");
    if !normalized.starts_with(r"\\") || normalized.contains('\0') {
        return Err(DiscoveryError::Data("DFS target is not a UNC path".into()));
    }
    let components: Vec<_> = normalized[2..].trim_end_matches('\\').split('\\').collect();
    if components.len() < 2
        || components
            .iter()
            .any(|component| component.is_empty() || *component == "." || *component == "..")
    {
        return Err(DiscoveryError::Data(
            "DFS UNC path has invalid components".into(),
        ));
    }
    Ok(format!(r"\\{}", components.join("\\")))
}

/// Decode the target list stored in `msDFS-TargetListv2`.
///
/// AD writes UTF-16LE with a two-byte version/BOM. Raw UTF-16 and UTF-8 XML
/// are also accepted for interoperability and fixture construction.
pub fn parse_dfs_v2_targets(namespace: &str, bytes: &[u8]) -> DiscoveryResult<Vec<DfsTarget>> {
    if bytes.len() > MAX_DFS_BLOB {
        return Err(DiscoveryError::Data(
            "DFS v2 target list exceeds 16 MiB".into(),
        ));
    }
    let xml = if bytes.starts_with(b"\xff\xfe")
        || bytes.starts_with(&[3, 0])
        || bytes.starts_with(&[1, 0])
    {
        utf16(&bytes[2..])?
    } else if bytes.starts_with(b"\xfe\xff") {
        if !bytes.len().is_multiple_of(2) {
            return Err(DiscoveryError::Data("odd UTF-16BE DFS blob length".into()));
        }
        String::from_utf16(
            &bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
        .map_err(|error| {
            DiscoveryError::Data(format!("invalid UTF-16BE DFS target list: {error}"))
        })?
    } else if bytes.starts_with(&[b'<', 0]) {
        utf16(bytes)?
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|error| {
            DiscoveryError::Data(format!("invalid UTF-8 DFS target list: {error}"))
        })?
    };
    let mut reader = quick_xml::Reader::from_str(xml.trim_end_matches('\0'));
    reader.config_mut().trim_text(true);
    let mut result = Vec::new();
    loop {
        use quick_xml::events::Event;
        match reader
            .read_event()
            .map_err(|error| DiscoveryError::Data(format!("invalid DFS target XML: {error}")))?
        {
            Event::Start(element)
                if element
                    .local_name()
                    .as_ref()
                    .eq_ignore_ascii_case(b"target") =>
            {
                let raw = reader.read_text(element.name()).map_err(|error| {
                    DiscoveryError::Data(format!("invalid DFS target: {error}"))
                })?;
                let target = quick_xml::escape::unescape(&raw).map_err(|error| {
                    DiscoveryError::Data(format!("invalid DFS target entity: {error}"))
                })?;
                result.push(DfsTarget::new(namespace.to_owned(), target.into_owned())?);
                if result.len() > MAX_DFS_ELEMENTS {
                    return Err(DiscoveryError::Data("too many DFS targets".into()));
                }
            }
            Event::DocType(_) => {
                return Err(DiscoveryError::Data(
                    "DTD is not permitted in DFS target XML".into(),
                ));
            }
            Event::Eof => break,
            _ => (),
        }
    }
    Ok(result)
}

/// Parse a DFS v1 `pkt` attribute into namespace-to-target mappings.
/// Every length, count and UTF-16 string is checked before use.
pub fn parse_dfs_v1_pkt(bytes: &[u8]) -> DiscoveryResult<Vec<DfsTarget>> {
    if bytes.len() > MAX_DFS_BLOB {
        return Err(DiscoveryError::Data("DFS v1 PKT exceeds 16 MiB".into()));
    }
    let mut packet = Cursor::new(bytes);
    let _version = packet.u32()?;
    let count = packet.u32()? as usize;
    if count > MAX_DFS_ELEMENTS || count > bytes.len() / 6 {
        return Err(DiscoveryError::Data("invalid DFS PKT element count".into()));
    }
    let mut targets = Vec::new();
    for _ in 0..count {
        let name = packet.string()?;
        let size = packet.u32()? as usize;
        let mut blob = Cursor::new(packet.take(size)?);
        if !name.to_lowercase().starts_with(r"\domainroot") {
            continue;
        }
        blob.take(16)?; // root/link GUID
        let prefix = blob.string()?;
        let _short_prefix = blob.string()?;
        blob.take(8)?; // type and state
        let _comment = blob.string()?;
        blob.take(24 + 4)?; // three FILETIMEs and version
        let list_length = blob.u32()? as usize;
        let mut list = Cursor::new(blob.take(list_length)?);
        let count = list.u32()? as usize;
        if count > MAX_DFS_ELEMENTS || count > list.bytes.len() / 24 {
            return Err(DiscoveryError::Data("invalid DFS target count".into()));
        }
        let namespace = if prefix.starts_with(r"\\") {
            prefix
        } else {
            format!(r"\{prefix}")
        };
        for _ in 0..count {
            let start = list.position;
            let entry_size = list.u32()? as usize;
            if entry_size < 20 {
                return Err(DiscoveryError::Data(
                    "invalid DFS target entry length".into(),
                ));
            }
            // TargetEntrySize excludes its own four-byte size field (MS-DFSNM).
            // Parse through a bounded entry cursor;
            // trailing extension fields are skipped instead of misreading the next target.
            let mut entry = Cursor::new(list.take(entry_size)?);
            entry.take(16)?; // FILETIME, state, type
            let server = entry.string()?;
            let share = entry.string()?;
            targets.push(DfsTarget::new(
                namespace.clone(),
                format!(r"\\{}\{}", server, share),
            )?);
            if targets.len() > MAX_DFS_ELEMENTS || list.position <= start {
                return Err(DiscoveryError::Data("too many DFS targets".into()));
            }
        }
    }
    Ok(targets)
}

fn utf16(bytes: &[u8]) -> DiscoveryResult<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(DiscoveryError::Data("odd UTF-16 DFS blob length".into()));
    }
    String::from_utf16(
        &bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>(),
    )
    .map_err(|error| DiscoveryError::Data(format!("invalid UTF-16 DFS text: {error}")))
}
struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn take(&mut self, length: usize) -> DiscoveryResult<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| DiscoveryError::Data("DFS length overflow".into()))?;
        let data = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| DiscoveryError::Data("truncated DFS blob".into()))?;
        self.position = end;
        Ok(data)
    }
    fn u16(&mut self) -> DiscoveryResult<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> DiscoveryResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn string(&mut self) -> DiscoveryResult<String> {
        let length = self.u16()? as usize;
        utf16(self.take(length)?)
    }
}

pub(super) fn dn_component(dn: &str, index: usize) -> Option<String> {
    // A comma escaped as \\, or \\2c, belongs to the RDN value.
    let mut components = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (position, ch) in dn.char_indices() {
        if ch == ',' && !escaped {
            components.push(&dn[start..position]);
            start = position + 1;
        }
        escaped = ch == '\\' && !escaped;
    }
    components.push(&dn[start..]);
    let (_, value) = components.get(index)?.split_once('=')?;
    let mut result = Vec::new();
    let bytes = value.as_bytes();
    let mut position = 0;
    while position < bytes.len() {
        if bytes[position] == b'\\' {
            if position + 2 < bytes.len() {
                let hex = &bytes[position + 1..position + 3];
                if let Ok(text) = std::str::from_utf8(hex)
                    && let Ok(value) = u8::from_str_radix(text, 16)
                {
                    result.push(value);
                    position += 3;
                    continue;
                }
            }
            position += 1;
        }
        result.push(*bytes.get(position)?);
        position += 1;
    }
    String::from_utf8(result).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    fn string(s: &str, into: &mut Vec<u8>) {
        let bytes = wide(s);
        into.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
        into.extend(bytes);
    }
    #[test]
    fn v2_preserves_subdirectory_and_escaped_entities() {
        let xml =
            r#"<targets><target state="online">\\server\share\dept&amp;finance</target></targets>"#;
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(wide(xml));
        let targets = parse_dfs_v2_targets(r"\\example.test\root\link", &bytes).unwrap();
        assert_eq!(targets[0].target, r"\\server\share\dept&finance");
        assert_eq!(
            targets[0].aliases("example.test"),
            [
                r"\\server\share\dept&finance",
                r"\\server.example.test\share\dept&finance"
            ]
        );
    }
    #[test]
    fn v2_rejects_dtd_and_traversal() {
        assert!(parse_dfs_v2_targets(r"\\d\r", b"<!DOCTYPE targets><targets/>").is_err());
        assert!(DfsTarget::new(r"\\d\r".into(), r"\\h\s\..\secret".into()).is_err());
        assert!(parse_dfs_v2_targets(r"\\d\r", &[0xff, 0xfe, 0]).is_err());
    }
    fn pkt() -> Vec<u8> {
        let mut entry = vec![0; 20];
        string("server", &mut entry);
        string("share\\folder", &mut entry);
        let entry_len = (entry.len() - 4) as u32;
        entry[..4].copy_from_slice(&entry_len.to_le_bytes());
        let mut list = 1u32.to_le_bytes().to_vec();
        list.extend(entry);
        let mut blob = vec![0; 16];
        string(r"\example.test\root\link", &mut blob);
        string("", &mut blob);
        blob.extend([0; 8]);
        string("", &mut blob);
        blob.extend([0; 28]);
        blob.extend((list.len() as u32).to_le_bytes());
        blob.extend(list);
        blob.extend([0; 8]);
        let mut pkt = 1u32.to_le_bytes().to_vec();
        pkt.extend(1u32.to_le_bytes());
        string(r"\domainroot\root", &mut pkt);
        pkt.extend((blob.len() as u32).to_le_bytes());
        pkt.extend(blob);
        pkt
    }
    #[test]
    fn v1_decodes_and_rejects_every_truncation() {
        let bytes = pkt();
        let targets = parse_dfs_v1_pkt(&bytes).unwrap();
        assert_eq!(
            targets,
            [DfsTarget {
                namespace: r"\\example.test\root\link".into(),
                target: r"\\server\share\folder".into()
            }]
        );
        for end in 0..bytes.len() {
            assert!(parse_dfs_v1_pkt(&bytes[..end]).is_err(), "end={end}");
        }
    }
    #[test]
    fn escaped_dn_and_foreign_fqdn_are_preserved() {
        assert_eq!(
            dn_component(r"CN=link,CN=team\,files,CN=System", 1).as_deref(),
            Some("team,files")
        );
        assert_eq!(
            dn_component(r"CN=team\2cfiles,CN=System", 0).as_deref(),
            Some("team,files")
        );
        let target =
            DfsTarget::new(r"\\domain\root".into(), r"\\host.foreign.test\share".into()).unwrap();
        assert_eq!(target.aliases("example.test").len(), 1);
    }
}
