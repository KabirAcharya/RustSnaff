//! Resolve SCCM ContentLib metadata without filesystem access.
//!
//! A file under `DataLib` describes the original filename and the hash-addressed
//! bytes under `FileLib`. Keep both targets: rules use [`SccmMapping::logical`]
//! while metadata, reads, and copies use [`SccmMapping::physical`].

use crate::backend::Target;
use std::path::Component;

/// Maximum bytes to read from one SCCM metadata INI before parsing it.
pub const MAX_METADATA_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SccmMapping {
    pub physical: Target,
    pub logical: Target,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SccmError {
    #[error("SCCM metadata exceeds the {MAX_METADATA_BYTES}-byte limit")]
    TooLarge,
    #[error("SCCM metadata is not valid UTF-8 or BOM-prefixed UTF-16")]
    InvalidEncoding,
    #[error("SCCM metadata Hash must contain 4 through 128 hexadecimal characters")]
    InvalidHash,
    #[error("SCCM metadata contains conflicting Hash values")]
    ConflictingHashes,
    #[error("SCCM metadata is outside the content library's DataLib directory")]
    OutsideDataLibrary,
    #[error("invalid SCCM content library path")]
    InvalidPath,
}

/// Whether a target names a content-library root, including an SMB share root.
pub fn is_content_library(target: &Target) -> bool {
    let name = target.file_name();
    name.eq_ignore_ascii_case("SCCMContentLib") || name.eq_ignore_ascii_case("SCCMContentLib$")
}

/// Return the metadata root for a recognized SCCM content library.
pub fn data_library_root(library: &Target) -> Option<Target> {
    is_content_library(library)
        .then(|| library.join("DataLib").ok())
        .flatten()
}

/// Parse one DataLib entry and construct its physical and logical targets.
///
/// `Ok(None)` means an unrelated extension, no `[File]` section, or no `Hash`
/// key in that section. Malformed metadata is an error, not a content match.
/// Hash values retain their original case because local filesystems may be
/// case-sensitive. This helper neither reads nor checks the content file.
pub fn resolve_content_library_entry(
    library: &Target,
    metadata: &Target,
    contents: &[u8],
) -> Result<Option<SccmMapping>, SccmError> {
    if !has_ini_extension(metadata) {
        return Ok(None);
    }
    let data_root = data_library_root(library).ok_or(SccmError::InvalidPath)?;
    if !is_descendant(&data_root, metadata) {
        return Err(SccmError::OutsideDataLibrary);
    }
    if contents.len() as u64 > MAX_METADATA_BYTES {
        return Err(SccmError::TooLarge);
    }
    let text = decode_metadata(contents)?;
    let mut in_file_section = false;
    let mut hash: Option<&str> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with([';', '#']) {
            continue;
        }
        if line.starts_with('[') {
            in_file_section = line.eq_ignore_ascii_case("[File]");
            continue;
        }
        if !in_file_section {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("Hash") {
            continue;
        }
        let value = value.trim();
        if !(4..=128).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SccmError::InvalidHash);
        }
        if let Some(previous) = hash
            && previous != value
        {
            return Err(SccmError::ConflictingHashes);
        }
        hash = Some(value);
    }
    let Some(hash) = hash else {
        return Ok(None);
    };
    let physical = library
        .join("FileLib")
        .and_then(|root| root.join(&hash[..4]))
        .and_then(|root| root.join(hash))
        .map_err(|_| SccmError::InvalidPath)?;
    let logical = match metadata {
        Target::Local(path) => Target::Local(path.with_extension("")),
        Target::Smb { host, share, path } => {
            let logical_path = path.get(..path.len() - 4).ok_or(SccmError::InvalidPath)?;
            Target::smb(host, share, logical_path).map_err(|_| SccmError::InvalidPath)?
        }
    };
    Ok(Some(SccmMapping { physical, logical }))
}

fn has_ini_extension(target: &Target) -> bool {
    match target {
        Target::Local(path) => path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("ini")),
        Target::Smb { path, .. } => path
            .rsplit(['/', '\\'])
            .next()
            .and_then(|filename| filename.rsplit_once('.'))
            .is_some_and(|(stem, extension)| {
                !stem.is_empty() && extension.eq_ignore_ascii_case("ini")
            }),
    }
}

fn is_descendant(root: &Target, target: &Target) -> bool {
    match (root, target) {
        (Target::Local(root), Target::Local(target)) => {
            target.strip_prefix(root).ok().is_some_and(|relative| {
                let components: Vec<_> = relative.components().collect();
                !components.is_empty()
                    && components
                        .iter()
                        .all(|component| matches!(component, Component::Normal(_)))
            })
        }
        (
            Target::Smb {
                host: root_host,
                share: root_share,
                path: root_path,
            },
            Target::Smb { host, share, path },
        ) => {
            if !root_host.eq_ignore_ascii_case(host) || !root_share.eq_ignore_ascii_case(share) {
                return false;
            }
            let root_components: Vec<_> = root_path.split(['/', '\\']).collect();
            let components: Vec<_> = path.split(['/', '\\']).collect();
            components.len() > root_components.len()
                && components.iter().all(|part| {
                    !part.is_empty() && *part != "." && *part != ".." && !part.contains('\0')
                })
                && root_components
                    .iter()
                    .zip(&components)
                    .all(|(left, right)| left.eq_ignore_ascii_case(right))
        }
        _ => false,
    }
}

fn decode_metadata(bytes: &[u8]) -> Result<String, SccmError> {
    let (little_endian, bytes) = if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        (true, rest)
    } else if let Some(rest) = bytes.strip_prefix(&[0xfe, 0xff]) {
        (false, rest)
    } else {
        let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        return String::from_utf8(bytes.to_vec()).map_err(|_| SccmError::InvalidEncoding);
    };
    if bytes.len() % 2 != 0 {
        return Err(SccmError::InvalidEncoding);
    }
    let units: Vec<_> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16(&units).map_err(|_| SccmError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_root() -> Target {
        Target::local(std::path::Path::new("fixture").join("SCCMContentLib$"))
    }

    fn metadata(root: &Target, name: &str) -> Target {
        root.join("DataLib")
            .unwrap()
            .join("PACKAGE.1")
            .unwrap()
            .join(name)
            .unwrap()
    }

    #[test]
    fn maps_local_metadata_to_content_and_preserves_logical_name() {
        let root = local_root();
        let ini = metadata(&root, "web.config.INI");
        let mapped =
            resolve_content_library_entry(&root, &ini, b"[File]\r\nHash=ABCD0123456789\r\n")
                .unwrap()
                .unwrap();
        assert_eq!(
            mapped.physical,
            root.join("FileLib")
                .unwrap()
                .join("ABCD")
                .unwrap()
                .join("ABCD0123456789")
                .unwrap()
        );
        assert_eq!(
            mapped.logical,
            ini.parent().unwrap().join("web.config").unwrap()
        );
    }

    #[test]
    fn maps_smb_share_root_without_using_local_path_semantics() {
        let root = Target::smb("server", "SCCMContentLib$", "").unwrap();
        let ini = metadata(&root, "credentials.xml.ini");
        let mapped = resolve_content_library_entry(&root, &ini, b"[file]\n hash = aBcD1234\n")
            .unwrap()
            .unwrap();
        assert_eq!(
            mapped.physical,
            Target::smb("server", "SCCMContentLib$", "FileLib\\aBcD\\aBcD1234").unwrap()
        );
        assert_eq!(
            mapped.logical,
            Target::smb(
                "server",
                "SCCMContentLib$",
                "DataLib\\PACKAGE.1\\credentials.xml"
            )
            .unwrap()
        );
    }

    #[test]
    fn maps_nested_content_library_with_utf16_metadata() {
        let root = Target::smb("server", "share", "Nested\\SCCMContentLib").unwrap();
        let ini = metadata(&root, "secret.txt.INI");
        for little in [true, false] {
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for unit in "[File]\r\nHash=ABCDABCD\r\n".encode_utf16() {
                bytes.extend(if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            assert_eq!(
                resolve_content_library_entry(&root, &ini, &bytes)
                    .unwrap()
                    .unwrap()
                    .physical,
                Target::smb(
                    "server",
                    "share",
                    "Nested\\SCCMContentLib\\FileLib\\ABCD\\ABCDABCD"
                )
                .unwrap()
            );
        }
    }

    #[test]
    fn skips_unrelated_and_missing_hash_metadata() {
        let root = local_root();
        for text in [
            "[Package]\nHash=ABCD",
            "Hash=ABCD\n[File]\nSize=123",
            "[File]\nSize=123",
            "[File]\n[Other]\nHash=ABCD",
        ] {
            assert!(
                resolve_content_library_entry(
                    &root,
                    &metadata(&root, "web.config.INI"),
                    text.as_bytes()
                )
                .unwrap()
                .is_none()
            );
        }
        assert!(
            resolve_content_library_entry(
                &root,
                &metadata(&root, "file.txt"),
                b"[File]\nHash=ABCD"
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn rejects_hash_traversal_and_invalid_lengths() {
        let root = local_root();
        let ini = metadata(&root, "web.config.INI");
        for hash in [
            "",
            "ABC",
            "ABCD/../../outside",
            "ABCD\\outside",
            "ABCZ",
            "ABCD;comment",
        ] {
            assert_eq!(
                resolve_content_library_entry(
                    &root,
                    &ini,
                    format!("[File]\nHash={hash}").as_bytes()
                ),
                Err(SccmError::InvalidHash)
            );
        }
        assert_eq!(
            resolve_content_library_entry(&root, &ini, b"[File]\nHash=ABCD\nHash=FFFF"),
            Err(SccmError::ConflictingHashes)
        );
    }

    #[test]
    fn rejects_metadata_outside_data_library() {
        let root = Target::smb("server", "SCCMContentLib$", "").unwrap();
        let text = b"[File]\nHash=ABCD1234";
        for ini in [
            Target::smb("other-server", "SCCMContentLib$", "DataLib\\secret.INI").unwrap(),
            Target::smb("server", "other-share", "DataLib\\secret.INI").unwrap(),
            Target::smb("server", "SCCMContentLib$", "DataLib2\\secret.INI").unwrap(),
            Target::Smb {
                host: "server".into(),
                share: "SCCMContentLib$".into(),
                path: "DataLib\\..\\secret.INI".into(),
            },
        ] {
            assert_eq!(
                resolve_content_library_entry(&root, &ini, text),
                Err(SccmError::OutsideDataLibrary)
            );
        }
        let root = local_root();
        let Target::Local(path) = &root else {
            unreachable!()
        };
        let escaped = Target::Local(path.join("DataLib").join("..").join("secret.INI"));
        assert_eq!(
            resolve_content_library_entry(&root, &escaped, text),
            Err(SccmError::OutsideDataLibrary)
        );
    }

    #[test]
    fn enforces_size_and_encoding_limits() {
        let root = local_root();
        let ini = metadata(&root, "file.INI");
        assert_eq!(
            resolve_content_library_entry(&root, &ini, &[0xff, 0xfe, 0x41]),
            Err(SccmError::InvalidEncoding)
        );
        assert_eq!(
            resolve_content_library_entry(&root, &ini, &[0xff, 0xfe, 0x00, 0xd8]),
            Err(SccmError::InvalidEncoding)
        );
        assert_eq!(
            resolve_content_library_entry(
                &root,
                &ini,
                &vec![b'A'; MAX_METADATA_BYTES as usize + 1]
            ),
            Err(SccmError::TooLarge)
        );
        assert!(
            resolve_content_library_entry(&root, &ini, b"\xef\xbb\xbf[File]\nHash=abcd")
                .unwrap()
                .is_some()
        );
    }
}
