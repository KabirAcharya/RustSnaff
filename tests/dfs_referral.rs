// Exercise the production vendored decoder in the root test suite, including
// malformed remote inputs that previously panicked inside smb-msg.
use smb::{Error, Result, UncPath};
#[path = "../vendor/smb/src/client/dfs_referral.rs"]
mod decoder;

fn referral(version: u16, request_prefix: &str, target: &str) -> Vec<u8> {
    let size: u16 = match version {
        1 => 8,
        2 => 22,
        3 => 18,
        4 => 34,
        _ => unreachable!(),
    };
    let target = target
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let entry_size = if version == 1 {
        size + target.len() as u16
    } else {
        size
    };
    let mut out = Vec::new();
    out.extend_from_slice(&((request_prefix.encode_utf16().count() * 2) as u16).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&entry_size.to_le_bytes());
    out.resize(8 + size as usize, 0);
    if version > 1 {
        let offset = if version == 2 { 20 } else { 16 };
        out[8 + offset..10 + offset].copy_from_slice(&size.to_le_bytes());
    }
    out.extend_from_slice(&target);
    out
}

#[test]
fn all_storage_versions_preserve_utf16_suffix() {
    let prefix = r"\domain\root\文書😀";
    let request = format!("{prefix}\\nested\\file.txt");
    for version in 1..=4 {
        let bytes = referral(version, prefix, r"\server\share\folder");
        let paths = decoder::decode(&bytes, &request).unwrap();
        assert_eq!(
            paths[0].to_string(),
            r"\\server\share\folder\nested\file.txt"
        );
    }
}

#[test]
fn truncated_and_malformed_referrals_never_panic() {
    let request = r"\domain\root\link";
    let bytes = referral(3, request, r"\server\share");
    for length in 0..bytes.len() {
        assert!(decoder::decode(&bytes[..length], request).is_err());
    }
    for index in [0usize, 2, 8, 10, 24] {
        let mut malformed = bytes.clone();
        malformed[index..index + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(decoder::decode(&malformed, request).is_err());
    }
}

#[test]
fn path_consumption_cannot_split_surrogate_or_component() {
    let prefix = r"\domain\root\😀";
    let mut bytes = referral(3, prefix, r"\server\share");
    let split_surrogate = prefix.encode_utf16().count() as u16 * 2 - 2;
    bytes[..2].copy_from_slice(&split_surrogate.to_le_bytes());
    assert!(decoder::decode(&bytes, prefix).is_err());
    bytes[..2].copy_from_slice(&4u16.to_le_bytes());
    assert!(decoder::decode(&bytes, prefix).is_err());
}
