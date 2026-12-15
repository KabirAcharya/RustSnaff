//! Bounded MS-DFSC referral decoding, independent of the upstream v3 union bug.
use super::UncPath;
use crate::{Error, Result};
use std::str::FromStr;

fn invalid(message: &str) -> Error {
    Error::InvalidMessage(format!("DFS referral: {message}"))
}

fn word(bytes: &[u8], offset: usize) -> Result<u16> {
    let b = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| invalid("truncated field"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn wide_string(bytes: &[u8], offset: usize) -> Result<String> {
    if !offset.is_multiple_of(2) || offset >= bytes.len() {
        return Err(invalid("invalid string offset"));
    }
    let mut units = Vec::new();
    for pair in bytes[offset..].as_chunks::<2>().0 {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return String::from_utf16(&units).map_err(|_| invalid("invalid UTF-16 target"));
        }
        units.push(unit);
    }
    Err(invalid("unterminated target"))
}

pub(super) fn decode(bytes: &[u8], request: &str) -> Result<Vec<UncPath>> {
    if bytes.len() < 8 || bytes.len() > 65536 {
        return Err(invalid("invalid response length"));
    }
    let consumed = usize::from(word(bytes, 0)?);
    let count = usize::from(word(bytes, 2)?);
    if count == 0 || count > 1024 {
        return Err(invalid("invalid target count"));
    }
    // Storage and referral-server responses can both lead to a valid target;
    // nested referral servers are followed with a separate hop/visited limit.
    if bytes[4] & 3 == 0 {
        return Err(invalid("no storage or referral server targets"));
    }
    let units = request.encode_utf16().collect::<Vec<_>>();
    if !consumed.is_multiple_of(2) || consumed / 2 > units.len() {
        return Err(invalid("path consumed is out of bounds"));
    }
    let suffix = String::from_utf16(&units[consumed / 2..])
        .map_err(|_| invalid("path consumed splits a surrogate pair"))?;
    if !suffix.is_empty() && !suffix.starts_with('\\') {
        return Err(invalid("path consumed splits a path component"));
    }
    let mut cursor = 8;
    let mut paths = Vec::with_capacity(count);
    for _ in 0..count {
        let version = word(bytes, cursor)?;
        let size = usize::from(word(bytes, cursor + 2)?);
        let flags = word(bytes, cursor + 6)?;
        let minimum = match version {
            1 => 10,
            2 => 22,
            3 => 18,
            4 => 34,
            _ => return Err(invalid("unsupported entry version")),
        };
        if size < minimum || cursor + size > bytes.len() || !size.is_multiple_of(2) {
            return Err(invalid("invalid entry size"));
        }
        // Name-list referrals discover domain controllers and do not contain a
        // storage UNC target. Domain discovery is handled by the LDAP layer.
        if version >= 3 && flags & 2 != 0 {
            cursor += size;
            continue;
        }
        let target_offset = match version {
            1 => 8,
            2 => usize::from(word(bytes, cursor + 20)?),
            _ => usize::from(word(bytes, cursor + 16)?),
        };
        if target_offset < minimum - usize::from(version == 1) * 2 {
            return Err(invalid("target overlaps entry fields"));
        }
        let target = wide_string(bytes, cursor + target_offset)?;
        if !target.starts_with('\\') {
            return Err(invalid("target is not UNC"));
        }
        let full = if suffix.is_empty() {
            format!("\\\\{}", target.trim_start_matches('\\'))
        } else {
            format!("\\\\{}{}", target.trim_matches('\\'), suffix)
        };
        let unc = UncPath::from_str(&full)?;
        if unc.server().is_empty() || unc.share().is_none_or(str::is_empty) {
            return Err(invalid("target lacks server/share"));
        }
        paths.push(unc);
        cursor += size;
    }
    if paths.is_empty() {
        return Err(invalid("no usable file targets"));
    }
    Ok(paths)
}
