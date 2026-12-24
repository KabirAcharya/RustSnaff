//! Who owns a share, directory or file, and who may access it.
//!
//! Collected only when [`ScanConfig::collect_security`] is on. Accounts are
//! SIDs: a scan never looks names up.
//!
//! [`ScanConfig::collect_security`]: crate::ScanConfig::collect_security

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

/// Entries kept per access list. A list with more is marked
/// [`truncated`](Security::truncated).
pub const MAX_ACES: usize = 1_024;

const DACL_PRESENT: u16 = 0x0004;
const DACL_PROTECTED: u16 = 0x1000;
const INHERIT_ONLY: u8 = 0x08;
const INHERITED: u8 = 0x10;

/// The owner and access list of an object, or why they are missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SecurityRead {
    Read(Security),
    Missing { reason: String },
}
impl SecurityRead {
    pub fn security(&self) -> Option<&Security> {
        match self {
            Self::Read(security) => Some(security),
            Self::Missing { .. } => None,
        }
    }
}

/// An object's owner and discretionary access list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Security {
    /// The owner's SID.
    pub owner: Option<String>,
    /// The object does not inherit access from its parent.
    pub protected: bool,
    /// The object has no access list, so everyone has full access. An access
    /// list without entries is the opposite: nobody has any.
    pub null_dacl: bool,
    /// In the order the server evaluates them.
    pub aces: Vec<Ace>,
    /// The access list has more than [`MAX_ACES`] entries; `aces` is its start.
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AceKind {
    Allow,
    Deny,
    /// Neither allows nor denies access to the whole object.
    Other,
}

/// An entry of an access list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ace {
    pub kind: AceKind,
    /// Empty only for a kind of entry with an unknown layout.
    pub sid: String,
    /// Access rights, as in MS-DTYP `ACCESS_MASK`.
    pub mask: u32,
    /// Comes from a parent.
    pub inherited: bool,
    /// Applies to children, not to the object itself.
    pub inherit_only: bool,
    /// Applies only when an expression holds, which is not kept.
    pub conditional: bool,
}

impl Security {
    /// Decode a self-relative security descriptor (MS-DTYP 2.4.6).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes).ok_or_else(|| Error::Backend("malformed security descriptor".into()))
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if *bytes.first()? != 1 {
            return None;
        }
        let control = u16_at(bytes, 2)?;
        let owner = match u32_at(bytes, 4)? as usize {
            0 => None,
            offset => Some(sid(bytes.get(offset..)?)?),
        };
        let mut security = Self {
            owner,
            protected: control & DACL_PROTECTED != 0,
            ..Self::default()
        };
        let offset = u32_at(bytes, 16)? as usize;
        if control & DACL_PRESENT == 0 || offset == 0 {
            security.null_dacl = true;
            return Some(security);
        }
        let list = bytes.get(offset..)?;
        let list = list.get(..usize::from(u16_at(list, 2)?))?;
        let count = usize::from(u16_at(list, 4)?);
        security.truncated = count > MAX_ACES;
        let mut rest = list.get(8..)?;
        for _ in 0..count.min(MAX_ACES) {
            let size = usize::from(u16_at(rest, 2)?);
            security.aces.push(ace(rest.get(..size)?)?);
            rest = &rest[size..];
        }
        Some(security)
    }
}

fn ace(bytes: &[u8]) -> Option<Ace> {
    let flags = *bytes.get(1)?;
    let (kind, conditional, sid_offset) = match *bytes.first()? {
        0 => (AceKind::Allow, false, Some(8)),
        1 => (AceKind::Deny, false, Some(8)),
        9 => (AceKind::Allow, true, Some(8)),
        10 => (AceKind::Deny, true, Some(8)),
        // Object entries cover a property or a type of child, named by up to
        // two GUIDs before the SID.
        kind @ (5 | 6 | 11 | 12) => {
            let guids = (u32_at(bytes, 8)? & 3).count_ones() as usize;
            (AceKind::Other, kind >= 11, Some(12 + 16 * guids))
        }
        _ => (AceKind::Other, false, None),
    };
    let (mask, sid) = match sid_offset {
        Some(offset) => (u32_at(bytes, 4)?, sid(bytes.get(offset..)?)?),
        None => (0, String::new()),
    };
    // At least its own header, or the list would never advance.
    (bytes.len() >= 4).then_some(Ace {
        kind,
        sid,
        mask,
        inherited: flags & INHERITED != 0,
        inherit_only: flags & INHERIT_ONLY != 0,
        conditional,
    })
}

/// The SID at the start of `bytes`, in its usual text form.
fn sid(bytes: &[u8]) -> Option<String> {
    let [1, count @ 0..=15, authority @ ..] = bytes.get(..8)? else {
        return None;
    };
    let authority = authority.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let mut text = if authority <= u64::from(u32::MAX) {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012X}")
    };
    for index in 0..usize::from(*count) {
        let _ = write!(text, "-{}", u32_at(bytes, 8 + 4 * index)?);
    }
    Some(text)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u16::from_le_bytes(*bytes))
}
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMINISTRATORS: &str = "01020000000000052000000020020000";
    const EVERYONE: &str = "010100000000000100000000";

    /// A descriptor with the given control bits, owner SID and access list.
    fn descriptor(control: u16, owner: &str, list: Option<&[u8]>) -> Vec<u8> {
        let owner = hex::decode(owner).unwrap();
        let mut bytes = vec![1, 0];
        bytes.extend((control | 0x8000).to_le_bytes());
        bytes.extend(if owner.is_empty() { 0u32 } else { 20 }.to_le_bytes());
        bytes.extend([0; 8]);
        bytes.extend(list.map_or(0, |_| 20 + owner.len() as u32).to_le_bytes());
        bytes.extend(owner);
        bytes.extend(list.unwrap_or_default());
        bytes
    }

    fn list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![2, 0];
        bytes.extend((8 + entries.iter().map(Vec::len).sum::<usize>() as u16).to_le_bytes());
        bytes.extend((entries.len() as u16).to_le_bytes());
        bytes.extend([0; 2]);
        bytes.extend(entries.concat());
        bytes
    }

    fn entry(kind: u8, flags: u8, body: &str) -> Vec<u8> {
        let body = hex::decode(body).unwrap();
        let mut bytes = vec![kind, flags];
        bytes.extend((4 + body.len() as u16).to_le_bytes());
        bytes.extend(body);
        bytes
    }

    fn decoded(entries: &[Vec<u8>]) -> Security {
        Security::from_bytes(&descriptor(DACL_PRESENT, "", Some(&list(entries)))).unwrap()
    }

    #[test]
    fn a_windows_descriptor_keeps_its_owner_and_entries() {
        let owner = "010500000000000515000000173da72e955653f915dff280e9030000";
        let entries = [
            entry(0, 0x13, &format!("ff011f00{owner}")),
            entry(1, 0x0b, &format!("00000100{EVERYONE}")),
        ];
        let bytes = descriptor(DACL_PRESENT | DACL_PROTECTED, owner, Some(&list(&entries)));
        let user = "S-1-5-21-782712087-4182988437-2163400469-1001";
        assert_eq!(
            Security::from_bytes(&bytes).unwrap(),
            Security {
                owner: Some(user.into()),
                protected: true,
                null_dacl: false,
                aces: vec![
                    Ace {
                        kind: AceKind::Allow,
                        sid: user.into(),
                        mask: 0x1f01ff,
                        inherited: true,
                        inherit_only: false,
                        conditional: false,
                    },
                    Ace {
                        kind: AceKind::Deny,
                        sid: "S-1-1-0".into(),
                        mask: 0x10000,
                        inherited: false,
                        inherit_only: true,
                        conditional: false,
                    },
                ],
                truncated: false,
            }
        );
    }

    #[test]
    fn no_access_list_and_an_empty_one_are_told_apart() {
        for bytes in [
            descriptor(DACL_PRESENT, ADMINISTRATORS, None),
            descriptor(0, ADMINISTRATORS, None),
        ] {
            let open = Security::from_bytes(&bytes).unwrap();
            assert!(open.null_dacl && open.aces.is_empty());
            assert_eq!(open.owner.as_deref(), Some("S-1-5-32-544"));
        }
        let closed = decoded(&[]);
        assert!(!closed.null_dacl && closed.aces.is_empty());
        assert_eq!(closed.owner, None);
    }

    #[test]
    fn unusual_entries_do_not_lose_the_others() {
        let guids = "11".repeat(32);
        let security = decoded(&[
            entry(9, 0, &format!("ff011f00{EVERYONE}61727478")),
            entry(10, 0, &format!("ff011f00{EVERYONE}61727478")),
            entry(5, 0, &format!("0001000003000000{guids}{EVERYONE}")),
            entry(11, 0, &format!("0001000000000000{EVERYONE}")),
            entry(0x77, 0, "0102"),
            entry(0, 0, &format!("ff011f00{EVERYONE}")),
        ]);
        let kinds: Vec<_> = security
            .aces
            .iter()
            .map(|a| (a.kind, a.conditional, a.sid.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (AceKind::Allow, true, "S-1-1-0"),
                (AceKind::Deny, true, "S-1-1-0"),
                (AceKind::Other, false, "S-1-1-0"),
                (AceKind::Other, true, "S-1-1-0"),
                (AceKind::Other, false, ""),
                (AceKind::Allow, false, "S-1-1-0"),
            ]
        );
    }

    #[test]
    fn a_long_access_list_is_cut_and_marked() {
        let one = entry(0, 0, &format!("ff011f00{EVERYONE}"));
        let full = decoded(&vec![one.clone(); MAX_ACES]);
        assert_eq!((full.aces.len(), full.truncated), (MAX_ACES, false));
        let cut = decoded(&vec![one; MAX_ACES + 1]);
        assert_eq!((cut.aces.len(), cut.truncated), (MAX_ACES, true));
    }

    #[test]
    fn sids_have_their_usual_text() {
        let text = |hex: &str| sid(&hex::decode(hex).unwrap());
        assert_eq!(text("0100000000000005").as_deref(), Some("S-1-5"));
        assert_eq!(
            text("01010100000000000a000000").as_deref(),
            Some("S-1-0x010000000000-10")
        );
        assert_eq!(text("0200000000000005"), None);
        assert_eq!(text("0110000000000005"), None);
        assert_eq!(text("010100000000000500"), None);
    }

    /// The bytes come from a server: whatever they are, decoding ends in a
    /// value or an error.
    #[test]
    fn damaged_descriptors_are_errors() {
        let entries = [
            entry(0, 0, &format!("ff011f00{EVERYONE}")),
            entry(5, 0, &format!("0001000000000000{EVERYONE}")),
        ];
        let whole = descriptor(DACL_PRESENT, ADMINISTRATORS, Some(&list(&entries)));
        Security::from_bytes(&whole).unwrap();
        for length in 0..whole.len() {
            assert!(Security::from_bytes(&whole[..length]).is_err(), "{length}");
        }
        for at in 0..whole.len() {
            for value in 0..=u8::MAX {
                let mut bytes = whole.clone();
                bytes[at] = value;
                let _ = Security::from_bytes(&bytes);
            }
        }
        let empty_entry = descriptor(DACL_PRESENT, "", Some(&list(&[vec![0x77, 0, 0, 0]])));
        assert!(Security::from_bytes(&empty_entry).is_err());
    }

    #[test]
    fn records_have_a_stable_json_shape() {
        let read = SecurityRead::Read(decoded(&[entry(0, 0, &format!("01000000{EVERYONE}"))]));
        let wire = serde_json::json!({
            "status": "read", "owner": null, "protected": false, "null_dacl": false,
            "aces": [{"kind": "allow", "sid": "S-1-1-0", "mask": 1, "inherited": false,
                      "inherit_only": false, "conditional": false}],
            "truncated": false,
        });
        assert_eq!(serde_json::to_value(&read).unwrap(), wire);
        assert_eq!(serde_json::from_value::<SecurityRead>(wire).unwrap(), read);
        let missing = SecurityRead::Missing {
            reason: "denied".into(),
        };
        let wire = serde_json::json!({"status": "missing", "reason": "denied"});
        assert_eq!(serde_json::to_value(&missing).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<SecurityRead>(wire).unwrap(),
            missing
        );
    }
}
