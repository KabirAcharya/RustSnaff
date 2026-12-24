//! Filesystem interface. Implement [`Backend`] to scan another storage system.

use crate::{
    error::{Error, Result},
    security::Security,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, str::FromStr, time::SystemTime};

pub mod local;
pub mod smb;

/// An explicit local path or an SMB path. UNC paths always use native SMB,
/// including on Unix; no filesystem mount or external client is needed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    Local(PathBuf),
    Smb {
        host: String,
        share: String,
        path: String,
    },
}

impl Target {
    pub fn local(path: impl Into<PathBuf>) -> Self {
        Self::Local(path.into())
    }

    pub fn smb(
        host: impl Into<String>,
        share: impl Into<String>,
        path: impl Into<String>,
    ) -> Result<Self> {
        let host = host.into();
        let share = share.into();
        let path = path.into().replace('/', "\\");
        if host.is_empty()
            || share.is_empty()
            || host.contains(['/', '\\', '\0'])
            || share.contains(['/', '\\', '\0'])
        {
            return Err(Error::Config(
                "SMB host and share must be nonempty path components".into(),
            ));
        }
        let mut components = Vec::new();
        for component in path.split('\\') {
            match component {
                "" | "." => {}
                ".." => return Err(Error::Config("SMB paths cannot escape their share".into())),
                c if c.contains('\0') => return Err(Error::Config("NUL in SMB path".into())),
                c => components.push(c),
            }
        }
        Ok(Self::Smb {
            host,
            share,
            path: components.join("\\"),
        })
    }

    pub fn join(&self, name: &str) -> Result<Self> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains(['/', '\0'])
            || ((cfg!(windows) || matches!(self, Self::Smb { .. })) && name.contains('\\'))
        {
            return Err(Error::Backend("invalid directory entry name".into()));
        }
        #[cfg(windows)]
        if matches!(self, Self::Local(_))
            && (name.contains(':') || std::path::Path::new(name).components().count() != 1)
        {
            return Err(Error::Backend(
                "invalid Windows directory entry name".into(),
            ));
        }
        match self {
            Self::Local(p) => Ok(Self::Local(p.join(name))),
            Self::Smb { host, share, path } => {
                let mut joined = if path.is_empty() {
                    String::from(name)
                } else {
                    let mut s = String::with_capacity(path.len() + 1 + name.len());
                    s.push_str(path);
                    s.push('\\');
                    s.push_str(name);
                    s
                };
                joined.shrink_to_fit();
                Ok(Self::Smb {
                    host: host.clone(),
                    share: share.clone(),
                    path: joined,
                })
            }
        }
    }

    pub fn file_name(&self) -> String {
        match self {
            Self::Local(p) => p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            Self::Smb { path, share, .. } => path
                .rsplit('\\')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(share)
                .to_string(),
        }
    }

    pub fn parent(&self) -> Option<Self> {
        match self {
            Self::Local(p) => p.parent().map(|v| Self::Local(v.to_path_buf())),
            Self::Smb { host, share, path } if !path.is_empty() => Some(Self::Smb {
                host: host.clone(),
                share: share.clone(),
                path: path
                    .rsplit_once('\\')
                    .map(|(p, _)| p)
                    .unwrap_or("")
                    .to_string(),
            }),
            _ => None,
        }
    }

    /// Zero-allocation display string when possible (valid UTF-8 local paths).
    #[inline]
    pub(crate) fn as_display_cow(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Local(p) => p.to_string_lossy(),
            Self::Smb { .. } => std::borrow::Cow::Owned(self.to_string()),
        }
    }

    /// Zero-allocation check for whether the file name ends with an ASCII suffix
    /// (case-insensitive).
    #[inline]
    pub(crate) fn file_name_ends_with_ascii_ci(&self, suffix: &str) -> bool {
        let suffix_bytes = suffix.as_bytes();
        match self {
            Self::Local(p) => {
                let Some(name) = p.file_name() else {
                    return false;
                };
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    let bytes = name.as_bytes();
                    bytes.len() >= suffix_bytes.len()
                        && bytes[bytes.len() - suffix_bytes.len()..]
                            .eq_ignore_ascii_case(suffix_bytes)
                }
                #[cfg(not(unix))]
                {
                    let lossy = name.to_string_lossy();
                    let bytes = lossy.as_bytes();
                    bytes.len() >= suffix_bytes.len()
                        && bytes[bytes.len() - suffix_bytes.len()..]
                            .eq_ignore_ascii_case(suffix_bytes)
                }
            }
            Self::Smb { path, share, .. } => {
                let name = path
                    .rsplit('\\')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(share);
                let bytes = name.as_bytes();
                bytes.len() >= suffix_bytes.len()
                    && bytes[bytes.len() - suffix_bytes.len()..].eq_ignore_ascii_case(suffix_bytes)
            }
        }
    }

    /// Opaque lossless identity used for de-duplication. Unix paths preserve
    /// exact bytes; Windows paths normalize separators and case while retaining
    /// unpaired UTF-16 surrogates.
    pub fn identity(&self) -> String {
        match self {
            Self::Local(p) => local_identity(p),
            Self::Smb { .. } => self.to_string().to_lowercase(),
        }
    }
}

fn local_identity(path: &std::path::Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        format!("local:unix:{}", hex::encode(path.as_os_str().as_bytes()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut units = Vec::new();
        for scalar in char::decode_utf16(path.as_os_str().encode_wide()) {
            match scalar {
                Ok('/') | Ok('\\') => units.push(b'\\' as u16),
                Ok(ch) => {
                    for lower in ch.to_lowercase() {
                        let mut buffer = [0u16; 2];
                        units.extend_from_slice(lower.encode_utf16(&mut buffer));
                    }
                }
                Err(surrogate) => units.push(surrogate.unpaired_surrogate()),
            }
        }
        format!(
            "local:windows:{}",
            hex::encode(
                units
                    .iter()
                    .flat_map(|u| u.to_le_bytes())
                    .collect::<Vec<_>>()
            )
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        format!("local:{}", path.display())
    }
}

impl Serialize for Target {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut value = serializer.serialize_struct("Target", 2)?;
        match self {
            Self::Local(path) => {
                value.serialize_field("type", "local")?;
                value.serialize_field("value", &LocalPathRef(path))?;
            }
            Self::Smb { host, share, path } => {
                #[derive(Serialize)]
                struct SmbPath<'a> {
                    host: &'a str,
                    share: &'a str,
                    path: &'a str,
                }
                value.serialize_field("type", "smb")?;
                value.serialize_field("value", &SmbPath { host, share, path })?;
            }
        }
        value.end()
    }
}

struct LocalPathRef<'a>(&'a std::path::Path);
impl Serialize for LocalPathRef<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if let Some(text) = self.0.to_str() {
            return serializer.serialize_str(text);
        }
        use serde::ser::SerializeStruct;
        let mut value = serializer.serialize_struct("NativePath", 1)?;
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            value.serialize_field("unix_bytes", &hex::encode(self.0.as_os_str().as_bytes()))?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            value.serialize_field(
                "windows_wide",
                &self.0.as_os_str().encode_wide().collect::<Vec<_>>(),
            )?;
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err(serde::ser::Error::custom(
                "non-Unicode paths are not supported on this target",
            ));
        }
        value.end()
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum LocalPath {
            Unicode(String),
            Unix { unix_bytes: String },
            Windows { windows_wide: Vec<u16> },
        }
        #[derive(Deserialize)]
        #[serde(tag = "type", content = "value", rename_all = "snake_case")]
        enum Wire {
            Local(LocalPath),
            Smb {
                host: String,
                share: String,
                path: String,
            },
        }
        match Wire::deserialize(deserializer)? {
            Wire::Smb { host, share, path } => {
                Self::smb(host, share, path).map_err(serde::de::Error::custom)
            }
            Wire::Local(LocalPath::Unicode(path)) => Ok(Self::Local(path.into())),
            Wire::Local(LocalPath::Unix { unix_bytes }) => {
                let bytes = hex::decode(unix_bytes).map_err(serde::de::Error::custom)?;
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStringExt;
                    Ok(Self::Local(std::ffi::OsString::from_vec(bytes).into()))
                }
                #[cfg(not(unix))]
                {
                    let _ = bytes;
                    Err(serde::de::Error::custom(
                        "raw Unix paths cannot be loaded on this platform",
                    ))
                }
            }
            Wire::Local(LocalPath::Windows { windows_wide }) => {
                #[cfg(windows)]
                {
                    use std::os::windows::ffi::OsStringExt;
                    Ok(Self::Local(
                        std::ffi::OsString::from_wide(&windows_wide).into(),
                    ))
                }
                #[cfg(not(windows))]
                {
                    let _ = windows_wide;
                    Err(serde::de::Error::custom(
                        "raw Windows paths cannot be loaded on this platform",
                    ))
                }
            }
        }
    }
}

impl FromStr for Target {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        if value.is_empty() || value.contains('\0') {
            return Err(Error::Config("empty target or NUL in path".into()));
        }
        if let Some(remainder) = value.strip_prefix("smb://") {
            // Validate before URL parsing can normalize away dot segments and
            // silently turn a path escape into a different share name.
            let raw_path = remainder
                .split_once('/')
                .map(|(_, path)| path)
                .unwrap_or("");
            if percent_decode(raw_path)?
                .split(['/', '\\'])
                .any(|part| part == "..")
            {
                return Err(Error::Config("SMB paths cannot escape their share".into()));
            }
            let url = url::Url::parse(value).map_err(|e| Error::Config(e.to_string()))?;
            if !url.username().is_empty()
                || url.password().is_some()
                || url.port().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(Error::Config("SMB URLs must not contain credentials, ports, queries, or fragments; use connection options".into()));
            }
            let host = url
                .host_str()
                .ok_or_else(|| Error::Config("SMB URL is missing its host".into()))?;
            let decoded = percent_decode(url.path())?;
            let rest = decoded.trim_start_matches('/');
            let (share, path) = rest.split_once('/').unwrap_or((rest, ""));
            return Self::smb(host, share, path);
        }
        if value.starts_with("\\\\") || value.starts_with("//") {
            let normalized = value.replace('/', "\\");
            let mut parts = normalized.trim_start_matches('\\').splitn(3, '\\');
            return Self::smb(
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
                parts.next().unwrap_or_default(),
            );
        }
        Ok(Self::Local(PathBuf::from(value)))
    }
}

fn percent_decode(s: &str) -> Result<String> {
    let mut result = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err(Error::Config("invalid URL percent escape".into()));
            }
            let code =
                std::str::from_utf8(&b[i + 1..i + 3]).map_err(|e| Error::Config(e.to_string()))?;
            result.push(u8::from_str_radix(code, 16).map_err(|e| Error::Config(e.to_string()))?);
            i += 3;
        } else {
            result.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(result).map_err(|e| Error::Config(e.to_string()))
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(p) => write!(f, "{}", p.display()),
            Self::Smb { host, share, path } if path.is_empty() => write!(f, "\\\\{host}\\{share}"),
            Self::Smb { host, share, path } => write!(f, "\\\\{host}\\{share}\\{path}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub target: Target,
    pub kind: EntryKind,
    pub len: u64,
    #[serde(with = "system_time")]
    pub modified: Option<SystemTime>,
}

/// An individual directory entry that could not be inspected. Other entries in
/// the same directory remain available to the caller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryIssue {
    pub target: Target,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectoryListing {
    pub entries: Vec<Entry>,
    pub issues: Vec<DirectoryIssue>,
}

/// Serde adapter for optional file times on either side of the Unix epoch.
/// Positive times retain serde's existing SystemTime representation.
pub mod system_time {
    use serde::{Deserialize, Serialize};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[derive(Serialize, Deserialize)]
    #[serde(untagged, deny_unknown_fields)]
    enum Wire {
        Since {
            secs_since_epoch: u64,
            nanos_since_epoch: u32,
        },
        Before {
            secs_before_epoch: u64,
            nanos_before_epoch: u32,
        },
    }

    pub fn serialize<S: serde::Serializer>(
        value: &Option<SystemTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let wire = value.map(|time| match time.duration_since(UNIX_EPOCH) {
            Ok(duration) => Wire::Since {
                secs_since_epoch: duration.as_secs(),
                nanos_since_epoch: duration.subsec_nanos(),
            },
            Err(error) => Wire::Before {
                secs_before_epoch: error.duration().as_secs(),
                nanos_before_epoch: error.duration().subsec_nanos(),
            },
        });
        wire.serialize(serializer)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SystemTime>, D::Error> {
        let Some(wire) = Option::<Wire>::deserialize(deserializer)? else {
            return Ok(None);
        };
        let (seconds, nanos, before) = match wire {
            Wire::Since {
                secs_since_epoch,
                nanos_since_epoch,
            } => (secs_since_epoch, nanos_since_epoch, false),
            Wire::Before {
                secs_before_epoch,
                nanos_before_epoch,
            } => (secs_before_epoch, nanos_before_epoch, true),
        };
        if nanos >= 1_000_000_000 {
            return Err(serde::de::Error::custom(
                "file time nanoseconds must be less than one second",
            ));
        }
        let duration = Duration::new(seconds, nanos);
        let time = if before {
            UNIX_EPOCH.checked_sub(duration)
        } else {
            UNIX_EPOCH.checked_add(duration)
        };
        time.map(Some).ok_or_else(|| {
            serde::de::Error::custom("file time is outside this platform's representable range")
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    pub host: String,
    pub name: String,
    pub remark: String,
    pub kind: u32,
}
impl Share {
    pub fn target(&self) -> Target {
        Target::Smb {
            host: self.host.clone(),
            share: self.name.clone(),
            path: String::new(),
        }
    }
    pub fn is_disk(&self) -> bool {
        self.kind & 0xffff == 0
    }
}

/// All reads must enforce `max_bytes` against the bytes actually read, not only
/// metadata. Methods must not shell out or follow directory symlinks implicitly.
#[async_trait]
pub trait Backend: Send + Sync {
    async fn metadata(&self, target: &Target) -> Result<Entry>;
    async fn read_dir(&self, target: &Target) -> Result<Vec<Entry>>;
    /// Enumerate accessible entries while reporting individual entry failures.
    /// Existing backends that implement `read_dir` automatically remain valid.
    async fn list_dir(&self, target: &Target) -> Result<DirectoryListing> {
        Ok(DirectoryListing {
            entries: self.read_dir(target).await?,
            issues: Vec::new(),
        })
    }
    async fn read_file(&self, target: &Target, max_bytes: u64) -> Result<Vec<u8>>;
    async fn can_read(&self, target: &Target) -> Result<bool>;
    /// The target's owner and access list. Never its audit entries, which need
    /// a privilege.
    async fn security(&self, _target: &Target) -> Result<Security> {
        Err(Error::Backend("permissions are not supported here".into()))
    }
    async fn shares(&self, host: &str) -> Result<Vec<Share>> {
        Err(Error::Backend(format!(
            "share enumeration unsupported for {host}"
        )))
    }
    /// The scanner has no queued or running work left for `host` (lowercase).
    /// A backend that keeps a connection per host can close it now. Work for
    /// the host can still turn up later, from another host's share list, and
    /// then connects again.
    async fn release(&self, _host: &str) {}
}

/// Routes local and remote targets without relying on OS-specific mounts.
pub struct CompositeBackend {
    pub local: local::LocalBackend,
    pub remote: std::sync::Arc<dyn Backend>,
}
#[async_trait]
impl Backend for CompositeBackend {
    async fn metadata(&self, t: &Target) -> Result<Entry> {
        match t {
            Target::Local(_) => self.local.metadata(t).await,
            _ => self.remote.metadata(t).await,
        }
    }
    async fn read_dir(&self, t: &Target) -> Result<Vec<Entry>> {
        match t {
            Target::Local(_) => self.local.read_dir(t).await,
            _ => self.remote.read_dir(t).await,
        }
    }
    async fn list_dir(&self, t: &Target) -> Result<DirectoryListing> {
        match t {
            Target::Local(_) => self.local.list_dir(t).await,
            _ => self.remote.list_dir(t).await,
        }
    }
    async fn read_file(&self, t: &Target, m: u64) -> Result<Vec<u8>> {
        match t {
            Target::Local(_) => self.local.read_file(t, m).await,
            _ => self.remote.read_file(t, m).await,
        }
    }
    async fn can_read(&self, t: &Target) -> Result<bool> {
        match t {
            Target::Local(_) => self.local.can_read(t).await,
            _ => self.remote.can_read(t).await,
        }
    }
    async fn security(&self, t: &Target) -> Result<Security> {
        match t {
            Target::Local(_) => self.local.security(t).await,
            _ => self.remote.security(t).await,
        }
    }
    async fn shares(&self, h: &str) -> Result<Vec<Share>> {
        self.remote.shares(h).await
    }
    async fn release(&self, h: &str) {
        self.remote.release(h).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_paths_are_portable() {
        assert_eq!(
            "smb://server/share/with%20space/file.txt"
                .parse::<Target>()
                .unwrap(),
            "\\\\server\\share\\with space\\file.txt"
                .parse::<Target>()
                .unwrap()
        );
    }
    #[test]
    fn reject_traversal_and_credentials() {
        assert!(Target::smb("server", "share", "../outside").is_err());
        assert!("smb://user:pass@server/share".parse::<Target>().is_err());
        assert!("smb://server/share/../outside".parse::<Target>().is_err());
        assert!(
            "smb://server/share/%2e%2e/outside"
                .parse::<Target>()
                .is_err()
        );
        assert!("\\\\server".parse::<Target>().is_err());
    }
    #[test]
    fn unicode_target_json_keeps_compatible_shape() {
        let target = Target::local("file.txt");
        let wire = serde_json::to_value(&target).unwrap();
        assert_eq!(wire, serde_json::json!({"type":"local","value":"file.txt"}));
        assert_eq!(serde_json::from_value::<Target>(wire).unwrap(), target);
        let target = Target::smb("host", "share", "nested\\file.txt").unwrap();
        let wire = serde_json::to_value(&target).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"type":"smb","value":{"host":"host","share":"share","path":"nested\\file.txt"}})
        );
        assert_eq!(serde_json::from_value::<Target>(wire).unwrap(), target);
    }
    #[cfg(unix)]
    #[test]
    fn unix_native_paths_roundtrip_without_loss_or_identity_collision() {
        use std::os::unix::ffi::OsStringExt;
        let a = Target::local(std::ffi::OsString::from_vec(
            b"/tmp/password-\xff.txt".to_vec(),
        ));
        let b = Target::local(std::ffi::OsString::from_vec(
            b"/tmp/password-\xfe.txt".to_vec(),
        ));
        assert_ne!(a.identity(), b.identity());
        let wire = serde_json::to_value(&a).unwrap();
        assert_eq!(
            wire["value"]["unix_bytes"],
            hex::encode(b"/tmp/password-\xff.txt")
        );
        assert_eq!(serde_json::from_value::<Target>(wire).unwrap(), a);
        assert!(
            serde_json::from_value::<Target>(
                serde_json::json!({"type":"local","value":{"windows_wide":[55296]}})
            )
            .is_err()
        );
    }
    #[cfg(windows)]
    #[test]
    fn windows_native_paths_roundtrip_and_normalize_case() {
        use std::os::windows::ffi::OsStringExt;
        let a = Target::local(std::ffi::OsString::from_wide(&[b'C' as u16, 58, 92, 55296]));
        let b = Target::local(std::ffi::OsString::from_wide(&[b'c' as u16, 58, 47, 55297]));
        assert_ne!(a.identity(), b.identity());
        assert_eq!(
            Target::local(r"C:\Temp\File.txt").identity(),
            Target::local("c:/temp/file.TXT").identity()
        );
        let wire = serde_json::to_value(&a).unwrap();
        assert!(wire["value"]["windows_wide"].is_array());
        assert_eq!(serde_json::from_value::<Target>(wire).unwrap(), a);
        assert!(Target::local(r"C:\Temp").join(r"..\outside").is_err());
        assert!(Target::local(r"C:\Temp").join("D:outside").is_err());
        assert!(
            serde_json::from_value::<Target>(
                serde_json::json!({"type":"local","value":{"unix_bytes":"ff"}})
            )
            .is_err()
        );
    }
    #[test]
    fn file_times_roundtrip_before_and_after_unix_epoch() {
        use std::time::{Duration, UNIX_EPOCH};
        for time in [
            None,
            Some(UNIX_EPOCH),
            UNIX_EPOCH.checked_sub(Duration::new(10, 123)),
            UNIX_EPOCH.checked_add(Duration::new(10, 123)),
        ] {
            let entry = Entry {
                target: Target::local("file"),
                kind: EntryKind::File,
                len: 0,
                modified: time,
            };
            let wire = serde_json::to_value(&entry).unwrap();
            if time == Some(UNIX_EPOCH) {
                assert_eq!(
                    wire["modified"],
                    serde_json::json!({"secs_since_epoch":0,"nanos_since_epoch":0})
                );
            }
            assert_eq!(
                serde_json::from_value::<Entry>(wire).unwrap().modified,
                time
            );
        }
    }
}
