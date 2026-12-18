//! Portable authentication shared by SMB and LDAP.
//!
//! Credentials are handled by Rust protocol implementations. Ticket-cache and
//! keytab files are read directly; no external Kerberos tools, OS login sessions,
//! credential-store APIs, or process-global environment changes are used.

use crate::error::{Error, Result};
use picky_krb::crypto::CipherSuite;
use serde::{Deserialize, Serialize};
use sspi::{
    AuthIdentity, Credentials, KdcResolution, KerberosConfig, KeytabIdentity, NegotiateConfig,
    Username,
};
use std::{fmt, path::PathBuf, time::Duration};

mod kerberos_files;
mod pkinit;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// Prefer Kerberos for domain credentials; negotiate NTLM when allowed.
    #[default]
    Auto,
    Ntlm,
    Kerberos,
    Anonymous,
}

/// Explicit portable credentials. `Debug` never prints credential material.
///
/// Configuration serialization intentionally includes explicit credentials; keep
/// serialized configurations private. `password` and `nt_hash` are alternatives.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    pub mode: AuthMode,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub password: Option<String>,
    pub nt_hash: Option<String>,
    pub aes_key: Option<String>,
    pub keytab: Option<PathBuf>,
    pub ccache: Option<PathBuf>,
    /// PKCS#12 certificate and private key for software PKINIT authentication.
    pub pkinit_pfx: Option<PathBuf>,
    /// Decryption password for `pkinit_pfx`; an omitted password means empty.
    pub pkinit_password: Option<String>,
    /// PEM/DER CA trust anchor for the KDC. Omit to use system trust roots.
    pub pkinit_ca: Option<PathBuf>,
    pub kdc: Option<String>,
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthConfig")
            .field("mode", &self.mode)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("nt_hash", &self.nt_hash.as_ref().map(|_| "[REDACTED]"))
            .field("aes_key", &self.aes_key.as_ref().map(|_| "[REDACTED]"))
            .field("keytab", &self.keytab)
            .field("ccache", &self.ccache)
            .field("pkinit_pfx", &self.pkinit_pfx)
            .field(
                "pkinit_password",
                &self.pkinit_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("pkinit_ca", &self.pkinit_ca)
            .field("kdc", &self.kdc.as_ref().map(|_| "[configured]"))
            .finish()
    }
}

impl AuthConfig {
    pub fn validate(&self) -> Result<()> {
        let supplied = [
            self.password.is_some(),
            self.nt_hash.is_some(),
            self.aes_key.is_some(),
            self.keytab.is_some(),
            self.ccache.is_some(),
            self.pkinit_pfx.is_some(),
        ]
        .into_iter()
        .filter(|b| *b)
        .count();
        if supplied > 1 {
            return Err(Error::Config(
                "supply exactly one of password, NT hash, AES key, keytab, ccache, or PKINIT PFX"
                    .into(),
            ));
        }
        if self.pkinit_pfx.is_none() && (self.pkinit_password.is_some() || self.pkinit_ca.is_some())
        {
            return Err(Error::Config(
                "PKINIT password and CA options require a PKINIT PFX".into(),
            ));
        }
        if self.mode == AuthMode::Anonymous && (supplied != 0 || self.username.is_some()) {
            return Err(Error::Config(
                "anonymous authentication cannot include credentials".into(),
            ));
        }
        if self.mode == AuthMode::Ntlm
            && (self.aes_key.is_some()
                || self.keytab.is_some()
                || self.ccache.is_some()
                || self.pkinit_pfx.is_some())
        {
            return Err(Error::Config(
                "AES keys, keytabs, ticket caches, and PKINIT require Kerberos authentication"
                    .into(),
            ));
        }
        if self.mode == AuthMode::Kerberos && self.nt_hash.is_some() {
            return Err(Error::Config(
                "NT hashes use NTLM; use an AES key for native Kerberos key authentication".into(),
            ));
        }
        if let Some(hash) = &self.nt_hash {
            decode_key(hash.rsplit(':').next().unwrap_or(hash), &[16], "NT hash")?;
        }
        if let Some(key) = &self.aes_key {
            decode_key(key, &[16, 32], "AES key")?;
        }
        if let Some(kdc) = &self.kdc {
            let url = url::Url::parse(&if kdc.contains("://") {
                kdc.clone()
            } else {
                format!("tcp://{kdc}")
            })
            .map_err(|_| Error::Config("invalid KDC URL".into()))?;
            if !matches!(url.scheme(), "tcp" | "udp" | "http" | "https") || url.host_str().is_none()
            {
                return Err(Error::Config(
                    "KDC URL must use tcp, udp, http, or https".into(),
                ));
            }
        }
        Ok(())
    }

    fn cache_path(&self) -> Result<Option<PathBuf>> {
        if let Some(path) = &self.ccache {
            return Ok(Some(path.clone()));
        }
        if self.password.is_some()
            || self.nt_hash.is_some()
            || self.aes_key.is_some()
            || self.keytab.is_some()
            || self.pkinit_pfx.is_some()
            || matches!(self.mode, AuthMode::Anonymous | AuthMode::Ntlm)
        {
            return Ok(None);
        }
        let Some(value) = std::env::var_os("KRB5CCNAME") else {
            return Ok(None);
        };
        let value = value.to_string_lossy();
        if let Some(path) = value.strip_prefix("FILE:") {
            return Ok(Some(path.into()));
        }
        if value.contains(':')
            && !(value.as_bytes().get(1) == Some(&b':')
                && value
                    .as_bytes()
                    .get(2)
                    .is_some_and(|b| matches!(b, b'\\' | b'/')))
        {
            return Err(Error::Config("native authentication supports FILE credential caches; export KCM, KEYRING, API, or LSA credentials to a FILE cache".into()));
        }
        Ok(Some(PathBuf::from(value.as_ref())))
    }

    fn principal(&self, kerberos: bool) -> Result<Username> {
        let name = self.username.as_deref().ok_or_else(|| {
            Error::Config(
                "remote authentication requires a username and credential, or a FILE ccache".into(),
            )
        })?;
        if name.is_empty() {
            return Err(Error::Config(
                "username is empty; use anonymous authentication explicitly".into(),
            ));
        }
        let qualified =
            if kerberos && !name.contains('@') && name.contains('\\') && self.domain.is_some() {
                let (_, account) = name
                    .split_once('\\')
                    .expect("downlevel name contains separator");
                format!(
                    "{account}@{}",
                    self.domain.as_deref().unwrap().to_uppercase()
                )
            } else if name.contains('@') || name.contains('\\') {
                name.to_owned()
            } else if let Some(domain) = &self.domain {
                if kerberos {
                    format!("{name}@{}", domain.to_uppercase())
                } else {
                    format!("{domain}\\{name}")
                }
            } else {
                name.to_owned()
            };
        Username::parse(&qualified).map_err(|e| Error::Config(format!("invalid username: {e}")))
    }

    /// The same password identity over NTLM only, for a server that turns away
    /// its Kerberos ticket (a stale machine key, an SPN on another account, a
    /// NAS without Kerberos). Windows' Negotiate falls back the same way. `None`
    /// unless Kerberos was chosen automatically for a password, where NTLM is
    /// already allowed.
    pub fn ntlm_fallback(&self) -> Option<Self> {
        (self.mode == AuthMode::Auto && self.password.is_some() && self.prefer_kerberos()).then(
            || Self {
                mode: AuthMode::Ntlm,
                ..self.clone()
            },
        )
    }

    fn prefer_kerberos(&self) -> bool {
        self.mode == AuthMode::Kerberos
            || self.aes_key.is_some()
            || self.keytab.is_some()
            || self.ccache.is_some()
            || self.pkinit_pfx.is_some()
            || (self.mode == AuthMode::Auto
                && self.nt_hash.is_none()
                && (self.domain.is_some()
                    || self.username.as_ref().is_some_and(|s| s.contains('@'))))
    }

    pub fn credentials(&self) -> Result<Credentials> {
        self.validate()?;
        if self.mode == AuthMode::Anonymous {
            return Ok(Credentials::AuthIdentity(AuthIdentity {
                username: Username::parse("").map_err(|e| Error::Config(e.to_string()))?,
                password: String::new().into(),
            }));
        }
        if self.pkinit_pfx.is_some() {
            return pkinit::credentials(self);
        }
        if let Some(path) = self.cache_path()? {
            let cache = kerberos_files::read_ccache(&path, self.username.as_deref())?;
            let ticket = cache.first().ok_or_else(|| {
                Error::Config("credential cache contains no usable ticket".into())
            })?;
            let name = format!("{}@{}", ticket.client_name.join("/"), ticket.client_realm);
            return Ok(Credentials::AuthIdentity(AuthIdentity {
                username: Username::parse(&name).map_err(|e| Error::Config(e.to_string()))?,
                password: String::new().into(),
            }));
        }
        if let Some(path) = &self.keytab {
            return Ok(Credentials::Keytab(kerberos_files::read_keytab(
                path,
                self.username.as_deref(),
                self.domain.as_deref(),
            )?));
        }
        if let Some(hex) = &self.aes_key {
            let key = decode_key(hex, &[16, 32], "AES key")?;
            return Ok(Credentials::Keytab(KeytabIdentity {
                principal: self.principal(true)?,
                key_enctype: if key.len() == 32 {
                    CipherSuite::Aes256CtsHmacSha196
                } else {
                    CipherSuite::Aes128CtsHmacSha196
                },
                key: key.into(),
            }));
        }
        let password = if let Some(hash) = &self.nt_hash {
            let hash = hash.rsplit(':').next().unwrap_or(hash);
            let key = decode_key(hash, &[16], "NT hash")?;
            format!("{}{}", sspi::NTLM_HASH_PREFIX, hex::encode(key))
        } else {
            self.password.clone().ok_or_else(|| Error::Config("no remote credentials: supply password, NT hash, AES key, keytab, FILE ccache, or PKINIT PFX".into()))?
        };
        Ok(Credentials::AuthIdentity(AuthIdentity {
            username: self.principal(self.prefer_kerberos())?,
            password: password.into(),
        }))
    }

    pub fn negotiate_config(&self) -> Result<NegotiateConfig> {
        self.validate()?;
        let cache = self.cache_path()?;
        let kerberos = self.prefer_kerberos() || cache.is_some();
        let workstation = "rustsnaff".to_string();
        if kerberos {
            let kdc = if let Some(kdc) = &self.kdc {
                Some(
                    url::Url::parse(&if kdc.contains("://") {
                        kdc.clone()
                    } else {
                        format!("tcp://{kdc}")
                    })
                    .map_err(|_| Error::Config("invalid KDC URL".into()))?,
                )
            } else {
                None
            };
            let mut config = KerberosConfig::new(KdcResolution::KdcUrl(kdc), workstation.clone());
            // Never inherit SSPI's permissive smartcard trust default.
            config.enforce_kdc_ca_cert = true;
            if let Some(path) = cache {
                config.cached_tickets =
                    kerberos_files::read_ccache(&path, self.username.as_deref())?;
            }
            let ntlm = self.mode == AuthMode::Auto && self.password.is_some();
            Ok(NegotiateConfig::new(
                Box::new(config),
                Some(
                    if ntlm {
                        "kerberos,ntlm,!pku2u"
                    } else {
                        "kerberos,!ntlm,!pku2u"
                    }
                    .into(),
                ),
                workstation,
            ))
        } else {
            Ok(NegotiateConfig::new(
                Box::new(sspi::ntlm::NtlmConfig::default()),
                Some("ntlm,!kerberos,!pku2u".into()),
                workstation,
            ))
        }
    }
}

fn decode_key(value: &str, lengths: &[usize], label: &str) -> Result<Vec<u8>> {
    if !value.is_ascii() || !lengths.iter().any(|n| value.len() == 2 * n) {
        return Err(Error::Config(format!("invalid {label} length")));
    }
    hex::decode(value).map_err(|_| Error::Config(format!("invalid {label} hexadecimal encoding")))
}

/// Executes a KDC request with bounded time and allocation. It does not mutate
/// process-global authentication state or print credential-containing URLs.
pub async fn send_network_request(request: &sspi::NetworkRequest) -> sspi::Result<Vec<u8>> {
    use sspi::{Error as SspiError, ErrorKind, network_client::NetworkProtocol};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
    };
    let io_error =
        |e: std::io::Error| SspiError::new(ErrorKind::NoAuthenticatingAuthority, e.to_string());
    let operation = async {
        let host = request
            .url
            .host_str()
            .ok_or_else(|| SspiError::new(ErrorKind::InvalidParameter, "KDC URL has no host"))?;
        let port = request.url.port().unwrap_or(88);
        match request.protocol {
            NetworkProtocol::Tcp => {
                let mut stream = TcpStream::connect((host, port)).await.map_err(io_error)?;
                stream.write_all(&request.data).await.map_err(io_error)?;
                let len = stream.read_u32().await.map_err(io_error)? as usize;
                if len > 16 * 1024 * 1024 {
                    return Err(SspiError::new(
                        ErrorKind::InvalidToken,
                        "KDC reply exceeds 16 MiB",
                    ));
                }
                let mut reply = vec![0; len + 4];
                reply[..4].copy_from_slice(&(len as u32).to_be_bytes());
                stream.read_exact(&mut reply[4..]).await.map_err(io_error)?;
                Ok(reply)
            }
            NetworkProtocol::Udp => {
                let address = tokio::net::lookup_host((host, port))
                    .await
                    .map_err(io_error)?
                    .next()
                    .ok_or_else(|| {
                        SspiError::new(
                            ErrorKind::NoAuthenticatingAuthority,
                            "KDC host has no address",
                        )
                    })?;
                let socket = UdpSocket::bind(if address.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                })
                .await
                .map_err(io_error)?;
                socket.connect(address).await.map_err(io_error)?;
                socket.send(&request.data).await.map_err(io_error)?;
                let mut bytes = vec![0; 65535];
                let len = socket.recv(&mut bytes).await.map_err(io_error)?;
                let mut reply = Vec::with_capacity(len + 4);
                reply.extend_from_slice(&(len as u32).to_be_bytes());
                reply.extend_from_slice(&bytes[..len]);
                Ok(reply)
            }
            NetworkProtocol::Http | NetworkProtocol::Https => {
                let roots = rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                );
                let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                    rustls_rustcrypto::provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|_| {
                    SspiError::new(
                        ErrorKind::InternalError,
                        "TLS protocol configuration failed",
                    )
                })?
                .with_root_certificates(roots)
                .with_no_client_auth();
                let client = reqwest::Client::builder()
                    .use_preconfigured_tls(tls)
                    .timeout(Duration::from_secs(30))
                    .build()
                    .map_err(|_| {
                        SspiError::new(
                            ErrorKind::InternalError,
                            "KDC HTTP client configuration failed",
                        )
                    })?;
                let mut response = client
                    .post(request.url.clone())
                    .body(request.data.clone())
                    .send()
                    .await
                    .map_err(|_| {
                        SspiError::new(
                            ErrorKind::NoAuthenticatingAuthority,
                            "KDC proxy request failed",
                        )
                    })?
                    .error_for_status()
                    .map_err(|_| {
                        SspiError::new(
                            ErrorKind::NoAuthenticatingAuthority,
                            "KDC proxy returned HTTP error",
                        )
                    })?;
                let mut result = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|_| {
                    SspiError::new(
                        ErrorKind::NoAuthenticatingAuthority,
                        "KDC proxy response failed",
                    )
                })? {
                    if result.len() + chunk.len() > 16 * 1024 * 1024 {
                        return Err(SspiError::new(
                            ErrorKind::InvalidToken,
                            "KDC proxy reply exceeds 16 MiB",
                        ));
                    }
                    result.extend_from_slice(&chunk);
                }
                Ok(result)
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), operation)
        .await
        .map_err(|_| {
            SspiError::new(
                ErrorKind::NoAuthenticatingAuthority,
                "KDC request timed out",
            )
        })?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kerberos_downlevel_name_uses_explicit_dns_realm() {
        let auth = AuthConfig {
            username: Some("CORP\\user".into()),
            domain: Some("corp.example".into()),
            ..Default::default()
        };
        assert_eq!(auth.principal(true).unwrap().inner(), "user@CORP.EXAMPLE");
        assert_eq!(auth.principal(false).unwrap().inner(), "CORP\\user");
        let auth = AuthConfig {
            username: Some("user@OTHER.EXAMPLE".into()),
            ..auth
        };
        assert_eq!(auth.principal(true).unwrap().inner(), "user@OTHER.EXAMPLE");
    }
    #[test]
    fn only_an_automatic_kerberos_password_falls_back_to_ntlm() {
        let auth = AuthConfig {
            username: Some("scanner".into()),
            domain: Some("corp.example".into()),
            password: Some("synthetic".into()),
            kdc: Some("dc.corp.example".into()),
            ..Default::default()
        };
        let ntlm = auth
            .ntlm_fallback()
            .expect("password over Kerberos falls back");
        assert_eq!(ntlm.mode, AuthMode::Ntlm);
        assert_eq!(
            ntlm.principal(false).unwrap().inner(),
            "corp.example\\scanner"
        );
        assert!(ntlm.credentials().is_ok() && ntlm.negotiate_config().is_ok());
        assert!(ntlm.ntlm_fallback().is_none());
        for strict in [
            AuthConfig {
                mode: AuthMode::Kerberos,
                ..auth.clone()
            },
            AuthConfig {
                password: None,
                aes_key: Some("00".repeat(16)),
                ..auth.clone()
            },
            AuthConfig {
                domain: None,
                ..auth.clone()
            },
        ] {
            assert!(strict.ntlm_fallback().is_none(), "{strict:?}");
        }
    }
    #[test]
    fn credentials_are_redacted() {
        let c = AuthConfig {
            password: Some("unique-password".into()),
            nt_hash: Some("unique-hash".into()),
            aes_key: Some("unique-key".into()),
            ..Default::default()
        };
        let debug = format!("{c:?}");
        assert!(!debug.contains("unique-"));
    }
    #[test]
    fn unicode_hash_is_rejected_without_panicking() {
        let c = AuthConfig {
            nt_hash: Some("é".repeat(16)),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }
    #[test]
    fn conflicting_secrets_fail() {
        let c = AuthConfig {
            password: Some("password".into()),
            nt_hash: Some("00".repeat(16)),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }
    #[test]
    fn ntlm_hash_uses_hash_credential() {
        use secrecy::ExposeSecret;
        let c = AuthConfig {
            mode: AuthMode::Ntlm,
            username: Some("user".into()),
            domain: Some("DOMAIN".into()),
            nt_hash: Some("00".repeat(16)),
            ..Default::default()
        };
        let Credentials::AuthIdentity(id) = c.credentials().unwrap() else {
            panic!()
        };
        assert_eq!(id.username.inner(), "DOMAIN\\user");
        assert_eq!(
            id.password.expose_secret(),
            &format!("$NTLM$:{}", "00".repeat(16))
        );
    }
}
