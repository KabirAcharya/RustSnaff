//! PKINIT credentials backed by an in-memory key rather than an OS smartcard.
//! The KDC certificate is always authenticated, including with system roots.

use std::{io::Read, path::Path};

use p12_keystore::Pkcs12Archive;
use picky::{key::PrivateKey, x509::Cert};
use sspi::{Credentials, SmartCardIdentity, SmartCardType, UsernameParts};
use zeroize::Zeroizing;

use super::AuthConfig;
use crate::error::{Error, Result};

const MAX_CREDENTIAL_BYTES: u64 = 16 * 1024 * 1024;

pub(super) fn credentials(auth: &AuthConfig) -> Result<Credentials> {
    let username = principal(auth)?;
    let path = auth
        .pkinit_pfx
        .as_ref()
        .ok_or_else(|| Error::Config("PKINIT PFX is required".into()))?;
    let data = read_bounded(path)?;
    let (certificate, private_key) = keypair(&data, auth.pkinit_password.as_deref().unwrap_or(""))?;
    let ca_cert = auth
        .pkinit_ca
        .as_ref()
        .map(|path| {
            let bytes = read_bounded(path)?;
            let certificate = parse_certificate(&bytes)?;
            Ok::<_, Error>(certificate.into())
        })
        .transpose()?;
    Ok(Credentials::SmartCard(Box::new(SmartCardIdentity {
        username,
        certificate: certificate.into(),
        ca_cert,
        reader_name: "RustSnaff software PKINIT".into(),
        card_name: None,
        container_name: None,
        csp_name: String::new(),
        pin: Vec::new().into(),
        private_key: Some(private_key.into()),
        scard_type: SmartCardType::Software,
    })))
}

fn principal(auth: &AuthConfig) -> Result<String> {
    let username = auth.principal(true)?;
    match username.parts() {
        UsernameParts::UserPrincipalName(parts) => Ok(parts.upn().to_owned()),
        UsernameParts::DownLevelLogonName(parts) => {
            let realm = auth
                .domain
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::Config(
                        "PKINIT requires a UPN username or an explicit Kerberos realm/domain"
                            .into(),
                    )
                })?;
            Ok(format!("{}@{}", parts.account_name(), realm.to_uppercase()))
        }
    }
}

fn keypair(data: &[u8], password: &str) -> Result<(Cert, PrivateKey)> {
    let archive = Pkcs12Archive::from_pkcs12(data, password).map_err(|_| {
        Error::Config("cannot decrypt/parse PKINIT PFX; check its password and format".into())
    })?;
    let mut selected: Option<(Cert, PrivateKey)> = None;
    for bag in archive.keys {
        let Ok(key) = PrivateKey::from_pkcs8(bag.key.as_der()) else {
            continue;
        };
        let public = key
            .to_public_key()
            .map_err(|_| Error::Config("cannot derive PKINIT public key".into()))?;
        for cert_bag in &archive.certs {
            let certificate = Cert::from_der(cert_bag.cert.as_der())
                .map_err(|_| Error::Config("invalid certificate in PKINIT PFX".into()))?;
            if certificate.public_key() != &public {
                continue;
            }
            if let Some((previous, _)) = &selected {
                let same = previous
                    .to_der()
                    .map_err(|_| Error::Config("cannot serialize PKINIT certificate".into()))?
                    == cert_bag.cert.as_der();
                if same {
                    continue;
                }
                return Err(Error::Config("PKINIT PFX contains multiple matching key/certificate identities; provide a single identity".into()));
            }
            selected = Some((certificate, key.clone()));
        }
    }
    selected.ok_or_else(|| {
        Error::Config("PKINIT PFX has no matching certificate and supported private key".into())
    })
}

fn parse_certificate(bytes: &[u8]) -> Result<Cert> {
    if bytes.starts_with(b"-----BEGIN") {
        let blocks =
            pem::parse_many(bytes).map_err(|_| Error::Config("invalid PKINIT CA PEM".into()))?;
        if blocks.len() != 1 || blocks[0].tag() != "CERTIFICATE" {
            return Err(Error::Config(
                "PKINIT CA must contain exactly one PEM certificate".into(),
            ));
        }
        Cert::from_der(blocks[0].contents())
            .map_err(|_| Error::Config("invalid PKINIT CA certificate".into()))
    } else {
        Cert::from_der(bytes).map_err(|_| Error::Config("invalid PKINIT CA DER certificate".into()))
    }
}

fn read_bounded(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(path)?
        .take(MAX_CREDENTIAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
        return Err(Error::Limit("PKINIT credential file exceeds 16 MiB".into()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_errors_do_not_leak_credentials() {
        let error = keypair(b"invalid PFX", "sensitive-credential").unwrap_err();
        assert!(!error.to_string().contains("sensitive-credential"));
    }

    #[test]
    fn imports_native_rsa_and_p256_credentials() {
        for name in ["rsa2048.pfx", "p256.pfx"] {
            let auth = AuthConfig {
                mode: super::super::AuthMode::Kerberos,
                username: Some("fixture@example.test".into()),
                pkinit_pfx: Some(
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("tests/fixtures/pkinit")
                        .join(name),
                ),
                pkinit_password: Some("pkinit-fixture".into()),
                ..Default::default()
            };
            let Credentials::SmartCard(identity) = auth.credentials().unwrap() else {
                panic!("expected native PKINIT credentials");
            };
            assert_eq!(identity.username, "fixture@example.test");
            assert!(identity.private_key.is_some());
            assert!(matches!(identity.scard_type, SmartCardType::Software));
        }
    }

    #[test]
    fn rejects_wrong_password_and_certificate_only_containers() {
        let rsa = include_bytes!("../../tests/fixtures/pkinit/rsa2048.pfx");
        assert!(keypair(rsa, "wrong-password").is_err());
        let public_only = include_bytes!("../../tests/fixtures/certificates/public-only.pfx");
        assert!(keypair(public_only, "").is_err());
    }

    #[test]
    fn pkinit_requires_unambiguous_realm() {
        let auth = AuthConfig {
            username: Some("user".into()),
            ..Default::default()
        };
        assert!(principal(&auth).is_err());
        let auth = AuthConfig {
            username: Some("DOMAIN\\user".into()),
            domain: Some("example.test".into()),
            ..Default::default()
        };
        assert_eq!(principal(&auth).unwrap(), "user@EXAMPLE.TEST");
    }

    #[test]
    fn pkinit_password_is_redacted_and_incomplete_options_fail() {
        let auth = AuthConfig {
            pkinit_password: Some("sensitive-credential".into()),
            ..Default::default()
        };
        assert!(!format!("{auth:?}").contains("sensitive-credential"));
        assert!(auth.validate().is_err());
    }
}
