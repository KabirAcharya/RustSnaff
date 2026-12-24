//! In-memory certificate/private-key inspection. No OS certificate stores,
//! OpenSSL processes, native libraries, or temporary key files are used.

use std::collections::HashSet;
use std::sync::OnceLock;

use p12_keystore::{Pkcs12Archive, PrivateKey};
use pkcs8::{EncryptedPrivateKeyInfoRef, der::Decode};
use x509_parser::prelude::*;

/// A bounded certificate inspection stopped before returning a result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InspectionError {
    #[error("certificate inspection cancelled")]
    Cancelled,
    #[error("certificate inspection deadline exceeded")]
    DeadlineExceeded,
    #[error("certificate KDF work {requested} exceeds remaining limit {limit}")]
    KdfBudgetExceeded { requested: u64, limit: u64 },
    #[error("certificate encryption uses an unsupported bounded KDF")]
    UnsupportedKdf,
    #[error("certificate container exceeds the 16 MiB inspection limit")]
    ContainerTooLarge,
}

// Work includes hash output blocks and salt/password input blocks, not just
// the advertised iteration field. They stop only a file made to waste time:
// real ones ask for up to a few million a call (older Java keytools' 100,000
// rounds are 200,000), and tens of millions take about a second. One call
// cannot be interrupted, so it has its own limit. All MACs, decryptions, PEM
// blocks and password retries share the file's, and the caller's deadline is
// checked between them.
const MAX_KDF_WORK_PER_CALL: u64 = 1 << 25;
const MAX_KDF_WORK_PER_FILE: u64 = 1 << 30;

struct InspectionGuard<'a> {
    cancellation: Option<&'a tokio_util::sync::CancellationToken>,
    deadline: Option<std::time::Instant>,
    per_call: u64,
    remaining: u64,
    failure: Option<InspectionError>,
}

impl InspectionGuard<'_> {
    fn checkpoint(&self) -> Result<(), InspectionError> {
        if self.cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(InspectionError::Cancelled);
        }
        if self
            .deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err(InspectionError::DeadlineExceeded);
        }
        Ok(())
    }

    fn charge(&mut self, work: u64) -> Result<(), InspectionError> {
        self.checkpoint()?;
        if work == u64::MAX {
            return Err(InspectionError::UnsupportedKdf);
        }
        let limit = self.remaining.min(self.per_call);
        if work > limit {
            return Err(InspectionError::KdfBudgetExceeded {
                requested: work,
                limit,
            });
        }
        self.remaining -= work;
        Ok(())
    }
}

impl p12_keystore::DecodeControl for InspectionGuard<'_> {
    fn check(&mut self, work: u64) -> p12_keystore::Result<()> {
        self.charge(work).map_err(|error| {
            let message = error.to_string();
            self.failure = Some(error);
            p12_keystore::error::Error::DecodeAborted(message)
        })
    }
}

/// Inspect PEM, DER private keys and PKCS#12 containers. This convenience API
/// reports budget failures as explicit `InspectionSkipped` reasons. Use
/// [`inspect_private_keys_with_control`] for typed errors and cancellation.
/// A locked PKCS#12 container is reported as `HasPassword`, not `HasPrivateKey`.
pub fn inspect_private_keys(data: &[u8], path: &str, passwords: &[String]) -> Vec<String> {
    inspect_private_keys_with_control(data, path, passwords, None, None)
        .unwrap_or_else(|error| vec![format!("InspectionSkipped:{error}")])
}

/// Inspect with cooperative cancellation/deadline checks between every password
/// attempt, container and actual KDF call. PKCS#12 MACs, PBKDF2, legacy PBES1
/// key/IV derivations and encrypted inner bags all charge the same work budget.
/// Passwords are local, deduplicated and capped at 64 (empty, first 62 configured
/// values, filename stem). The operating-system key store is never modified.
pub fn inspect_private_keys_with_control(
    data: &[u8],
    path: &str,
    passwords: &[String],
    cancellation: Option<&tokio_util::sync::CancellationToken>,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<String>, InspectionError> {
    let mut guard = InspectionGuard {
        cancellation,
        deadline,
        per_call: MAX_KDF_WORK_PER_CALL,
        remaining: MAX_KDF_WORK_PER_FILE,
        failure: None,
    };
    inspect(data, path, passwords, &mut guard)
}

fn inspect(
    data: &[u8],
    path: &str,
    passwords: &[String],
    guard: &mut InspectionGuard<'_>,
) -> Result<Vec<String>, InspectionError> {
    guard.checkpoint()?;
    if data.len() > 16 * 1024 * 1024 {
        return Err(InspectionError::ContainerTooLarge);
    }

    static PEM_BEGIN_FINDER: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
    let finder = PEM_BEGIN_FINDER.get_or_init(|| memchr::memmem::Finder::new(b"-----BEGIN "));
    if data.starts_with(b"-----BEGIN") || finder.find(data).is_some() {
        let candidates = dedup_passwords(path, passwords);
        return inspect_pem(data, &candidates, guard);
    }
    guard.checkpoint()?;
    // All DER private keys, PKCS#8 encrypted keys, and PKCS#12 archives start
    // with an ASN.1 SEQUENCE tag (0x30). Reject non-DER binary payloads immediately.
    if data.first() != Some(&0x30) {
        return Ok(Vec::new());
    }
    if valid_unencrypted_key(data, None) {
        return Ok(vec!["HasPrivateKey".into(), "NoPasswordRequired".into()]);
    }
    if let Ok(key) = EncryptedPrivateKeyInfoRef::from_der(data) {
        let candidates = dedup_passwords(path, passwords);
        return inspect_encrypted_key(&key, &candidates, guard);
    }
    // Reject malformed data and DER certificates before interpreting any parser
    // error as a password request (an upstream false-positive source).
    if !is_pkcs12(data) {
        return Ok(Vec::new());
    }
    let candidates = dedup_passwords(path, passwords);
    let mut password_required = false;
    let mut unsupported = false;
    for password in candidates {
        guard.checkpoint()?;
        let parsed = Pkcs12Archive::from_pkcs12_with_control(data, password, guard);
        if let Some(error) = guard.failure.take() {
            return Err(error);
        }
        guard.checkpoint()?;
        match parsed {
            Ok(archive) => {
                if archive.keys.is_empty() {
                    return Ok(Vec::new());
                }
                let mut reasons = vec!["HasPrivateKey".into(), password_reason(password)];
                for certificate in &archive.certs {
                    guard.checkpoint()?;
                    add_certificate_details(certificate.cert.as_der(), &mut reasons);
                }
                return Ok(reasons);
            }
            Err(
                p12_keystore::error::Error::MacError(_) | p12_keystore::error::Error::UnpadError,
            ) => password_required = true,
            Err(
                p12_keystore::error::Error::UnsupportedEncryptionScheme
                | p12_keystore::error::Error::UnsupportedMacAlgorithm
                | p12_keystore::error::Error::Pkcs5Error(_),
            ) => {
                unsupported = true;
                break;
            }
            Err(_) => break,
        }
    }
    Ok(if unsupported {
        vec![
            "EncryptedContainer".into(),
            "InspectionSkipped:UnsupportedEncryption".into(),
        ]
    } else if password_required {
        vec!["HasPassword".into(), "LookNearbyFor.txtFiles".into()]
    } else {
        Vec::new()
    })
}

fn dedup_passwords<'a>(path: &'a str, passwords: &'a [String]) -> Vec<&'a str> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let mut out = Vec::with_capacity(passwords.len().min(62) + 2);
    for candidate in std::iter::once("")
        .chain(passwords.iter().take(62).map(String::as_str))
        .chain(std::iter::once(stem))
    {
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

fn password_reason(password: &str) -> String {
    if password.is_empty() {
        "NoPasswordRequired".into()
    } else {
        format!("PasswordCracked: {password}")
    }
}

fn inspect_pem(
    data: &[u8],
    passwords: &[&str],
    guard: &mut InspectionGuard<'_>,
) -> Result<Vec<String>, InspectionError> {
    guard.checkpoint()?;
    let Ok(blocks) = ::pem::parse_many(data) else {
        return Ok(Vec::new());
    };
    let mut reasons = Vec::new();
    let mut certificates = Vec::new();
    for block in &blocks {
        guard.checkpoint()?;
        match block.tag() {
            "CERTIFICATE" => certificates.push(block.contents()),
            "ENCRYPTED PRIVATE KEY" => {
                if let Ok(key) = EncryptedPrivateKeyInfoRef::from_der(block.contents()) {
                    reasons.extend(inspect_encrypted_key(&key, passwords, guard)?);
                }
            }
            "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
                if valid_unencrypted_key(block.contents(), Some(block.tag())) =>
            {
                reasons.extend(["HasPrivateKey".into(), "NoPasswordRequired".into()]);
            }
            _ => (),
        }
    }
    if reasons.is_empty() {
        return Ok(reasons);
    }
    for certificate in certificates {
        guard.checkpoint()?;
        add_certificate_details(certificate, &mut reasons);
    }
    let mut seen = HashSet::new();
    reasons.retain(|reason| seen.insert(reason.clone()));
    Ok(reasons)
}

fn inspect_encrypted_key(
    key: &EncryptedPrivateKeyInfoRef<'_>,
    passwords: &[&str],
    guard: &mut InspectionGuard<'_>,
) -> Result<Vec<String>, InspectionError> {
    let params = key
        .encryption_algorithm
        .pbes2()
        .ok_or(InspectionError::UnsupportedKdf)?;
    let kdf = params.kdf.pbkdf2().ok_or(InspectionError::UnsupportedKdf)?;
    for password in passwords {
        let work = u64::from(kdf.iteration_count)
            .saturating_mul(params.encryption.key_size().div_ceil(20) as u64)
            .saturating_mul(
                1 + kdf.salt.as_bytes().len().div_ceil(64) as u64
                    + password.len().div_ceil(64) as u64,
            );
        guard.charge(work)?;
        let decrypted = key.decrypt(password.as_bytes());
        guard.checkpoint()?;
        if let Ok(document) = decrypted
            && valid_unencrypted_key(document.as_bytes(), Some("PRIVATE KEY"))
        {
            return Ok(vec!["HasPrivateKey".into(), password_reason(password)]);
        }
    }
    Ok(vec![
        "EncryptedPrivateKey".into(),
        "HasPassword".into(),
        "LookNearbyFor.txtFiles".into(),
    ])
}

fn valid_unencrypted_key(data: &[u8], label: Option<&str>) -> bool {
    if matches!(label, None | Some("PRIVATE KEY")) && PrivateKey::from_der(data).is_ok() {
        return true;
    }
    let Some((0x30, sequence, [])) = tlv(data) else {
        return false;
    };
    let Some(fields) = children(sequence) else {
        return false;
    };
    // PKCS#1 RSA version + eight positive integer components. Multiprime RSA
    // carries an extra sequence; its first nine fields have the same shape.
    if matches!(label, None | Some("RSA PRIVATE KEY"))
        && fields.len() >= 9
        && fields[0].0 == 0x02
        && matches!(fields[0].1, [0] | [1])
    {
        return fields[1..9].iter().all(|(tag, integer)| {
            *tag == 0x02 && !integer.is_empty() && integer.iter().any(|byte| *byte != 0)
        });
    }
    // RFC 5915 ECPrivateKey: version 1 and a nonempty scalar octet string.
    matches!(label, None | Some("EC PRIVATE KEY"))
        && fields.len() >= 2
        && fields[0] == (0x02, &[1][..])
        && fields[1].0 == 0x04
        && !fields[1].1.is_empty()
}

fn add_certificate_details(data: &[u8], reasons: &mut Vec<String>) {
    let Ok((remaining, certificate)) = X509Certificate::from_der(data) else {
        return;
    };
    if !remaining.is_empty() {
        return;
    }
    reasons.push(format!("Subject:{}", certificate.subject()));
    reasons.push(format!("Issuer:{}", certificate.issuer()));
    reasons.push(format!("Expiry:{}", certificate.validity().not_after));
    if certificate
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|extension| extension.value.ca)
    {
        reasons.push("IsCACert".into());
    }
    if let Ok(Some(extension)) = certificate.key_usage() {
        reasons.push(format!("KeyUsage:{}", extension.value));
    }
    if let Ok(Some(extension)) = certificate.extended_key_usage() {
        let eku = extension.value;
        let mut names = Vec::new();
        for (present, name) in [
            (eku.any, "AnyExtendedKeyUsage"),
            (eku.server_auth, "ServerAuthentication"),
            (eku.client_auth, "ClientAuthentication"),
            (eku.code_signing, "CodeSigning"),
            (eku.email_protection, "EmailProtection"),
            (eku.time_stamping, "TimeStamping"),
            (eku.ocsp_signing, "OCSPSigning"),
        ] {
            if present {
                names.push(name.to_owned());
            }
        }
        names.extend(eku.other.iter().map(ToString::to_string));
        reasons.push(format!("ExtendedKeyUsage:{}", names.join("|")));
    }
    if let Ok(Some(extension)) = certificate.subject_alternative_name() {
        reasons.push(format!(
            "SubjectAlternativeName:{:?}",
            extension.value.general_names
        ));
    }
}

const DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

fn is_pkcs12(data: &[u8]) -> bool {
    let Some((0x30, content, [])) = tlv(data) else {
        return false;
    };
    let Some((0x02, [3], rest)) = tlv(content) else {
        return false;
    };
    let Some((0x30, auth_safe, rest)) = tlv(rest) else {
        return false;
    };
    if !rest.is_empty() {
        let Some((_, _, tail)) = tlv(rest) else {
            return false;
        };
        if !tail.is_empty() {
            return false;
        }
    }
    let Some((0x06, oid, rest)) = tlv(auth_safe) else {
        return false;
    };
    if oid != DATA_OID {
        return false;
    }
    matches!(tlv(rest), Some((0xa0, _, [])))
}

/// Small strict-DER reader used only for structural/budget checks. Actual
/// certificate and key parsing is delegated to RustCrypto and x509-parser.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, data) = data.split_first()?;
    let (&initial, data) = data.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (length, data) = if initial < 0x80 {
        (initial as usize, data)
    } else {
        let count = (initial & 0x7f) as usize;
        if count == 0 || count > std::mem::size_of::<usize>() || count > data.len() {
            return None;
        }
        let mut length = 0usize;
        for byte in &data[..count] {
            length = length.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        (length, &data[count..])
    };
    if length > data.len() {
        return None;
    }
    Some((tag, &data[..length], &data[length..]))
}

fn children(mut content: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut values = Vec::new();
    while !content.is_empty() {
        let (tag, value, rest) = tlv(content)?;
        values.push((tag, value));
        content = rest;
    }
    Some(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precancelled_and_expired_inspections_do_not_enter_crypto() {
        let token = tokio_util::sync::CancellationToken::new();
        token.cancel();
        let bytes = include_bytes!("../tests/fixtures/certificates/password.pfx");
        assert_eq!(
            inspect_private_keys_with_control(bytes, "bundle.pfx", &[], Some(&token), None),
            Err(InspectionError::Cancelled)
        );
        assert_eq!(
            inspect_private_keys_with_control(
                bytes,
                "bundle.pfx",
                &[],
                None,
                Some(std::time::Instant::now())
            ),
            Err(InspectionError::DeadlineExceeded)
        );
    }

    fn limited(per_call: u64, remaining: u64) -> InspectionGuard<'static> {
        InspectionGuard {
            cancellation: None,
            deadline: None,
            per_call,
            remaining,
            failure: None,
        }
    }

    #[test]
    fn a_java_keystores_hundred_thousand_rounds_are_worked_through() {
        let bytes = include_bytes!("../tests/fixtures/certificates/many-rounds.pfx");
        let reasons = inspect_private_keys(bytes, "keystore.p12", &["password".into()]);
        assert!(reasons.iter().any(|r| r == "HasPrivateKey"), "{reasons:?}");
        assert!(reasons.iter().any(|r| r == "PasswordCracked: password"));
    }

    #[test]
    fn one_derivation_past_its_limit_is_refused_before_hashing() {
        let mut bytes = include_bytes!("../tests/fixtures/certificates/many-rounds.pfx").to_vec();
        // The MAC's rounds, the last field: from 100,000 to 8,388,607. The MAC
        // is then wrong, but the work must be refused before finding out.
        assert!(bytes.ends_with(&[2, 3, 0x01, 0x86, 0xa0]));
        let end = bytes.len();
        bytes[end - 3..].copy_from_slice(&[0x7f, 0xff, 0xff]);
        assert_eq!(
            inspect(
                &bytes,
                "bundle.pfx",
                &[],
                &mut limited(1 << 20, MAX_KDF_WORK_PER_FILE)
            ),
            Err(InspectionError::KdfBudgetExceeded {
                requested: 2 * 0x7f_ffff,
                limit: 1 << 20
            })
        );
    }

    #[test]
    fn a_file_that_is_not_inspected_says_so() {
        let bytes = vec![0x30; 16 * 1024 * 1024 + 1];
        assert!(
            inspect_private_keys(&bytes, "bundle.pfx", &[])[0].starts_with("InspectionSkipped:")
        );
    }

    #[test]
    fn all_password_attempts_share_one_work_budget() {
        let bytes = include_bytes!("../tests/fixtures/certificates/password.pfx");
        let passwords = (0..62).map(|i| format!("wrong-{i}")).collect::<Vec<_>>();
        assert!(matches!(
            inspect(
                bytes,
                "bundle.pfx",
                &passwords,
                &mut limited(MAX_KDF_WORK_PER_CALL, 100_000)
            ),
            Err(InspectionError::KdfBudgetExceeded { .. })
        ));
    }

    #[test]
    fn native_decoder_charges_macs_and_every_legacy_key_and_iv() {
        #[derive(Default)]
        struct CountWork(Vec<u64>);
        impl p12_keystore::DecodeControl for CountWork {
            fn check(&mut self, work: u64) -> p12_keystore::Result<()> {
                if work != 0 {
                    self.0.push(work);
                }
                Ok(())
            }
        }
        let mut modern = CountWork::default();
        Pkcs12Archive::from_pkcs12_with_control(
            include_bytes!("../tests/fixtures/certificates/password.pfx"),
            "password",
            &mut modern,
        )
        .unwrap();
        assert_eq!(
            modern.0.len(),
            3,
            "MAC, encrypted safe and shrouded private key must each charge work"
        );
        let mut legacy = CountWork::default();
        Pkcs12Archive::from_pkcs12_with_control(
            include_bytes!("../tests/fixtures/certificates/legacy.pfx"),
            "password",
            &mut legacy,
        )
        .unwrap();
        assert_eq!(
            legacy.0.len(),
            5,
            "MAC plus separate key/IV for each encrypted safe and key bag"
        );
        assert!(legacy.0.iter().all(|work| *work > 0));
    }

    #[test]
    fn interrupted_decoder_never_retries_empty_password_fallback() {
        struct AbortAfterMac {
            work_calls: usize,
        }
        impl p12_keystore::DecodeControl for AbortAfterMac {
            fn check(&mut self, work: u64) -> p12_keystore::Result<()> {
                if self.work_calls != 0 {
                    return Err(p12_keystore::error::Error::DecodeAborted(
                        "cancelled".into(),
                    ));
                }
                if work != 0 {
                    self.work_calls += 1;
                }
                Ok(())
            }
        }
        let mut guard = AbortAfterMac { work_calls: 0 };
        let result = Pkcs12Archive::from_pkcs12_with_control(
            include_bytes!("../tests/fixtures/certificates/password.pfx"),
            "",
            &mut guard,
        );
        assert!(matches!(
            result,
            Err(p12_keystore::error::Error::DecodeAborted(_))
        ));
        assert_eq!(guard.work_calls, 1);
    }

    #[test]
    fn invalid_certificates_are_not_private_key_findings() {
        for bytes in [
            b"not a certificate".as_slice(),
            b"-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n",
            &[0x30, 0x03, 0x02, 0x01, 0x03],
        ] {
            assert!(inspect_private_keys(bytes, "broken.pfx", &["password".into()]).is_empty());
        }
    }

    #[test]
    fn public_der_certificate_and_pem_are_not_private_keys() {
        // This deliberately tiny ASN.1 object looks like a sequence, but cannot
        // pass the actual private-key parser or PKCS#12 envelope checks.
        assert!(!valid_unencrypted_key(
            &[0x30, 0x03, 0x02, 0x01, 0x01],
            None
        ));
        assert!(
            inspect_private_keys(
                b"-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----",
                "broken.pem",
                &[]
            )
            .is_empty()
        );
    }

    #[test]
    fn parses_openssl_pfx_and_certificate_metadata_without_native_libraries() {
        let bytes = include_bytes!("../tests/fixtures/certificates/password.pfx");
        let reasons =
            inspect_private_keys(bytes, "bundle.pfx", &["wrong".into(), "password".into()]);
        assert!(reasons.iter().any(|r| r == "HasPrivateKey"), "{reasons:?}");
        assert!(reasons.iter().any(|r| r == "PasswordCracked: password"));
        assert!(reasons.iter().any(|r| r == "IsCACert"));
        assert!(reasons.iter().any(|r| r.contains("ClientAuthentication")));
        assert!(reasons.iter().any(|r| r.contains("fixture.invalid")));
        assert!(reasons.iter().any(|r| r.starts_with("Expiry:")));
    }

    #[test]
    fn parses_legacy_rc2_and_triple_des_pkcs12() {
        let bytes = include_bytes!("../tests/fixtures/certificates/legacy.pfx");
        let reasons = inspect_private_keys(bytes, "bundle.pfx", &["password".into()]);
        assert!(reasons.iter().any(|r| r == "HasPrivateKey"), "{reasons:?}");
    }

    #[test]
    fn tries_filename_password_without_mutating_shared_passwords() {
        let bytes = include_bytes!("../tests/fixtures/certificates/password.pfx");
        let passwords = vec!["wrong".into()];
        let reasons = inspect_private_keys(bytes, "password.pfx", &passwords);
        assert!(
            reasons.iter().any(|r| r == "PasswordCracked: password"),
            "{reasons:?}"
        );
        assert_eq!(passwords, vec!["wrong"]);
        let reasons = inspect_private_keys(bytes, "another.pfx", &passwords);
        assert_eq!(reasons, vec!["HasPassword", "LookNearbyFor.txtFiles"]);
    }

    #[test]
    fn blank_password_pkcs12_contains_private_key() {
        let bytes = include_bytes!("../tests/fixtures/certificates/blank.pfx");
        let reasons = inspect_private_keys(bytes, "bundle.pfx", &[]);
        assert!(reasons.iter().any(|r| r == "HasPrivateKey"), "{reasons:?}");
        assert!(reasons.iter().any(|r| r == "NoPasswordRequired"));
    }

    #[test]
    fn genuine_public_certificate_containers_are_not_key_findings() {
        let fixtures: &[(&[u8], &str)] = &[
            (
                include_bytes!("../tests/fixtures/certificates/public.pem"),
                "public.pem",
            ),
            (
                include_bytes!("../tests/fixtures/certificates/public.der"),
                "public.der",
            ),
            (
                include_bytes!("../tests/fixtures/certificates/public-only.pfx"),
                "public-only.pfx",
            ),
        ];
        for (bytes, name) in fixtures {
            assert!(inspect_private_keys(bytes, name, &[]).is_empty(), "{name}");
        }
    }

    #[test]
    fn pem_private_and_encrypted_keys_are_parsed() {
        let plain = include_bytes!("../tests/fixtures/certificates/private.pem");
        assert!(
            inspect_private_keys(plain, "private.pem", &[])
                .iter()
                .any(|r| r == "HasPrivateKey")
        );
        let encrypted = include_bytes!("../tests/fixtures/certificates/encrypted.pem");
        let reasons = inspect_private_keys(encrypted, "private.pem", &["password".into()]);
        assert!(reasons.iter().any(|r| r == "HasPrivateKey"), "{reasons:?}");
        assert!(reasons.iter().any(|r| r == "PasswordCracked: password"));
        let locked = inspect_private_keys(encrypted, "private.pem", &[]);
        assert!(locked.iter().any(|r| r == "EncryptedPrivateKey"));
        assert!(!locked.iter().any(|r| r == "HasPrivateKey"));
    }
}
