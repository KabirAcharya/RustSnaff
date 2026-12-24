//! Opt-in interoperability tests against the disposable Samba AD fixture.
//!
//! These are ignored by ordinary `cargo test`. Run
//! `python3 test-support/samba/run.py up` then `... run.py test`.
//! Selecting ignored tests without the fixture fails instead of silently passing.

use std::{path::PathBuf, time::Duration};

use rustsnaff::{
    auth::{AuthConfig, AuthMode},
    backend::{
        Backend, EntryKind, Target,
        smb::{SmbBackend, SmbOptions},
    },
    discovery::{DiscoveryOptions, discover},
};
use serde::Deserialize;

const EXPECTED: &[u8] = b"rustsnaff integration fixture\n";

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
    domain: String,
    netbios_domain: String,
    nt_hash: String,
    aes_key: String,
}

struct Fixture {
    root: PathBuf,
    credentials: Credentials,
    host: String,
    smb_port: u16,
    kdc: String,
    ldap_url: String,
    ldaps_url: String,
    guest_host: String,
    guest_port: u16,
}

impl Fixture {
    fn load() -> Self {
        assert_eq!(
            std::env::var("RUSTSNAFF_LIVE").as_deref(),
            Ok("1"),
            "live tests require RUSTSNAFF_LIVE=1 and the isolated fixture"
        );
        let root = std::env::var_os("RUSTSNAFF_FIXTURES")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("test-support/samba/artifacts"));
        let credentials = serde_json::from_slice(
            &std::fs::read(root.join("credentials.json"))
                .expect("fixture credentials.json missing; run the fixture first"),
        )
        .expect("valid fixture credentials");
        Self {
            root,
            credentials,
            host: std::env::var("RUSTSNAFF_TEST_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            smb_port: std::env::var("RUSTSNAFF_TEST_SMB_PORT")
                .map(|v| v.parse().expect("numeric SMB port"))
                .unwrap_or(1445),
            kdc: std::env::var("RUSTSNAFF_TEST_KDC")
                .unwrap_or_else(|_| "tcp://127.0.0.1:1088".into()),
            ldap_url: std::env::var("RUSTSNAFF_TEST_LDAP_URL")
                .unwrap_or_else(|_| "ldap://127.0.0.1:1389".into()),
            ldaps_url: std::env::var("RUSTSNAFF_TEST_LDAPS_URL")
                .unwrap_or_else(|_| "ldaps://127.0.0.1:1636".into()),
            guest_host: std::env::var("RUSTSNAFF_TEST_GUEST_HOST")
                .unwrap_or_else(|_| "127.0.0.1".into()),
            guest_port: std::env::var("RUSTSNAFF_TEST_GUEST_PORT")
                .map(|v| v.parse().expect("numeric guest SMB port"))
                .unwrap_or(1446),
        }
    }

    fn auth(&self, kind: &str) -> AuthConfig {
        let c = &self.credentials;
        let mut auth = AuthConfig {
            username: Some(c.username.clone()),
            domain: Some(c.domain.clone()),
            kdc: Some(self.kdc.clone()),
            ..Default::default()
        };
        match kind {
            "ntlm_password" => {
                auth.mode = AuthMode::Ntlm;
                auth.domain = Some(c.netbios_domain.clone());
                auth.password = Some(c.password.clone());
            }
            "ntlm_hash" => {
                auth.mode = AuthMode::Ntlm;
                auth.domain = Some(c.netbios_domain.clone());
                auth.nt_hash = Some(c.nt_hash.clone());
            }
            "kerberos_password" => {
                auth.mode = AuthMode::Kerberos;
                auth.password = Some(c.password.clone());
            }
            "kerberos_aes" => {
                auth.mode = AuthMode::Kerberos;
                auth.aes_key = Some(c.aes_key.clone());
            }
            "kerberos_keytab" => {
                auth.mode = AuthMode::Kerberos;
                auth.keytab = Some(self.root.join("scanner.keytab"));
            }
            "kerberos_ccache" => {
                auth.mode = AuthMode::Kerberos;
                auth.ccache = Some(self.root.join("scanner.ccache"));
            }
            "kerberos_pkinit" => {
                auth.mode = AuthMode::Kerberos;
                auth.pkinit_pfx = Some(self.root.join("pkinit.pfx"));
                auth.pkinit_password = Some("Pkinit-Test-Only!2026".into());
                auth.pkinit_ca = Some(self.root.join("ca.pem"));
            }
            _ => panic!("unknown fixture authentication kind"),
        }
        auth
    }

    fn smb(&self, auth: AuthConfig, encryption: bool) -> SmbBackend {
        SmbBackend::new(
            auth,
            SmbOptions {
                port: self.smb_port,
                timeout: Duration::from_secs(15),
                require_encryption: encryption,
                ..Default::default()
            },
        )
        .expect("construct native SMB backend")
    }
}

async fn verify_smb(kind: &str) {
    let fixture = Fixture::load();
    for encrypted in [false, true] {
        let backend = fixture.smb(fixture.auth(kind), encrypted);
        let shares = backend
            .shares(&fixture.host)
            .await
            .expect("srvsvc share enumeration");
        assert!(shares.iter().any(|s| s.name == "fixture" && s.is_disk()));
        assert!(shares.iter().any(|s| s.name == "encrypted" && s.is_disk()));
        let share = if encrypted { "encrypted" } else { "fixture" };
        let root = Target::smb(&fixture.host, share, "").unwrap();
        let entries = backend.read_dir(&root).await.expect("read share root");
        assert!(
            entries
                .iter()
                .any(|e| e.target.file_name() == "fixture.txt" && e.kind == EntryKind::File)
        );
        assert!(
            entries
                .iter()
                .any(|e| e.target.file_name() == "nested" && e.kind == EntryKind::Directory)
        );
        let file = root.join("fixture.txt").unwrap();
        let metadata = backend.metadata(&file).await.expect("stat file");
        assert_eq!(metadata.kind, EntryKind::File);
        assert_eq!(metadata.len, EXPECTED.len() as u64);
        assert!(backend.can_read(&file).await.expect("read access check"));
        assert_eq!(
            backend
                .read_file(&file, 1024)
                .await
                .expect("read signed/encrypted file"),
            EXPECTED
        );
        assert!(
            backend.read_file(&file, 4).await.is_err(),
            "server file size must not bypass client read limit"
        );
        let empty = Target::smb(&fixture.host, "empty", "").unwrap();
        assert!(
            backend
                .read_dir(&empty)
                .await
                .expect("empty share")
                .is_empty()
        );
    }
}

async fn verify_ldap(kind: &str) {
    let fixture = Fixture::load();
    // A strong-auth-required DC exercises SASL sealing without TLS, STARTTLS
    // with channel binding, and LDAPS with channel binding independently.
    for (url, start_tls) in [
        (fixture.ldap_url.as_str(), false),
        (fixture.ldap_url.as_str(), true),
        (fixture.ldaps_url.as_str(), false),
    ] {
        let options = DiscoveryOptions {
            domain: Some(fixture.credentials.domain.clone()),
            controller: Some(fixture.host.clone()),
            ldap_url: Some(url.into()),
            start_tls,
            tls_ca_cert: Some(fixture.root.join("ca.pem")),
            stale_computer_months: None,
            user_rules: true,
            dfs: true,
            page_size: 2,
            timeout_secs: 15,
            ..Default::default()
        };
        let directory = discover(&options, &fixture.auth(kind))
            .await
            .unwrap_or_else(|e| panic!("{kind} against {url}, StartTLS={start_tls}: {e}"));
        assert!(
            directory
                .computers
                .iter()
                .any(|c| c.eq_ignore_ascii_case("dc.rustsnaff.test")),
            "expected fixture DC, found {:?}",
            directory.computers
        );
        assert!(
            directory
                .user_names
                .iter()
                .any(|u| u.eq_ignore_ascii_case("svc_backup")),
            "expected service account rule word, found {:?}",
            directory.user_names
        );
        assert!(
            directory.dfs_targets.iter().any(|target| {
                target
                    .namespace
                    .eq_ignore_ascii_case(r"\\RUSTSNAFF.TEST\fixture\documents")
                    && target.target == r"\\127.0.0.1\fixture\nested"
            }),
            "DFSv2 discovery must retain target subdirectories: {:?}",
            directory.dfs_targets
        );
    }
}

macro_rules! authentication_tests {
    ($(($smb:ident, $ldap:ident, $kind:literal)),+ $(,)?) => {$ (
        #[tokio::test]
        #[ignore = "requires isolated Samba fixture; see test-support/samba/run.py"]
        async fn $smb() {
            tokio::time::timeout(Duration::from_secs(120), verify_smb($kind))
                .await.expect("SMB test must complete without hanging");
        }

        #[tokio::test]
        #[ignore = "requires isolated Samba fixture; see test-support/samba/run.py"]
        async fn $ldap() {
            tokio::time::timeout(Duration::from_secs(120), verify_ldap($kind))
                .await.expect("LDAP test must complete without hanging");
        }
    )+};
}

authentication_tests! {
    (smb_ntlm_password, ldap_ntlm_password, "ntlm_password"),
    (smb_ntlm_hash, ldap_ntlm_hash, "ntlm_hash"),
    (smb_kerberos_password, ldap_kerberos_password, "kerberos_password"),
    (smb_kerberos_aes, ldap_kerberos_aes, "kerberos_aes"),
    (smb_kerberos_keytab, ldap_kerberos_keytab, "kerberos_keytab"),
    (smb_kerberos_ccache, ldap_kerberos_ccache, "kerberos_ccache"),
    (smb_kerberos_pkinit, ldap_kerberos_pkinit, "kerberos_pkinit"),
}

async fn verify_dfs_referral(kind: &str) {
    let fixture = Fixture::load();
    let backend = fixture.smb(fixture.auth(kind), false);
    let directory = Target::smb(&fixture.host, "dfs", "documents").unwrap();
    let file = directory.join("secrets.config").unwrap();
    assert_eq!(
        backend
            .read_file(&file, 1024)
            .await
            .expect("follow native SMB DFS referral"),
        b"password=synthetic-test-credential\n"
    );
    let entries = backend
        .read_dir(&directory)
        .await
        .expect("list referred directory");
    assert!(
        entries
            .iter()
            .any(|entry| entry.target.file_name() == "secrets.config")
    );
    assert_eq!(
        backend
            .metadata(&file)
            .await
            .expect("stat referred file")
            .len,
        35
    );
}

#[tokio::test]
#[ignore = "requires isolated Samba DFS fixture"]
async fn smb_dfs_referral_ntlm() {
    tokio::time::timeout(
        Duration::from_secs(60),
        verify_dfs_referral("ntlm_password"),
    )
    .await
    .expect("DFS referral must terminate");
}

#[tokio::test]
#[ignore = "requires isolated Samba DFS fixture"]
async fn smb_dfs_referral_kerberos() {
    tokio::time::timeout(
        Duration::from_secs(60),
        verify_dfs_referral("kerberos_password"),
    )
    .await
    .expect("DFS referral must terminate");
}

#[tokio::test]
#[ignore = "requires isolated Samba fixture"]
async fn kerberos_final_session_setup_signature_tampering_is_rejected() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    let fixture = Fixture::load();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let changed = Arc::new(AtomicBool::new(false));
    let proxy_changed = changed.clone();
    let host = fixture.host.clone();
    let upstream_port = fixture.smb_port;
    let proxy = tokio::spawn(async move {
        let (downstream, _) = listener.accept().await?;
        let upstream = TcpStream::connect((host.as_str(), upstream_port)).await?;
        let (mut client_read, mut client_write) = downstream.into_split();
        let (mut server_read, mut server_write) = upstream.into_split();
        let outgoing = async {
            tokio::io::copy(&mut client_read, &mut server_write).await?;
            Ok::<_, std::io::Error>(())
        };
        let incoming = async {
            loop {
                let mut header = [0u8; 4];
                if let Err(error) = server_read.read_exact(&mut header).await {
                    if error.kind() == std::io::ErrorKind::UnexpectedEof {
                        return Ok::<_, std::io::Error>(());
                    }
                    return Err(error);
                }
                let length = u32::from_be_bytes(header) as usize;
                if length > 16 * 1024 * 1024 {
                    return Err(std::io::Error::other("oversized fixture NBSS response"));
                }
                let mut frame = vec![0; length];
                server_read.read_exact(&mut frame).await?;
                // NBSS payload starts with the 64-byte SMB2 header. Alter only
                // a signed, successful SESSION_SETUP response, leaving its
                // AP-REP payload intact so the client can derive the key.
                if frame.len() >= 64
                    && frame.starts_with(b"\xfeSMB")
                    && u16::from_le_bytes([frame[12], frame[13]]) == 1
                    && frame[8..12] == [0, 0, 0, 0]
                    && (frame[16] & 0x08) != 0
                    && !proxy_changed.swap(true, Ordering::SeqCst)
                {
                    frame[48] ^= 1;
                }
                client_write.write_all(&header).await?;
                client_write.write_all(&frame).await?;
            }
        };
        tokio::try_join!(outgoing, incoming)?;
        Ok::<_, std::io::Error>(())
    });
    let backend = SmbBackend::new(
        fixture.auth("kerberos_password"),
        SmbOptions {
            port,
            timeout: Duration::from_secs(15),
            ..Default::default()
        },
    )
    .unwrap();
    let file = Target::smb(&fixture.host, "fixture", "fixture.txt").unwrap();
    let result =
        tokio::time::timeout(Duration::from_secs(30), backend.read_file(&file, 1024)).await;
    proxy.abort();
    assert!(
        changed.load(Ordering::SeqCst),
        "proxy must actually modify the successful signed setup response"
    );
    let error = result
        .expect("tampered setup must finish")
        .expect_err("tampered session setup signature must fail");
    assert!(
        error.to_string().to_lowercase().contains("signature"),
        "expected signature verification failure, got {error}"
    );
}

#[tokio::test]
#[ignore = "requires isolated Samba fixture"]
async fn a_host_that_turns_away_the_kerberos_ticket_is_read_over_ntlm() {
    // The fixture registers this address's SPN on another account: the KDC
    // issues tickets the server cannot accept, as for a Windows host with a
    // stale machine key or a duplicate SPN. Windows' Negotiate then uses NTLM.
    let fixture = Fixture::load();
    let host = std::env::var("RUSTSNAFF_TEST_MISKEYED_HOST").unwrap_or_else(|_| "127.0.0.2".into());
    let root = Target::smb(&host, "fixture", "").unwrap();

    let kerberos_only = fixture.smb(fixture.auth("kerberos_password"), false);
    let refused = tokio::time::timeout(Duration::from_secs(60), kerberos_only.read_dir(&root))
        .await
        .expect("Kerberos-only listing must finish");
    assert!(
        refused.is_err(),
        "the fixture's host accepted the miskeyed ticket, so this test cannot reach the fallback"
    );

    let mut auth = fixture.auth("kerberos_password");
    auth.mode = AuthMode::Auto;
    let backend = fixture.smb(auth, false);
    let entries = tokio::time::timeout(Duration::from_secs(60), backend.read_dir(&root))
        .await
        .expect("listing must finish")
        .expect("listed over NTLM after the host turned away Kerberos");
    assert!(
        entries
            .iter()
            .any(|e| e.target.file_name() == "fixture.txt")
    );
    // The host stays on NTLM for later connections.
    backend.release(&host).await;
    let file = root.join("fixture.txt").unwrap();
    assert_eq!(
        backend
            .read_file(&file, 1024)
            .await
            .expect("read over NTLM"),
        EXPECTED
    );
}

#[tokio::test]
#[ignore = "requires isolated Samba fixture"]
async fn authentication_failure_does_not_fall_back_to_anonymous() {
    let fixture = Fixture::load();
    let mut auth = fixture.auth("ntlm_password");
    auth.password = Some("this-password-is-deliberately-wrong".into());
    let backend = fixture.smb(auth, false);
    let file = Target::smb(&fixture.host, "fixture", "fixture.txt").unwrap();
    let error = tokio::time::timeout(Duration::from_secs(30), backend.read_file(&file, 1024))
        .await
        .expect("bad credentials must time out")
        .expect_err("bad credentials must fail");
    assert!(
        !error
            .to_string()
            .contains("this-password-is-deliberately-wrong")
    );
}

#[tokio::test]
#[ignore = "requires isolated Samba fixture"]
async fn untrusted_ldap_certificate_is_rejected() {
    let fixture = Fixture::load();
    let options = DiscoveryOptions {
        domain: Some(fixture.credentials.domain.clone()),
        ldap_url: Some(fixture.ldaps_url.clone()),
        timeout_secs: 10,
        ..Default::default()
    };
    assert!(
        discover(&options, &fixture.auth("ntlm_password"))
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "requires isolated Samba PKINIT fixture"]
async fn pkinit_untrusted_kdc_certificate_is_rejected() {
    let fixture = Fixture::load();
    let mut auth = fixture.auth("kerberos_pkinit");
    auth.pkinit_ca = Some(fixture.root.join("untrusted-ca.pem"));
    let backend = fixture.smb(auth, false);
    let file = Target::smb(&fixture.host, "fixture", "fixture.txt").unwrap();
    let error = tokio::time::timeout(Duration::from_secs(30), backend.read_file(&file, 1024))
        .await
        .expect("untrusted KDC must not hang")
        .expect_err("untrusted KDC CA must fail");
    let message = error.to_string().to_lowercase();
    assert!(
        message.contains("certificate") || message.contains("trust") || message.contains("issuer"),
        "expected certificate trust error, not an unrelated authentication failure: {error}"
    );
}

#[tokio::test]
#[ignore = "requires isolated Samba fixture"]
async fn smb_backend_runs_through_public_scanner_and_bundled_rules() {
    let fixture = Fixture::load();
    let backend = std::sync::Arc::new(fixture.smb(fixture.auth("ntlm_password"), false));
    let scanner = rustsnaff::Scanner::new(rustsnaff::config::ScanConfig {
        max_threads: 2,
        ..Default::default()
    })
    .unwrap()
    .with_backend(backend.clone());
    let report = tokio::time::timeout(
        Duration::from_secs(30),
        scanner.scan(vec![Target::smb(&fixture.host, "fixture", "").unwrap()]),
    )
    .await
    .expect("public SMB scan must finish")
    .expect("scan fixture");
    assert!(
        report.errors.is_empty(),
        "remote scan errors: {:?}",
        report.errors
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.path.file_name() == "id_rsa" && finding.readable)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.path.file_name() == "secrets.config")
    );
    backend.close().await.expect("close SMB sessions");
}

#[tokio::test]
#[ignore = "requires isolated Samba fixture"]
async fn public_run_configures_native_smb_and_finishes_once() {
    let fixture = Fixture::load();
    let config = rustsnaff::Config {
        path_targets: vec![format!("smb://{}/fixture", fixture.host)],
        smb_port: fixture.smb_port,
        collect_findings: true,
        collect_security: true,
        max_threads: 2,
        ..Default::default()
    };
    let mut finished = 0;
    let mut callback_errors = Vec::new();
    let mut shares = Vec::new();
    let report = tokio::time::timeout(
        Duration::from_secs(30),
        rustsnaff::run(
            config,
            fixture.auth("ntlm_password"),
            rustsnaff::CancellationToken::new(),
            |event| match event {
                rustsnaff::ScanEvent::Finished(_) => finished += 1,
                rustsnaff::ScanEvent::Error(issue) => callback_errors.push(issue),
                rustsnaff::ScanEvent::ShareRecord(share) => shares.push(share),
                _ => {}
            },
        ),
    )
    .await
    .expect("configured native run must finish")
    .expect("run native SMB scan");
    assert_eq!(
        finished, 1,
        "runner must emit one completion after session teardown"
    );
    assert!(
        callback_errors.is_empty(),
        "callback errors, including shutdown: {callback_errors:?}"
    );
    assert!(
        report.errors.is_empty(),
        "configured scan errors: {:?}",
        report.errors
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.path.file_name() == "id_rsa")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.path.file_name() == "secrets.config")
    );
    // Samba made up every owner and access list, so only their presence and
    // form are known.
    assert_eq!(shares.len(), 1, "{shares:?}");
    assert_eq!(shares[0].share, "fixture");
    let reads = report.findings.iter().map(|f| f.security.as_ref());
    for read in reads.chain([Some(&shares[0].security)]) {
        let security = read
            .and_then(rustsnaff::SecurityRead::security)
            .unwrap_or_else(|| panic!("permissions missing: {read:?}"));
        let owner = security.owner.as_deref().expect("owner");
        assert!(owner.starts_with("S-1-"), "{owner}");
        assert!(!security.null_dacl && !security.aces.is_empty());
        assert!(security.aces.iter().all(|ace| ace.sid.starts_with("S-1-")));
    }
}

#[tokio::test]
#[ignore = "requires isolated Samba DFS fixture"]
async fn smb_dfs_root_scan_follows_referred_directories_and_deduplicates_cycles() {
    let fixture = Fixture::load();
    let backend = std::sync::Arc::new(fixture.smb(fixture.auth("ntlm_password"), false));
    let scanner = rustsnaff::Scanner::new(rustsnaff::config::ScanConfig {
        max_threads: 1,
        max_tree_queue: 1,
        max_file_queue: 1,
        ..Default::default()
    })
    .unwrap()
    .with_backend(backend.clone());
    let report = tokio::time::timeout(
        Duration::from_secs(30),
        scanner.scan(vec![Target::smb(&fixture.host, "dfs", "").unwrap()]),
    )
    .await
    .expect("DFS root traversal must finish")
    .expect("scan DFS namespace root");
    assert!(
        report.errors.is_empty(),
        "DFS namespace scan errors: {:?}",
        report.errors
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.path.file_name() == "secrets.config"),
        "walker must visit the documents referral target instead of skipping it as an ordinary symlink"
    );
    assert_eq!(
        report.statistics.files, 1,
        "a referral cycle must not enumerate the same physical file again"
    );
    backend.close().await.expect("close SMB sessions");
}

#[tokio::test]
#[ignore = "requires isolated Samba guest fixture"]
async fn anonymous_smb_requires_explicit_unsigned_guest_opt_in() {
    let fixture = Fixture::load();
    let file = Target::smb(&fixture.guest_host, "fixture", "fixture.txt").unwrap();
    for allow_unsigned_guest in [false, true] {
        let backend = SmbBackend::new(
            AuthConfig {
                mode: AuthMode::Anonymous,
                ..Default::default()
            },
            SmbOptions {
                port: fixture.guest_port,
                timeout: Duration::from_secs(15),
                allow_unsigned_guest,
                ..Default::default()
            },
        )
        .expect("anonymous configuration");
        let result = tokio::time::timeout(Duration::from_secs(30), backend.read_file(&file, 1024))
            .await
            .expect("anonymous attempt must finish");
        if allow_unsigned_guest {
            assert_eq!(result.expect("explicit guest access"), EXPECTED);
        } else {
            assert!(
                result.is_err(),
                "unsigned guest sessions must require opt-in"
            );
        }
    }
}
