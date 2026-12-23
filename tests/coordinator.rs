//! The scanner's coordinator finishes a scan of many hosts that fail the way a
//! domain's computers do: refusing, accepting and saying nothing, hanging up,
//! and names that do not resolve. Loopback only, so Linux only (other systems
//! answer on 127.0.0.1 alone).
#![cfg(target_os = "linux")]

use rustsnaff::auth::{AuthConfig, AuthMode};
use rustsnaff::backend::CompositeBackend;
use rustsnaff::backend::local::LocalBackend;
use rustsnaff::backend::smb::{SmbBackend, SmbOptions};
use rustsnaff::scanner::{ScanPlan, Scanner};
use rustsnaff::{Activity, CancellationToken, ScanConfig, ScanEvent, Target};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// 127.0.0.2..=11 accept and never answer; 127.0.0.12..=21 accept and hang up;
/// the rest of 127.0.0.0/8 refuses. Returns the port they share.
async fn servers() -> u16 {
    let first = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 2], 0)))
        .await
        .unwrap();
    let port = first.local_addr().unwrap().port();
    let mut listeners = vec![(first, true)];
    for i in 3..=21u8 {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, i], port)))
            .await
            .unwrap();
        listeners.push((listener, i <= 11));
    }
    for (listener, silent) in listeners {
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                if silent {
                    held.push(socket);
                }
            }
        });
    }
    port
}

/// A backend for loopback servers on `port`.
fn backend(port: u16, timeout: Duration) -> Arc<CompositeBackend> {
    let auth = AuthConfig {
        mode: AuthMode::Ntlm,
        username: Some("scanner".into()),
        domain: Some("EXAMPLE.TEST".into()),
        password: Some("synthetic".into()),
        ..AuthConfig::default()
    };
    let options = SmbOptions {
        port,
        timeout,
        ..SmbOptions::default()
    };
    Arc::new(CompositeBackend {
        local: LocalBackend,
        remote: Arc::new(SmbBackend::new(auth, options).unwrap()),
    })
}

/// Operations that need the same host at once, or after another gave up on
/// connecting to it, must not be handed its half-made connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operations_sharing_a_host_that_never_answers_all_time_out() {
    let port = servers().await;
    let config = ScanConfig {
        max_threads: 3,
        operation_timeout_secs: 5,
        ..ScanConfig::default()
    };
    let targets: Vec<Target> = (0..6)
        .map(|i| Target::smb("127.0.0.2", format!("share{i}"), "").unwrap())
        .collect();
    let report = Scanner::new(config)
        .unwrap()
        .with_backend(backend(port, Duration::from_millis(500)))
        .scan(targets.clone())
        .await
        .unwrap();
    assert_eq!(report.errors.len(), targets.len(), "{:?}", report.errors);
    for issue in &report.errors {
        assert!(issue.message.contains("timed out"), "{}", issue.message);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_of_failing_hosts_finishes() {
    let port = servers().await;
    let mut hosts: Vec<String> = (2..=40u8).map(|i| format!("127.0.0.{i}")).collect();
    hosts.extend((0..20).map(|i| format!("missing-{i}.invalid")));
    // Mixed, as a domain's computers come.
    hosts.sort_by_key(|host| host.len() % 7);
    // The stall this guards against came in roughly one scan in three.
    for round in 0..5 {
        let config = ScanConfig {
            max_threads: 20,
            operation_timeout_secs: 2,
            progress_interval_secs: 1,
            ..ScanConfig::default()
        };
        let activity = Activity::new();
        let scanner = Scanner::new(config)
            .unwrap()
            .with_backend(backend(port, Duration::from_secs(2)))
            .with_activity(activity.clone());
        // What a caller watching the scan sees while it runs.
        let watcher = {
            let activity = activity.clone();
            tokio::spawn(async move {
                let mut seen = Vec::new();
                loop {
                    let snapshot = activity.snapshot();
                    seen.extend(snapshot.oldest.into_iter().map(|o| o.step));
                    if snapshot.phase == "finished" {
                        return seen;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let plan = ScanPlan {
            hosts: hosts.clone(),
            targets: Vec::new(),
            dfs_aliases: Default::default(),
        };
        let issues = Arc::new(AtomicUsize::new(0));
        let counted = issues.clone();
        let scan = scanner.scan_plan(plan, CancellationToken::new(), move |event| {
            if let ScanEvent::Error(_) = event {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let report = tokio::time::timeout(Duration::from_secs(60), scan).await;
        let issues = issues.load(Ordering::SeqCst);
        assert!(
            report.is_ok(),
            "round {round}: the scan stalled after {issues} issues"
        );
        assert_eq!(issues, hosts.len(), "round {round}: every host fails");
        let steps = watcher.await.unwrap();
        assert!(
            steps
                .iter()
                .any(|step| step == "connecting" || step == "waiting for the server"),
            "round {round}: operations showed where they were: {steps:?}"
        );
        let last = activity.snapshot();
        assert_eq!((last.phase.as_str(), last.in_flight), ("finished", 0));
    }
}
