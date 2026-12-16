//! Kerberos KDC discovery is synchronous and runs inside a scan's async jobs.
//! It must not block on the caller's runtime. A nested `Handle::block_on` on
//! the thread that runs `Runtime::block_on` shares that thread's parker, so it
//! swallows wake-ups meant for the scheduler. The scheduler's jobs then wait
//! for an unrelated timer (the progress report) before they are polled again.
#![cfg(all(unix, not(target_os = "macos"), not(target_os = "ios")))]

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use futures::FutureExt;
use futures::stream::{FuturesUnordered, StreamExt};

/// A DNS server on loopback that answers every query with NXDOMAIN after `delay`.
fn slow_dns(delay: Duration) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind DNS stub");
    let address = socket.local_addr().expect("DNS stub address");
    std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
            let query = &buffer[..length];
            // The question: QNAME labels from offset 12, then QTYPE and QCLASS.
            let mut end = 12;
            while end < query.len() && query[end] != 0 {
                end += 1 + usize::from(query[end]);
            }
            end += 5;
            if end > query.len() {
                continue;
            }
            std::thread::sleep(delay);
            let mut reply = Vec::with_capacity(end);
            reply.extend_from_slice(&query[..2]); // ID
            reply.extend_from_slice(&[0x81, 0x83]); // response, recursion, NXDOMAIN
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // one question
            reply.extend_from_slice(&query[12..end]);
            let _ = socket.send_to(&reply, peer);
        }
    });
    address
}

#[test]
fn kdc_lookup_does_not_stall_other_jobs() {
    let dns = slow_dns(Duration::from_millis(200));
    // SAFETY: this binary's only test sets these before it starts any thread
    // that reads the environment.
    unsafe {
        std::env::set_var("SSPI_DNS_URL", format!("udp://{dns}"));
        std::env::set_var("KRB5_CONFIG", "/nonexistent/krb5.conf");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let started = Instant::now();
    runtime.block_on(async {
        // Like the scanner: one task polls every job, beside a distant
        // progress tick.
        let mut progress = tokio::time::interval(Duration::from_secs(20));
        progress.tick().await;
        let mut jobs = FuturesUnordered::new();
        // A sign-in that looks its KDC up, then carries on.
        jobs.push(
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = sspi::detect_kdc_urls("rustsnaff-stall.test");
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            .boxed(),
        );
        // Sign-ins part-way through, woken while the lookup runs.
        for step in 0..3u64 {
            jobs.push(
                async move {
                    for _ in 0..40 {
                        tokio::time::sleep(Duration::from_millis(25 + step)).await;
                    }
                }
                .boxed(),
            );
        }
        // Hosts that never answer, timing out after the lookup.
        for _ in 0..16 {
            jobs.push(
                async {
                    let never = std::future::pending::<()>();
                    let _ = tokio::time::timeout(Duration::from_millis(1500), never).await;
                }
                .boxed(),
            );
        }
        loop {
            tokio::select! {
                biased;
                done = jobs.next() => if done.is_none() { break },
                _ = progress.tick() => panic!("jobs waited for the progress tick"),
            }
        }
    });
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "jobs took {:?}",
        started.elapsed()
    );
}
