use rustsnaff::{
    ScanConfig, ScanEvent, Scanner, Target,
    certificates::inspect_private_keys,
    config::LogType,
    output::encode_event,
    rules::{EvaluationOptions, FileContext, RuleMatch, RuleSet, Triage},
    scanner::Finding,
};
use std::{
    hint::black_box,
    time::{Duration, Instant, SystemTime},
};

fn bench<F: FnMut()>(name: &str, iters: u64, mut f: F) {
    // Warmup
    f();
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let per_iter = elapsed.as_secs_f64() / iters as f64;
    println!(
        "{name:<40} total={:>8.2}ms  per_iter={:>9.3}ms  ({:>10.1} ops/s)",
        elapsed.as_secs_f64() * 1e3,
        per_iter * 1e3,
        1.0 / per_iter
    );
}

fn build_realistic_tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 40 directories x 250 files = 10,000 files
    let normal_exts = [
        "txt", "csv", "log", "md", "rs", "c", "h", "dat", "bak", "tmp",
    ];
    let discard_exts = [
        "png", "jpg", "gif", "bmp", "ico", "mp3", "mp4", "avi", "wav", "woff",
    ];
    let code_exts = [
        "config", "xml", "yaml", "json", "ps1", "py", "sh", "ini", "cs", "js",
    ];

    let benign_config = "setting_key = normal_value\n".repeat(120); // ~3.2 KB
    let secret_config = format!(
        "{}password = \"SuperSecretValue12345\"\n{}",
        "setting_key = normal_value\n".repeat(60),
        "other_setting = true\n".repeat(60),
    );

    for d in 0..40 {
        let sub = root.join(format!("dept_{:02}/project_{:02}", d / 4, d % 4));
        std::fs::create_dir_all(&sub).unwrap();
        for f in 0..250 {
            let idx = d * 250 + f;
            if f < 100 {
                let ext = discard_exts[idx % discard_exts.len()];
                std::fs::write(sub.join(format!("asset_{idx}.{ext}")), b"binarydata").unwrap();
            } else if f < 220 {
                let ext = normal_exts[idx % normal_exts.len()];
                std::fs::write(sub.join(format!("doc_{idx}.{ext}")), b"ordinary text").unwrap();
            } else if f < 248 {
                let ext = code_exts[idx % code_exts.len()];
                let body = if f == 247 {
                    secret_config.as_bytes()
                } else {
                    benign_config.as_bytes()
                };
                std::fs::write(sub.join(format!("app_{idx}.{ext}")), body).unwrap();
            } else if f == 248 {
                std::fs::write(sub.join("passwords.txt"), b"admin:hunter2").unwrap();
            } else {
                std::fs::write(sub.join(format!("vault_{idx}.kdbx")), b"kdbx").unwrap();
            }
        }
    }
    // Add a discarded directory with files inside that should be pruned
    let nm = root.join("webapp/node_modules/pkg");
    std::fs::create_dir_all(&nm).unwrap();
    for i in 0..50 {
        std::fs::write(nm.join(format!("index_{i}.js")), benign_config.as_bytes()).unwrap();
    }
    dir
}

fn main() {
    println!("=== RustSnaff Performance Benchmark ===\n");

    bench("ruleset_bundled_compile", 5, || {
        black_box(RuleSet::bundled().unwrap());
    });

    let rules = RuleSet::bundled().unwrap();
    let opts = EvaluationOptions {
        deadline: Some(Instant::now() + Duration::from_secs(3600)),
        ..EvaluationOptions::default()
    };

    let unmatched_paths: Vec<String> = (0..10_000)
        .map(|i| {
            let ext = [
                "txt", "csv", "log", "md", "rs", "docx", "xlsx", "pdf", "dat", "out",
            ][i % 10];
            format!(r"\\fileserver01.corp.local\shares\finance\2026\q1\report_{i:06}.{ext}")
        })
        .collect();

    bench("eval_file_meta_10k_unmatched", 5, || {
        let mut hits = 0usize;
        for p in &unmatched_paths {
            let ev = rules
                .evaluate_file(
                    FileContext {
                        path: p,
                        size: 4096,
                    },
                    None,
                    &opts,
                )
                .unwrap();
            if ev.needs_content || !ev.matches.is_empty() {
                hits += 1;
            }
        }
        black_box(hits);
    });

    let discarded_paths: Vec<String> = (0..10_000)
        .map(|i| {
            let ext = [
                "bmp", "gif", "ico", "jpg", "jpeg", "png", "tif", "mp3", "mp4", "wav",
            ][i % 10];
            format!(r"\\fileserver01.corp.local\shares\marketing\assets\img_{i:06}.{ext}")
        })
        .collect();

    bench("eval_file_meta_10k_discarded", 5, || {
        let mut discarded = 0usize;
        for p in &discarded_paths {
            let ev = rules
                .evaluate_file(
                    FileContext {
                        path: p,
                        size: 4096,
                    },
                    None,
                    &opts,
                )
                .unwrap();
            if ev.discarded {
                discarded += 1;
            }
        }
        black_box(discarded);
    });

    let relay_paths: Vec<String> = (0..10_000)
        .map(|i| {
            let name = [
                "web.config",
                "deploy.ps1",
                "settings.yaml",
                "app.py",
                "passwords.txt",
                "id_rsa",
                "backup.kdbx",
                "cert.pfx",
                "server.xml",
                "script.sh",
            ][i % 10];
            format!(r"\\fileserver01.corp.local\shares\it\ops_{i:06}\{name}")
        })
        .collect();

    bench("eval_file_meta_10k_relay_match", 5, || {
        let mut interesting = 0usize;
        for p in &relay_paths {
            let ev = rules
                .evaluate_file(
                    FileContext {
                        path: p,
                        size: 4096,
                    },
                    None,
                    &opts,
                )
                .unwrap();
            if ev.needs_content || !ev.matches.is_empty() {
                interesting += 1;
            }
        }
        black_box(interesting);
    });

    let dir_paths: Vec<String> = (0..10_000)
        .map(|i| match i % 5 {
            0 => format!(r"\\srv\c$\Windows\System32\drivers\sub_{i}"),
            1 => format!(r"\\srv\dev\app_{i}\node_modules\lodash"),
            _ => format!(r"\\srv\shares\department_{}\project_{i}", i % 20),
        })
        .collect();

    bench("eval_dir_10k", 5, || {
        let mut discarded = 0usize;
        for p in &dir_paths {
            let ev = rules.evaluate_directory(p, &opts).unwrap();
            if ev.discarded {
                discarded += 1;
            }
        }
        black_box(discarded);
    });

    // Content evaluation benchmarks: 64 KiB files across multiple relayed extensions
    let benign_64k =
        "configuration_item_alpha = \"example_value_without_any_secrets_here_123456\"\n"
            .repeat(860)
            .into_bytes();
    let mut secret_64k = benign_64k.clone();
    secret_64k.extend_from_slice(b"\npassword = \"MySuperSecretPass123!\"\n");

    let content_files = [
        r"\\srv\share\app.config",
        r"\\srv\share\web.xml",
        r"\\srv\share\deploy.ps1",
        r"\\srv\share\Program.cs",
        r"\\srv\share\script.sh",
    ];

    bench("eval_content_500x64k_benign", 3, || {
        let mut total = 0usize;
        for i in 0..500 {
            let path = content_files[i % content_files.len()];
            let ev = rules
                .evaluate_file(
                    FileContext {
                        path,
                        size: benign_64k.len() as u64,
                    },
                    Some(&benign_64k),
                    &opts,
                )
                .unwrap();
            total += ev.matches.len();
        }
        black_box(total);
    });

    bench("eval_content_500x64k_matched", 3, || {
        let mut total = 0usize;
        for i in 0..500 {
            let path = content_files[i % content_files.len()];
            let ev = rules
                .evaluate_file(
                    FileContext {
                        path,
                        size: secret_64k.len() as u64,
                    },
                    Some(&secret_64k),
                    &opts,
                )
                .unwrap();
            total += ev.matches.len();
        }
        black_box(total);
    });

    // Certificate inspection negative case (256KB non-cert data)
    let random_256k: Vec<u8> = (0..262_144).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
    bench("cert_inspect_200x256k_noncert", 5, || {
        let mut count = 0usize;
        for _ in 0..200 {
            count += inspect_private_keys(&random_256k, "dummy.pfx", &opts.cert_passwords).len();
        }
        black_box(count);
    });

    // Output encoding 10k events
    let sample_event = ScanEvent::Finding(Finding {
        path: Target::smb(
            "fileserver01.corp.local",
            "shares",
            r"finance\2026\web.config",
        )
        .unwrap(),
        physical_path: None,
        size: 12345,
        modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
        readable: true,
        rule: RuleMatch {
            rule_name: "KeepPassOrKeyInCode".into(),
            triage: Triage::Red,
            matched_pattern: r#"passw?o?r?d\s*=\s*['"][^'"]...."#.into(),
            context: "setting=1\npassword = \"SuperSecret123\"\nother=2".into(),
        },
        copied_to: None,
        security: None,
    });
    bench("output_encode_10k_plain", 5, || {
        let mut bytes = 0usize;
        for _ in 0..10_000 {
            bytes += encode_event(&sample_event, LogType::Plain, false, ' ')
                .unwrap()
                .len();
        }
        black_box(bytes);
    });
    bench("output_encode_10k_tsv", 5, || {
        let mut bytes = 0usize;
        for _ in 0..10_000 {
            bytes += encode_event(&sample_event, LogType::Plain, true, '\t')
                .unwrap()
                .len();
        }
        black_box(bytes);
    });
    bench("output_encode_10k_json", 5, || {
        let mut bytes = 0usize;
        for _ in 0..10_000 {
            bytes += encode_event(&sample_event, LogType::Json, false, ' ')
                .unwrap()
                .len();
        }
        black_box(bytes);
    });

    // End-to-end local scan of 10,000 files
    let tree = build_realistic_tree();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let scanner = Scanner::new(ScanConfig {
        collect_findings: false,
        ..ScanConfig::default()
    })
    .unwrap();
    let target = Target::local(tree.path());

    bench("local_scan_10k_files_e2e", 3, || {
        let report = rt.block_on(scanner.scan(vec![target.clone()])).unwrap();
        assert_eq!(report.statistics.files, 10_000);
        assert!(report.statistics.findings >= 120);
        black_box(report.statistics);
    });
}
