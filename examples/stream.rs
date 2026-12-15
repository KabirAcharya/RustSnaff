//! Run with `cargo run --example stream -- /path/to/scan`.
use rustsnaff::{CancellationToken, ScanConfig, ScanEvent, Scanner, Target};

#[tokio::main]
async fn main() -> rustsnaff::Result<()> {
    let path = std::env::args_os().nth(1).unwrap_or_else(|| ".".into());
    let scanner = Scanner::new(ScanConfig {
        collect_findings: false,
        ..Default::default()
    })?;
    let report = scanner
        .scan_with_cancel(
            vec![Target::local(path)],
            CancellationToken::new(),
            |event| {
                if let ScanEvent::Finding(finding) = event {
                    println!(
                        "{} {} {}",
                        finding.rule.triage, finding.rule.rule_name, finding.path
                    );
                }
            },
        )
        .await?;
    eprintln!(
        "Scanned {} files; {} findings; {} errors",
        report.statistics.files, report.statistics.findings, report.statistics.errors
    );
    Ok(())
}
