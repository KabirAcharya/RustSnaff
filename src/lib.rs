//! RustSnaff is an embeddable, asynchronous Snaffler-compatible scanner.
//!
//! Local paths and SMB targets share the same rule pipeline. Library calls do
//! not log, change process credentials, install signal handlers, or change the
//! process working directory. Supply a callback to stream structured events.
//!
//! ```no_run
//! use rustsnaff::{Scanner, ScanConfig, Target};
//! # async fn example() -> rustsnaff::Result<()> {
//! let scanner = Scanner::new(ScanConfig::default())?;
//! let report = scanner.scan(vec![Target::local("./documents")]).await?;
//! for finding in report.findings { println!("{}: {}", finding.rule.rule_name, finding.path); }
//! # Ok(()) }
//! ```

pub mod activity;
pub mod auth;
pub mod backend;
pub mod certificates;
pub mod config;
pub mod discovery;
pub mod error;
pub mod output;
mod queue;
pub mod rules;
mod runner;
pub mod scanner;
pub mod sccm;
pub mod security;

pub use activity::{Activity, ActivitySnapshot};
pub use backend::{Backend, Entry, EntryKind, Share, Target};
pub use config::{Config, ScanConfig};
pub use error::{Error, Result};
pub use runner::{run, run_with_activity};
pub use scanner::{
    DirectoryFinding, Finding, ScanEvent, ScanIssue, ScanReport, ScanStatistics, Scanner,
    ShareFinding, ShareRecord,
};
pub use security::{Ace, AceKind, Security, SecurityRead};
pub use tokio_util::sync::CancellationToken;
