//! Snaffler-compatible TOML configuration and independently usable scan options.

use crate::{
    auth::AuthConfig,
    error::{Error, Result},
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Scan settings contain no credentials or process-global state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase", deny_unknown_fields)]
pub struct ScanConfig {
    #[serde(alias = "max_threads")]
    pub max_threads: usize,
    #[serde(alias = "share_threads")]
    pub share_threads: usize,
    #[serde(alias = "tree_threads")]
    pub tree_threads: usize,
    #[serde(alias = "file_threads")]
    pub file_threads: usize,
    #[serde(alias = "max_file_queue")]
    pub max_file_queue: usize,
    #[serde(alias = "max_tree_queue")]
    pub max_tree_queue: usize,
    #[serde(alias = "max_share_queue")]
    pub max_share_queue: usize,
    #[serde(alias = "interest_level")]
    pub interest_level: u8,
    #[serde(alias = "max_size_to_grep")]
    pub max_size_to_grep: u64,
    #[serde(alias = "max_size_to_snaffle")]
    pub max_size_to_snaffle: u64,
    #[serde(alias = "match_context_bytes")]
    pub match_context_bytes: usize,
    #[serde(alias = "snaffle")]
    pub snaffle: bool,
    #[serde(alias = "snaffle_path")]
    pub snaffle_path: Option<PathBuf>,
    #[serde(alias = "cert_passwords")]
    pub cert_passwords: Vec<String>,
    #[serde(alias = "scan_sysvol")]
    pub scan_sysvol: bool,
    #[serde(alias = "scan_netlogon")]
    pub scan_netlogon: bool,
    #[serde(alias = "scan_found_shares")]
    pub scan_found_shares: bool,
    #[serde(alias = "log_denied_shares")]
    pub log_denied_shares: bool,
    /// Read the owner and access list of every share visited and of every file
    /// and directory found, and report each share as a `ScanEvent::ShareRecord`.
    #[serde(alias = "collect_security")]
    pub collect_security: bool,
    #[serde(alias = "operation_timeout_secs")]
    pub operation_timeout_secs: u64,
    #[serde(alias = "collect_findings")]
    pub collect_findings: bool,
    #[serde(alias = "max_depth")]
    pub max_depth: usize,
    #[serde(alias = "max_pending_disk_bytes")]
    pub max_pending_disk_bytes: u64,
    #[serde(alias = "excluded_paths")]
    pub excluded_paths: Vec<PathBuf>,
    #[serde(alias = "progress_interval_secs")]
    pub progress_interval_secs: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_threads: 60,
            share_threads: 0,
            tree_threads: 0,
            file_threads: 0,
            max_file_queue: 200_000,
            max_tree_queue: 0,
            max_share_queue: 0,
            interest_level: 0,
            max_size_to_grep: 1_000_000,
            max_size_to_snaffle: 10_000_000,
            match_context_bytes: 200,
            snaffle: false,
            snaffle_path: None,
            cert_passwords: default_cert_passwords(),
            scan_sysvol: true,
            scan_netlogon: true,
            scan_found_shares: true,
            log_denied_shares: false,
            collect_security: false,
            operation_timeout_secs: 30,
            collect_findings: true,
            max_depth: 0,
            max_pending_disk_bytes: 1_073_741_824,
            excluded_paths: Vec::new(),
            progress_interval_secs: 300,
        }
    }
}

impl ScanConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_threads == 0 {
            return Err(Error::Config("MaxThreads must be at least 1".into()));
        }
        if self.interest_level > 3 {
            return Err(Error::Config(
                "InterestLevel must be between 0 and 3".into(),
            ));
        }
        if self.operation_timeout_secs == 0 {
            return Err(Error::Config(
                "OperationTimeoutSecs must be positive".into(),
            ));
        }
        if self.progress_interval_secs == 0 {
            return Err(Error::Config(
                "ProgressIntervalSecs must be positive".into(),
            ));
        }
        for (name, seconds) in [
            ("OperationTimeoutSecs", self.operation_timeout_secs),
            ("ProgressIntervalSecs", self.progress_interval_secs),
        ] {
            if std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(seconds))
                .is_none()
            {
                return Err(Error::Config(format!(
                    "{name} exceeds the platform's timer range"
                )));
            }
        }
        if self.max_pending_disk_bytes == 0 {
            return Err(Error::Config("MaxPendingDiskBytes must be positive".into()));
        }
        if self.snaffle
            && self
                .snaffle_path
                .as_ref()
                .is_none_or(|p| p.as_os_str().is_empty())
        {
            return Err(Error::Config(
                "Snaffle requires a nonempty SnafflePath".into(),
            ));
        }
        Ok(())
    }
}

/// Output encoding. JSON is newline-delimited JSON, one complete event per line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LogType {
    #[default]
    #[serde(alias = "plain", alias = "PLAIN")]
    Plain,
    #[serde(rename = "JSON", alias = "json", alias = "Json")]
    Json,
}

/// Whole-program configuration. All settings also remain available through the
/// library; CLI flags override explicitly supplied TOML values.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase", deny_unknown_fields)]
pub struct Config {
    #[serde(alias = "path_targets")]
    pub path_targets: Vec<String>,
    #[serde(alias = "computer_targets")]
    pub computer_targets: Vec<String>,
    #[serde(alias = "computer_targets_ldap_filter")]
    pub computer_targets_ldap_filter: String,
    #[serde(alias = "computer_exclusion_file")]
    pub computer_exclusion_file: Option<PathBuf>,
    #[serde(alias = "computer_exclusions")]
    pub computer_exclusions: Vec<String>,
    #[serde(alias = "scan_sysvol", alias = "ScanSYSVOL")]
    pub scan_sysvol: bool,
    #[serde(alias = "scan_netlogon")]
    pub scan_netlogon: bool,
    #[serde(alias = "scan_found_shares")]
    pub scan_found_shares: bool,
    #[serde(alias = "interest_level")]
    pub interest_level: u8,
    #[serde(alias = "dfs_only")]
    pub dfs_only: bool,
    #[serde(alias = "dfs_share_discovery")]
    pub dfs_share_discovery: bool,
    #[serde(alias = "dfs_namespace_paths")]
    pub dfs_namespace_paths: Vec<String>,
    /// Compatibility display label; it does not impersonate a Windows user.
    #[serde(alias = "current_user")]
    pub current_user: Option<String>,
    #[serde(alias = "rule_dir")]
    pub rule_dir: Option<PathBuf>,
    /// Legacy Snaffler timeout/status interval, in minutes.
    #[serde(rename = "TimeOut", alias = "time_out", alias = "Timeout")]
    pub time_out: u64,
    #[serde(alias = "max_threads")]
    pub max_threads: usize,
    #[serde(alias = "share_threads")]
    pub share_threads: usize,
    #[serde(alias = "tree_threads")]
    pub tree_threads: usize,
    #[serde(alias = "file_threads")]
    pub file_threads: usize,
    #[serde(alias = "max_file_queue")]
    pub max_file_queue: usize,
    #[serde(alias = "max_tree_queue")]
    pub max_tree_queue: usize,
    #[serde(alias = "max_share_queue")]
    pub max_share_queue: usize,
    #[serde(alias = "log_to_file")]
    pub log_to_file: bool,
    #[serde(alias = "log_file_path")]
    pub log_file_path: Option<PathBuf>,
    #[serde(alias = "log_type")]
    pub log_type: LogType,
    #[serde(rename = "LogTSV", alias = "log_tsv", alias = "LogTsv")]
    pub log_tsv: bool,
    #[serde(alias = "separator", deserialize_with = "deserialize_separator")]
    pub separator: u32,
    #[serde(alias = "log_to_console")]
    pub log_to_console: bool,
    #[serde(alias = "log_level_string")]
    pub log_level_string: String,
    #[serde(alias = "share_finder_enabled")]
    pub share_finder_enabled: bool,
    #[serde(alias = "target_domain")]
    pub target_domain: Option<String>,
    #[serde(alias = "target_dc", alias = "TargetDC")]
    pub target_dc: Option<String>,
    #[serde(alias = "log_denied_shares")]
    pub log_denied_shares: bool,
    /// Read the owner and access list of every share visited and of every file
    /// and directory found, and report each share as a `ScanEvent::ShareRecord`.
    #[serde(alias = "collect_security")]
    pub collect_security: bool,
    #[serde(alias = "domain_user_rules")]
    pub domain_user_rules: bool,
    #[serde(alias = "domain_user_min_len")]
    pub domain_user_min_len: usize,
    #[serde(alias = "domain_user_name_formats")]
    pub domain_user_name_formats: Vec<String>,
    #[serde(alias = "cert_passwords")]
    pub cert_passwords: Vec<String>,
    #[serde(alias = "domain_users_to_match")]
    pub domain_users_to_match: Vec<String>,
    #[serde(alias = "domain_user_match_strings")]
    pub domain_user_match_strings: Vec<String>,
    #[serde(alias = "domain_user_strict_strings")]
    pub domain_user_strict_strings: Vec<String>,
    #[serde(alias = "domain_users_wordlist_rules")]
    pub domain_users_wordlist_rules: Vec<String>,
    #[serde(alias = "max_size_to_grep")]
    pub max_size_to_grep: u64,
    #[serde(alias = "snaffle")]
    pub snaffle: bool,
    #[serde(alias = "max_size_to_snaffle")]
    pub max_size_to_snaffle: u64,
    #[serde(alias = "snaffle_path")]
    pub snaffle_path: Option<PathBuf>,
    #[serde(alias = "match_context_bytes")]
    pub match_context_bytes: usize,
    #[serde(alias = "classifier_rules", skip_serializing_if = "Vec::is_empty")]
    pub classifier_rules: Vec<toml::Value>,
    #[serde(alias = "operation_timeout_secs")]
    pub operation_timeout_secs: u64,
    #[serde(alias = "collect_findings")]
    pub collect_findings: bool,
    #[serde(alias = "max_depth")]
    pub max_depth: usize,
    #[serde(alias = "max_pending_disk_bytes")]
    pub max_pending_disk_bytes: u64,
    #[serde(alias = "ldap_url")]
    pub ldap_url: Option<String>,
    #[serde(alias = "ldap_base_dn")]
    pub ldap_base_dn: Option<String>,
    #[serde(alias = "ldap_start_tls")]
    pub ldap_start_tls: bool,
    #[serde(alias = "ldap_page_size")]
    pub ldap_page_size: i32,
    #[serde(alias = "max_discovery_results")]
    pub max_discovery_results: usize,
    #[serde(alias = "tls_ca_cert")]
    pub tls_ca_cert: Option<PathBuf>,
    #[serde(alias = "tls_skip_verify")]
    pub tls_skip_verify: bool,
    #[serde(alias = "stale_computer_months")]
    pub stale_computer_months: Option<u32>,
    #[serde(alias = "smb_port")]
    pub smb_port: u16,
    #[serde(alias = "require_encryption")]
    pub require_encryption: bool,
    #[serde(alias = "allow_unsigned_guest")]
    pub allow_unsigned_guest: bool,
    #[serde(alias = "auth")]
    pub auth: AuthConfig,
}

impl Default for Config {
    fn default() -> Self {
        let scan = ScanConfig::default();
        Self {
            path_targets: Vec::new(),
            computer_targets: Vec::new(),
            computer_targets_ldap_filter: "(objectClass=computer)".into(),
            computer_exclusion_file: None,
            computer_exclusions: Vec::new(),
            scan_sysvol: scan.scan_sysvol,
            scan_netlogon: scan.scan_netlogon,
            scan_found_shares: scan.scan_found_shares,
            interest_level: scan.interest_level,
            dfs_only: false,
            dfs_share_discovery: false,
            dfs_namespace_paths: Vec::new(),
            current_user: None,
            rule_dir: None,
            time_out: 5,
            max_threads: scan.max_threads,
            share_threads: scan.share_threads,
            tree_threads: scan.tree_threads,
            file_threads: scan.file_threads,
            max_file_queue: scan.max_file_queue,
            max_tree_queue: scan.max_tree_queue,
            max_share_queue: scan.max_share_queue,
            log_to_file: false,
            log_file_path: None,
            log_type: LogType::Plain,
            log_tsv: false,
            separator: 32,
            log_to_console: true,
            log_level_string: "info".into(),
            share_finder_enabled: true,
            target_domain: None,
            target_dc: None,
            log_denied_shares: false,
            collect_security: false,
            domain_user_rules: false,
            domain_user_min_len: 6,
            domain_user_name_formats: vec!["sAMAccountName".into()],
            cert_passwords: scan.cert_passwords,
            domain_users_to_match: Vec::new(),
            domain_user_match_strings: [
                "sql",
                "svc",
                "service",
                "backup",
                "ccm",
                "scom",
                "opsmgr",
                "adm",
                "adcs",
                "MSOL",
                "adsync",
                "thycotic",
                "secretserver",
                "cyberark",
                "configmgr",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            domain_user_strict_strings: Vec::new(),
            domain_users_wordlist_rules: vec!["KeepPassOrKeyInCode".into()],
            max_size_to_grep: scan.max_size_to_grep,
            snaffle: scan.snaffle,
            max_size_to_snaffle: scan.max_size_to_snaffle,
            snaffle_path: scan.snaffle_path,
            match_context_bytes: scan.match_context_bytes,
            classifier_rules: Vec::new(),
            operation_timeout_secs: scan.operation_timeout_secs,
            collect_findings: scan.collect_findings,
            max_depth: scan.max_depth,
            max_pending_disk_bytes: scan.max_pending_disk_bytes,
            ldap_url: None,
            ldap_base_dn: None,
            ldap_start_tls: true,
            ldap_page_size: 500,
            max_discovery_results: 1_000_000,
            tls_ca_cert: None,
            tls_skip_verify: false,
            stale_computer_months: Some(4),
            smb_port: 445,
            require_encryption: false,
            allow_unsigned_guest: false,
            auth: AuthConfig::default(),
        }
    }
}

impl Config {
    pub fn from_toml(input: &str) -> Result<Self> {
        let config: Self = toml::from_str(input).map_err(|e| Error::Config(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_toml(&std::fs::read_to_string(path)?)
    }

    /// Produces a complete template without including caller-supplied secrets.
    pub fn sample_toml() -> Result<String> {
        let body =
            toml::to_string_pretty(&Self::default()).map_err(|e| Error::Config(e.to_string()))?;
        Ok(format!(
            "# RustSnaff configuration. CLI flags override these values.\n# Use RUSTSNAFF_PASSWORD / RUSTSNAFF_NT_HASH for credentials.\n# TimeOut is in minutes; OperationTimeoutSecs is in seconds.\n# Stage thread counts of 0 share the MaxThreads concurrency budget.\n# Queue limits spill pending tasks to disk without blocking workers.\n\n{body}"
        ))
    }

    pub fn rules_toml(&self) -> Result<Option<String>> {
        if self.classifier_rules.is_empty() {
            return Ok(None);
        }
        let mut table = toml::map::Map::new();
        table.insert(
            "ClassifierRules".into(),
            toml::Value::Array(self.classifier_rules.clone()),
        );
        toml::to_string(&toml::Value::Table(table))
            .map(Some)
            .map_err(|e| Error::Config(e.to_string()))
    }

    pub fn scan_config(&self) -> ScanConfig {
        ScanConfig {
            max_threads: self.max_threads,
            share_threads: self.share_threads,
            tree_threads: self.tree_threads,
            file_threads: self.file_threads,
            max_file_queue: self.max_file_queue,
            max_tree_queue: self.max_tree_queue,
            max_share_queue: self.max_share_queue,
            interest_level: self.interest_level,
            max_size_to_grep: self.max_size_to_grep,
            max_size_to_snaffle: self.max_size_to_snaffle,
            match_context_bytes: self.match_context_bytes,
            snaffle: self.snaffle,
            snaffle_path: self.snaffle_path.clone(),
            cert_passwords: self.cert_passwords.clone(),
            scan_sysvol: self.scan_sysvol,
            scan_netlogon: self.scan_netlogon,
            scan_found_shares: self.scan_found_shares,
            log_denied_shares: self.log_denied_shares,
            collect_security: self.collect_security,
            operation_timeout_secs: self.operation_timeout_secs,
            collect_findings: self.collect_findings,
            max_depth: self.max_depth,
            max_pending_disk_bytes: self.max_pending_disk_bytes,
            excluded_paths: self
                .log_file_path
                .clone()
                .filter(|_| self.log_to_file)
                .into_iter()
                .collect(),
            progress_interval_secs: self.time_out.saturating_mul(60),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.scan_config().validate()?;
        if self.time_out == 0 {
            return Err(Error::Config("TimeOut must be positive".into()));
        }
        if self.log_to_file
            && self
                .log_file_path
                .as_ref()
                .is_none_or(|p| p.as_os_str().is_empty())
        {
            return Err(Error::Config("LogToFile requires LogFilePath".into()));
        }
        if !matches!(
            self.log_level_string.to_ascii_lowercase().as_str(),
            "data" | "info" | "debug" | "degub" | "trace"
        ) {
            return Err(Error::Config(
                "LogLevelString must be data, info, debug, or trace".into(),
            ));
        }
        if char::from_u32(self.separator).is_none_or(|c| matches!(c, '\n' | '\r' | '\0')) {
            return Err(Error::Config(
                "Separator must be a Unicode character other than newline or NUL".into(),
            ));
        }
        if self.ldap_page_size <= 0 || self.max_discovery_results == 0 {
            return Err(Error::Config(
                "LdapPageSize and MaxDiscoveryResults must be positive".into(),
            ));
        }
        if self.smb_port == 0 {
            return Err(Error::Config("SmbPort must be nonzero".into()));
        }
        for format in &self.domain_user_name_formats {
            if !matches!(
                format.to_ascii_lowercase().as_str(),
                "samaccountname" | "netbios" | "upn"
            ) {
                return Err(Error::Config(format!(
                    "unknown DomainUserNameFormats entry {format:?}"
                )));
            }
        }
        // Auth is validated by the selected network backend. Local-only scans do
        // not require a username or a Kerberos ticket cache.
        Ok(())
    }
}

fn default_cert_passwords() -> Vec<String> {
    [
        "",
        "password",
        "mimikatz",
        "1234",
        "abcd",
        "secret",
        "MyPassword",
        "myPassword",
        "MyClearTextPassword",
        "ThePasswordToKeyonPFXFile",
        "P@ssw0rd",
        "testpassword",
        "@OurPassword1",
        "@de08nt2128",
        "changeme",
        "changeit",
        "SolarWinds.R0cks",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn deserialize_separator<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<u32, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Number(u32),
        Text(String),
    }
    match Value::deserialize(d)? {
        Value::Number(n) => Ok(n),
        Value::Text(s) => {
            let mut chars = s.chars();
            let c = chars
                .next()
                .ok_or_else(|| serde::de::Error::custom("Separator must contain one character"))?;
            if chars.next().is_some() {
                return Err(serde::de::Error::custom(
                    "Separator must contain one character",
                ));
            }
            Ok(c as u32)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_and_snake_case_options_are_supported() {
        let legacy = Config::from_toml(
            "MaxThreads=1\nMaxFileQueue=1\nLogTSV=true\nTargetDC='dc.example.test'\nSeparator=9\n",
        )
        .unwrap();
        assert_eq!(legacy.max_threads, 1);
        assert_eq!(legacy.separator, 9);
        assert_eq!(legacy.target_dc.as_deref(), Some("dc.example.test"));
        let snake =
            Config::from_toml("max_threads=2\nmax_size_to_grep=500\nseparator='|'\n").unwrap();
        assert_eq!(snake.max_threads, 2);
        assert_eq!(snake.max_size_to_grep, 500);
        assert_eq!(snake.separator, '|' as u32);
    }

    #[test]
    fn collecting_security_is_off_unless_configured() {
        assert!(!Config::default().scan_config().collect_security);
        for text in ["CollectSecurity=true", "collect_security=true"] {
            let config = Config::from_toml(text).unwrap();
            assert!(config.scan_config().collect_security);
        }
    }

    #[test]
    fn unknown_fields_and_invalid_values_are_errors() {
        assert!(Config::from_toml("MaxThread=4").is_err());
        assert!(Config::from_toml("MaxThreads=0").is_err());
        assert!(Config::from_toml("InterestLevel=4").is_err());
        assert!(Config::from_toml("Snaffle=true").is_err());
        assert!(Config::from_toml("Separator=10").is_err());
        assert!(
            ScanConfig {
                progress_interval_secs: u64::MAX,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn generated_config_round_trips_and_has_no_explicit_credentials() {
        let source = Config::sample_toml().unwrap();
        let config = Config::from_toml(&source).unwrap();
        assert_eq!(config.max_threads, 60);
        assert_eq!(config.max_size_to_grep, 1_000_000);
        assert!(!source.contains("password ="));
    }

    #[test]
    fn inline_rules_are_preserved() {
        let c = Config::from_toml("[[ClassifierRules]]\nRuleName='test'\nMatchAction='Snaffle'\n")
            .unwrap();
        assert_eq!(c.classifier_rules.len(), 1);
        assert!(
            c.rules_toml()
                .unwrap()
                .unwrap()
                .contains("RuleName = \"test\"")
        );
    }
}
