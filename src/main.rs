use clap::{Parser, ValueEnum};
use rustsnaff::{
    auth::AuthMode,
    config::{Config, LogType},
    error::{Error, Result},
    output::EventWriter,
};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};
use tokio_util::sync::CancellationToken;

/// Find interesting files on local paths, SMB shares, or Active Directory hosts.
#[derive(Parser)]
#[command(
    name = "rustsnaff",
    version,
    about,
    arg_required_else_help = true,
    after_help = "Examples:\n  rustsnaff -i ./fixtures -s\n  rustsnaff -n server.example.test --username EXAMPLE\\auditor --auth ntlm -s\n  rustsnaff -d example.test --auth kerberos --ccache ./audit.ccache -t json -o findings.jsonl\n\nPasswords can be supplied via RUSTSNAFF_PASSWORD; hashes via RUSTSNAFF_NT_HASH.\nSMB and Kerberos run natively on Linux, macOS, and Windows. No share mount is required."
)]
struct Cli {
    /// TOML configuration, or 'generate' to write ./default.toml.
    #[arg(short = 'z', long = "config")]
    config: Option<String>,
    /// Stream events to stdout (enabled by default unless -o is used).
    #[arg(short = 's', long = "stdout")]
    stdout: bool,
    #[arg(short = 'o', long = "outfile")]
    outfile: Option<PathBuf>,
    #[arg(short='v',long="verbosity",value_parser=["data","info","debug","degub","trace"])]
    verbosity: Option<String>,
    /// Copy matching readable files into this directory.
    #[arg(short = 'm', long = "snaffle", alias = "mirror")]
    snaffle: Option<PathBuf>,
    #[arg(short = 'l', long = "snafflesize")]
    snafflesize: Option<u64>,
    /// Local, UNC, or smb:// paths. Repeat -i or separate paths with commas.
    #[arg(short = 'i', long = "dirtarget", alias = "path", value_delimiter = ',')]
    paths: Vec<String>,
    /// Host, comma-separated hosts, or path to a newline-delimited hosts file.
    #[arg(short = 'n', long = "comptarget", alias = "hosts")]
    hosts: Option<String>,
    #[arg(short = 'y', long = "tsv")]
    tsv: bool,
    #[arg(short='b',long="interest",value_parser=clap::value_parser!(u8).range(0..=3))]
    interest: Option<u8>,
    /// Discover targets through DFS only.
    #[arg(short = 'f', long = "dfs")]
    dfs: bool,
    #[arg(short = 'a', long = "sharesonly")]
    sharesonly: bool,
    #[arg(short = 'u', long = "domainusers")]
    domainusers: bool,
    #[arg(short = 'd', long = "domain")]
    domain: Option<String>,
    #[arg(short = 'c', long = "domaincontroller")]
    controller: Option<String>,
    #[arg(short = 'r', long = "maxgrepsize")]
    maxgrepsize: Option<u64>,
    #[arg(short = 'j', long = "grepcontext")]
    grepcontext: Option<usize>,
    #[arg(short = 't', long = "logtype", value_enum, ignore_case = true)]
    logtype: Option<OutputFormat>,
    /// Maximum simultaneous tasks. One worker is fully supported.
    #[arg(short = 'x', long = "maxthreads")]
    maxthreads: Option<usize>,
    #[arg(short = 'p', long = "rulespath")]
    rulespath: Option<PathBuf>,
    #[arg(short = 'k', long = "exclusions")]
    exclusions: Option<PathBuf>,
    /// Legacy LDAP timeout/status interval in minutes.
    #[arg(short = 'e', long = "timeout")]
    timeout: Option<u64>,
    #[arg(long = "operation-timeout")]
    operation_timeout: Option<u64>,
    #[arg(long = "max-depth")]
    max_depth: Option<usize>,
    #[arg(long = "max-file-queue")]
    max_file_queue: Option<usize>,
    #[arg(long = "max-tree-queue")]
    max_tree_queue: Option<usize>,
    #[arg(long = "max-share-queue")]
    max_share_queue: Option<usize>,
    #[arg(long = "max-pending-disk-bytes")]
    max_pending_disk_bytes: Option<u64>,
    #[arg(long = "ldap-filter")]
    ldap_filter: Option<String>,
    #[arg(long = "ldap-url")]
    ldap_url: Option<String>,
    #[arg(long = "base-dn")]
    base_dn: Option<String>,
    /// Use the LDAP SASL security layer without upgrading to TLS.
    #[arg(long = "no-starttls")]
    no_starttls: bool,
    #[arg(long = "ca-cert")]
    ca_cert: Option<PathBuf>,
    #[arg(long = "tls-skip-verify")]
    tls_skip_verify: bool,
    #[arg(long = "smb-port")]
    smb_port: Option<u16>,
    #[arg(long = "require-encryption")]
    require_encryption: bool,
    #[arg(long = "allow-unsigned-guest")]
    allow_unsigned_guest: bool,
    #[arg(long = "no-sysvol")]
    no_sysvol: bool,
    #[arg(long = "no-netlogon")]
    no_netlogon: bool,
    #[arg(long = "log-denied-shares")]
    log_denied_shares: bool,
    #[arg(long = "auth", value_enum)]
    auth: Option<Authentication>,
    #[arg(long = "username", env = "RUSTSNAFF_USERNAME")]
    username: Option<String>,
    /// Authentication domain (defaults to the discovery domain if available).
    #[arg(long = "auth-domain", env = "RUSTSNAFF_AUTH_DOMAIN")]
    auth_domain: Option<String>,
    #[arg(long = "password", env = "RUSTSNAFF_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    #[arg(long = "nt-hash", env = "RUSTSNAFF_NT_HASH", hide_env_values = true)]
    nt_hash: Option<String>,
    #[arg(long = "aes-key", env = "RUSTSNAFF_AES_KEY", hide_env_values = true)]
    aes_key: Option<String>,
    #[arg(long = "keytab")]
    keytab: Option<PathBuf>,
    #[arg(long = "ccache")]
    ccache: Option<PathBuf>,
    #[arg(long = "kdc")]
    kdc: Option<String>,
    /// Client PFX containing a certificate and private key for Kerberos PKINIT.
    #[arg(long = "pkinit-pfx")]
    pkinit_pfx: Option<PathBuf>,
    #[arg(
        long = "pkinit-password",
        env = "RUSTSNAFF_PKINIT_PASSWORD",
        hide_env_values = true
    )]
    pkinit_password: Option<String>,
    /// Trusted CA certificate for validating the PKINIT KDC certificate.
    #[arg(long = "pkinit-ca")]
    pkinit_ca: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Plain,
    Json,
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Authentication {
    Auto,
    Ntlm,
    Kerberos,
    Anonymous,
}

impl Cli {
    fn apply(&self, mut config: Config) -> Result<Config> {
        macro_rules! set {
            ($source:ident, $target:ident) => {
                if let Some(value) = &self.$source {
                    config.$target = value.clone();
                }
            };
        }
        macro_rules! optional {
            ($source:ident, $target:ident) => {
                if let Some(value) = &self.$source {
                    config.$target = Some(value.clone());
                }
            };
        }
        set!(verbosity, log_level_string);
        set!(snafflesize, max_size_to_snaffle);
        set!(interest, interest_level);
        set!(maxgrepsize, max_size_to_grep);
        set!(grepcontext, match_context_bytes);
        set!(maxthreads, max_threads);
        set!(timeout, time_out);
        set!(operation_timeout, operation_timeout_secs);
        set!(max_depth, max_depth);
        set!(max_file_queue, max_file_queue);
        set!(max_tree_queue, max_tree_queue);
        set!(max_share_queue, max_share_queue);
        set!(max_pending_disk_bytes, max_pending_disk_bytes);
        set!(ldap_filter, computer_targets_ldap_filter);
        set!(smb_port, smb_port);
        optional!(domain, target_domain);
        optional!(controller, target_dc);
        optional!(rulespath, rule_dir);
        optional!(exclusions, computer_exclusion_file);
        optional!(ldap_url, ldap_url);
        optional!(base_dn, ldap_base_dn);
        optional!(ca_cert, tls_ca_cert);
        if let Some(path) = &self.outfile {
            config.log_to_file = true;
            config.log_file_path = Some(path.clone());
            if self.config.is_none() {
                config.log_to_console = self.stdout;
            }
        }
        if self.stdout {
            config.log_to_console = true;
        }
        if let Some(path) = &self.snaffle {
            config.snaffle = true;
            config.snaffle_path = Some(path.clone());
        }
        if !self.paths.is_empty() {
            config.path_targets = self.paths.clone();
            config.share_finder_enabled = false;
        }
        if let Some(hosts) = &self.hosts {
            config.computer_targets = parse_hosts(hosts)?;
        }
        if self.tsv {
            config.log_tsv = true;
            if config.separator == 32 {
                config.separator = 9;
            }
        }
        if self.dfs {
            config.dfs_only = true;
            config.dfs_share_discovery = true;
        }
        if self.sharesonly {
            config.scan_found_shares = false;
        }
        if self.domainusers {
            config.domain_user_rules = true;
        }
        if let Some(kind) = self.logtype {
            config.log_type = match kind {
                OutputFormat::Plain => LogType::Plain,
                OutputFormat::Json => LogType::Json,
            };
        }
        if self.no_starttls {
            config.ldap_start_tls = false;
        }
        if self.tls_skip_verify {
            config.tls_skip_verify = true;
        }
        if self.require_encryption {
            config.require_encryption = true;
        }
        if self.allow_unsigned_guest {
            config.allow_unsigned_guest = true;
        }
        if self.no_sysvol {
            config.scan_sysvol = false;
        }
        if self.no_netlogon {
            config.scan_netlogon = false;
        }
        if self.log_denied_shares {
            config.log_denied_shares = true;
        }
        if let Some(mode) = self.auth {
            config.auth.mode = match mode {
                Authentication::Auto => AuthMode::Auto,
                Authentication::Ntlm => AuthMode::Ntlm,
                Authentication::Kerberos => AuthMode::Kerberos,
                Authentication::Anonymous => AuthMode::Anonymous,
            };
        }
        macro_rules! auth {
            ($name:ident) => {
                if let Some(v) = &self.$name {
                    config.auth.$name = Some(v.clone());
                }
            };
        }
        auth!(username);
        auth!(password);
        auth!(nt_hash);
        auth!(aes_key);
        auth!(keytab);
        auth!(ccache);
        auth!(kdc);
        auth!(pkinit_pfx);
        auth!(pkinit_password);
        auth!(pkinit_ca);
        if let Some(domain) = &self.auth_domain {
            config.auth.domain = Some(domain.clone());
        }
        if config.auth.domain.is_none() {
            config.auth.domain = config.target_domain.clone();
        }
        // The CLI streams findings; callers using the library may collect them.
        config.collect_findings = false;
        config.validate()?;
        if !config.log_to_console && !config.log_to_file {
            return Err(Error::Config(
                "enable stdout (-s) or a log file (-o) to receive results".into(),
            ));
        }
        Ok(config)
    }
}

fn parse_hosts(input: &str) -> Result<Vec<String>> {
    let path = Path::new(input);
    let source = if path.is_file() {
        std::fs::read_to_string(path)?
    } else {
        if input.contains(['/', '\\']) {
            return Err(Error::Config(format!(
                "host-list file does not exist: {input}"
            )));
        }
        input.replace(',', "\n")
    };
    let mut hosts = Vec::new();
    for line in source.lines() {
        let host = line.trim();
        if host.is_empty() || host.starts_with('#') {
            continue;
        }
        if host.contains(char::is_whitespace) || host.contains(['/', '\\', '\0']) {
            return Err(Error::Config(format!("invalid computer target: {host:?}")));
        }
        if !hosts.iter().any(|v: &String| v.eq_ignore_ascii_case(host)) {
            hosts.push(host.to_string());
        }
    }
    if hosts.is_empty() {
        return Err(Error::Config("computer target list is empty".into()));
    }
    Ok(hosts)
}

fn generate_config() -> Result<()> {
    // Never overwrite a preexisting configuration or its credentials.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open("default.toml")?;
    file.write_all(Config::sample_toml()?.as_bytes())?;
    file.flush()?;
    println!("Wrote default.toml");
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(Error::Cancelled) => ExitCode::from(130),
        Err(e) => {
            eprintln!("rustsnaff: {e}");
            ExitCode::from(1)
        }
    }
}

async fn execute(cli: Cli) -> Result<u8> {
    if cli.config.as_deref() == Some("generate") {
        generate_config()?;
        return Ok(0);
    }
    let config = if let Some(path) = &cli.config {
        Config::load(path)?
    } else {
        Config::default()
    };
    let config = cli.apply(config)?;
    let auth = config.auth.clone();
    let mut writer = EventWriter::new(&config)?;
    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    let signal = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_cancel.cancel();
        }
    });
    let mut output_error = None;
    let result = rustsnaff::run(config, auth, cancel.clone(), |event| {
        if output_error.is_none()
            && let Err(e) = writer.write_event(&event)
        {
            output_error = Some(e);
            cancel.cancel();
        }
    })
    .await;
    signal.abort();
    if let Some(e) = output_error {
        return Err(e);
    }
    let report = result?;
    if report.statistics.cancelled {
        Ok(130)
    } else if report.statistics.errors > 0 {
        Ok(2)
    } else {
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_flags_override_loaded_configuration() {
        let cli =
            Cli::try_parse_from(["rustsnaff", "-i", "./fixtures", "-x", "1", "-r", "32", "-s"])
                .unwrap();
        let config = Config::from_toml(
            "MaxThreads=12\nMaxSizeToGrep=999\nPathTargets=['./old']\nLogToConsole=false\n",
        )
        .unwrap();
        let merged = cli.apply(config).unwrap();
        assert_eq!(merged.max_threads, 1);
        assert_eq!(merged.max_size_to_grep, 32);
        assert_eq!(merged.path_targets, vec!["./fixtures"]);
        assert!(merged.log_to_console);
        assert!(!merged.share_finder_enabled);
        assert!(!merged.collect_findings);
    }

    #[test]
    fn original_short_options_are_accepted() {
        let cli = Cli::try_parse_from([
            "rustsnaff",
            "-s",
            "-o",
            "findings.log",
            "-v",
            "debug",
            "-m",
            "copies",
            "-l",
            "99",
            "-i",
            "./a,./b",
            "-n",
            "host1,host2",
            "-y",
            "-b",
            "3",
            "-f",
            "-a",
            "-u",
            "-d",
            "example.test",
            "-c",
            "dc.example.test",
            "-r",
            "50",
            "-j",
            "20",
            "-t",
            "JSON",
            "-x",
            "1",
            "-p",
            "rules",
            "-k",
            "excluded.txt",
            "-e",
            "2",
        ])
        .unwrap();
        let c = cli.apply(Config::default()).unwrap();
        assert_eq!(c.computer_targets.len(), 2);
        assert_eq!(c.path_targets.len(), 2);
        assert_eq!(c.log_type, LogType::Json);
        assert_eq!(c.max_threads, 1);
        assert!(c.dfs_only && !c.scan_found_shares && c.domain_user_rules);
    }

    #[test]
    fn relative_host_list_files_and_duplicates_work() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hosts.txt");
        std::fs::write(&file, "hostA\n# comment\nHOSTA\nhostB\n").unwrap();
        assert_eq!(
            parse_hosts(file.to_str().unwrap()).unwrap(),
            vec!["hostA", "hostB"]
        );
        assert!(parse_hosts("missing/directory/hosts.txt").is_err());
    }

    #[test]
    fn pkinit_options_reach_the_shared_authentication_config() {
        let cli = Cli::try_parse_from([
            "rustsnaff",
            "-i",
            "./fixtures",
            "--auth",
            "kerberos",
            "--username",
            "auditor@EXAMPLE.TEST",
            "--pkinit-pfx",
            "client.pfx",
            "--pkinit-ca",
            "kdc-ca.pem",
        ])
        .unwrap();
        let config = cli.apply(Config::default()).unwrap();
        assert_eq!(config.auth.mode, AuthMode::Kerberos);
        assert_eq!(config.auth.pkinit_pfx, Some(PathBuf::from("client.pfx")));
        assert_eq!(config.auth.pkinit_ca, Some(PathBuf::from("kdc-ca.pem")));
    }
}
