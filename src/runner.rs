use crate::{
    activity::Activity,
    auth::AuthConfig,
    backend::{
        CompositeBackend, Target,
        local::LocalBackend,
        smb::{SmbBackend, SmbOptions},
    },
    config::Config,
    discovery::{self, DiscoveryOptions, DomainUserNameFormat},
    error::{Error, Result},
    rules::RuleSet,
    scanner::{ScanEvent, ScanIssue, ScanPlan, ScanReport, Scanner},
};
use futures::StreamExt;
use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

/// Execute discovery and scanning using the same configuration as the CLI.
///
/// Events are delivered synchronously to the caller-provided callback. Keep it
/// fast, or forward events to a queue owned by your application. Credentials and
/// scan state remain per invocation; calls can run concurrently.
pub async fn run<F>(
    config: Config,
    auth: AuthConfig,
    cancel: CancellationToken,
    callback: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanEvent) + Send,
{
    run_with_activity(config, auth, cancel, Activity::new(), callback).await
}

/// [`run`], reporting what the scan is doing to `activity`: see [`Activity`].
pub async fn run_with_activity<F>(
    mut config: Config,
    mut auth: AuthConfig,
    cancel: CancellationToken,
    activity: Arc<Activity>,
    mut callback: F,
) -> Result<ScanReport>
where
    F: FnMut(ScanEvent) + Send,
{
    config.validate()?;
    let started = Instant::now();
    if cancel.is_cancelled() {
        let mut report = ScanReport::default();
        report.statistics.cancelled = true;
        callback(ScanEvent::Finished(report.statistics.clone()));
        return Ok(report);
    }
    if auth.domain.is_none() {
        auth.domain = config.target_domain.clone();
    }
    if let Some(file) = &config.computer_exclusion_file {
        config.computer_exclusions.extend(
            tokio::fs::read_to_string(file)
                .await?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .map(str::to_owned),
        );
    }
    let mut rules = if let Some(toml) = config.rules_toml()? {
        RuleSet::from_toml(&toml)
    } else if let Some(path) = &config.rule_dir {
        RuleSet::load_dir(path)
    } else {
        RuleSet::bundled()
    }
    .map_err(|e| Error::Rule(e.to_string()))?;
    let mut plan = ScanPlan::default();
    for path in &config.path_targets {
        plan.targets.push(path.parse()?);
    }
    if plan.targets.is_empty() && config.share_finder_enabled && !config.dfs_only {
        plan.hosts = config.computer_targets.clone();
    }
    let auto_discovery = plan.targets.is_empty()
        && config.computer_targets.is_empty()
        && config.share_finder_enabled;
    let discover_computers = auto_discovery && !config.dfs_only;
    let discover_dfs = config.dfs_only || config.dfs_share_discovery || auto_discovery;
    let needs_directory = discover_computers || discover_dfs || config.domain_user_rules;
    let mut warnings = Vec::new();
    if needs_directory {
        activity.phase("discovering computers");
        let options = DiscoveryOptions {
            domain: config.target_domain.clone(),
            controller: config.target_dc.clone(),
            ldap_url: config.ldap_url.clone(),
            base_dn: config.ldap_base_dn.clone(),
            computer_filter: config.computer_targets_ldap_filter.clone(),
            computer_exclusions: config.computer_exclusions.clone(),
            discover_computers,
            dfs: discover_dfs,
            user_rules: config.domain_user_rules,
            user_min_length: config.domain_user_min_len,
            user_formats: config
                .domain_user_name_formats
                .iter()
                .map(|s| match s.to_ascii_lowercase().as_str() {
                    "netbios" => DomainUserNameFormat::NetBIOS,
                    "upn" => DomainUserNameFormat::UPN,
                    _ => DomainUserNameFormat::SamAccountName,
                })
                .collect(),
            user_match_strings: config.domain_user_match_strings.clone(),
            user_strict_strings: config.domain_user_strict_strings.clone(),
            stale_computer_months: config.stale_computer_months,
            timeout_secs: config.time_out.saturating_mul(60),
            page_size: config.ldap_page_size,
            start_tls: config.ldap_start_tls,
            tls_ca_cert: config.tls_ca_cert.clone(),
            tls_skip_verify: config.tls_skip_verify,
            max_results: config.max_discovery_results,
        };
        let directory = tokio::select! {
            biased;
            _=cancel.cancelled()=>{let mut report=ScanReport::default();report.statistics.cancelled=true;report.statistics.elapsed_ms=started.elapsed().as_millis() as u64;callback(ScanEvent::Finished(report.statistics.clone()));return Ok(report);},
            result=discovery::discover(&options,&auth)=>result.map_err(|e|Error::Discovery(e.to_string()))?,
        };
        plan.hosts.extend(directory.computers);
        plan.dfs_aliases = directory.dfs_aliases;
        config.domain_users_to_match.extend(directory.user_names);
        warnings = directory.warnings;
        if config.dfs_only && plan.targets.is_empty() {
            // Namespace paths let the SMB client select a usable DFS referral,
            // rather than scanning every replica of the same namespace.
            let mut seen = HashSet::new();
            for target in directory.dfs_targets {
                if seen.insert(target.namespace.to_lowercase()) {
                    plan.targets.push(target.namespace.parse()?);
                }
            }
        }
    }
    for path in &config.dfs_namespace_paths {
        plan.targets.push(path.parse()?);
    }
    if !config.domain_users_to_match.is_empty() {
        rules
            .append_domain_users(
                &config.domain_users_to_match,
                &config.domain_users_wordlist_rules,
            )
            .map_err(|e| Error::Rule(e.to_string()))?;
    }
    activity.phase("applying exclusions");
    filter_targets(
        &mut plan,
        &config.computer_exclusions,
        Duration::from_secs(config.operation_timeout_secs),
        &cancel,
    )
    .await?;
    if plan.targets.is_empty() && plan.hosts.is_empty() {
        return Err(Error::Config(
            "no targets remain after discovery and exclusions".into(),
        ));
    }
    let network =
        !plan.hosts.is_empty() || plan.targets.iter().any(|p| matches!(p, Target::Smb { .. }));
    let mut scanner = Scanner::new(config.scan_config())?
        .with_rules(rules)
        .with_activity(activity.clone());
    let mut remote_backend = None;
    if network {
        let remote = SmbBackend::new(
            auth,
            SmbOptions {
                port: config.smb_port,
                timeout: Duration::from_secs(config.operation_timeout_secs),
                require_encryption: config.require_encryption,
                allow_unsigned_guest: config.allow_unsigned_guest,
            },
        )?;
        let remote = Arc::new(remote);
        scanner = scanner.with_backend(Arc::new(CompositeBackend {
            local: LocalBackend,
            remote: remote.clone(),
        }));
        remote_backend = Some(remote);
    }
    let mut issues = Vec::new();
    for message in warnings {
        let issue = ScanIssue {
            path: None,
            operation: "directory record".into(),
            message,
        };
        callback(ScanEvent::Error(issue.clone()));
        issues.push(issue);
    }
    let previous_errors = issues.len() as u64;
    let scanned = scanner
        .scan_plan(plan, cancel.clone(), |event| match event {
            ScanEvent::Finished(_) => {}
            ScanEvent::Progress(mut stats) => {
                stats.errors += previous_errors;
                stats.elapsed_ms = started.elapsed().as_millis() as u64;
                callback(ScanEvent::Progress(stats));
            }
            event => callback(event),
        })
        .await;
    let close_error = if let Some(remote) = remote_backend {
        activity.phase("closing connections");
        let deadline = if cancel.is_cancelled() {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(config.operation_timeout_secs)
        };
        tokio::time::timeout(deadline, remote.close())
            .await
            .unwrap_or_else(|_| Err(Error::Timeout("closing SMB sessions".into())))
            .err()
    } else {
        None
    };
    let mut report = scanned?;
    report.statistics.errors += previous_errors;
    report.statistics.elapsed_ms = started.elapsed().as_millis() as u64;
    if config.collect_findings {
        report.errors.splice(0..0, issues);
    }
    if let Some(error) = close_error {
        let issue = ScanIssue {
            path: None,
            operation: "close SMB sessions".into(),
            message: error.to_string(),
        };
        report.statistics.errors += 1;
        callback(ScanEvent::Error(issue.clone()));
        if config.collect_findings {
            report.errors.push(issue);
        }
    }
    activity.phase("finished");
    callback(ScanEvent::Finished(report.statistics.clone()));
    Ok(report)
}

async fn filter_targets(
    plan: &mut ScanPlan,
    exclusions: &[String],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<()> {
    if exclusions.is_empty() {
        return Ok(());
    }
    let names: HashSet<String> = exclusions
        .iter()
        .map(|s| s.trim().trim_end_matches('.').to_lowercase())
        .collect();
    let mut ips = HashSet::new();
    let mut exclusion_hostnames = Vec::new();
    for exclusion in &names {
        if let Ok(ip) = exclusion.parse::<std::net::IpAddr>() {
            ips.insert(ip);
        } else {
            exclusion_hostnames.push(exclusion.as_str());
        }
    }
    if !exclusion_hostnames.is_empty() {
        let resolved: Vec<_> =
            futures::stream::iter(exclusion_hostnames.into_iter().map(|exclusion| async move {
                tokio::time::timeout(timeout, tokio::net::lookup_host((exclusion, 445)))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            }))
            .buffer_unordered(64)
            .collect()
            .await;
        for addresses in resolved.into_iter().flatten() {
            ips.extend(addresses.map(|a| a.ip()));
        }
    }
    let mut hosts = HashSet::new();
    let mut to_resolve = Vec::new();
    let mut seen_candidates = HashSet::new();
    for host in plan
        .hosts
        .iter()
        .chain(plan.targets.iter().filter_map(|target| match target {
            Target::Smb { host, .. } => Some(host),
            _ => None,
        }))
    {
        let host = host.trim_end_matches('.').to_lowercase();
        if names.contains(&host) || names.contains(host.split('.').next().unwrap_or(&host)) {
            hosts.insert(host);
            continue;
        }
        if !ips.is_empty() && seen_candidates.insert(host.clone()) {
            to_resolve.push(host);
        }
    }
    if !to_resolve.is_empty() {
        let ips_ref = &ips;
        let mut stream = futures::stream::iter(to_resolve.into_iter().map(|host| async move {
            let excluded = {
                let addresses = tokio::select! {
                    _ = cancel.cancelled() => return Err(Error::Cancelled),
                    value = tokio::time::timeout(timeout, tokio::net::lookup_host((host.as_str(), 445))) => value,
                };
                match addresses {
                    Ok(Ok(mut list)) => list.any(|a| ips_ref.contains(&a.ip())),
                    _ => {
                        return Err(Error::Config(format!(
                            "cannot resolve {host} while applying IP exclusions"
                        )));
                    }
                }
            };
            Ok((host, excluded))
        }))
        .buffer_unordered(64);
        while let Some(outcome) = stream.next().await {
            let (host, excluded) = outcome?;
            if excluded {
                hosts.insert(host);
            }
        }
    }
    plan.hosts
        .retain(|h| !hosts.contains(&h.trim_end_matches('.').to_lowercase()));
    plan.targets.retain(|t| match t {
        Target::Smb { host, .. } => !hosts.contains(&host.trim_end_matches('.').to_lowercase()),
        _ => true,
    });
    Ok(())
}
