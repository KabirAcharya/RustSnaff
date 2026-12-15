//! Active Directory computer, user and DFS discovery using native LDAP and SSPI.
//!
//! Connections use verified TLS by default. Set `start_tls = false` with an
//! `ldap://` URL to use the negotiated NTLM/Kerberos signing and sealing layer.
//! No external LDAP client, system GSSAPI or platform-specific domain API is used.

mod dfs;
mod ldap_auth;

pub use dfs::{DfsTarget, parse_dfs_v1_pkt, parse_dfs_v2_targets};

use crate::auth::AuthConfig;
use chrono::{DateTime, Months, Utc};
use futures::StreamExt;
use ldap3::{
    Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry,
    controls::{MakeCritical, PagedResults},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    time::Duration,
};

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("invalid discovery configuration: {0}")]
    Config(String),
    #[error("LDAP: {0}")]
    Ldap(#[from] ldap3::LdapError),
    #[error("authentication: {0}")]
    Auth(String),
    #[error("discovery timed out during {0}")]
    Timeout(String),
    #[error("malformed directory data: {0}")]
    Data(String),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}
pub type DiscoveryResult<T = DiscoveredDirectory> = Result<T, DiscoveryError>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DomainUserNameFormat {
    #[serde(rename = "sAMAccountName", alias = "SamAccountName")]
    SamAccountName,
    NetBIOS,
    UPN,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryOptions {
    pub domain: Option<String>,
    pub controller: Option<String>,
    pub ldap_url: Option<String>,
    pub base_dn: Option<String>,
    pub computer_filter: String,
    pub computer_exclusions: Vec<String>,
    pub discover_computers: bool,
    pub dfs: bool,
    pub user_rules: bool,
    pub user_min_length: usize,
    pub user_formats: Vec<DomainUserNameFormat>,
    pub user_match_strings: Vec<String>,
    pub user_strict_strings: Vec<String>,
    /// `None` includes stale accounts. The default matches Snaffler's four months.
    pub stale_computer_months: Option<u32>,
    pub timeout_secs: u64,
    pub page_size: i32,
    /// Upgrade `ldap://` connections before binding. Ignored for `ldaps://`.
    pub start_tls: bool,
    /// Additional CA certificates, in PEM or DER form.
    pub tls_ca_cert: Option<PathBuf>,
    pub tls_skip_verify: bool,
    /// Hard limit per LDAP query; reaching it is an error, never silent truncation.
    pub max_results: usize,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            domain: None,
            controller: None,
            ldap_url: None,
            base_dn: None,
            computer_filter: "(objectClass=computer)".into(),
            computer_exclusions: vec![],
            discover_computers: true,
            dfs: false,
            user_rules: false,
            user_min_length: 6,
            user_formats: vec![DomainUserNameFormat::SamAccountName],
            user_match_strings: [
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
            .iter()
            .map(|s| s.to_string())
            .collect(),
            user_strict_strings: vec![],
            stale_computer_months: Some(4),
            timeout_secs: 30,
            page_size: 500,
            start_tls: true,
            tls_ca_cert: None,
            tls_skip_verify: false,
            max_results: 2_000_000,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiscoveredDirectory {
    pub domain: String,
    pub base_dn: String,
    pub netbios_domain: Option<String>,
    pub computers: Vec<String>,
    pub dfs_targets: Vec<DfsTarget>,
    /// Case-folded target UNC path to its namespace. Both short/FQDN host aliases.
    pub dfs_aliases: BTreeMap<String, String>,
    pub user_names: Vec<String>,
    pub warnings: Vec<String>,
}

impl DiscoveryOptions {
    pub fn validate(&self) -> DiscoveryResult<()> {
        if self.timeout_secs == 0
            || self.page_size <= 0
            || self.page_size > 10_000
            || self.max_results == 0
        {
            return Err(DiscoveryError::Config(
                "timeout and result limits must be positive; page size must be 1..=10000".into(),
            ));
        }
        if self
            .stale_computer_months
            .is_some_and(|months| months > 12000)
        {
            return Err(DiscoveryError::Config(
                "stale computer age is too large".into(),
            ));
        }
        ldap3::parse_filter(&self.computer_filter)
            .map_err(|_| DiscoveryError::Config("invalid computer LDAP filter".into()))?;
        Ok(())
    }
}

/// Discover computers, interesting user names and DFS targets.
///
/// Authentication and query failures are returned. Malformed individual DFS
/// records become warnings, so one broken AD object cannot discard other results.
pub async fn discover(options: &DiscoveryOptions, auth: &AuthConfig) -> DiscoveryResult {
    options.validate()?;
    let domain = options
        .domain
        .clone()
        .or_else(|| auth.domain.clone())
        .or_else(|| std::env::var("USERDNSDOMAIN").ok())
        .unwrap_or_default();
    let host = options
        .controller
        .clone()
        .or_else(|| (!domain.is_empty()).then(|| domain.clone()));
    let address = match &options.ldap_url {
        Some(url) => url.clone(),
        None => format!(
            "ldaps://{}",
            host.ok_or_else(|| DiscoveryError::Config(
                "supply a domain, controller or LDAP URL".into()
            ))?
        ),
    };
    let parsed = url::Url::parse(&address).map_err(|e| DiscoveryError::Config(e.to_string()))?;
    if !matches!(parsed.scheme(), "ldap" | "ldaps")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(DiscoveryError::Config(
            "LDAP URL must use ldap:// or ldaps:// and must not contain credentials".into(),
        ));
    }
    let server_name = parsed.host_str().unwrap().to_owned();
    let timeout = Duration::from_secs(options.timeout_secs);
    let tls = ldap_auth::native_tls_config(options.tls_ca_cert.as_deref())?;
    let settings = LdapConnSettings::new()
        .set_conn_timeout(timeout)
        .set_config(tls)
        .set_starttls(options.start_tls)
        .set_no_tls_verify(options.tls_skip_verify);
    let (connection, mut ldap) =
        tokio::time::timeout(timeout, LdapConnAsync::with_settings(settings, &address))
            .await
            .map_err(|_| DiscoveryError::Timeout("connect".into()))??;
    // Abort the driver on every exit path, including cancellation by the caller.
    let driver = DriverGuard(tokio::spawn(async move { connection.drive().await }));
    tokio::time::timeout(timeout, ldap_auth::bind(&mut ldap, &server_name, auth))
        .await
        .map_err(|_| DiscoveryError::Timeout("bind".into()))??;
    let mut output = discover_bound(&mut ldap, options, domain).await;
    let _ = tokio::time::timeout(timeout, ldap.unbind()).await;
    driver.0.abort();
    if let Ok(result) = output.as_mut() {
        result.computers.sort_unstable_by_key(|s| s.to_lowercase());
        dedup_case_insensitive(&mut result.computers);
        result.user_names.sort_unstable_by_key(|s| s.to_lowercase());
        dedup_case_insensitive(&mut result.user_names);
    }
    output
}

struct DriverGuard(tokio::task::JoinHandle<Result<(), ldap3::LdapError>>);
impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn discover_bound(
    ldap: &mut Ldap,
    options: &DiscoveryOptions,
    mut domain: String,
) -> DiscoveryResult {
    let roots = query(
        ldap,
        options,
        "",
        Scope::Base,
        "(objectClass=*)",
        &[
            "defaultNamingContext",
            "configurationNamingContext",
            "dnsHostName",
        ],
    )
    .await?;
    let default_base = roots
        .first()
        .and_then(|entry| attribute(entry, "defaultNamingContext"));
    let base = options
        .base_dn
        .clone()
        .or_else(|| default_base.map(str::to_owned))
        .or_else(|| domain_to_dn(&domain).ok())
        .ok_or_else(|| {
            DiscoveryError::Config(
                "server did not return defaultNamingContext; supply base_dn or domain".into(),
            )
        })?;
    if domain.is_empty() || (!domain.contains('.') && options.domain.is_none()) {
        domain = domain_from_dn(&base);
    }
    let mut output = DiscoveredDirectory {
        domain: domain.clone(),
        base_dn: base.clone(),
        ..Default::default()
    };
    if options.user_rules {
        let config_base = roots
            .first()
            .and_then(|entry| attribute(entry, "configurationNamingContext"))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("CN=Configuration,{base}"));
        let crossref_filter = format!(
            "(&(objectClass=crossRef)(dnsRoot={})(nETBIOSName=*))",
            ldap3::ldap_escape(&domain)
        );
        let netbios = query(
            ldap,
            options,
            &format!("CN=Partitions,{config_base}"),
            Scope::Subtree,
            &crossref_filter,
            &["nETBIOSName"],
        )
        .await?;
        output.netbios_domain = netbios
            .first()
            .and_then(|entry| attribute(entry, "nETBIOSName"))
            .map(str::to_owned);
        let users = query(
            ldap,
            options,
            &base,
            Scope::Subtree,
            "(&(objectClass=user)(objectCategory=person))",
            &[
                "sAMAccountName",
                "adminCount",
                "userAccountControl",
                "servicePrincipalName",
                "userPrincipalName",
            ],
        )
        .await?;
        output.user_names = select_domain_users(&users, options, output.netbios_domain.as_deref());
        if output.netbios_domain.is_none()
            && (options
                .user_formats
                .contains(&DomainUserNameFormat::NetBIOS)
                || !options.user_strict_strings.is_empty())
        {
            output.warnings.push(
                "NetBIOS domain name was not returned; NetBIOS user formats were omitted".into(),
            );
        }
    }
    if options.discover_computers {
        // userAccountControl was accidentally omitted upstream, disabling its disabled-account filter.
        let entries = query(
            ldap,
            options,
            &base,
            Scope::Subtree,
            &options.computer_filter,
            &[
                "name",
                "dNSHostName",
                "lastLogonTimeStamp",
                "userAccountControl",
            ],
        )
        .await?;
        output.computers = select_domain_computers(&entries, options, Utc::now());
        let excluded_ips: HashSet<_> = options
            .computer_exclusions
            .iter()
            .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            .collect();
        if !excluded_ips.is_empty() {
            let timeout = Duration::from_secs(options.timeout_secs);
            let excluded_ips = &excluded_ips;
            let results: Vec<_> =
                futures::stream::iter(output.computers.drain(..).map(|computer| async move {
                    let permitted = match tokio::time::timeout(
                        timeout,
                        tokio::net::lookup_host((computer.as_str(), 445)),
                    )
                    .await
                    {
                        Ok(Ok(mut addresses)) => {
                            Some(!addresses.any(|address| excluded_ips.contains(&address.ip())))
                        }
                        _ => None,
                    };
                    (computer, permitted)
                }))
                .buffer_unordered(64)
                .collect()
                .await;
            let mut allowed = Vec::with_capacity(results.len());
            for (computer, permitted) in results {
                match permitted {
                    Some(true) => allowed.push(computer),
                    Some(false) => (),
                    None => output.warnings.push(format!(
                        "excluded {computer}: DNS failed while applying IP exclusions"
                    )),
                }
            }
            output.computers = allowed;
        }
    }
    if options.dfs {
        let v1 = query(
            ldap,
            options,
            &base,
            Scope::Subtree,
            "(objectClass=fTDfs)",
            &["remoteServerName", "pkt", "cn", "name"],
        )
        .await?;
        for entry in v1 {
            let namespace = attribute(&entry, "name")
                .or_else(|| attribute(&entry, "cn"))
                .map(str::to_owned)
                .or_else(|| dfs::dn_component(&entry.dn, 0))
                .unwrap_or_default();
            let namespace_path = format!(r"\\{}\{}", domain, namespace.trim_matches('\\'));
            for target in attributes(&entry, "remoteServerName") {
                match DfsTarget::new(namespace_path.clone(), target.to_owned()) {
                    Ok(target) => output.dfs_targets.push(target),
                    Err(error) => output.warnings.push(format!("{}: {error}", entry.dn)),
                }
            }
            for pkt in binary_attributes(&entry, "pkt") {
                match parse_dfs_v1_pkt(pkt) {
                    Ok(targets) => output.dfs_targets.extend(targets),
                    Err(error) => output.warnings.push(format!("{}: {error}", entry.dn)),
                }
            }
        }
        let v2 = query(
            ldap,
            options,
            &base,
            Scope::Subtree,
            "(|(objectClass=msDFS-Linkv2)(objectClass=msDFS-Namespacev2))",
            &["msDFS-LinkPathv2", "msDFS-TargetListv2", "cn", "name"],
        )
        .await?;
        for entry in v2 {
            let link = attribute(&entry, "msDFS-LinkPathv2");
            let namespace =
                dfs::dn_component(&entry.dn, usize::from(link.is_some())).unwrap_or_default();
            let namespace_path = format!(
                r"\\{}\{}{}",
                domain,
                namespace,
                link.unwrap_or("").replace('/', "\\")
            );
            for data in binary_attributes(&entry, "msDFS-TargetListv2") {
                match parse_dfs_v2_targets(&namespace_path, data) {
                    Ok(targets) => output.dfs_targets.extend(targets),
                    Err(error) => output.warnings.push(format!("{}: {error}", entry.dn)),
                }
            }
        }
        let mut seen = HashSet::new();
        output.dfs_targets.retain(|target| {
            seen.insert((
                target.namespace.to_lowercase(),
                target.target.to_lowercase(),
            ))
        });
        for target in &output.dfs_targets {
            for alias in target.aliases(&domain) {
                output
                    .dfs_aliases
                    .entry(alias.to_lowercase())
                    .or_insert_with(|| target.namespace.clone());
            }
        }
    }
    Ok(output)
}

async fn query(
    ldap: &mut Ldap,
    options: &DiscoveryOptions,
    base: &str,
    scope: Scope,
    filter: &str,
    attributes: &[&str],
) -> DiscoveryResult<Vec<SearchEntry>> {
    let mut cookie = Vec::new();
    let mut previous_page = None;
    let mut empty_pages = 0usize;
    let mut entries = Vec::new();
    let paged = scope != Scope::Base;
    loop {
        if paged {
            ldap.with_controls(
                PagedResults {
                    size: options.page_size,
                    cookie,
                }
                .critical(),
            );
        }
        let (page, result) = ldap
            .with_timeout(Duration::from_secs(options.timeout_secs))
            .search(base, scope, filter, attributes)
            .await?
            .success()?;
        if entries.len().saturating_add(page.len()) > options.max_results {
            return Err(DiscoveryError::Data(format!(
                "query exceeds max_results={}; raise the limit to continue",
                options.max_results
            )));
        }
        let page: Vec<_> = page.into_iter().map(SearchEntry::construct).collect();
        let page_dns: Vec<_> = page.iter().map(|entry| entry.dn.to_lowercase()).collect();
        empty_pages = if page.is_empty() { empty_pages + 1 } else { 0 };
        entries.extend(page);
        if !paged {
            break;
        }
        let control = result
            .ctrls
            .iter()
            .find(|control| control.1.ctype == "1.2.840.113556.1.4.319")
            .ok_or_else(|| {
                DiscoveryError::Data(
                    "paged query succeeded without a paging response control".into(),
                )
            })?;
        cookie = parse_paging_cookie(control.1.val.as_deref().unwrap_or_default())?;
        if cookie.is_empty() {
            break;
        }
        // Cookies are opaque: Samba legitimately keeps a stable cookie while
        // advancing server-side state. Detect repeated pages, not cookie reuse.
        let state = (cookie.clone(), page_dns);
        if previous_page.as_ref() == Some(&state) || empty_pages > 32 {
            return Err(DiscoveryError::Data("LDAP paging made no progress".into()));
        }
        previous_page = Some(state);
    }
    Ok(entries)
}

fn parse_paging_cookie(value: &[u8]) -> DiscoveryResult<Vec<u8>> {
    let error = || DiscoveryError::Data("invalid LDAP paging response control".into());
    let (rest, sequence) = ldap3::asn1::parse_tag(value).map_err(|_| error())?;
    if !rest.is_empty() {
        return Err(error());
    }
    let parts = sequence
        .match_class(ldap3::asn1::TagClass::Universal)
        .and_then(|s| s.match_id(16))
        .and_then(|s| s.expect_constructed())
        .ok_or_else(error)?;
    if parts.len() != 2 || parts[0].id != 2 || parts[1].id != 4 {
        return Err(error());
    }
    parts
        .into_iter()
        .nth(1)
        .and_then(|part| part.expect_primitive())
        .ok_or_else(error)
}

pub fn select_domain_computers(
    entries: &[SearchEntry],
    options: &DiscoveryOptions,
    now: DateTime<Utc>,
) -> Vec<String> {
    let cutoff = options
        .stale_computer_months
        .and_then(|months| now.checked_sub_months(Months::new(months)));
    let exclusions: HashSet<_> = options
        .computer_exclusions
        .iter()
        .map(|s| s.to_lowercase())
        .collect();
    let mut computers = Vec::new();
    for entry in entries {
        if number(entry, "userAccountControl") & 2 != 0 {
            continue;
        }
        if let Some(cutoff) = cutoff {
            let filetime = number(entry, "lastLogonTimeStamp");
            let seconds = i128::from(filetime) / 10_000_000 - 11_644_473_600;
            if seconds <= i128::from(cutoff.timestamp()) {
                continue;
            }
        }
        if let Some(host) = attribute(entry, "dNSHostName").filter(|s| !s.is_empty()) {
            let lower = host.to_lowercase();
            if !exclusions.contains(&lower)
                && !exclusions.contains(lower.split('.').next().unwrap_or(&lower))
            {
                computers.push(host.to_owned());
            }
        }
    }
    dedup_case_insensitive(&mut computers);
    computers
}

pub fn select_domain_users(
    entries: &[SearchEntry],
    options: &DiscoveryOptions,
    netbios_domain: Option<&str>,
) -> Vec<String> {
    let mut users = Vec::new();
    for entry in entries {
        let Some(name) = attribute(entry, "sAMAccountName").filter(|name| !name.is_empty()) else {
            continue;
        };
        let lower = name.to_lowercase();
        let flags = number(entry, "userAccountControl");
        if flags & 2 != 0
            || name.ends_with('$')
            || lower.contains("mailbox")
            || lower.contains("mbx")
        {
            continue;
        }
        let interesting = attributes(entry, "servicePrincipalName").any(|spn| !spn.is_empty())
            || attribute(entry, "adminCount") == Some("1")
            || flags & (0x10000 | 0x80000 | 0x400000 | 0x1000000) != 0
            || options
                .user_match_strings
                .iter()
                .any(|pattern| lower.contains(&pattern.to_lowercase()));
        if !interesting {
            continue;
        }
        let strict = options
            .user_strict_strings
            .iter()
            .any(|s| s.eq_ignore_ascii_case(name));
        let formats = if strict {
            &[DomainUserNameFormat::NetBIOS, DomainUserNameFormat::UPN][..]
        } else {
            &options.user_formats[..]
        };
        for format in formats {
            let formatted = match format {
                DomainUserNameFormat::SamAccountName => Some(name.to_owned()),
                DomainUserNameFormat::NetBIOS => netbios_domain
                    .filter(|domain| !domain.is_empty())
                    .map(|domain| format!(r"{domain}\{name}")),
                DomainUserNameFormat::UPN => attribute(entry, "userPrincipalName")
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| (!strict).then(|| name.to_owned())),
            };
            if let Some(formatted) =
                formatted.filter(|s| s.chars().count() >= options.user_min_length)
            {
                users.push(formatted);
            }
        }
    }
    dedup_case_insensitive(&mut users);
    users
}

fn attribute<'a>(entry: &'a SearchEntry, name: &str) -> Option<&'a str> {
    entry
        .attrs
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, values)| values.first())
        .map(String::as_str)
}
fn attributes<'a>(entry: &'a SearchEntry, name: &'a str) -> impl Iterator<Item = &'a str> {
    entry
        .attrs
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .flat_map(|(_, values)| values.iter().map(String::as_str))
}
fn binary_attributes<'a>(entry: &'a SearchEntry, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    // ldap3 classifies valid UTF-8 octet strings as text, even for binary AD attributes.
    entry
        .bin_attrs
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .flat_map(|(_, values)| values.iter().map(Vec::as_slice))
        .chain(
            entry
                .attrs
                .iter()
                .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
                .flat_map(|(_, values)| values.iter().map(|s| s.as_bytes())),
        )
}
fn number(entry: &SearchEntry, name: &str) -> u64 {
    attribute(entry, name)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}
fn dedup_case_insensitive(values: &mut Vec<String>) {
    let mut seen = HashSet::new();
    values.retain(|value| seen.insert(value.to_lowercase()));
}
fn domain_to_dn(domain: &str) -> DiscoveryResult<String> {
    if domain.is_empty() || domain.split('.').any(|label| label.is_empty()) {
        return Err(DiscoveryError::Config(
            "DNS domain is empty or invalid".into(),
        ));
    }
    Ok(domain
        .split('.')
        .map(|label| format!("DC={}", ldap3::dn_escape(label)))
        .collect::<Vec<_>>()
        .join(","))
}
fn domain_from_dn(dn: &str) -> String {
    dn.split(',')
        .filter_map(|component| component.trim().split_once('='))
        .filter(|(kind, _)| kind.eq_ignore_ascii_case("DC"))
        .map(|(_, value)| value)
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry(pairs: &[(&str, &str)]) -> SearchEntry {
        SearchEntry {
            dn: "CN=test".into(),
            attrs: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), vec![v.to_string()]))
                .collect(),
            bin_attrs: Default::default(),
        }
    }
    #[test]
    fn computers_filter_disabled_stale_and_exclusions() {
        let now = DateTime::parse_from_rfc3339("2026-12-15T00:00:00Z")
            .unwrap()
            .to_utc();
        let ft = ((now.timestamp() + 11_644_473_600) * 10_000_000).to_string();
        let entries = vec![
            entry(&[
                ("dNSHostName", "live.example.test"),
                ("lastLogonTimeStamp", &ft),
            ]),
            entry(&[
                ("dNSHostName", "disabled.example.test"),
                ("lastLogonTimeStamp", &ft),
                ("userAccountControl", "2"),
            ]),
            entry(&[
                ("dNSHostName", "stale.example.test"),
                ("lastLogonTimeStamp", "0"),
            ]),
            entry(&[
                ("dNSHostName", "excluded.example.test"),
                ("lastLogonTimeStamp", &ft),
            ]),
        ];
        let options = DiscoveryOptions {
            computer_exclusions: vec!["EXCLUDED".into()],
            ..Default::default()
        };
        assert_eq!(
            select_domain_computers(&entries, &options, now),
            ["live.example.test"]
        );
    }
    #[test]
    fn users_strict_formats_and_missing_upn() {
        let options = DiscoveryOptions {
            user_strict_strings: vec!["admin".into()],
            user_formats: vec![DomainUserNameFormat::UPN],
            ..Default::default()
        };
        let entries = vec![
            entry(&[("sAMAccountName", "admin"), ("adminCount", "1")]),
            entry(&[("sAMAccountName", "svc_backup")]),
            entry(&[("sAMAccountName", "mbx_admin"), ("adminCount", "1")]),
            entry(&[
                ("sAMAccountName", "disabled"),
                ("adminCount", "1"),
                ("userAccountControl", "2"),
            ]),
        ];
        assert_eq!(
            select_domain_users(&entries, &options, Some("ACME")),
            [r"ACME\admin", "svc_backup"]
        );
    }
    #[test]
    fn paging_cookie_rejects_truncated_input() {
        assert_eq!(
            parse_paging_cookie(&[0x30, 0x08, 0x02, 0x01, 0, 0x04, 0x03, 1, 2, 3]).unwrap(),
            [1, 2, 3]
        );
        for data in [vec![], vec![0x30, 0], vec![0x30, 0x08, 0x02, 0x01]] {
            assert!(parse_paging_cookie(&data).is_err());
        }
    }
    #[test]
    fn domain_dn_escapes_ldap_specials() {
        assert_eq!(domain_to_dn("example.test").unwrap(), "DC=example,DC=test");
        assert_eq!(domain_from_dn("DC=example,DC=test"), "example.test");
        assert!(domain_to_dn("example..test").is_err());
    }
}
