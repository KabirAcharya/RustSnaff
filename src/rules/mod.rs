//! Snaffler-compatible classifiers, independent of any filesystem or network.
//!
//! A metadata-only evaluation says whether content is needed. Supply the entire
//! (bounded) file and evaluate again to get the complete result. Content rules
//! are entered through a matching relay; they are not applied to every file.

mod bundled;

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, packed};
use md5::{Digest, Md5};
use regex::{RegexBuilder, RegexSet, RegexSetBuilder};
use regex_syntax::hir::{Class, Hir, HirKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;

thread_local! {
    /// Reusable per-thread scratch buffer for fused ASCII validation and
    /// lowercasing before case-sensitive Teddy SIMD Aho-Corasick scanning.
    static LOWER_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// Reusable per-thread scratch buffer for lowercasing/normalizing paths
    /// without embedding a large array inside `Input` or allocating per file.
    static PATH_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Fast non-cryptographic hasher used only for immutable, compile-time-built
/// rule lookup maps (extensions and exact filenames).
#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        while bytes.len() >= 8 {
            let chunk = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            h = (h.rotate_left(5) ^ chunk).wrapping_mul(K);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            h = (h.rotate_left(5) ^ chunk).wrapping_mul(K);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            h = (h.rotate_left(5) ^ (b as u64)).wrapping_mul(K);
        }
        self.0 = h;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

/// Two-stage multi-pattern matcher:
/// 1. `packed::Searcher` (256-bit AVX2 Fat Teddy / NEON Teddy SIMD) finds the
///    leftmost starting offset of any pattern in O(n / 32) SIMD steps.
/// 2. `AhoCorasick` DFA enumerates all overlapping pattern matches starting
///    from that offset (only executed when a match actually exists).
#[derive(Debug)]
struct FastMultiMatcher {
    packed: Option<packed::Searcher>,
    ac: AhoCorasick,
}

impl FastMultiMatcher {
    fn build(lits: &[&[u8]]) -> Option<Self> {
        let packed = packed::Config::new()
            .match_kind(packed::MatchKind::LeftmostFirst)
            .builder()
            .extend(lits)
            .build();
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(false)
            .kind(Some(AhoCorasickKind::DFA))
            .build(lits)
            .ok()?;
        Some(Self { packed, ac })
    }

    #[inline]
    fn find_first_start(&self, bytes: &[u8]) -> Option<usize> {
        if let Some(packed) = &self.packed {
            packed.find(bytes).map(|m| m.start())
        } else {
            self.ac.find(bytes).map(|m| m.start())
        }
    }

    #[inline]
    fn find_overlapping_from<'a, 'h>(
        &'a self,
        bytes: &'h [u8],
        start: usize,
    ) -> impl Iterator<Item = aho_corasick::Match> + 'a
    where
        'h: 'a,
    {
        self.ac.find_overlapping_iter(&bytes[start..])
    }
}

/// The upstream revision used for the embedded default rules.
pub const UPSTREAM_REVISION: &str = "50ed78372b2cdf6df5a61cfdf6fd49c0d575331f";

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("classifier evaluation cancelled")]
    Cancelled,
    #[error("classifier evaluation deadline exceeded")]
    DeadlineExceeded,
    #[error("certificate inspection failed: {0}")]
    CertificateInspection(String),
    #[error("cannot read rules at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid classifier TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid classifier {rule}: {message}")]
    Invalid { rule: String, message: String },
    #[error("classifier {rule} exceeded its regex execution budget: {message}")]
    RegexExecution { rule: String, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum EnumerationScope {
    ShareEnumeration,
    DirectoryEnumeration,
    #[default]
    FileEnumeration,
    ContentsEnumeration,
    PostMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum MatchLocation {
    ShareName,
    FilePath,
    #[default]
    FileName,
    FileExtension,
    FileContentAsString,
    FileContentAsBytes,
    FileLength,
    FileMD5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum WordListType {
    Exact,
    #[default]
    Contains,
    Regex,
    EndsWith,
    StartsWith,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum MatchAction {
    Discard,
    SendToNextScope,
    #[default]
    Snaffle,
    Relay,
    CheckForKeys,
    EnterArchive,
}

/// Snaffler's severity names; [`Triage::interest`] supplies their numeric order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum Triage {
    Black,
    Red,
    Yellow,
    #[default]
    Green,
    Gray,
}

impl Triage {
    pub const fn interest(self) -> u8 {
        match self {
            Self::Black => 3,
            Self::Red => 2,
            Self::Yellow => 1,
            Self::Green | Self::Gray => 0,
        }
    }
}

impl std::fmt::Display for Triage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// A serializable upstream TOML classifier. Word lists contain **regexes** even
/// for `Exact` and `Contains`, just as in Snaffler.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ClassifierRule {
    pub enumeration_scope: EnumerationScope,
    pub rule_name: String,
    pub match_action: MatchAction,
    pub relay_targets: Vec<String>,
    pub description: String,
    pub match_location: MatchLocation,
    pub word_list_type: WordListType,
    pub match_length: u64,
    #[serde(rename = "MatchMD5")]
    pub match_md5: Option<String>,
    pub word_list: Vec<String>,
    pub triage: Triage,
}

impl Default for ClassifierRule {
    fn default() -> Self {
        Self {
            enumeration_scope: EnumerationScope::FileEnumeration,
            rule_name: "Default".into(),
            match_action: MatchAction::Snaffle,
            relay_targets: Vec::new(),
            description: String::new(),
            match_location: MatchLocation::FileName,
            word_list_type: WordListType::Contains,
            match_length: 0,
            match_md5: None,
            word_list: Vec::new(),
            triage: Triage::Green,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct RuleDocument {
    #[serde(default, rename = "ClassifierRules")]
    pub classifier_rules: Vec<ClassifierRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiteralKind {
    Exact,
    StartsWith,
    EndsWith,
    Contains,
}

#[derive(Debug)]
enum Matcher {
    /// Pure ASCII literal pattern; matched directly on ASCII inputs and falls
    /// back to a lazily compiled Unicode regex only for non-ASCII inputs.
    AsciiLiteral {
        kind: LiteralKind,
        lower: Box<[u8]>,
        fallback: OnceLock<regex::Regex>,
    },
    /// Validated linear regex; may compile lazily on first prefilter hit when
    /// proven syntactically valid and NFA-size-bounded during `RuleSet::new()`.
    Linear {
        regex: OnceLock<regex::Regex>,
        prefilter_lits: Option<Vec<Box<[u8]>>>,
    },
    Fancy(fancy_regex::Regex),
    Bytes(regex::bytes::Regex),
}

impl Matcher {
    #[inline]
    fn is_fancy(&self) -> bool {
        matches!(self, Self::Fancy(_))
    }

    fn find_text(
        &self,
        pattern: &str,
        text: &str,
        rule_name: &str,
    ) -> Result<Option<(usize, usize)>, RuleError> {
        match self {
            Self::AsciiLiteral {
                kind,
                lower,
                fallback,
            } => {
                if text.is_ascii() {
                    return Ok(match_ascii_literal(*kind, lower, text.as_bytes()));
                }
                let regex = fallback.get_or_init(|| {
                    RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .size_limit(8 * 1024 * 1024)
                        .build()
                        .expect("validated ASCII literal pattern must compile as regex")
                });
                Ok(regex.find(text).map(|m| (m.start(), m.end())))
            }
            Self::Linear { regex, .. } => {
                let re = regex.get_or_init(|| {
                    RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .size_limit(8 * 1024 * 1024)
                        .build()
                        .expect("validated bounded linear pattern must compile as regex")
                });
                Ok(re.find(text).map(|m| (m.start(), m.end())))
            }
            Self::Fancy(regex) => regex
                .find(text)
                .map_err(|error| RuleError::RegexExecution {
                    rule: rule_name.to_owned(),
                    message: error.to_string(),
                })
                .map(|opt| opt.map(|m| (m.start(), m.end()))),
            Self::Bytes(_) => Ok(None),
        }
    }
}

#[derive(Debug)]
struct CompiledPattern {
    pattern: String,
    matcher: Matcher,
}

#[derive(Debug)]
struct CompiledRule {
    source: ClassifierRule,
    patterns: Vec<CompiledPattern>,
    targets: Vec<usize>,
    md5_bytes: Option<[u8; 16]>,
    has_fancy: bool,
    /// Lazily compiled single-pass Aho-Corasick prefilter for this rule when
    /// evaluated solo (multi-rule files use `GlobalContentPrefilter` instead).
    rule_ac: OnceLock<Option<RulePrefilterAc>>,
}

impl CompiledRule {
    fn rule_ac(&self) -> Option<&RulePrefilterAc> {
        self.rule_ac
            .get_or_init(|| build_rule_prefilter_ac(&self.source, &self.patterns))
            .as_ref()
    }
}

#[derive(Debug)]
struct RulePrefilterAc {
    ac: FastMultiMatcher,
    entries: Vec<Vec<(usize, bool)>>,
}

#[derive(Debug, Clone, Copy)]
struct RulePatRef {
    rule_idx: usize,
    pat_idx: usize,
}

#[derive(Debug, Clone, Copy)]
struct AcTarget {
    rule_idx: usize,
    pat_idx: usize,
    /// True if an AC hit is already a complete match (pure ASCII `Contains` literal);
    /// false if it is a sound prefilter for a regex that must be verified.
    exact_match: bool,
    /// True if this target belongs to a Discard rule (used in unified indices).
    is_discard: bool,
}

/// Unified lookup entry for `Exact` ASCII maps combining Discard + Positive rules.
#[derive(Debug)]
enum ExactBucket {
    Discard,
    Positive(Vec<RulePatRef>),
}

/// Fast multi-rule index for one `(scope, action-group, location)` bucket.
#[derive(Debug, Default)]
struct LocationIndex {
    exact: FastMap<Box<[u8]>, Vec<RulePatRef>>,
    starts_with: Vec<(Box<[u8]>, RulePatRef)>,
    ends_with: Vec<(Box<[u8]>, RulePatRef)>,
    ac: Option<FastMultiMatcher>,
    ac_targets: Vec<Vec<AcTarget>>,
    unprefiltered_regex_set: Option<RegexSet>,
    unprefiltered_refs: Vec<RulePatRef>,
    fancy_rules: Vec<usize>,
    all_rules: Vec<usize>,
    uses_ascii_fast_path: bool,
}

impl LocationIndex {
    #[inline]
    fn is_empty(&self) -> bool {
        self.all_rules.is_empty()
    }

    fn build(rules: &[CompiledRule], rule_indices: &[usize]) -> Self {
        let mut idx = Self {
            all_rules: rule_indices.to_vec(),
            ..Self::default()
        };
        let mut ac_dedup: FastMap<&[u8], usize> = FastMap::default();
        let mut ac_lits: Vec<&[u8]> = Vec::new();
        let mut regex_pats: Vec<&str> = Vec::new();

        for &rule_idx in rule_indices {
            let rule = &rules[rule_idx];
            if rule.has_fancy {
                idx.fancy_rules.push(rule_idx);
            }
            for (pat_idx, pat) in rule.patterns.iter().enumerate() {
                let rref = RulePatRef { rule_idx, pat_idx };
                match &pat.matcher {
                    Matcher::AsciiLiteral { kind, lower, .. } => {
                        idx.uses_ascii_fast_path = true;
                        match kind {
                            LiteralKind::Exact => {
                                idx.exact.entry(lower.clone()).or_default().push(rref);
                            }
                            LiteralKind::StartsWith => {
                                idx.starts_with.push((lower.clone(), rref));
                            }
                            LiteralKind::EndsWith => {
                                idx.ends_with.push((lower.clone(), rref));
                            }
                            LiteralKind::Contains => {
                                let target = AcTarget {
                                    rule_idx,
                                    pat_idx,
                                    exact_match: true,
                                    is_discard: false,
                                };
                                if let Some(&slot) = ac_dedup.get(lower.as_ref()) {
                                    idx.ac_targets[slot].push(target);
                                } else {
                                    let slot = ac_lits.len();
                                    ac_dedup.insert(lower.as_ref(), slot);
                                    ac_lits.push(lower.as_ref());
                                    idx.ac_targets.push(vec![target]);
                                }
                            }
                        }
                    }
                    Matcher::Linear { prefilter_lits, .. } => {
                        if let Some(lits) = prefilter_lits {
                            idx.uses_ascii_fast_path = true;
                            for lit in lits {
                                let target = AcTarget {
                                    rule_idx,
                                    pat_idx,
                                    exact_match: false,
                                    is_discard: false,
                                };
                                if let Some(&slot) = ac_dedup.get(lit.as_ref()) {
                                    idx.ac_targets[slot].push(target);
                                } else {
                                    let slot = ac_lits.len();
                                    ac_dedup.insert(lit.as_ref(), slot);
                                    ac_lits.push(lit.as_ref());
                                    idx.ac_targets.push(vec![target]);
                                }
                            }
                        } else {
                            regex_pats.push(pat.pattern.as_str());
                            idx.unprefiltered_refs.push(rref);
                        }
                    }
                    Matcher::Fancy(_) | Matcher::Bytes(_) => {}
                }
            }
        }

        if !ac_lits.is_empty() {
            idx.ac = FastMultiMatcher::build(&ac_lits);
        }
        if !regex_pats.is_empty() {
            idx.unprefiltered_regex_set = RegexSetBuilder::new(&regex_pats)
                .case_insensitive(true)
                .size_limit(16 * 1024 * 1024)
                .build()
                .ok();
        }
        idx
    }

    #[inline]
    fn any_match(
        &self,
        text: &str,
        lower_bytes: Option<&[u8]>,
        rules: &[CompiledRule],
        input: &Input<'_>,
        config: EvalConfig<'_>,
    ) -> Result<bool, RuleError> {
        if self.all_rules.is_empty() {
            return Ok(false);
        }
        let Some(bytes) = lower_bytes else {
            if self.uses_ascii_fast_path {
                for &rule_idx in &self.all_rules {
                    config.checkpoint()?;
                    if rule_matches(&rules[rule_idx], input, config)?.is_some() {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            if let Some(set) = &self.unprefiltered_regex_set
                && set.is_match(text)
            {
                return Ok(true);
            }
            for &rule_idx in &self.fancy_rules {
                config.checkpoint()?;
                if rule_matches_fancy_only(&rules[rule_idx], text, config)?.is_some() {
                    return Ok(true);
                }
            }
            return Ok(false);
        };
        if !self.exact.is_empty() && self.exact.contains_key(bytes) {
            return Ok(true);
        }
        for (lit, _) in &self.starts_with {
            if bytes.starts_with(lit) {
                return Ok(true);
            }
        }
        for (lit, _) in &self.ends_with {
            if bytes.ends_with(lit) {
                return Ok(true);
            }
        }
        if let Some(ac) = &self.ac
            && let Some(start) = ac.find_first_start(bytes)
        {
            for m in ac.find_overlapping_from(bytes, start) {
                for target in &self.ac_targets[m.pattern().as_usize()] {
                    if target.exact_match {
                        return Ok(true);
                    }
                    let rule = &rules[target.rule_idx];
                    let pat = &rule.patterns[target.pat_idx];
                    let verify_text = if text.is_empty() {
                        location_text(rule.source.match_location, input)
                    } else {
                        text
                    };
                    if pat
                        .matcher
                        .find_text(&pat.pattern, verify_text, &rule.source.rule_name)?
                        .is_some()
                    {
                        return Ok(true);
                    }
                }
            }
        }
        if let Some(set) = &self.unprefiltered_regex_set
            && set.is_match(text)
        {
            return Ok(true);
        }
        for &rule_idx in &self.fancy_rules {
            config.checkpoint()?;
            if rule_matches_fancy_only(&rules[rule_idx], text, config)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[inline]
    fn collect_matches(
        &self,
        text: &str,
        lower_bytes: Option<&[u8]>,
        rules: &[CompiledRule],
        config: EvalConfig<'_>,
        hits: &mut SmallHits,
    ) -> Result<(), RuleError> {
        if self.all_rules.is_empty() {
            return Ok(());
        }
        let Some(bytes) = lower_bytes else {
            if self.uses_ascii_fast_path {
                for &rule_idx in &self.all_rules {
                    config.checkpoint()?;
                    hits.push(rule_idx, None);
                }
                return Ok(());
            }
            if let Some(set) = &self.unprefiltered_regex_set
                && set.is_match(text)
            {
                for idx in set.matches(text).iter() {
                    hits.push(self.unprefiltered_refs[idx].rule_idx, None);
                }
            }
            for &rule_idx in &self.fancy_rules {
                config.checkpoint()?;
                if rule_matches_fancy_only(&rules[rule_idx], text, config)?.is_some() {
                    hits.push(rule_idx, None);
                }
            }
            return Ok(());
        };
        if !self.exact.is_empty()
            && let Some(refs) = self.exact.get(bytes)
        {
            push_exact_refs(refs, rules, hits);
        }
        for (lit, r) in &self.starts_with {
            if bytes.starts_with(lit) {
                hits.push(r.rule_idx, None);
            }
        }
        for (lit, r) in &self.ends_with {
            if bytes.ends_with(lit) {
                hits.push(r.rule_idx, None);
            }
        }
        if let Some(ac) = &self.ac
            && let Some(start) = ac.find_first_start(bytes)
        {
            for m in ac.find_overlapping_from(bytes, start) {
                for target in &self.ac_targets[m.pattern().as_usize()] {
                    hits.push(target.rule_idx, None);
                }
            }
        }
        if let Some(set) = &self.unprefiltered_regex_set
            && set.is_match(text)
        {
            for idx in set.matches(text).iter() {
                hits.push(self.unprefiltered_refs[idx].rule_idx, None);
            }
        }
        for &rule_idx in &self.fancy_rules {
            config.checkpoint()?;
            if rule_matches_fancy_only(&rules[rule_idx], text, config)?.is_some() {
                hits.push(rule_idx, None);
            }
        }
        Ok(())
    }
}

#[inline]
fn push_exact_refs(refs: &[RulePatRef], rules: &[CompiledRule], hits: &mut SmallHits) {
    for r in refs {
        let rule = &rules[r.rule_idx];
        let fast = if rule.patterns.len() == 1
            || r.pat_idx == 0
            || (!rule.has_fancy
                && rule.patterns[..r.pat_idx].iter().all(|p| {
                    matches!(
                        p.matcher,
                        Matcher::AsciiLiteral {
                            kind: LiteralKind::Exact,
                            ..
                        }
                    )
                })) {
            Some(r.pat_idx)
        } else {
            None
        };
        hits.push(r.rule_idx, fast);
    }
}

/// Unified Discard + Positive index for ASCII file metadata evaluation.
/// Combines both discard and positive rules into a single FxHash lookup for
/// `FileExtension`, a single FxHash lookup for `FileName`, and a single
/// Teddy SIMD Aho-Corasick scan for `FilePath`.
#[derive(Debug, Default)]
struct UnifiedFileMetaIndex {
    /// True when no complex metadata rules (unprefiltered regexes, fancy rules,
    /// content discards, or `other_rules`) exist, allowing the unified fast path.
    enabled: bool,
    ext_exact: FastMap<Box<[u8]>, ExactBucket>,
    name_exact: FastMap<Box<[u8]>, ExactBucket>,
    name_starts_with: Vec<(Box<[u8]>, RulePatRef, bool)>,
    name_ends_with: Vec<(Box<[u8]>, RulePatRef, bool)>,
    name_ac: Option<FastMultiMatcher>,
    name_ac_targets: Vec<Vec<AcTarget>>,
    path_ac: Option<FastMultiMatcher>,
    path_ac_targets: Vec<Vec<AcTarget>>,
}

impl UnifiedFileMetaIndex {
    fn build(
        rules: &[CompiledRule],
        discards: &ScopeGroupIndex,
        positives: &ScopeGroupIndex,
        has_content_discards: bool,
    ) -> Self {
        let can_unify = !has_content_discards
            && discards.other_rules.is_empty()
            && positives.other_rules.is_empty()
            && discards.ext.starts_with.is_empty()
            && discards.ext.ends_with.is_empty()
            && discards.ext.ac.is_none()
            && discards.ext.unprefiltered_regex_set.is_none()
            && discards.ext.fancy_rules.is_empty()
            && positives.ext.starts_with.is_empty()
            && positives.ext.ends_with.is_empty()
            && positives.ext.ac.is_none()
            && positives.ext.unprefiltered_regex_set.is_none()
            && positives.ext.fancy_rules.is_empty()
            && discards.name.unprefiltered_regex_set.is_none()
            && discards.name.fancy_rules.is_empty()
            && positives.name.unprefiltered_regex_set.is_none()
            && positives.name.fancy_rules.is_empty()
            && discards.path.exact.is_empty()
            && discards.path.starts_with.is_empty()
            && discards.path.ends_with.is_empty()
            && discards.path.unprefiltered_regex_set.is_none()
            && discards.path.fancy_rules.is_empty()
            && positives.path.exact.is_empty()
            && positives.path.starts_with.is_empty()
            && positives.path.ends_with.is_empty()
            && positives.path.unprefiltered_regex_set.is_none()
            && positives.path.fancy_rules.is_empty();

        if !can_unify {
            return Self::default();
        }

        let mut ext_exact: FastMap<Box<[u8]>, ExactBucket> = FastMap::default();
        for (k, refs) in &positives.ext.exact {
            ext_exact.insert(k.clone(), ExactBucket::Positive(refs.clone()));
        }
        for k in discards.ext.exact.keys() {
            // Discard always overrides Positive.
            ext_exact.insert(k.clone(), ExactBucket::Discard);
        }

        let mut name_exact: FastMap<Box<[u8]>, ExactBucket> = FastMap::default();
        for (k, refs) in &positives.name.exact {
            name_exact.insert(k.clone(), ExactBucket::Positive(refs.clone()));
        }
        for k in discards.name.exact.keys() {
            name_exact.insert(k.clone(), ExactBucket::Discard);
        }

        let mut name_starts_with = Vec::new();
        for (lit, r) in &discards.name.starts_with {
            name_starts_with.push((lit.clone(), *r, true));
        }
        for (lit, r) in &positives.name.starts_with {
            name_starts_with.push((lit.clone(), *r, false));
        }

        let mut name_ends_with = Vec::new();
        for (lit, r) in &discards.name.ends_with {
            name_ends_with.push((lit.clone(), *r, true));
        }
        for (lit, r) in &positives.name.ends_with {
            name_ends_with.push((lit.clone(), *r, false));
        }

        let (name_ac, name_ac_targets) =
            build_unified_ac(rules, &discards.name.all_rules, &positives.name.all_rules);
        let (path_ac, path_ac_targets) =
            build_unified_ac(rules, &discards.path.all_rules, &positives.path.all_rules);

        Self {
            enabled: true,
            ext_exact,
            name_exact,
            name_starts_with,
            name_ends_with,
            name_ac,
            name_ac_targets,
            path_ac,
            path_ac_targets,
        }
    }
}

fn build_unified_ac(
    rules: &[CompiledRule],
    discard_rules: &[usize],
    positive_rules: &[usize],
) -> (Option<FastMultiMatcher>, Vec<Vec<AcTarget>>) {
    let mut dedup: FastMap<&[u8], usize> = FastMap::default();
    let mut lits: Vec<&[u8]> = Vec::new();
    let mut targets: Vec<Vec<AcTarget>> = Vec::new();

    for (rule_list, is_discard) in [(discard_rules, true), (positive_rules, false)] {
        for &rule_idx in rule_list {
            let rule = &rules[rule_idx];
            for (pat_idx, pat) in rule.patterns.iter().enumerate() {
                match &pat.matcher {
                    Matcher::AsciiLiteral {
                        kind: LiteralKind::Contains,
                        lower,
                        ..
                    } => {
                        let target = AcTarget {
                            rule_idx,
                            pat_idx,
                            exact_match: true,
                            is_discard,
                        };
                        if let Some(&slot) = dedup.get(lower.as_ref()) {
                            targets[slot].push(target);
                        } else {
                            let slot = lits.len();
                            dedup.insert(lower.as_ref(), slot);
                            lits.push(lower.as_ref());
                            targets.push(vec![target]);
                        }
                    }
                    Matcher::Linear {
                        prefilter_lits: Some(plits),
                        ..
                    } => {
                        for lit in plits {
                            let target = AcTarget {
                                rule_idx,
                                pat_idx,
                                exact_match: false,
                                is_discard,
                            };
                            if let Some(&slot) = dedup.get(lit.as_ref()) {
                                targets[slot].push(target);
                            } else {
                                let slot = lits.len();
                                dedup.insert(lit.as_ref(), slot);
                                lits.push(lit.as_ref());
                                targets.push(vec![target]);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let ac = if lits.is_empty() {
        None
    } else {
        FastMultiMatcher::build(&lits)
    };
    (ac, targets)
}

const NO_PAT_HINT: u32 = u32::MAX;

/// Compact 64-byte stack-first collector for matched candidate rules.
struct SmallHits {
    items: [(u32, u32); 8],
    len: usize,
    overflow: Vec<(usize, Option<usize>)>,
}

impl SmallHits {
    #[inline]
    fn new() -> Self {
        Self {
            items: [(0, NO_PAT_HINT); 8],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn push(&mut self, rule_idx: usize, exact_pat: Option<usize>) {
        if self.len < 8
            && let (Ok(r), Some(p)) = (
                u32::try_from(rule_idx),
                match exact_pat {
                    None => Some(NO_PAT_HINT),
                    Some(p) => u32::try_from(p).ok().filter(|&v| v != NO_PAT_HINT),
                },
            )
        {
            self.items[self.len] = (r, p);
            self.len += 1;
        } else {
            self.overflow.push((rule_idx, exact_pat));
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0 && self.overflow.is_empty()
    }

    fn into_sorted_iter(mut self) -> SmallHitsIter {
        if self.overflow.is_empty() {
            let slice = &mut self.items[..self.len];
            slice.sort_unstable_by_key(|&(idx, _)| idx);
            let mut write = 0;
            for read in 0..slice.len() {
                let (r, p) = slice[read];
                if write > 0 && slice[write - 1].0 == r {
                    slice[write - 1].1 = merge_exact_hint_u32(slice[write - 1].1, p);
                } else {
                    slice[write] = (r, p);
                    write += 1;
                }
            }
            SmallHitsIter::Inline {
                items: self.items,
                pos: 0,
                len: write,
            }
        } else {
            let mut all = Vec::with_capacity(self.len + self.overflow.len());
            for &(r, p) in &self.items[..self.len] {
                let pat = (p != NO_PAT_HINT).then_some(p as usize);
                all.push((r as usize, pat));
            }
            all.extend(self.overflow);
            all.sort_unstable_by_key(|&(idx, _)| idx);
            let mut write = 0;
            for read in 0..all.len() {
                let (r, p) = all[read];
                if write > 0 && all[write - 1].0 == r {
                    all[write - 1].1 = merge_exact_hint(all[write - 1].1, p);
                } else {
                    all[write] = (r, p);
                    write += 1;
                }
            }
            all.truncate(write);
            SmallHitsIter::Heap(all.into_iter())
        }
    }
}

#[inline]
fn merge_exact_hint_u32(a: u32, b: u32) -> u32 {
    if a == NO_PAT_HINT || b == NO_PAT_HINT {
        NO_PAT_HINT
    } else {
        a.min(b)
    }
}

#[inline]
fn merge_exact_hint(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        _ => None,
    }
}

enum SmallHitsIter {
    Inline {
        items: [(u32, u32); 8],
        pos: usize,
        len: usize,
    },
    Heap(std::vec::IntoIter<(usize, Option<usize>)>),
}

impl Iterator for SmallHitsIter {
    type Item = (usize, Option<usize>);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Inline { items, pos, len } => {
                if *pos < *len {
                    let (r, p) = items[*pos];
                    *pos += 1;
                    Some((r as usize, (p != NO_PAT_HINT).then_some(p as usize)))
                } else {
                    None
                }
            }
            Self::Heap(iter) => iter.next(),
        }
    }
}

#[derive(Debug, Default)]
struct ScopeGroupIndex {
    ext: LocationIndex,
    name: LocationIndex,
    path: LocationIndex,
    other_rules: Vec<usize>,
}

impl ScopeGroupIndex {
    fn build(rules: &[CompiledRule], rule_indices: &[usize]) -> Self {
        let mut ext = Vec::new();
        let mut name = Vec::new();
        let mut path = Vec::new();
        let mut other = Vec::new();
        for &idx in rule_indices {
            match rules[idx].source.match_location {
                MatchLocation::FileExtension => ext.push(idx),
                MatchLocation::FileName => name.push(idx),
                MatchLocation::FilePath | MatchLocation::ShareName => path.push(idx),
                MatchLocation::FileLength
                | MatchLocation::FileMD5
                | MatchLocation::FileContentAsString
                | MatchLocation::FileContentAsBytes => other.push(idx),
            }
        }
        Self {
            ext: LocationIndex::build(rules, &ext),
            name: LocationIndex::build(rules, &name),
            path: LocationIndex::build(rules, &path),
            other_rules: other,
        }
    }
}

/// Global SIMD Aho-Corasick prefilter over all `ContentsEnumeration` string
/// patterns that have sound >=3-byte ASCII required literals.
/// Redundant superstrings (e.g. `password=` when `pass` is present) are folded
/// into their shorter substring's target list so the automaton stays compact
/// and runs in 256-bit AVX2 / NEON Teddy SIMD.
#[derive(Debug)]
struct GlobalContentPrefilter {
    ac: FastMultiMatcher,
    targets: Vec<Vec<AcTarget>>,
    uncovered_rules: HashSet<usize>,
}

#[derive(Debug)]
struct CompiledRuleSet {
    rules: Vec<CompiledRule>,
    file_meta_discards: ScopeGroupIndex,
    file_content_discards: Vec<usize>,
    file_positive: ScopeGroupIndex,
    unified_file_meta: UnifiedFileMetaIndex,
    share_discards: ScopeGroupIndex,
    share_positive: ScopeGroupIndex,
    dir_discards: ScopeGroupIndex,
    dir_positive: ScopeGroupIndex,
    content_rules_are_leaf_string_snaffle: bool,
    has_fancy_content: bool,
    global_content_prefilter: OnceLock<Option<GlobalContentPrefilter>>,
}

impl CompiledRuleSet {
    fn global_content_prefilter(&self) -> Option<&GlobalContentPrefilter> {
        self.global_content_prefilter
            .get_or_init(|| {
                let mut dedup: FastMap<&[u8], usize> = FastMap::default();
                let mut raw_lits: Vec<&[u8]> = Vec::new();
                let mut raw_targets: Vec<Vec<AcTarget>> = Vec::new();
                let mut uncovered_rules = HashSet::new();

                for (rule_idx, rule) in self.rules.iter().enumerate() {
                    if rule.source.enumeration_scope != EnumerationScope::ContentsEnumeration
                        || rule.source.match_location != MatchLocation::FileContentAsString
                    {
                        continue;
                    }
                    for (pat_idx, pat) in rule.patterns.iter().enumerate() {
                        match &pat.matcher {
                            Matcher::AsciiLiteral { lower, .. } if lower.len() >= 3 => {
                                let target = AcTarget {
                                    rule_idx,
                                    pat_idx,
                                    exact_match: false,
                                    is_discard: false,
                                };
                                if let Some(&slot) = dedup.get(lower.as_ref()) {
                                    raw_targets[slot].push(target);
                                } else {
                                    let slot = raw_lits.len();
                                    dedup.insert(lower.as_ref(), slot);
                                    raw_lits.push(lower.as_ref());
                                    raw_targets.push(vec![target]);
                                }
                            }
                            Matcher::Linear {
                                prefilter_lits: Some(plits),
                                ..
                            } => {
                                for lit in plits {
                                    let target = AcTarget {
                                        rule_idx,
                                        pat_idx,
                                        exact_match: false,
                                        is_discard: false,
                                    };
                                    if let Some(&slot) = dedup.get(lit.as_ref()) {
                                        raw_targets[slot].push(target);
                                    } else {
                                        let slot = raw_lits.len();
                                        dedup.insert(lit.as_ref(), slot);
                                        raw_lits.push(lit.as_ref());
                                        raw_targets.push(vec![target]);
                                    }
                                }
                            }
                            _ => {
                                uncovered_rules.insert(rule_idx);
                            }
                        }
                    }
                }
                if raw_lits.is_empty() {
                    return None;
                }

                // Prune redundant superstrings: if literal `j` contains a
                // strictly shorter literal `i`, fold `j`'s targets into `i`.
                let mut order: Vec<usize> = (0..raw_lits.len()).collect();
                order.sort_unstable_by_key(|&i| raw_lits[i].len());
                let mut lits: Vec<&[u8]> = Vec::with_capacity(raw_lits.len());
                let mut targets: Vec<Vec<AcTarget>> = Vec::with_capacity(raw_lits.len());
                for idx in order {
                    let cand = raw_lits[idx];
                    if let Some(parent_slot) = lits
                        .iter()
                        .position(|short| memchr::memmem::find(cand, short).is_some())
                    {
                        for t in &raw_targets[idx] {
                            if !targets[parent_slot]
                                .iter()
                                .any(|e| e.rule_idx == t.rule_idx && e.pat_idx == t.pat_idx)
                            {
                                targets[parent_slot].push(*t);
                            }
                        }
                    } else {
                        lits.push(cand);
                        targets.push(std::mem::take(&mut raw_targets[idx]));
                    }
                }

                let ac = FastMultiMatcher::build(&lits)?;
                Some(GlobalContentPrefilter {
                    ac,
                    targets,
                    uncovered_rules,
                })
            })
            .as_ref()
    }
}

/// A compiled, validated rule graph. Clones share no mutable global state and
/// may be evaluated concurrently by independent scans.
#[derive(Debug, Clone)]
pub struct RuleSet {
    inner: Arc<CompiledRuleSet>,
}

/// The path may be local, UNC, or an SMB URL. Both separator forms are accepted.
#[derive(Debug, Clone, Copy)]
pub struct FileContext<'a> {
    pub path: &'a str,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct EvaluationOptions {
    pub interest_level: u8,
    pub max_content_size: u64,
    pub context_bytes: usize,
    pub cert_passwords: Vec<String>,
    /// Cooperative cancellation checked between rules, regexes and KDF calls.
    pub cancellation: Option<tokio_util::sync::CancellationToken>,
    /// Absolute deadline for this file's CPU work.
    pub deadline: Option<std::time::Instant>,
}

impl Default for EvaluationOptions {
    fn default() -> Self {
        Self {
            interest_level: 0,
            max_content_size: 500_000,
            context_bytes: 200,
            cancellation: None,
            deadline: None,
            cert_passwords: [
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
            .map(String::from)
            .collect(),
        }
    }
}

impl EvaluationOptions {
    #[inline]
    pub(crate) fn as_config(&self) -> EvalConfig<'_> {
        EvalConfig {
            interest_level: self.interest_level,
            max_content_size: self.max_content_size,
            context_bytes: self.context_bytes,
            cert_passwords: &self.cert_passwords,
            cancellation: self.cancellation.as_ref(),
            deadline: self.deadline,
        }
    }
}

/// Zero-allocation borrowed evaluation configuration used internally.
#[derive(Clone, Copy)]
pub(crate) struct EvalConfig<'a> {
    pub interest_level: u8,
    pub max_content_size: u64,
    pub context_bytes: usize,
    pub cert_passwords: &'a [String],
    pub cancellation: Option<&'a tokio_util::sync::CancellationToken>,
    pub deadline: Option<std::time::Instant>,
}

impl EvalConfig<'_> {
    #[inline]
    pub(crate) fn checkpoint(&self) -> Result<(), RuleError> {
        if self.cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(RuleError::Cancelled);
        }
        if self
            .deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err(RuleError::DeadlineExceeded);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule_name: String,
    pub triage: Triage,
    pub matched_pattern: String,
    pub context: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evaluation {
    pub discarded: bool,
    pub needs_content: bool,
    pub matches: Vec<RuleMatch>,
}

/// Stack-first bitset for tracking visited rules without heap allocation for
/// normal rulesets (<= 128 rules).
enum Visited {
    Inline([u64; 2]),
    Heap(Vec<u64>),
}

impl Visited {
    #[inline]
    fn new(len: usize) -> Self {
        if len <= 128 {
            Self::Inline([0, 0])
        } else {
            Self::Heap(vec![0; len.div_ceil(64)])
        }
    }

    #[inline]
    fn contains(&self, index: usize) -> bool {
        let word = index >> 6;
        let mask = 1u64 << (index & 63);
        match self {
            Self::Inline(bits) => (bits[word] & mask) != 0,
            Self::Heap(bits) => (bits[word] & mask) != 0,
        }
    }

    #[inline]
    fn insert(&mut self, index: usize) -> bool {
        let word = index >> 6;
        let mask = 1u64 << (index & 63);
        let slot = match self {
            Self::Inline(bits) => &mut bits[word],
            Self::Heap(bits) => &mut bits[word],
        };
        let was_unset = (*slot & mask) == 0;
        *slot |= mask;
        was_unset
    }
}

impl RuleSet {
    pub fn bundled() -> Result<Self, RuleError> {
        let mut rules = Vec::with_capacity(96);
        for (_, source) in bundled::SOURCES {
            let document: RuleDocument = toml::from_str(source.trim_start_matches('\u{feff}'))?;
            rules.extend(document.classifier_rules);
        }
        Self::new(rules)
    }

    pub fn from_toml(source: &str) -> Result<Self, RuleError> {
        let document: RuleDocument = toml::from_str(source.trim_start_matches('\u{feff}'))?;
        Self::new(document.classifier_rules)
    }

    /// Recursively load TOML files in deterministic path order. Symlinked
    /// directories are not followed, preventing configuration traversal loops.
    pub fn load_dir(path: impl AsRef<Path>) -> Result<Self, RuleError> {
        let mut paths = Vec::new();
        collect_toml(path.as_ref(), &mut paths)?;
        paths.sort();
        let mut rules = Vec::new();
        for path in paths {
            let source =
                std::fs::read_to_string(&path).map_err(|source| RuleError::Io { path, source })?;
            let document: RuleDocument = toml::from_str(source.trim_start_matches('\u{feff}'))?;
            rules.extend(document.classifier_rules);
        }
        Self::new(rules)
    }

    pub fn new(rules: Vec<ClassifierRule>) -> Result<Self, RuleError> {
        let mut names = HashMap::with_capacity(rules.len());
        for (index, rule) in rules.iter().enumerate() {
            validate_rule(rule)?;
            if names.insert(rule.rule_name.as_str(), index).is_some() {
                return Err(invalid(rule, "duplicate rule name"));
            }
        }
        let mut compiled = Vec::with_capacity(rules.len());
        let mut file_meta_discard_ids = Vec::new();
        let mut file_content_discard_ids = Vec::new();
        let mut file_positive_ids = Vec::new();
        let mut share_discard_ids = Vec::new();
        let mut share_positive_ids = Vec::new();
        let mut dir_discard_ids = Vec::new();
        let mut dir_positive_ids = Vec::new();
        let mut content_rules_are_leaf_string_snaffle = true;
        let mut has_fancy_content = false;

        for (index, rule) in rules.iter().enumerate() {
            let patterns: Vec<CompiledPattern> = rule
                .word_list
                .iter()
                .map(|word| compile_pattern(rule, word))
                .collect::<Result<_, _>>()?;
            let mut targets = Vec::with_capacity(rule.relay_targets.len());
            for target in &rule.relay_targets {
                let target_idx = *names.get(target.as_str()).ok_or_else(|| {
                    invalid(rule, format!("relay target {target:?} does not exist"))
                })?;
                if !matches!(
                    rules[target_idx].enumeration_scope,
                    EnumerationScope::FileEnumeration | EnumerationScope::ContentsEnumeration
                ) {
                    return Err(invalid(
                        rule,
                        format!("relay target {target:?} must be a file or content classifier"),
                    ));
                }
                targets.push(target_idx);
            }
            let md5_bytes = if rule.match_location == MatchLocation::FileMD5 {
                let hex_str = rule.match_md5.as_deref().unwrap_or("");
                let mut out = [0u8; 16];
                hex::decode_to_slice(hex_str, &mut out).map_err(|_| {
                    invalid(rule, "FileMD5 requires a 32-character hexadecimal MatchMD5")
                })?;
                Some(out)
            } else {
                None
            };
            let has_fancy = patterns.iter().any(|p| p.matcher.is_fancy());

            match (rule.enumeration_scope, rule.match_action) {
                (
                    EnumerationScope::FileEnumeration | EnumerationScope::PostMatch,
                    MatchAction::Discard,
                ) => {
                    if is_content_location(rule.match_location) {
                        file_content_discard_ids.push(index);
                    } else {
                        file_meta_discard_ids.push(index);
                    }
                }
                (EnumerationScope::FileEnumeration, _) => {
                    file_positive_ids.push(index);
                }
                (EnumerationScope::ShareEnumeration, MatchAction::Discard) => {
                    share_discard_ids.push(index);
                }
                (EnumerationScope::ShareEnumeration, MatchAction::Snaffle) => {
                    share_positive_ids.push(index);
                }
                (EnumerationScope::DirectoryEnumeration, MatchAction::Discard) => {
                    dir_discard_ids.push(index);
                }
                (EnumerationScope::DirectoryEnumeration, MatchAction::Snaffle) => {
                    dir_positive_ids.push(index);
                }
                (EnumerationScope::ContentsEnumeration, _) => {
                    if rule.match_action != MatchAction::Snaffle
                        || rule.match_location != MatchLocation::FileContentAsString
                    {
                        content_rules_are_leaf_string_snaffle = false;
                    }
                    if has_fancy {
                        has_fancy_content = true;
                    }
                }
                _ => {}
            }

            compiled.push(CompiledRule {
                source: rule.clone(),
                patterns,
                targets,
                md5_bytes,
                has_fancy,
                rule_ac: OnceLock::new(),
            });
        }

        validate_cycles(&compiled)?;

        let file_meta_discards = ScopeGroupIndex::build(&compiled, &file_meta_discard_ids);
        let file_positive = ScopeGroupIndex::build(&compiled, &file_positive_ids);
        let unified_file_meta = UnifiedFileMetaIndex::build(
            &compiled,
            &file_meta_discards,
            &file_positive,
            !file_content_discard_ids.is_empty(),
        );
        let share_discards = ScopeGroupIndex::build(&compiled, &share_discard_ids);
        let share_positive = ScopeGroupIndex::build(&compiled, &share_positive_ids);
        let dir_discards = ScopeGroupIndex::build(&compiled, &dir_discard_ids);
        let dir_positive = ScopeGroupIndex::build(&compiled, &dir_positive_ids);

        Ok(Self {
            inner: Arc::new(CompiledRuleSet {
                rules: compiled,
                file_meta_discards,
                file_content_discards: file_content_discard_ids,
                file_positive,
                unified_file_meta,
                share_discards,
                share_positive,
                dir_discards,
                dir_positive,
                content_rules_are_leaf_string_snaffle,
                has_fancy_content,
                global_content_prefilter: OnceLock::new(),
            }),
        })
    }

    pub fn len(&self) -> usize {
        self.inner.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.inner.rules.is_empty()
    }
    pub fn rules(&self) -> impl ExactSizeIterator<Item = &ClassifierRule> {
        self.inner.rules.iter().map(|rule| &rule.source)
    }

    /// True if evaluating metadata-only file rules never requires Fancy regexes
    /// or content discards (allows ultra-fast inline filtering in the scanner).
    #[inline]
    pub(crate) fn is_fast_metadata(&self) -> bool {
        let s = &self.inner;
        s.file_content_discards.is_empty()
            && s.file_meta_discards.ext.fancy_rules.is_empty()
            && s.file_meta_discards.name.fancy_rules.is_empty()
            && s.file_meta_discards.path.fancy_rules.is_empty()
            && s.file_positive.ext.fancy_rules.is_empty()
            && s.file_positive.name.fancy_rules.is_empty()
            && s.file_positive.path.fancy_rules.is_empty()
    }

    #[inline]
    pub(crate) fn has_fancy_content(&self) -> bool {
        self.inner.has_fancy_content
    }

    /// Add literal domain account names to selected rules. Names are escaped so
    /// AD values cannot inject regex syntax. Apply minimum-length/account filters
    /// in the directory discovery layer before calling this method.
    pub fn append_domain_users(
        &mut self,
        users: &[String],
        rule_names: &[String],
    ) -> Result<(), RuleError> {
        let mut updated: Vec<_> = self.rules().cloned().collect();
        for name in rule_names {
            let rule = updated
                .iter_mut()
                .find(|r| r.rule_name == *name)
                .ok_or_else(|| RuleError::Invalid {
                    rule: name.clone(),
                    message: "domain-user target rule does not exist".into(),
                })?;
            let mut existing: HashSet<String> = rule.word_list.iter().cloned().collect();
            for user in users.iter().filter(|u| !u.is_empty()) {
                let escaped = regex::escape(user);
                if existing.insert(escaped.clone()) {
                    rule.word_list.push(escaped);
                }
            }
        }
        *self = Self::new(updated)?;
        Ok(())
    }

    pub fn evaluate_file(
        &self,
        file: FileContext<'_>,
        content: Option<&[u8]>,
        options: &EvaluationOptions,
    ) -> Result<Evaluation, RuleError> {
        self.evaluate_file_with_config(file, content, options.as_config())
    }

    pub(crate) fn evaluate_file_with_config(
        &self,
        file: FileContext<'_>,
        content: Option<&[u8]>,
        config: EvalConfig<'_>,
    ) -> Result<Evaluation, RuleError> {
        let (eval, _) = self.evaluate_file_detailed(file, content, config)?;
        Ok(eval)
    }

    /// Evaluates a file and also reports whether any `CheckForKeys` rule was
    /// reached (which may invoke expensive PBKDF2/PKCS#12 KDFs).
    pub(crate) fn evaluate_file_detailed(
        &self,
        file: FileContext<'_>,
        content: Option<&[u8]>,
        config: EvalConfig<'_>,
    ) -> Result<(Evaluation, bool), RuleError> {
        config.checkpoint()?;
        let inner = &self.inner;
        let input = Input::new(file, content, config.max_content_size);
        let mut result = Evaluation::default();
        let mut needs_keys = false;
        let mut hits = SmallHits::new();

        // Fast unified path for ASCII filenames/paths when no content discards
        // or complex unprefiltered/fancy metadata rules exist (always true for
        // bundled rules). Performs 1 ext lookup, 1 name lookup, 1 name scan,
        // and 1 path scan covering BOTH discards and positive entry rules.
        if inner.unified_file_meta.enabled && file.path.is_ascii() {
            let u = &inner.unified_file_meta;

            // 1. Unified extension exact lookup (discards take precedence).
            if !input.extension.is_empty() && !u.ext_exact.is_empty() {
                let ext_hit = with_ascii_lower_small(input.extension, |lower_ext| {
                    match u.ext_exact.get(lower_ext) {
                        Some(ExactBucket::Discard) => true,
                        Some(ExactBucket::Positive(refs)) => {
                            push_exact_refs(refs, &inner.rules, &mut hits);
                            false
                        }
                        None => false,
                    }
                });
                if ext_hit {
                    result.discarded = true;
                    return Ok((result, false));
                }
            }

            // 2. Unified filename exact + starts_with + ends_with + AC lookup.
            let name_discarded =
                with_ascii_lower_small(input.name, |lower_name| -> Result<bool, RuleError> {
                    if !u.name_exact.is_empty() {
                        match u.name_exact.get(lower_name) {
                            Some(ExactBucket::Discard) => return Ok(true),
                            Some(ExactBucket::Positive(refs)) => {
                                push_exact_refs(refs, &inner.rules, &mut hits);
                            }
                            None => {}
                        }
                    }
                    for (lit, r, is_discard) in &u.name_starts_with {
                        if lower_name.starts_with(lit) {
                            if *is_discard {
                                return Ok(true);
                            }
                            hits.push(r.rule_idx, None);
                        }
                    }
                    for (lit, r, is_discard) in &u.name_ends_with {
                        if lower_name.ends_with(lit) {
                            if *is_discard {
                                return Ok(true);
                            }
                            hits.push(r.rule_idx, None);
                        }
                    }
                    if let Some(ac) = &u.name_ac
                        && let Some(start) = ac.find_first_start(lower_name)
                    {
                        for m in ac.find_overlapping_from(lower_name, start) {
                            for target in &u.name_ac_targets[m.pattern().as_usize()] {
                                if target.is_discard {
                                    if target.exact_match {
                                        return Ok(true);
                                    }
                                    let rule = &inner.rules[target.rule_idx];
                                    let pat = &rule.patterns[target.pat_idx];
                                    if pat
                                        .matcher
                                        .find_text(
                                            &pat.pattern,
                                            input.name,
                                            &rule.source.rule_name,
                                        )?
                                        .is_some()
                                    {
                                        return Ok(true);
                                    }
                                } else {
                                    hits.push(target.rule_idx, None);
                                }
                            }
                        }
                    }
                    Ok(false)
                })?;
            if name_discarded {
                result.discarded = true;
                return Ok((result, false));
            }

            // 3. Unified path Teddy SIMD AC scan (both PostMatch discard + positive path rules).
            if let Some(ac) = &u.path_ac {
                let path_discarded = PATH_SCRATCH.with(|cell| -> Result<bool, RuleError> {
                    let mut scratch = cell.borrow_mut();
                    lowercase_path_ascii_unchecked(file.path.as_bytes(), &mut scratch);
                    let slice = scratch.as_slice();
                    if let Some(start) = ac.find_first_start(slice) {
                        for m in ac.find_overlapping_from(slice, start) {
                            for target in &u.path_ac_targets[m.pattern().as_usize()] {
                                if target.is_discard {
                                    if target.exact_match {
                                        return Ok(true);
                                    }
                                    let rule = &inner.rules[target.rule_idx];
                                    let pat = &rule.patterns[target.pat_idx];
                                    if pat
                                        .matcher
                                        .find_text(
                                            &pat.pattern,
                                            input.path(),
                                            &rule.source.rule_name,
                                        )?
                                        .is_some()
                                    {
                                        return Ok(true);
                                    }
                                } else {
                                    hits.push(target.rule_idx, None);
                                }
                            }
                        }
                    }
                    Ok(false)
                })?;
                if path_discarded {
                    result.discarded = true;
                    return Ok((result, false));
                }
            }
        } else {
            // General path (non-ASCII path, content discards, fancy/unprefiltered metadata rules).
            if self.any_group_discard(&inner.file_meta_discards, &input, config)? {
                result.discarded = true;
                return Ok((result, false));
            }

            if !inner.file_content_discards.is_empty() {
                for &rule_idx in &inner.file_content_discards {
                    config.checkpoint()?;
                    let rule = &inner.rules[rule_idx];
                    if input.content.is_none() {
                        if input.file.size > config.max_content_size {
                            return Err(invalid(
                                &rule.source,
                                "content discard cannot be evaluated: file exceeds MaxSizeToGrep",
                            ));
                        }
                        result.needs_content = true;
                        continue;
                    }
                    if rule_matches(rule, &input, config)?.is_some() {
                        result.discarded = true;
                        result.needs_content = false;
                        return Ok((result, false));
                    }
                }
                if result.needs_content {
                    return Ok((result, false));
                }
            }

            if !input.extension.is_empty() && !inner.file_positive.ext.is_empty() {
                with_optional_ascii_lower_small(input.extension, |lower_ext| {
                    inner.file_positive.ext.collect_matches(
                        input.extension,
                        lower_ext,
                        &inner.rules,
                        config,
                        &mut hits,
                    )
                })?;
            }
            if !inner.file_positive.name.is_empty() {
                with_optional_ascii_lower_small(input.name, |lower_name| {
                    inner.file_positive.name.collect_matches(
                        input.name,
                        lower_name,
                        &inner.rules,
                        config,
                        &mut hits,
                    )
                })?;
            }
            if !inner.file_positive.path.is_empty() {
                with_optional_ascii_lower_path(file.path, |lower_path| {
                    let path_text = if lower_path.is_some()
                        && inner.file_positive.path.unprefiltered_regex_set.is_none()
                        && inner.file_positive.path.fancy_rules.is_empty()
                    {
                        ""
                    } else {
                        input.path()
                    };
                    inner.file_positive.path.collect_matches(
                        path_text,
                        lower_path,
                        &inner.rules,
                        config,
                        &mut hits,
                    )
                })?;
            }
            for &rule_idx in &inner.file_positive.other_rules {
                hits.push(rule_idx, None);
            }
        }

        if hits.is_empty() {
            return Ok((result, false));
        }

        let mut visited = Visited::new(inner.rules.len());
        let mut batched_content: Vec<usize> = Vec::new();
        let mut pending: Vec<usize> = Vec::new();

        for (entry_idx, exact_pat_hint) in hits.into_sorted_iter() {
            if result.discarded {
                break;
            }
            if !visited.insert(entry_idx) {
                continue;
            }
            let rule = &inner.rules[entry_idx];
            if matches!(
                rule.source.match_action,
                MatchAction::Snaffle | MatchAction::CheckForKeys
            ) && rule.source.triage.interest() < config.interest_level
            {
                continue;
            }
            let content_match = is_content_location(rule.source.match_location);
            if content_match && input.content.is_none() {
                if input.file.size <= config.max_content_size {
                    result.needs_content = true;
                }
                continue;
            }
            let found = if let Some(pat_idx) = exact_pat_hint {
                if matches!(
                    rule.source.match_action,
                    MatchAction::Relay | MatchAction::SendToNextScope
                ) {
                    None
                } else {
                    let loc_text = location_text(rule.source.match_location, &input);
                    Some(RuleMatch {
                        rule_name: rule.source.rule_name.clone(),
                        triage: rule.source.triage,
                        matched_pattern: rule.patterns[pat_idx].pattern.clone(),
                        context: context(loc_text, 0, loc_text.len(), config.context_bytes),
                    })
                }
            } else {
                let Some(m) = rule_matches(rule, &input, config)? else {
                    continue;
                };
                Some(m)
            };

            self.apply_matched_rule(
                rule,
                found,
                &input,
                config,
                &mut pending,
                &mut result,
                &mut needs_keys,
            )?;

            while let Some(target_idx) = pending.pop() {
                if result.discarded || !visited.insert(target_idx) {
                    continue;
                }
                let target_rule = &inner.rules[target_idx];
                if matches!(
                    target_rule.source.match_action,
                    MatchAction::Snaffle | MatchAction::CheckForKeys
                ) && target_rule.source.triage.interest() < config.interest_level
                {
                    continue;
                }
                if target_rule.source.enumeration_scope == EnumerationScope::ContentsEnumeration
                    && input.file.size > config.max_content_size
                {
                    continue;
                }
                let target_content = is_content_location(target_rule.source.match_location);
                if target_content && input.content.is_none() {
                    if input.file.size <= config.max_content_size {
                        result.needs_content = true;
                    }
                    continue;
                }
                if inner.content_rules_are_leaf_string_snaffle
                    && target_rule.source.enumeration_scope == EnumerationScope::ContentsEnumeration
                {
                    batched_content.push(target_idx);
                    continue;
                }
                config.checkpoint()?;
                let Some(found) = rule_matches(target_rule, &input, config)? else {
                    continue;
                };
                self.apply_matched_rule(
                    target_rule,
                    Some(found),
                    &input,
                    config,
                    &mut pending,
                    &mut result,
                    &mut needs_keys,
                )?;
            }
        }

        if !result.discarded && !batched_content.is_empty() {
            self.evaluate_batched_content(&batched_content, &input, config, &mut result)?;
        }

        if result.discarded {
            result.matches.clear();
            result.needs_content = false;
            needs_keys = false;
        }
        Ok((result, needs_keys))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_matched_rule(
        &self,
        rule: &CompiledRule,
        found: Option<RuleMatch>,
        input: &Input<'_>,
        config: EvalConfig<'_>,
        pending: &mut Vec<usize>,
        result: &mut Evaluation,
        needs_keys: &mut bool,
    ) -> Result<(), RuleError> {
        match rule.source.match_action {
            MatchAction::Discard => result.discarded = true,
            MatchAction::Snaffle => {
                if let Some(found) = found {
                    result.matches.push(found);
                }
            }
            MatchAction::Relay | MatchAction::SendToNextScope => {
                pending.extend(rule.targets.iter().rev().copied());
            }
            MatchAction::CheckForKeys => {
                if input.file.size <= config.max_content_size {
                    *needs_keys = true;
                    if let Some(bytes) = input.content {
                        let inspection = input
                            .certificates
                            .get_or_init(|| {
                                crate::certificates::inspect_private_keys_with_control(
                                    bytes,
                                    input.file.path,
                                    config.cert_passwords,
                                    config.cancellation,
                                    config.deadline,
                                )
                            })
                            .as_ref()
                            .map_err(|error| match error {
                                crate::certificates::InspectionError::Cancelled => {
                                    RuleError::Cancelled
                                }
                                crate::certificates::InspectionError::DeadlineExceeded => {
                                    RuleError::DeadlineExceeded
                                }
                                error => RuleError::CertificateInspection(error.to_string()),
                            })?;
                        if !inspection.is_empty()
                            && let Some(found) = found
                        {
                            result.matches.push(RuleMatch {
                                context: inspection.join(", "),
                                ..found
                            });
                        }
                    } else {
                        result.needs_content = true;
                    }
                }
            }
            MatchAction::EnterArchive => unreachable!("rejected by validation"),
        }
        Ok(())
    }

    /// Evaluates reached leaf `ContentsEnumeration` string-snaffle rules in
    /// exact DFS order using AVX2/NEON Teddy SIMD Aho-Corasick prefiltering.
    fn evaluate_batched_content(
        &self,
        rule_indices: &[usize],
        input: &Input<'_>,
        config: EvalConfig<'_>,
        result: &mut Evaluation,
    ) -> Result<(), RuleError> {
        config.checkpoint()?;
        let Some(raw_bytes) = input.content else {
            return Ok(());
        };
        if rule_indices.len() == 1 {
            let Some(text) = input.text() else {
                return Ok(());
            };
            let rule = &self.inner.rules[rule_indices[0]];
            if let Some(found) = rule_matches_string_content(rule, text, config)? {
                result.matches.push(found);
            }
            return Ok(());
        }

        if let Some(prefilter) = self.inner.global_content_prefilter()
            && !has_utf16_or_utf32_bom(raw_bytes)
        {
            config.checkpoint()?;
            let body = raw_bytes
                .strip_prefix(&[0xef, 0xbb, 0xbf])
                .unwrap_or(raw_bytes);
            let mut reached = Visited::new(self.inner.rules.len());
            for &r in rule_indices {
                reached.insert(r);
            }

            // Fused AVX2/scalar ASCII check + lowercasing into thread-local
            // scratch buffer, followed by Teddy SIMD `ac.find()` (only entering
            // `find_overlapping_iter` from the first match offset onward).
            // For folded superstrings (e.g. `</pass` folded into `pass`), verify
            // the pattern's own required literals with SIMD `memmem` before
            // invoking its regex.
            let scan_outcome = LOWER_SCRATCH.with(|cell| {
                let mut scratch = cell.borrow_mut();
                if !lowercase_if_ascii(body, &mut scratch) {
                    return None;
                }
                let slice = scratch.as_slice();
                let mut candidates: Vec<(usize, usize)> = Vec::new();
                if let Some(start) = prefilter.ac.find_first_start(slice) {
                    for m in prefilter.ac.find_overlapping_from(slice, start) {
                        for target in &prefilter.targets[m.pattern().as_usize()] {
                            if reached.contains(target.rule_idx) {
                                let pair = (target.rule_idx, target.pat_idx);
                                if candidates.contains(&pair) {
                                    continue;
                                }
                                let pat =
                                    &self.inner.rules[target.rule_idx].patterns[target.pat_idx];
                                let confirmed = match &pat.matcher {
                                    Matcher::AsciiLiteral { lower, .. } => {
                                        let from = start.saturating_sub(lower.len());
                                        memchr::memmem::find(&slice[from..], lower).is_some()
                                    }
                                    Matcher::Linear {
                                        prefilter_lits: Some(lits),
                                        ..
                                    } => lits.iter().any(|lit| {
                                        let from = start.saturating_sub(lit.len());
                                        memchr::memmem::find(&slice[from..], lit).is_some()
                                    }),
                                    _ => true,
                                };
                                if confirmed {
                                    candidates.push(pair);
                                }
                            }
                        }
                    }
                }
                if scratch.capacity() > 1024 * 1024 {
                    scratch.clear();
                    scratch.shrink_to(1024 * 1024);
                }
                Some(candidates)
            });

            if let Some(candidate_pats) = scan_outcome {
                if candidate_pats.is_empty() && prefilter.uncovered_rules.is_empty() {
                    return Ok(());
                }
                // `lowercase_if_ascii` verified every byte < 0x80, so `body` is valid UTF-8.
                // SAFETY: all bytes were verified `< 0x80` above.
                let text = unsafe { std::str::from_utf8_unchecked(body) };
                for &rule_idx in rule_indices {
                    let rule = &self.inner.rules[rule_idx];
                    if prefilter.uncovered_rules.contains(&rule_idx) {
                        config.checkpoint()?;
                        if let Some(found) = rule_matches_string_content(rule, text, config)? {
                            result.matches.push(found);
                        }
                        continue;
                    }
                    let mut rule_pats: Vec<usize> = candidate_pats
                        .iter()
                        .filter_map(|&(r, p)| (r == rule_idx).then_some(p))
                        .collect();
                    if rule_pats.is_empty() {
                        continue;
                    }
                    rule_pats.sort_unstable();
                    for pat_idx in rule_pats {
                        config.checkpoint()?;
                        let pat = &rule.patterns[pat_idx];
                        if let Some((start, end)) =
                            pat.matcher
                                .find_text(&pat.pattern, text, &rule.source.rule_name)?
                        {
                            result.matches.push(RuleMatch {
                                rule_name: rule.source.rule_name.clone(),
                                triage: rule.source.triage,
                                matched_pattern: pat.pattern.clone(),
                                context: context(text, start, end, config.context_bytes),
                            });
                            break;
                        }
                    }
                }
                return Ok(());
            }
        }

        // Non-ASCII text, UTF-16/32 BOM, or no prefilter: decode and evaluate directly.
        let Some(text) = input.text() else {
            return Ok(());
        };
        for &rule_idx in rule_indices {
            config.checkpoint()?;
            let rule = &self.inner.rules[rule_idx];
            if let Some(found) = rule_matches_string_content(rule, text, config)? {
                result.matches.push(found);
            }
        }
        Ok(())
    }

    pub fn evaluate_share(
        &self,
        path: &str,
        options: &EvaluationOptions,
    ) -> Result<Evaluation, RuleError> {
        self.evaluate_share_with_config(path, options.as_config())
    }

    pub(crate) fn evaluate_share_with_config(
        &self,
        path: &str,
        config: EvalConfig<'_>,
    ) -> Result<Evaluation, RuleError> {
        self.evaluate_scope_indexed(
            path,
            &self.inner.share_discards,
            &self.inner.share_positive,
            config,
        )
    }

    pub fn evaluate_directory(
        &self,
        path: &str,
        options: &EvaluationOptions,
    ) -> Result<Evaluation, RuleError> {
        self.evaluate_directory_with_config(path, options.as_config())
    }

    pub(crate) fn evaluate_directory_with_config(
        &self,
        path: &str,
        config: EvalConfig<'_>,
    ) -> Result<Evaluation, RuleError> {
        self.evaluate_scope_indexed(
            path,
            &self.inner.dir_discards,
            &self.inner.dir_positive,
            config,
        )
    }

    fn evaluate_scope_indexed(
        &self,
        path: &str,
        discards: &ScopeGroupIndex,
        positives: &ScopeGroupIndex,
        config: EvalConfig<'_>,
    ) -> Result<Evaluation, RuleError> {
        config.checkpoint()?;
        let input = Input::new(FileContext { path, size: 0 }, None, config.max_content_size);
        let mut result = Evaluation::default();
        if self.any_group_discard(discards, &input, config)? {
            result.discarded = true;
            return Ok(result);
        }

        let mut hits = SmallHits::new();
        if !positives.name.is_empty() {
            with_optional_ascii_lower_small(input.name, |lower_name| {
                positives.name.collect_matches(
                    input.name,
                    lower_name,
                    &self.inner.rules,
                    config,
                    &mut hits,
                )
            })?;
        }
        if !positives.path.is_empty() {
            with_optional_ascii_lower_path(path, |lower_path| {
                let path_text = if lower_path.is_some()
                    && positives.path.unprefiltered_regex_set.is_none()
                    && positives.path.fancy_rules.is_empty()
                {
                    ""
                } else {
                    input.path()
                };
                positives.path.collect_matches(
                    path_text,
                    lower_path,
                    &self.inner.rules,
                    config,
                    &mut hits,
                )
            })?;
        }
        for &rule_idx in &positives.other_rules {
            hits.push(rule_idx, None);
        }

        for (rule_idx, _) in hits.into_sorted_iter() {
            let rule = &self.inner.rules[rule_idx];
            if rule.source.triage.interest() >= config.interest_level
                && let Some(found) = rule_matches(rule, &input, config)?
            {
                result.matches.push(found);
            }
        }
        Ok(result)
    }

    #[inline]
    fn any_group_discard(
        &self,
        group: &ScopeGroupIndex,
        input: &Input<'_>,
        config: EvalConfig<'_>,
    ) -> Result<bool, RuleError> {
        let rules = &self.inner.rules;
        if !input.extension.is_empty()
            && !group.ext.is_empty()
            && with_optional_ascii_lower_small(input.extension, |lower_ext| {
                group
                    .ext
                    .any_match(input.extension, lower_ext, rules, input, config)
            })?
        {
            return Ok(true);
        }
        if !group.name.is_empty()
            && with_optional_ascii_lower_small(input.name, |lower_name| {
                group
                    .name
                    .any_match(input.name, lower_name, rules, input, config)
            })?
        {
            return Ok(true);
        }
        if !group.path.is_empty()
            && with_optional_ascii_lower_path(input.file.path, |lower_path| {
                let path_text = if lower_path.is_some()
                    && group.path.unprefiltered_regex_set.is_none()
                    && group.path.fancy_rules.is_empty()
                {
                    ""
                } else {
                    input.path()
                };
                group
                    .path
                    .any_match(path_text, lower_path, rules, input, config)
            })?
        {
            return Ok(true);
        }
        for &rule_idx in &group.other_rules {
            config.checkpoint()?;
            if rule_matches(&rules[rule_idx], input, config)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[inline]
fn is_content_location(loc: MatchLocation) -> bool {
    matches!(
        loc,
        MatchLocation::FileContentAsString
            | MatchLocation::FileContentAsBytes
            | MatchLocation::FileMD5
    )
}

#[inline]
fn with_ascii_lower_small<R>(s: &str, f: impl FnOnce(&[u8]) -> R) -> R {
    let raw = s.as_bytes();
    if raw.len() <= 64 {
        let mut buf = [0u8; 64];
        for (&b, out) in raw.iter().zip(&mut buf[..raw.len()]) {
            *out = b.to_ascii_lowercase();
        }
        f(&buf[..raw.len()])
    } else {
        let lower: Vec<u8> = raw.iter().map(u8::to_ascii_lowercase).collect();
        f(&lower)
    }
}

#[inline]
fn with_optional_ascii_lower_small<R>(s: &str, f: impl FnOnce(Option<&[u8]>) -> R) -> R {
    let raw = s.as_bytes();
    if raw.len() <= 64 {
        let mut buf = [0u8; 64];
        let mut non_ascii = 0u8;
        for (&b, out) in raw.iter().zip(&mut buf[..raw.len()]) {
            non_ascii |= b;
            *out = b.to_ascii_lowercase();
        }
        if (non_ascii & 0x80) == 0 {
            f(Some(&buf[..raw.len()]))
        } else {
            f(None)
        }
    } else if raw.is_ascii() {
        let lower: Vec<u8> = raw.iter().map(u8::to_ascii_lowercase).collect();
        f(Some(&lower))
    } else {
        f(None)
    }
}

#[inline]
fn with_optional_ascii_lower_path<R>(path: &str, f: impl FnOnce(Option<&[u8]>) -> R) -> R {
    PATH_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        if lowercase_path_if_ascii(path.as_bytes(), &mut scratch) {
            f(Some(scratch.as_slice()))
        } else {
            f(None)
        }
    })
}

#[inline]
fn has_utf16_or_utf32_bom(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xff, 0xfe])
        || bytes.starts_with(&[0xfe, 0xff])
        || bytes.starts_with(&[0x00, 0x00, 0xfe, 0xff])
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn lowercase_if_ascii_avx2(src: &[u8], dst: &mut [u8]) -> bool {
    use std::arch::x86_64::*;
    let len = src.len();
    let mut i = 0usize;
    unsafe {
        let mut or_acc = _mm256_setzero_si256();
        // Map 'A'..='Z' (0x41..=0x5A) by adding 0x80 - 0x41 = 0x3F so that
        // signed bytes in [-128, -103] (i.e. < -102 = 0x9A) are uppercase ASCII.
        let bias = _mm256_set1_epi8((0x80u8.wrapping_sub(b'A')) as i8);
        let limit = _mm256_set1_epi8((0x80u8.wrapping_add(26)) as i8);
        let bit5 = _mm256_set1_epi8(0x20);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        while i + 32 <= len {
            let v = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
            or_acc = _mm256_or_si256(or_acc, v);
            let shifted = _mm256_add_epi8(v, bias);
            // mask = (shifted < limit) signed -> 0xFF for 'A'..='Z', 0x00 otherwise
            let mask = _mm256_cmpgt_epi8(limit, shifted);
            let lowered = _mm256_or_si256(v, _mm256_and_si256(mask, bit5));
            _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, lowered);
            i += 32;
        }
        let mut non_ascii = (_mm256_movemask_epi8(or_acc) != 0) as u8;
        while i < len {
            let b = *src.get_unchecked(i);
            non_ascii |= b >> 7;
            *dst.get_unchecked_mut(i) = b.to_ascii_lowercase();
            i += 1;
        }
        non_ascii == 0
    }
}

/// Fused ASCII validation + lowercasing into `dst`. Returns `true` iff every
/// byte in `src` is ASCII (`< 0x80`). Uses 256-bit AVX2 when available on x86_64.
#[inline]
fn lowercase_if_ascii(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.resize(src.len(), 0);
    #[cfg(target_arch = "x86_64")]
    if src.len() >= 32 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 support verified at runtime; `dst.len() == src.len()`.
        return unsafe { lowercase_if_ascii_avx2(src, dst.as_mut_slice()) };
    }
    let mut non_ascii = 0u8;
    for (&b, out) in src.iter().zip(dst.iter_mut()) {
        non_ascii |= b;
        *out = b.to_ascii_lowercase();
    }
    (non_ascii & 0x80) == 0
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn lowercase_path_if_ascii_avx2(src: &[u8], dst: &mut [u8]) -> bool {
    use std::arch::x86_64::*;
    let len = src.len();
    let mut i = 0usize;
    unsafe {
        let mut or_acc = _mm256_setzero_si256();
        let bias = _mm256_set1_epi8((0x80u8.wrapping_sub(b'A')) as i8);
        let limit = _mm256_set1_epi8((0x80u8.wrapping_add(26)) as i8);
        let bit5 = _mm256_set1_epi8(0x20);
        let slash = _mm256_set1_epi8(b'/' as i8);
        let slash_xor = _mm256_set1_epi8((b'/' ^ b'\\') as i8);
        let s_ptr = src.as_ptr();
        let d_ptr = dst.as_mut_ptr();
        while i + 32 <= len {
            let v = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
            or_acc = _mm256_or_si256(or_acc, v);
            let shifted = _mm256_add_epi8(v, bias);
            let upper_mask = _mm256_cmpgt_epi8(limit, shifted);
            let lowered = _mm256_or_si256(v, _mm256_and_si256(upper_mask, bit5));
            let slash_mask = _mm256_cmpeq_epi8(v, slash);
            let normalized = _mm256_xor_si256(lowered, _mm256_and_si256(slash_mask, slash_xor));
            _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, normalized);
            i += 32;
        }
        let mut non_ascii = (_mm256_movemask_epi8(or_acc) != 0) as u8;
        while i < len {
            let b = *src.get_unchecked(i);
            non_ascii |= b >> 7;
            *dst.get_unchecked_mut(i) = if b == b'/' {
                b'\\'
            } else {
                b.to_ascii_lowercase()
            };
            i += 1;
        }
        non_ascii == 0
    }
}

#[inline]
fn lowercase_path_ascii_unchecked(src: &[u8], dst: &mut Vec<u8>) {
    dst.resize(src.len(), 0);
    #[cfg(target_arch = "x86_64")]
    if src.len() >= 32 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 verified at runtime; `dst.len() == src.len()`.
        unsafe {
            lowercase_path_if_ascii_avx2(src, dst.as_mut_slice());
        }
        return;
    }
    for (&b, out) in src.iter().zip(dst.iter_mut()) {
        *out = if b == b'/' {
            b'\\'
        } else {
            b.to_ascii_lowercase()
        };
    }
}

/// Fused ASCII validation + `/`->`\` normalization + lowercasing into `dst`.
#[inline]
fn lowercase_path_if_ascii(src: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.resize(src.len(), 0);
    #[cfg(target_arch = "x86_64")]
    if src.len() >= 32 && std::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 verified at runtime; `dst.len() == src.len()`.
        return unsafe { lowercase_path_if_ascii_avx2(src, dst.as_mut_slice()) };
    }
    let mut non_ascii = 0u8;
    for (&b, out) in src.iter().zip(dst.iter_mut()) {
        non_ascii |= b;
        *out = if b == b'/' {
            b'\\'
        } else {
            b.to_ascii_lowercase()
        };
    }
    (non_ascii & 0x80) == 0
}

struct Input<'a> {
    file: FileContext<'a>,
    content: Option<&'a [u8]>,
    text: OnceCell<Option<Cow<'a, str>>>,
    path: OnceCell<Cow<'a, str>>,
    md5: OnceCell<[u8; 16]>,
    name: &'a str,
    extension: &'a str,
    // Multiple CheckForKeys rules share one inspection and one work budget.
    certificates: OnceCell<Result<Vec<String>, crate::certificates::InspectionError>>,
}

impl<'a> Input<'a> {
    #[inline]
    fn new(file: FileContext<'a>, content: Option<&'a [u8]>, max_content_size: u64) -> Self {
        let raw = file.path.as_bytes();
        let name_start = match memchr::memrchr2(b'/', b'\\', raw) {
            Some(idx) => idx + 1,
            None => 0,
        };
        let name = &file.path[name_start..];
        let extension = file_extension(name);

        // Do not accidentally inspect a prefix or oversized file supplied by a
        // caller. MD5/cert and content matches require the complete file.
        let content = content
            .filter(|bytes| file.size <= max_content_size && bytes.len() as u64 == file.size);
        Self {
            file,
            content,
            text: OnceCell::new(),
            path: OnceCell::new(),
            md5: OnceCell::new(),
            name,
            extension,
            certificates: OnceCell::new(),
        }
    }

    #[inline]
    fn path(&self) -> &str {
        self.path
            .get_or_init(|| {
                if memchr::memchr(b'/', self.file.path.as_bytes()).is_some() {
                    Cow::Owned(self.file.path.replace('/', "\\"))
                } else {
                    Cow::Borrowed(self.file.path)
                }
            })
            .as_ref()
    }

    #[inline]
    fn text(&self) -> Option<&str> {
        self.text
            .get_or_init(|| self.content.map(decode_text))
            .as_deref()
    }

    #[inline]
    fn md5(&self) -> Option<[u8; 16]> {
        let bytes = self.content?;
        Some(*self.md5.get_or_init(|| Md5::digest(bytes).into()))
    }
}

#[inline]
fn file_extension(name: &str) -> &str {
    let bytes = name.as_bytes();
    let Some(i) = memchr::memrchr(b'.', bytes) else {
        return "";
    };
    let extension = &name[i..];
    if extension.eq_ignore_ascii_case(".bak") {
        let base_end = bytes.len() - 4;
        if let Some(index) = memchr::memrchr(b'.', &bytes[..base_end]) {
            return &name[index..base_end];
        }
    }
    extension
}

#[inline]
fn location_text<'a>(location: MatchLocation, input: &'a Input<'_>) -> &'a str {
    match location {
        MatchLocation::ShareName | MatchLocation::FilePath => input.path(),
        MatchLocation::FileName => input.name,
        MatchLocation::FileExtension => input.extension,
        MatchLocation::FileContentAsString => input.text().unwrap_or(""),
        _ => "",
    }
}

#[inline]
fn match_ascii_literal(kind: LiteralKind, lower: &[u8], haystack: &[u8]) -> Option<(usize, usize)> {
    match kind {
        LiteralKind::Exact => {
            if haystack.len() == lower.len() && haystack.eq_ignore_ascii_case(lower) {
                Some((0, haystack.len()))
            } else {
                None
            }
        }
        LiteralKind::StartsWith => {
            if haystack.len() >= lower.len() && haystack[..lower.len()].eq_ignore_ascii_case(lower)
            {
                Some((0, lower.len()))
            } else {
                None
            }
        }
        LiteralKind::EndsWith => {
            if haystack.len() >= lower.len()
                && haystack[haystack.len() - lower.len()..].eq_ignore_ascii_case(lower)
            {
                Some((haystack.len() - lower.len(), haystack.len()))
            } else {
                None
            }
        }
        LiteralKind::Contains => find_ascii_ci_substring(haystack, lower),
    }
}

/// Fast ASCII case-insensitive substring search using SIMD `memchr2` on the
/// first byte (both lowercase and uppercase variants).
#[inline]
fn find_ascii_ci_substring(haystack: &[u8], needle_lower: &[u8]) -> Option<(usize, usize)> {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return Some((0, 0));
    }
    if nlen > haystack.len() {
        return None;
    }
    let first_lo = needle_lower[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let search_end = haystack.len() - nlen + 1;
    let mut pos = 0;
    while pos < search_end {
        let rel = if first_lo == first_hi {
            memchr::memchr(first_lo, &haystack[pos..search_end])?
        } else {
            memchr::memchr2(first_lo, first_hi, &haystack[pos..search_end])?
        };
        let idx = pos + rel;
        if haystack[idx + 1..idx + nlen].eq_ignore_ascii_case(&needle_lower[1..]) {
            return Some((idx, idx + nlen));
        }
        pos = idx + 1;
    }
    None
}

fn rule_matches_fancy_only(
    rule: &CompiledRule,
    text: &str,
    config: EvalConfig<'_>,
) -> Result<Option<(usize, usize, usize)>, RuleError> {
    for (pat_idx, compiled) in rule.patterns.iter().enumerate() {
        if compiled.matcher.is_fancy() {
            config.checkpoint()?;
            if let Some((start, end)) =
                compiled
                    .matcher
                    .find_text(&compiled.pattern, text, &rule.source.rule_name)?
            {
                return Ok(Some((pat_idx, start, end)));
            }
        }
    }
    Ok(None)
}

fn rule_matches_string_content(
    rule: &CompiledRule,
    text: &str,
    config: EvalConfig<'_>,
) -> Result<Option<RuleMatch>, RuleError> {
    if let Some(prefilter) = rule.rule_ac() {
        let scan_outcome = LOWER_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            if !lowercase_if_ascii(text.as_bytes(), &mut scratch) {
                return None;
            }
            let slice = scratch.as_slice();
            let mut candidates: Vec<usize> = Vec::new();
            if let Some(start) = prefilter.ac.find_first_start(slice) {
                for m in prefilter.ac.find_overlapping_from(slice, start) {
                    for &(pat_idx, _) in &prefilter.entries[m.pattern().as_usize()] {
                        if !candidates.contains(&pat_idx) {
                            candidates.push(pat_idx);
                        }
                    }
                }
            }
            if scratch.capacity() > 1024 * 1024 {
                scratch.clear();
                scratch.shrink_to(1024 * 1024);
            }
            Some(candidates)
        });
        if let Some(mut candidates) = scan_outcome {
            if candidates.is_empty() {
                return Ok(None);
            }
            candidates.sort_unstable();
            for pat_idx in candidates {
                config.checkpoint()?;
                let pat = &rule.patterns[pat_idx];
                if let Some((start, end)) =
                    pat.matcher
                        .find_text(&pat.pattern, text, &rule.source.rule_name)?
                {
                    return Ok(Some(RuleMatch {
                        rule_name: rule.source.rule_name.clone(),
                        triage: rule.source.triage,
                        matched_pattern: pat.pattern.clone(),
                        context: context(text, start, end, config.context_bytes),
                    }));
                }
            }
            return Ok(None);
        }
    }

    for compiled in &rule.patterns {
        config.checkpoint()?;
        if let Some((start, end)) =
            compiled
                .matcher
                .find_text(&compiled.pattern, text, &rule.source.rule_name)?
        {
            return Ok(Some(RuleMatch {
                rule_name: rule.source.rule_name.clone(),
                triage: rule.source.triage,
                matched_pattern: compiled.pattern.clone(),
                context: context(text, start, end, config.context_bytes),
            }));
        }
    }
    Ok(None)
}

fn rule_matches(
    rule: &CompiledRule,
    input: &Input<'_>,
    config: EvalConfig<'_>,
) -> Result<Option<RuleMatch>, RuleError> {
    let make = |pattern: String, ctx: String| RuleMatch {
        rule_name: rule.source.rule_name.clone(),
        triage: rule.source.triage,
        matched_pattern: pattern,
        context: ctx,
    };
    let text = match rule.source.match_location {
        MatchLocation::ShareName | MatchLocation::FilePath => input.path(),
        MatchLocation::FileName => input.name,
        MatchLocation::FileExtension => {
            if input.extension.is_empty() {
                return Ok(None);
            }
            input.extension
        }
        MatchLocation::FileContentAsString => {
            let Some(text) = input.text() else {
                return Ok(None);
            };
            return rule_matches_string_content(rule, text, config);
        }
        MatchLocation::FileLength => {
            return Ok((input.file.size == rule.source.match_length).then(|| {
                make(
                    format!("length={}", rule.source.match_length),
                    String::new(),
                )
            }));
        }
        MatchLocation::FileMD5 => {
            let Some(digest) = input.md5() else {
                return Ok(None);
            };
            config.checkpoint()?;
            return Ok(rule
                .md5_bytes
                .filter(|target| *target == digest)
                .map(|_| make(hex::encode(digest), String::new())));
        }
        MatchLocation::FileContentAsBytes => {
            let Some(content) = input.content else {
                return Ok(None);
            };
            for compiled in &rule.patterns {
                config.checkpoint()?;
                if let Matcher::Bytes(regex) = &compiled.matcher
                    && let Some(found) = regex.find(content)
                {
                    config.checkpoint()?;
                    let ctx = if config.context_bytes == 0 {
                        String::new()
                    } else {
                        let start = found.start().saturating_sub(config.context_bytes);
                        let end = found
                            .end()
                            .saturating_add(config.context_bytes)
                            .min(content.len());
                        format_hex_bytes(&content[start..end])
                    };
                    return Ok(Some(make(compiled.pattern.clone(), ctx)));
                }
            }
            return Ok(None);
        }
    };
    for compiled in &rule.patterns {
        if let Some((start, end)) =
            compiled
                .matcher
                .find_text(&compiled.pattern, text, &rule.source.rule_name)?
        {
            return Ok(Some(make(
                compiled.pattern.clone(),
                context(text, start, end, config.context_bytes),
            )));
        }
    }
    Ok(None)
}

fn format_hex_bytes(slice: &[u8]) -> String {
    if slice.is_empty() {
        return String::new();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(slice.len() * 3 - 1);
    for (i, &b) in slice.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn context(text: &str, start: usize, end: usize, bytes: usize) -> String {
    if bytes == 0 {
        return String::new();
    }
    let mut left = start.saturating_sub(bytes);
    let mut right = end.saturating_add(bytes).min(text.len());
    while !text.is_char_boundary(left) {
        left += 1;
    }
    while !text.is_char_boundary(right) {
        right -= 1;
    }
    text[left..right].to_owned()
}

/// Match .NET StreamReader's BOM detection, with zero-copy borrowing for valid
/// UTF-8 and lossy replacement for invalid sequences.
fn decode_text(bytes: &[u8]) -> Cow<'_, str> {
    if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe, 0x00, 0x00]) {
        return Cow::Owned(decode_utf32(bytes, true));
    }
    if let Some(bytes) = bytes.strip_prefix(&[0x00, 0x00, 0xfe, 0xff]) {
        return Cow::Owned(decode_utf32(bytes, false));
    }
    if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
        return Cow::Owned(decode_utf16(bytes, true));
    }
    if let Some(bytes) = bytes.strip_prefix(&[0xfe, 0xff]) {
        return Cow::Owned(decode_utf16(bytes, false));
    }
    let body = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    String::from_utf8_lossy(body)
}

fn decode_utf16(bytes: &[u8], little: bool) -> String {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    let mut result = String::with_capacity(chunks.len());
    let iter = chunks.iter().map(|b| {
        if little {
            u16::from_le_bytes(*b)
        } else {
            u16::from_be_bytes(*b)
        }
    });
    for decoded in char::decode_utf16(iter) {
        result.push(decoded.unwrap_or('\u{fffd}'));
    }
    if !remainder.is_empty() {
        result.push('\u{fffd}');
    }
    result
}

fn decode_utf32(bytes: &[u8], little: bool) -> String {
    let (chunks, remainder) = bytes.as_chunks::<4>();
    let mut result = String::with_capacity(chunks.len());
    for b in chunks {
        let ch = char::from_u32(if little {
            u32::from_le_bytes(*b)
        } else {
            u32::from_be_bytes(*b)
        })
        .unwrap_or('\u{fffd}');
        result.push(ch);
    }
    if !remainder.is_empty() {
        result.push('\u{fffd}');
    }
    result
}

fn invalid(rule: &ClassifierRule, message: impl Into<String>) -> RuleError {
    RuleError::Invalid {
        rule: rule.rule_name.clone(),
        message: message.into(),
    }
}

fn validate_rule(rule: &ClassifierRule) -> Result<(), RuleError> {
    if rule.rule_name.trim().is_empty() {
        return Err(invalid(rule, "rule name cannot be empty"));
    }
    if rule.match_action == MatchAction::EnterArchive {
        return Err(invalid(
            rule,
            "EnterArchive was not implemented by Snaffler and is not supported; expand archives before scanning",
        ));
    }
    if rule.enumeration_scope == EnumerationScope::PostMatch
        && rule.match_action != MatchAction::Discard
    {
        return Err(invalid(rule, "PostMatch only supports Discard"));
    }
    if matches!(
        rule.enumeration_scope,
        EnumerationScope::ShareEnumeration | EnumerationScope::DirectoryEnumeration
    ) {
        if !matches!(
            rule.match_action,
            MatchAction::Discard | MatchAction::Snaffle
        ) {
            return Err(invalid(
                rule,
                "share and directory rules support Discard or Snaffle",
            ));
        }
        if !matches!(
            rule.match_location,
            MatchLocation::ShareName | MatchLocation::FilePath | MatchLocation::FileName
        ) {
            return Err(invalid(rule, "invalid share or directory match location"));
        }
    }
    if matches!(
        rule.match_action,
        MatchAction::Relay | MatchAction::SendToNextScope
    ) && rule.relay_targets.is_empty()
    {
        return Err(invalid(
            rule,
            "relay requires at least one RelayTargets entry",
        ));
    }
    if rule.match_location == MatchLocation::FileMD5
        && !rule
            .match_md5
            .as_ref()
            .is_some_and(|m| m.len() == 32 && m.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid(
            rule,
            "FileMD5 requires a 32-character hexadecimal MatchMD5",
        ));
    }
    if !matches!(
        rule.match_location,
        MatchLocation::FileLength | MatchLocation::FileMD5
    ) && rule.word_list.is_empty()
    {
        return Err(invalid(rule, "WordList is empty"));
    }
    Ok(())
}

/// If `word` represents a non-empty pure ASCII literal regex (only unescaped
/// non-metacharacter ASCII bytes and `\`-escaped ASCII punctuation), returns
/// its lowercase ASCII literal bytes.
fn extract_ascii_literal(word: &str) -> Option<Box<[u8]>> {
    if word.is_empty() || !word.is_ascii() {
        return None;
    }
    let bytes = word.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            let next = *bytes.get(i)?;
            if !next.is_ascii_punctuation() {
                return None;
            }
            out.push(next.to_ascii_lowercase());
        } else if matches!(
            b,
            b'.' | b'+'
                | b'*'
                | b'?'
                | b'('
                | b')'
                | b'|'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'^'
                | b'$'
        ) {
            return None;
        } else {
            out.push(b.to_ascii_lowercase());
        }
        i += 1;
    }
    if out.is_empty() {
        None
    } else {
        Some(out.into_boxed_slice())
    }
}

/// Conservative NFA size bound check: returns true if `hir` is guaranteed to
/// compile well under the 8 MiB `regex` size limit so compilation can be
/// safely deferred to first prefilter hit.
fn hir_is_bounded_for_lazy_compile(hir: &Hir, rep_budget: &mut u32) -> bool {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) | HirKind::Literal(_) | HirKind::Class(_) => true,
        HirKind::Capture(c) => hir_is_bounded_for_lazy_compile(&c.sub, rep_budget),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => subs
            .iter()
            .all(|s| hir_is_bounded_for_lazy_compile(s, rep_budget)),
        HirKind::Repetition(rep) => {
            let bound = rep.max.unwrap_or(rep.min).max(rep.min);
            if bound > 2500 {
                return false;
            }
            *rep_budget = rep_budget.saturating_add(bound);
            if *rep_budget > 4096 {
                return false;
            }
            hir_is_bounded_for_lazy_compile(&rep.sub, rep_budget)
        }
    }
}

/// Sound necessary ASCII literal set extractor over `regex_syntax::hir::Hir`.
fn extract_required_ascii_literals(hir: &Hir) -> Option<Vec<Box<[u8]>>> {
    let lits = hir_required_lits(hir)?;
    if lits.is_empty() || lits.len() > MAX_PREFILTER_LITS {
        return None;
    }
    if lits.iter().any(|l| l.len() < 3) {
        return None;
    }
    Some(lits.into_iter().map(Vec::into_boxed_slice).collect())
}

const MAX_PREFILTER_LITS: usize = 12;

fn lit_set_score(set: &[Vec<u8>]) -> (usize, usize) {
    let min_len = set.iter().map(Vec::len).min().unwrap_or(0);
    (min_len, usize::MAX - set.len())
}

fn dedup_lits(mut lits: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    lits.sort_unstable();
    lits.dedup();
    lits
}

fn hir_exact_small(hir: &Hir) -> Option<Vec<Vec<u8>>> {
    match hir.kind() {
        HirKind::Literal(lit) => {
            if !lit.0.is_ascii() {
                return None;
            }
            let lower: Vec<u8> = lit.0.iter().map(u8::to_ascii_lowercase).collect();
            Some(vec![lower])
        }
        HirKind::Class(Class::Unicode(cls)) => {
            let mut bytes = Vec::new();
            for range in cls.iter() {
                if !range.start().is_ascii() || !range.end().is_ascii() {
                    return None;
                }
                let count = (range.end() as u32) - (range.start() as u32) + 1;
                if count > 8 {
                    return None;
                }
                for code in (range.start() as u8)..=(range.end() as u8) {
                    let lo = code.to_ascii_lowercase();
                    if !bytes.contains(&lo) {
                        bytes.push(lo);
                        if bytes.len() > 4 {
                            return None;
                        }
                    }
                }
            }
            if bytes.is_empty() {
                return None;
            }
            Some(bytes.into_iter().map(|b| vec![b]).collect())
        }
        HirKind::Class(Class::Bytes(cls)) => {
            let mut bytes = Vec::new();
            for range in cls.iter() {
                if !range.start().is_ascii() || !range.end().is_ascii() {
                    return None;
                }
                let count = (range.end() as u32) - (range.start() as u32) + 1;
                if count > 8 {
                    return None;
                }
                for code in range.start()..=range.end() {
                    let lo = code.to_ascii_lowercase();
                    if !bytes.contains(&lo) {
                        bytes.push(lo);
                        if bytes.len() > 4 {
                            return None;
                        }
                    }
                }
            }
            if bytes.is_empty() {
                return None;
            }
            Some(bytes.into_iter().map(|b| vec![b]).collect())
        }
        HirKind::Capture(cap) => hir_exact_small(&cap.sub),
        HirKind::Repetition(rep) if rep.min == 0 && rep.max == Some(1) => {
            let mut inner = hir_exact_small(&rep.sub)?;
            if inner.len() >= 4 {
                return None;
            }
            inner.push(Vec::new());
            Some(dedup_lits(inner))
        }
        HirKind::Repetition(rep) if rep.min == 1 && rep.max == Some(1) => hir_exact_small(&rep.sub),
        HirKind::Alternation(subs) => {
            let mut out = Vec::new();
            for sub in subs {
                let part = hir_exact_small(sub)?;
                if out.len() + part.len() > MAX_PREFILTER_LITS {
                    return None;
                }
                out.extend(part);
            }
            Some(dedup_lits(out))
        }
        HirKind::Concat(subs) => {
            let mut acc: Vec<Vec<u8>> = vec![Vec::new()];
            for sub in subs {
                let part = hir_exact_small(sub)?;
                if acc.len().saturating_mul(part.len()) > MAX_PREFILTER_LITS {
                    return None;
                }
                let mut next = Vec::with_capacity(acc.len() * part.len());
                for prefix in &acc {
                    for suffix in &part {
                        let mut combined = Vec::with_capacity(prefix.len() + suffix.len());
                        combined.extend_from_slice(prefix);
                        combined.extend_from_slice(suffix);
                        next.push(combined);
                    }
                }
                acc = dedup_lits(next);
            }
            Some(acc)
        }
        _ => None,
    }
}

fn hir_required_lits(hir: &Hir) -> Option<Vec<Vec<u8>>> {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => None,
        HirKind::Literal(lit) => {
            if !lit.0.is_ascii() || lit.0.is_empty() {
                return None;
            }
            Some(vec![lit.0.iter().map(u8::to_ascii_lowercase).collect()])
        }
        HirKind::Class(_) => hir_exact_small(hir),
        HirKind::Capture(cap) => hir_required_lits(&cap.sub),
        HirKind::Repetition(rep) => {
            if rep.min == 0 {
                None
            } else {
                hir_required_lits(&rep.sub)
            }
        }
        HirKind::Alternation(subs) => {
            if subs.is_empty() {
                return None;
            }
            let mut union = Vec::new();
            for sub in subs {
                let part = hir_required_lits(sub)?;
                if union.len() + part.len() > MAX_PREFILTER_LITS {
                    return None;
                }
                union.extend(part);
            }
            let union = dedup_lits(union);
            if union.is_empty() || union.len() > MAX_PREFILTER_LITS {
                None
            } else {
                Some(union)
            }
        }
        HirKind::Concat(subs) => {
            let mut best: Option<Vec<Vec<u8>>> = None;
            let consider = |best: &mut Option<Vec<Vec<u8>>>, cand: Vec<Vec<u8>>| {
                let cand = dedup_lits(cand);
                if cand.is_empty()
                    || cand.len() > MAX_PREFILTER_LITS
                    || cand.iter().any(Vec::is_empty)
                {
                    return;
                }
                if best
                    .as_ref()
                    .is_none_or(|cur| lit_set_score(&cand) > lit_set_score(cur))
                {
                    *best = Some(cand);
                }
            };

            for sub in subs {
                if let Some(c) = hir_required_lits(sub) {
                    consider(&mut best, c);
                }
            }

            let mut acc: Option<Vec<Vec<u8>>> = None;
            for sub in subs {
                if let Some(part) = hir_exact_small(sub) {
                    let merged = match acc.take() {
                        None => Some(part),
                        Some(prev)
                            if prev.len().saturating_mul(part.len()) <= MAX_PREFILTER_LITS =>
                        {
                            let mut next = Vec::with_capacity(prev.len() * part.len());
                            for p in &prev {
                                for s in &part {
                                    let mut combined = Vec::with_capacity(p.len() + s.len());
                                    combined.extend_from_slice(p);
                                    combined.extend_from_slice(s);
                                    next.push(combined);
                                }
                            }
                            Some(dedup_lits(next))
                        }
                        Some(prev) => {
                            consider(&mut best, prev);
                            Some(part)
                        }
                    };
                    if let Some(ref cur) = merged {
                        consider(&mut best, cur.clone());
                    }
                    acc = merged;
                } else if let Some(prev) = acc.take() {
                    consider(&mut best, prev);
                }
            }
            if let Some(prev) = acc {
                consider(&mut best, prev);
            }
            best
        }
    }
}

fn build_rule_prefilter_ac(
    rule: &ClassifierRule,
    patterns: &[CompiledPattern],
) -> Option<RulePrefilterAc> {
    if patterns.len() < 2 || rule.match_location != MatchLocation::FileContentAsString {
        return None;
    }
    let mut dedup: FastMap<&[u8], usize> = FastMap::default();
    let mut lits: Vec<&[u8]> = Vec::new();
    let mut entries: Vec<Vec<(usize, bool)>> = Vec::new();
    for (pat_idx, pat) in patterns.iter().enumerate() {
        match &pat.matcher {
            Matcher::AsciiLiteral {
                kind: LiteralKind::Contains,
                lower,
                ..
            } if lower.len() >= 3 => {
                if let Some(&slot) = dedup.get(lower.as_ref()) {
                    entries[slot].push((pat_idx, true));
                } else {
                    let slot = lits.len();
                    dedup.insert(lower.as_ref(), slot);
                    lits.push(lower.as_ref());
                    entries.push(vec![(pat_idx, true)]);
                }
            }
            Matcher::AsciiLiteral { lower, .. } if lower.len() >= 3 => {
                if let Some(&slot) = dedup.get(lower.as_ref()) {
                    entries[slot].push((pat_idx, false));
                } else {
                    let slot = lits.len();
                    dedup.insert(lower.as_ref(), slot);
                    lits.push(lower.as_ref());
                    entries.push(vec![(pat_idx, false)]);
                }
            }
            Matcher::Linear {
                prefilter_lits: Some(plits),
                ..
            } => {
                for lit in plits {
                    if let Some(&slot) = dedup.get(lit.as_ref()) {
                        entries[slot].push((pat_idx, false));
                    } else {
                        let slot = lits.len();
                        dedup.insert(lit.as_ref(), slot);
                        lits.push(lit.as_ref());
                        entries.push(vec![(pat_idx, false)]);
                    }
                }
            }
            _ => return None,
        }
    }
    let ac = FastMultiMatcher::build(&lits)?;
    Some(RulePrefilterAc { ac, entries })
}

fn compile_pattern(rule: &ClassifierRule, word: &str) -> Result<CompiledPattern, RuleError> {
    let pattern = match rule.word_list_type {
        WordListType::Exact => format!("^(?:{word})$"),
        WordListType::StartsWith => format!("^(?:{word})"),
        WordListType::EndsWith => format!("(?:{word})$"),
        WordListType::Contains | WordListType::Regex => word.to_owned(),
    };
    let matcher = if rule.match_location == MatchLocation::FileContentAsBytes {
        Matcher::Bytes(
            regex::bytes::RegexBuilder::new(&pattern)
                .case_insensitive(true)
                .unicode(false)
                .size_limit(8 * 1024 * 1024)
                .build()
                .map_err(|e| invalid(rule, format!("invalid byte regex {word:?}: {e}")))?,
        )
    } else if let Some(lower) = extract_ascii_literal(word) {
        let kind = match rule.word_list_type {
            WordListType::Exact => LiteralKind::Exact,
            WordListType::StartsWith => LiteralKind::StartsWith,
            WordListType::EndsWith => LiteralKind::EndsWith,
            WordListType::Contains | WordListType::Regex => LiteralKind::Contains,
        };
        Matcher::AsciiLiteral {
            kind,
            lower,
            fallback: OnceLock::new(),
        }
    } else if let Ok(hir) = regex_syntax::ParserBuilder::new()
        .case_insensitive(false)
        .build()
        .parse(&pattern)
    {
        let prefilter_lits = extract_required_ascii_literals(&hir);
        let mut rep_budget = 0u32;
        if prefilter_lits.is_some()
            && pattern.len() <= 512
            && hir_is_bounded_for_lazy_compile(&hir, &mut rep_budget)
            && regex_syntax::ParserBuilder::new()
                .case_insensitive(true)
                .build()
                .parse(&pattern)
                .is_ok()
        {
            // Syntactically validated and bounded; compile the full Regex
            // lazily on first prefilter hit to keep RuleSet startup fast.
            Matcher::Linear {
                regex: OnceLock::new(),
                prefilter_lits,
            }
        } else {
            let compiled = RegexBuilder::new(&pattern)
                .case_insensitive(true)
                .size_limit(8 * 1024 * 1024)
                .build()
                .map_err(|e| invalid(rule, format!("invalid regex {word:?}: {e}")))?;
            let cell = OnceLock::new();
            let _ = cell.set(compiled);
            Matcher::Linear {
                regex: cell,
                prefilter_lits,
            }
        }
    } else {
        Matcher::Fancy(
            fancy_regex::RegexBuilder::new(&format!("(?i){pattern}"))
                .backtrack_limit(100_000)
                .build()
                .map_err(|e| invalid(rule, format!("invalid regex {word:?}: {e}")))?,
        )
    };
    Ok(CompiledPattern { pattern, matcher })
}

fn validate_cycles(rules: &[CompiledRule]) -> Result<(), RuleError> {
    // Both validation and evaluation use explicit stacks, so a deeply nested
    // custom rule graph cannot overflow a worker thread stack.
    let mut states = vec![0u8; rules.len()];
    for root in 0..rules.len() {
        if states[root] != 0 {
            continue;
        }
        let mut stack = vec![(root, 0usize)];
        states[root] = 1;
        while let Some((index, next)) = stack.last_mut() {
            if *next == rules[*index].targets.len() {
                states[*index] = 2;
                stack.pop();
                continue;
            }
            let target = rules[*index].targets[*next];
            *next += 1;
            if states[target] == 1 {
                return Err(invalid(&rules[target].source, "relay cycle detected"));
            }
            if states[target] == 0 {
                states[target] = 1;
                stack.push((target, 0));
            }
        }
    }
    Ok(())
}

fn collect_toml(path: &Path, paths: &mut Vec<PathBuf>) -> Result<(), RuleError> {
    let mut pending = vec![path.to_owned()];
    let mut seen = HashSet::new();
    while let Some(directory) = pending.pop() {
        let canonical = std::fs::canonicalize(&directory).map_err(|source| RuleError::Io {
            path: directory.clone(),
            source,
        })?;
        if !seen.insert(canonical) {
            continue;
        }
        for entry in std::fs::read_dir(&directory).map_err(|source| RuleError::Io {
            path: directory.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| RuleError::Io {
                path: directory.clone(),
                source,
            })?;
            let kind = entry.file_type().map_err(|source| RuleError::Io {
                path: entry.path(),
                source,
            })?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file()
                && entry
                    .path()
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
            {
                paths.push(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
