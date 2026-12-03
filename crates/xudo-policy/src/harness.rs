//! The root-written harness registry, as data.
//!
//! A harness is a name root chose, not a fact about a binary. This module
//! parses one registry file and answers whether a live session record still
//! names that exact entry. It does not read the filesystem. Every entry is a
//! service under its own account: a `way = "session"` file is refused at
//! load with [`SESSION_WAY_REFUSED`].

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Separates an entry hash from every other SHA-256 the project computes.
const ENTRY_DOMAIN: &[u8] = b"xudo.harness.entry.v1\0";

/// The most reviewers one entry may name.
const MAX_NAMES: usize = 32;

/// The largest `max-sessions` a file may declare.
const MAX_SESSIONS: u32 = 1024;

/// Why a `way = "session"` entry is refused, word for word.
pub const SESSION_WAY_REFUSED: &str = "the session way is not supported: run the harness as a separate service account (xudo agent enrol)";

/// How a harness is started: as a service under its own account, the only way.
///
/// A record and a registry file still carry the word, so a later way can be
/// added without a new format; anything else fails to parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HarnessWay {
    /// A long-running service under its own account (`User=`).
    Service,
}

impl HarnessWay {
    /// The word a record and a rule file use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
        }
    }
}

/// One registry entry, after validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessEntry {
    /// The label root chose. `[a-z0-9-]{1,32}`.
    pub label: String,
    /// The service account the harness runs as.
    pub account: String,
    /// Who may see this harness's ask-human entries.
    pub reviewers: Vec<String>,
    /// `max-sessions` from the file: required, stored and hashed, enforced by
    /// nothing (a service has one unit). Kept so enrolled files still load.
    pub max_sessions: u32,
    hash: [u8; 32],
}

impl HarnessEntry {
    /// The entry hash as 64 lowercase hex characters.
    ///
    /// A session record carries this. A registry edit changes it, and a record
    /// that still names the old digest is no longer this harness.
    pub fn hash_hex(&self) -> String {
        use std::fmt::Write as _;

        self.hash
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                // Writing into a String cannot fail.
                let _ = write!(out, "{byte:02x}");
                out
            })
    }

    /// Whether `uid` is the service account.
    ///
    /// `resolve` maps an account name to a uid. A name it cannot resolve does
    /// not match: a missing account withholds the harness.
    pub fn uid_matches(&self, uid: u32, resolve: &dyn Fn(&str) -> Option<u32>) -> bool {
        resolve(&self.account) == Some(uid)
    }

    /// Canonical bytes of the fields that define the entry. Not the file bytes:
    /// comments and spacing are not policy. The way and an empty user list
    /// are still written, so an entry hashes as it did when a file could name
    /// session users.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.label.as_bytes());
        put(&mut out, HarnessWay::Service.as_str().as_bytes());
        put(&mut out, self.account.as_bytes());
        put_len(&mut out, 0);
        put_len(&mut out, self.reviewers.len());
        for reviewer in &self.reviewers {
            put(&mut out, reviewer.as_bytes());
        }
        out.extend_from_slice(&self.max_sessions.to_be_bytes());
        out
    }
}

/// Every harness root has registered, keyed by label.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HarnessRegistry {
    entries: BTreeMap<String, HarnessEntry>,
}

impl HarnessRegistry {
    /// No harnesses. A peer is never a harness against this.
    pub fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Whether any entry is loaded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry named `label`, if root still registers it.
    pub fn get(&self, label: &str) -> Option<&HarnessEntry> {
        self.entries.get(label)
    }

    /// Entries in label order. The ruleset generation walks this order.
    pub fn entries(&self) -> impl Iterator<Item = &HarnessEntry> {
        self.entries.values()
    }

    /// Whether a live record still names this registry and this uid.
    ///
    /// The label must be present, the entry hash must be the current entry's,
    /// and the uid must be the account's.
    pub fn attests(
        &self,
        label: &str,
        entry_hash: &str,
        uid: u32,
        resolve: &dyn Fn(&str) -> Option<u32>,
    ) -> bool {
        let Some(entry) = self.get(label) else {
            return false;
        };
        entry.hash_hex() == entry_hash && entry.uid_matches(uid, resolve)
    }

    /// Builds a registry from named file texts.
    ///
    /// `name` is the file name (`codex.toml`). The stem must equal the label
    /// inside the file. Two files may not share a label.
    ///
    /// # Errors
    ///
    /// Returns the first file that is not a registry file.
    pub fn from_files<I, N, T>(files: I) -> Result<Self, HarnessError>
    where
        I: IntoIterator<Item = (N, T)>,
        N: AsRef<str>,
        T: AsRef<str>,
    {
        let files = files
            .into_iter()
            .map(|(name, text)| (name.as_ref().to_owned(), text.as_ref().to_owned()))
            .collect();
        Self::from_named_files(files)
    }

    fn from_named_files(files: Vec<(String, String)>) -> Result<Self, HarnessError> {
        let mut entries = BTreeMap::new();
        for (name, text) in files {
            let entry = parse_harness_file(&name, &text)?;
            insert_harness_entry(&mut entries, &name, entry)?;
        }
        refuse_reviewer_overlap(&entries)?;
        Ok(Self { entries })
    }
}

/// A reviewer decides what a harness's agents queue, so no reviewer may be a
/// harness account, of this entry or of any other: an agent that could act as
/// its own reviewer would approve itself.
fn refuse_reviewer_overlap(entries: &BTreeMap<String, HarnessEntry>) -> Result<(), HarnessError> {
    for entry in entries.values() {
        for reviewer in &entry.reviewers {
            let owner = entries.values().find(|other| other.account == *reviewer);
            if let Some(owner) = owner {
                return Err(HarnessError::ReviewerIsHarnessAccount {
                    label: entry.label.clone(),
                    reviewer: reviewer.clone(),
                    owner: owner.label.clone(),
                });
            }
        }
    }
    Ok(())
}

fn insert_harness_entry(
    entries: &mut BTreeMap<String, HarnessEntry>,
    file: &str,
    entry: HarnessEntry,
) -> Result<(), HarnessError> {
    let label = entry.label.clone();
    if entries.insert(label.clone(), entry).is_some() {
        return Err(HarnessError::DuplicateLabel {
            label,
            file: file.to_owned(),
        });
    }
    Ok(())
}

/// Why a registry file was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HarnessError {
    /// The file name is not `<label>.toml`.
    #[error("{file} is not a harness file name: a harness file is named <label>.toml")]
    NotAHarnessFile {
        /// The file name.
        file: String,
    },
    /// The text is not TOML, or it contains a key this file does not have.
    #[error("harness file {file}: {reason}")]
    Parse {
        /// The file.
        file: String,
        /// The parser's account of why.
        reason: String,
    },
    /// A field does not meet the registry rules.
    #[error("harness file {file}: {reason}")]
    Invalid {
        /// The file.
        file: String,
        /// What was wrong.
        reason: String,
    },
    /// Two files register the same label.
    #[error("harness label {label} is registered twice (again in {file})")]
    DuplicateLabel {
        /// The label.
        label: String,
        /// The second file.
        file: String,
    },
    /// A reviewer is also the account of some harness.
    #[error(
        "harness {label}: reviewer {reviewer} is the account of harness {owner}; reviewers must be disjoint from every harness's account"
    )]
    ReviewerIsHarnessAccount {
        /// The harness that lists the reviewer.
        label: String,
        /// The reviewer.
        reviewer: String,
        /// The harness whose account the reviewer is.
        owner: String,
    },
    /// The file says `way = "session"`: a harness in the human's own account.
    ///
    /// A harness sharing the human's uid cannot be told apart from the human
    /// at `ptrace_scope` 0, and one person cannot review themselves.
    #[error("harness file {file}: {SESSION_WAY_REFUSED}")]
    SessionWay {
        /// The file.
        file: String,
    },
}

/// The file as written. `way` is read as text and `users` as any value, so a
/// session file reaches [`validate_harness`] and is refused with
/// [`HarnessError::SessionWay`] whatever else it holds.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct HarnessFile {
    label: String,
    way: String,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    users: Option<toml::Value>,
    reviewers: Vec<String>,
    max_sessions: u32,
}

/// Whether `label` is `[a-z][a-z0-9-]{0,31}`.
pub fn valid_harness_label(label: &str) -> bool {
    let mut bytes = label.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    label.len() <= 32
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `name` is an account name: `[a-z_][a-z0-9_-]{0,31}`.
pub fn valid_account_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_lowercase() || first == b'_' => {}
        _ => return false,
    }
    name.len() <= 32
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

/// Parses one harness file. `name` is the file name, and its stem must be the label.
///
/// # Errors
///
/// Returns [`HarnessError`] when the name, the text, or a field is refused.
pub(crate) fn parse_harness_file(name: &str, text: &str) -> Result<HarnessEntry, HarnessError> {
    let Some(stem) = harness_stem(name) else {
        return Err(HarnessError::NotAHarnessFile {
            file: name.to_owned(),
        });
    };
    let parsed: HarnessFile = toml::from_str(text).map_err(|error| HarnessError::Parse {
        file: name.to_owned(),
        reason: error.to_string(),
    })?;
    let entry = validate_harness(name, stem, parsed)?;
    Ok(entry)
}

fn harness_stem(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".toml")?;
    (!stem.is_empty() && !stem.contains('/') && !stem.contains('\\')).then_some(stem)
}

fn validate_harness(
    file: &str,
    stem: &str,
    parsed: HarnessFile,
) -> Result<HarnessEntry, HarnessError> {
    let invalid = |reason: String| HarnessError::Invalid {
        file: file.to_owned(),
        reason,
    };
    if parsed.way == "session" {
        return Err(HarnessError::SessionWay {
            file: file.to_owned(),
        });
    }
    if parsed.way != HarnessWay::Service.as_str() {
        return Err(invalid(format!("way {:?} is not \"service\"", parsed.way)));
    }
    if !valid_harness_label(&parsed.label) {
        return Err(invalid(format!(
            "label {:?} is not [a-z0-9-]{{1,32}}",
            parsed.label
        )));
    }
    if parsed.label != stem {
        return Err(invalid(format!(
            "label {:?} does not match the file name {stem}.toml",
            parsed.label
        )));
    }
    if parsed.max_sessions == 0 || parsed.max_sessions > MAX_SESSIONS {
        return Err(invalid(format!(
            "max-sessions must be 1..={MAX_SESSIONS}, got {}",
            parsed.max_sessions
        )));
    }
    validate_names(file, "reviewers", &parsed.reviewers, 1)?;
    if parsed.users.is_some() {
        return Err(invalid(
            "a service harness names account, not users".to_owned(),
        ));
    }
    let Some(account) = parsed.account else {
        return Err(invalid(
            "a service harness must name its account".to_owned(),
        ));
    };
    if !valid_account_name(&account) {
        return Err(invalid(format!(
            "account {account:?} is not an account name"
        )));
    }
    let reviewers = parsed.reviewers;
    let mut entry = HarnessEntry {
        label: parsed.label,
        account,
        reviewers,
        max_sessions: parsed.max_sessions,
        hash: [0; 32],
    };
    entry.hash = entry_hash(&entry.canonical());
    Ok(entry)
}

fn validate_names(
    file: &str,
    field: &str,
    names: &[String],
    min: usize,
) -> Result<(), HarnessError> {
    if names.len() < min || names.len() > MAX_NAMES {
        return Err(HarnessError::Invalid {
            file: file.to_owned(),
            reason: format!(
                "{field} must name {min}..={MAX_NAMES} accounts, got {}",
                names.len()
            ),
        });
    }
    let mut seen = BTreeSet::<&str>::new();
    for name in names {
        if !valid_account_name(name) {
            return Err(HarnessError::Invalid {
                file: file.to_owned(),
                reason: format!("{field} entry {name:?} is not an account name"),
            });
        }
        if !seen.insert(name.as_str()) {
            return Err(HarnessError::Invalid {
                file: file.to_owned(),
                reason: format!("{field} lists {name:?} twice"),
            });
        }
    }
    Ok(())
}

fn entry_hash(canonical: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ENTRY_DOMAIN);
    hasher.update(canonical);
    hasher.finalize().into()
}

/// The uid of `name` in a `/etc/passwd` text, if a line is well formed.
///
/// The first matching name whose uid and gid fields both parse wins, as glibc
/// does: a line with an unparsable uid or gid is skipped, and a later line for
/// the same name is used. A comment, a short line, and a `+` inclusion are not a match. This
/// does not read the file, and asks no NSS source: `/etc/passwd` only.
pub fn passwd_uid(text: &str, name: &str) -> Option<u32> {
    if !valid_account_name(name) {
        return None;
    }
    let prefix = format!("{name}:");
    text.lines()
        .filter(|line| !line.starts_with('#') && line.starts_with(&prefix))
        .find_map(|line| {
            let mut fields = line.split(':').skip(2);
            let uid = fields.next()?.parse().ok()?;
            fields.next()?.parse::<u32>().ok()?;
            Some(uid)
        })
}

/// [`passwd_uid`] over bytes already read. A failed read is "no such account".
/// Stray non-UTF-8 bytes (a GECOS field the user edited) are read lossily:
/// the name and uid fields are ASCII, and a replacement character is neither
/// a newline nor a colon, so it cannot move a line or a field boundary.
pub fn uid_from_passwd_read<E>(read: Result<Vec<u8>, E>, name: &str) -> Option<u32> {
    let bytes = read.ok()?;
    passwd_uid(&String::from_utf8_lossy(&bytes), name)
}

/// What is wrong with a `/etc/passwd` that still resolves accounts, or `None`.
///
/// Counts the lines [`passwd_uid`] cannot use (no name, or no numeric uid;
/// comments, blanks and `+`/`-` inclusions are not lines of that kind) and
/// the lines holding bytes that are not UTF-8, which are read lossily. It
/// never changes a decision. It is a report: an operator who sees it in
/// `doctor` or in an audit record knows an account may not resolve, and why.
pub fn passwd_fault(bytes: &[u8]) -> Option<String> {
    let mut malformed = 0_usize;
    let mut lossy = 0_usize;
    for line in bytes.split(|byte| *byte == b'\n') {
        if std::str::from_utf8(line).is_err() {
            lossy = lossy.saturating_add(1);
        }
        let text = String::from_utf8_lossy(line);
        if text.trim().is_empty() || text.starts_with(['#', '+', '-']) {
            continue;
        }
        let mut fields = text.split(':');
        let named = fields.next().is_some_and(|name| !name.is_empty());
        let numeric = fields.nth(1).is_some_and(|uid| uid.parse::<u32>().is_ok())
            && fields.next().is_some_and(|gid| gid.parse::<u32>().is_ok());
        if !(named && numeric) {
            malformed = malformed.saturating_add(1);
        }
    }
    (malformed.saturating_add(lossy) > 0).then(|| {
        format!("{malformed} unusable and {lossy} non-UTF-8 line(s) in the account database")
    })
}

fn put(out: &mut Vec<u8>, field: &[u8]) {
    put_len(out, field.len());
    out.extend_from_slice(field);
}

fn put_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u64).to_be_bytes());
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn test_account_uid(name: &str) -> Option<u32> {
        (name == "agent").then_some(1000)
    }

    const SERVICE: &str = r#"
label = "codex"
way = "service"
account = "agent"
reviewers = ["alice"]
max-sessions = 4
"#;

    const SESSION: &str = r#"
label = "claude"
way = "session"
users = ["alice", "bob"]
reviewers = ["carol"]
max-sessions = 1
"#;

    /// A second service harness whose account is `alice`.
    const CLAUDE: &str = r#"
label = "claude"
way = "service"
account = "alice"
reviewers = ["carol"]
max-sessions = 1
"#;

    fn a_parse_error() -> HarnessError {
        HarnessError::Parse {
            file: String::new(),
            reason: String::new(),
        }
    }

    fn overlap_error(files: &[(&str, &str)]) -> HarnessError {
        HarnessRegistry::from_files(files.iter().copied()).unwrap_err()
    }

    #[test]
    fn a_reviewer_that_is_a_harness_account_fails_to_load() {
        let text = SERVICE.replace(r#"["alice"]"#, r#"["alice", "agent"]"#);
        let error = overlap_error(&[("codex.toml", &text)]);
        assert_eq!(
            error,
            HarnessError::ReviewerIsHarnessAccount {
                label: "codex".to_owned(),
                reviewer: "agent".to_owned(),
                owner: "codex".to_owned(),
            }
        );
        assert!(error.to_string().contains("disjoint"));
        assert!(error.to_string().contains("harness codex"));
    }

    #[test]
    fn a_reviewer_overlapping_another_harness_fails_to_load() {
        // alice reviews codex but is the account of claude.
        let error = overlap_error(&[("codex.toml", SERVICE), ("claude.toml", CLAUDE)]);
        assert_eq!(
            error,
            HarnessError::ReviewerIsHarnessAccount {
                label: "codex".to_owned(),
                reviewer: "alice".to_owned(),
                owner: "claude".to_owned(),
            }
        );
        let other = CLAUDE.replace(r#"["carol"]"#, r#"["agent"]"#);
        let service = SERVICE.replace(r#"["alice"]"#, r#"["carol"]"#);
        let error = overlap_error(&[("codex.toml", &service), ("claude.toml", &other)]);
        assert_eq!(
            error,
            HarnessError::ReviewerIsHarnessAccount {
                label: "claude".to_owned(),
                reviewer: "agent".to_owned(),
                owner: "codex".to_owned(),
            }
        );
    }

    #[test]
    fn disjoint_reviewers_load_across_harnesses() {
        let service = SERVICE.replace(r#"["alice"]"#, r#"["carol"]"#);
        let registry = HarnessRegistry::from_files([
            ("codex.toml", service.as_str()),
            ("claude.toml", CLAUDE),
        ])
        .unwrap();
        assert_eq!(registry.entries().count(), 2);
    }

    fn service() -> HarnessEntry {
        parse_harness_file("codex.toml", SERVICE).unwrap()
    }

    #[test]
    fn a_service_file_parses_and_its_hash_is_stable() {
        let entry = service();
        assert_eq!(entry.account, "agent");
        assert_eq!(entry.hash_hex().len(), 64);
        assert_eq!(entry.hash_hex(), service().hash_hex());
        assert!(
            entry
                .hash_hex()
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        );
        assert_eq!(HarnessWay::Service.as_str(), "service");
    }

    #[test]
    fn an_entry_hashes_as_it_did_before_the_session_way_was_refused() {
        // A live service record names this digest: refusing the session way
        // must not void every record of an enrolled service.
        assert_eq!(
            service().hash_hex(),
            "5c54dc2ba74463d14bea501b80779b937566fe1cde3997e8a6be09e1c419654e"
        );
    }

    #[test]
    fn a_session_way_file_is_refused_at_load_with_the_fixed_text() {
        let error = parse_harness_file("claude.toml", SESSION).unwrap_err();
        assert_eq!(
            error,
            HarnessError::SessionWay {
                file: "claude.toml".to_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            format!("harness file claude.toml: {SESSION_WAY_REFUSED}")
        );
        assert_eq!(
            SESSION_WAY_REFUSED,
            "the session way is not supported: run the harness as a separate service account (xudo agent enrol)"
        );
        // The whole registry fails closed, even beside a good file.
        let service = SERVICE.replace(r#"["alice"]"#, r#"["dave"]"#);
        assert_eq!(
            HarnessRegistry::from_files([
                ("codex.toml", service.as_str()),
                ("claude.toml", SESSION)
            ])
            .unwrap_err(),
            error
        );
    }

    #[test]
    fn a_session_way_file_is_refused_whatever_else_it_holds() {
        // Naming an account, naming nobody, odd users, a bad label or
        // reviewer overlap: the way is refused first, with the same text.
        for text in [
            SESSION.replace("users = [\"alice\", \"bob\"]\n", "account = \"alice\"\n"),
            SESSION.replace("users = [\"alice\", \"bob\"]\n", ""),
            SESSION.replace("[\"alice\", \"bob\"]", "[1, {}]"),
            SESSION.replace("[\"carol\"]", "[\"bob\"]"),
            SESSION.replace("max-sessions = 1", "max-sessions = 0"),
            SESSION.replace("\"claude\"", "\"Bad Label\""),
            format!("users = \"alice\"\n{SESSION}").replacen(
                "users = [\"alice\", \"bob\"]\n",
                "",
                1,
            ),
        ] {
            assert_eq!(
                parse_harness_file("claude.toml", &text).unwrap_err(),
                HarnessError::SessionWay {
                    file: "claude.toml".to_owned()
                },
                "{text}"
            );
        }
        // An unknown key is still refused, before any way is read.
        assert_eq!(
            std::mem::discriminant(
                &parse_harness_file("claude.toml", &format!("{SESSION}extra = 1\n")).unwrap_err()
            ),
            std::mem::discriminant(&a_parse_error())
        );
    }

    #[test]
    fn a_way_other_than_service_is_refused() {
        for way in ["Service", "sessions", "", "scope"] {
            let text = SERVICE.replace("\"service\"", &format!("{way:?}"));
            let error = parse_harness_file("codex.toml", &text).unwrap_err();
            assert_eq!(
                error,
                HarnessError::Invalid {
                    file: "codex.toml".to_owned(),
                    reason: format!("way {way:?} is not \"service\""),
                },
                "{way}"
            );
        }
        let missing = SERVICE.replace("way = \"service\"\n", "");
        assert_eq!(
            std::mem::discriminant(&parse_harness_file("codex.toml", &missing).unwrap_err()),
            std::mem::discriminant(&a_parse_error())
        );
    }

    #[test]
    fn a_service_entry_matches_only_its_account() {
        assert!(service().uid_matches(7, &|name| (name == "agent").then_some(7)));
        assert!(!service().uid_matches(8, &|name| (name == "agent").then_some(7)));
        assert!(!service().uid_matches(7, &|_| None));
    }

    #[test]
    fn changing_any_field_changes_the_entry_hash() {
        let base = service();
        let changed = [
            SERVICE.replace("codex", "codey"),
            SERVICE.replace("agent", "runner"),
            SERVICE.replace("[\"alice\"]", "[\"bob\"]"),
            SERVICE.replace("max-sessions = 4", "max-sessions = 5"),
        ];
        let names = ["codey.toml", "codex.toml", "codex.toml", "codex.toml"];
        for (text, name) in changed.iter().zip(names) {
            let entry = parse_harness_file(name, text).unwrap();
            assert_ne!(entry.hash_hex(), base.hash_hex(), "{name}");
            assert_ne!(entry.canonical(), base.canonical(), "{name}");
        }
    }

    #[test]
    fn a_service_file_with_users_or_without_an_account_is_refused() {
        let both = SERVICE.replace(
            "account = \"agent\"\n",
            "account = \"agent\"\nusers = [\"alice\"]\n",
        );
        assert_eq!(
            parse_harness_file("codex.toml", &both).unwrap_err(),
            HarnessError::Invalid {
                file: "codex.toml".to_owned(),
                reason: "a service harness names account, not users".to_owned(),
            }
        );
        let neither = SERVICE.replace("account = \"agent\"\n", "");
        assert_eq!(
            parse_harness_file("codex.toml", &neither).unwrap_err(),
            HarnessError::Invalid {
                file: "codex.toml".to_owned(),
                reason: "a service harness must name its account".to_owned(),
            }
        );
    }

    #[test]
    fn bad_labels_names_bounds_and_unknown_keys_are_refused() {
        assert!(parse_harness_file("Codex.toml", SERVICE).is_err());
        assert!(parse_harness_file("codex.toml", &SERVICE.replace("codex", "Codex")).is_err());
        assert!(
            parse_harness_file("codex.toml", &SERVICE.replace("codex", "no_underscore")).is_err()
        );
        assert!(parse_harness_file(".toml", SERVICE).is_err());
        assert!(parse_harness_file("codex", SERVICE).is_err());
        assert!(parse_harness_file("a/codex.toml", SERVICE).is_err());
        let long = "a".repeat(33);
        assert!(parse_harness_file("codex.toml", &SERVICE.replace("codex", &long)).is_err());
        assert!(parse_harness_file("codex.toml", &SERVICE.replace("agent", "Agent")).is_err());
        assert!(parse_harness_file("codex.toml", &SERVICE.replace("alice", "bad name")).is_err());
        assert!(parse_harness_file("codex.toml", &SERVICE.replace("agent", "a.b")).is_err());
        assert!(parse_harness_file("codex.toml", &SERVICE.replace('4', "0")).is_err());
        assert!(parse_harness_file("codex.toml", &SERVICE.replace('4', "1025")).is_err());
        assert!(parse_harness_file("codex.toml", &SERVICE.replace("[\"alice\"]", "[]")).is_err());
        assert!(
            parse_harness_file(
                "codex.toml",
                &SERVICE.replace("[\"alice\"]", "[\"alice\", \"alice\"]")
            )
            .is_err()
        );
        let too_many = format!(
            "[{}]",
            (0..33)
                .map(|n| format!("\"u{n}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert!(
            parse_harness_file("codex.toml", &SERVICE.replace("[\"alice\"]", &too_many)).is_err()
        );
        assert!(parse_harness_file("codex.toml", &format!("{SERVICE}extra = true\n")).is_err());
        assert!(parse_harness_file("other.toml", SERVICE).is_err());
        assert!(
            HarnessRegistry::from_files([("codex.toml", "not = valid registry data")]).is_err()
        );
        assert!(!valid_harness_label(""));
        assert!(!valid_harness_label("A"));
        assert!(valid_harness_label("a"));
        assert!(valid_harness_label("a-1"));
        assert!(!valid_harness_label(&"a".repeat(33)));
        assert!(!valid_account_name(""));
        assert!(!valid_account_name("1abc"));
        assert!(valid_account_name("_x"));
        let service = SERVICE.replace("[\"alice\"]", "[\"carol\"]");
        let ok = HarnessRegistry::from_files([
            ("codex.toml", service.as_str()),
            ("claude.toml", CLAUDE),
        ])
        .unwrap();
        assert!(ok.get("codex").is_some());
        assert_eq!(ok.entries().count(), 2);
        assert!(HarnessRegistry::empty().is_empty());
        assert!(!ok.is_empty());
    }

    #[test]
    fn a_harness_label_cannot_start_with_a_digit_or_dash() {
        for label in ["1codex", "-codex", "1", "-"] {
            assert!(!valid_harness_label(label), "{label}");
            let text = SERVICE.replace("\"codex\"", &format!("\"{label}\""));
            assert!(parse_harness_file(&format!("{label}.toml"), &text).is_err());
        }
    }

    #[test]
    fn registry_rejects_duplicate_labels() {
        let result =
            HarnessRegistry::from_files([("codex.toml", SERVICE), ("codex.toml", SERVICE)]);
        assert!(result.is_err());
    }

    #[test]
    fn attests_requires_the_current_entry_and_the_uid() {
        let registry = HarnessRegistry::from_files([("codex.toml", SERVICE)]).unwrap();
        let entry = registry.get("codex").unwrap();
        let resolve = test_account_uid;
        assert!(registry.attests("codex", &entry.hash_hex(), 1000, &resolve));
        assert!(!registry.attests("missing", &entry.hash_hex(), 1000, &resolve));
        assert!(!registry.attests("codex", &"ab".repeat(32), 1000, &resolve));
        assert!(!registry.attests("codex", &entry.hash_hex(), 1001, &resolve));
        assert!(!HarnessRegistry::empty().attests("codex", &entry.hash_hex(), 1000, &resolve));
    }

    #[test]
    fn an_unregistered_same_uid_process_is_not_a_harness() {
        let registry = HarnessRegistry::from_files([("codex.toml", SERVICE)]).unwrap();
        let entry = registry.get("codex").unwrap();
        let resolve = test_account_uid;
        assert!(entry.uid_matches(1000, &resolve));
        assert_eq!(test_account_uid("unregistered"), None);
        assert!(!registry.attests("unregistered", &entry.hash_hex(), 1000, &resolve));
    }

    #[test]
    fn a_record_whose_label_left_the_registry_is_not_a_harness() {
        let registered = HarnessRegistry::from_files([("codex.toml", SERVICE)]).unwrap();
        let entry = registered.get("codex").unwrap();
        let empty = HarnessRegistry::empty();
        assert!(!empty.attests("codex", &entry.hash_hex(), 1000, &|_| None));
    }

    #[test]
    fn a_changed_registry_entry_voids_its_records() {
        let old = HarnessRegistry::from_files([("codex.toml", SERVICE)]).unwrap();
        let new_text = SERVICE.replace("max-sessions = 4", "max-sessions = 5");
        let current = HarnessRegistry::from_files([("codex.toml", new_text)]).unwrap();
        let old_hash = old.get("codex").unwrap().hash_hex();
        assert!(!current.attests("codex", &old_hash, 1000, &|_| None));
    }

    #[test]
    fn passwd_text_resolves_only_a_well_formed_matching_line() {
        let text = "# comment\n\nroot:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:agent:/:/bin/sh\nbad:x:nope:1\nshort\n+agent::::::\n";
        assert_eq!(passwd_uid(text, "root"), Some(0));
        assert_eq!(passwd_uid(text, "agent"), Some(1000));
        assert_eq!(passwd_uid(text, "bad"), None);
        assert_eq!(passwd_uid(text, "missing"), None);
        assert_eq!(passwd_uid(text, "Nope"), None);
        assert_eq!(passwd_uid(text, "+agent"), None);
        let bytes = text.as_bytes().to_vec();
        assert_eq!(
            uid_from_passwd_read(Ok::<_, ()>(bytes), "agent"),
            Some(1000)
        );
        assert_eq!(
            uid_from_passwd_read(Ok::<_, ()>(vec![0xff, 0xfe]), "agent"),
            None
        );
        assert_eq!(
            uid_from_passwd_read(
                Ok::<_, ()>(
                    b"root:x:0:0:\xff:/root:/bin/sh\nagent:x:1000:1000:\xff\xfe:/:/bin/sh\n"
                        .to_vec()
                ),
                "agent"
            ),
            Some(1000)
        );
        assert_eq!(uid_from_passwd_read(Err::<Vec<u8>, _>(()), "agent"), None);
        assert_eq!(
            uid_from_passwd_read(Ok::<_, ()>(b"agent:x\n".to_vec()), "agent"),
            None
        );
        assert_eq!(
            uid_from_passwd_read(Ok::<_, ()>(b"agent\n".to_vec()), "agent"),
            None
        );
    }

    #[test]
    fn passwd_skips_a_line_with_an_unparsable_uid_like_glibc() {
        let text = "agent:x:abc:1::/:/bin/sh\nagent:x:1000:1000::/:/bin/sh\n";
        assert_eq!(passwd_uid(text, "agent"), Some(1000));
        assert_eq!(passwd_uid("agent:x::1::/:/bin/sh\n", "agent"), None);
        assert_eq!(passwd_uid("agent:x:-1:1::/:/bin/sh\n", "agent"), None);
        // glibc keeps a line only when the gid parses too.
        let no_gid = "agent:x:1000\nagent:x:2000:abc::/:/bin/sh\nagent:x:3000:3000::/:/bin/sh\n";
        assert_eq!(passwd_uid(no_gid, "agent"), Some(3000));
        assert_eq!(passwd_uid("agent:x:1000:\n", "agent"), None);
        assert!(passwd_fault(b"agent:x:1000:abc::/:/bin/sh\n").is_some());
    }

    #[test]
    fn a_non_utf8_passwd_line_is_reported_not_silent() {
        let mut bytes = b"root:x:0:0:root:/root:/bin/sh\nagent:x:1000:1000:Ag".to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        bytes.extend_from_slice(b":/home/agent:/bin/sh\n");
        // Still resolves: a chfn GECOS with a stray byte must not stop anyone.
        assert_eq!(
            uid_from_passwd_read(Ok::<_, ()>(bytes.clone()), "agent"),
            Some(1000)
        );
        assert_eq!(
            passwd_fault(&bytes).as_deref(),
            Some("0 unusable and 1 non-UTF-8 line(s) in the account database")
        );
    }

    #[test]
    fn passwd_fault_counts_unusable_lines_and_ignores_the_rest() {
        assert_eq!(passwd_fault(b""), None);
        let clean = b"# c\n\nroot:x:0:0::/:/bin/sh\n+inc\n-ex\n";
        assert_eq!(passwd_fault(clean), None);
        let text = b"short\n:x:5:5::/:/bin/sh\nbad:x:nope:1\nbad2:x\nok:x:1:1::/:/bin/sh\n";
        assert_eq!(
            passwd_fault(text).as_deref(),
            Some("4 unusable and 0 non-UTF-8 line(s) in the account database")
        );
    }
}
