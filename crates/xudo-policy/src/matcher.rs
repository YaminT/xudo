//! Typed, per-position argument matchers.
//!
//! # Why there are no globs here
//!
//! `sudoers` matches a rule's arguments by joining them into one string and
//! running `fnmatch` against it. That makes `*` cross whitespace *and* match
//! `/`, so a rule that reads as "run this one script" is a root shell:
//!
//! ```text
//! /usr/bin/python3 /opt/utils/*.py    ->  python3 /opt/utils/../../../tmp/x.py
//! cat /var/log/messages*              ->  cat /var/log/messages /etc/shadow
//! ```
//!
//! This module therefore offers no wildcard over a flattened argv, at any
//! position, ever. Each argument position declares a *type*, and the only
//! pattern matcher available ([`Matcher::Pattern`]) is anchored by the parser
//! and size-bounded, so a rule author cannot write an unanchored or
//! catastrophically-backtracking expression even by accident.
//!
//! # "No arguments" means zero arguments
//!
//! An [`ArgSpec`] list that is empty permits an argv of length zero and nothing
//! else. `doas` treats a missing `args` clause as "any arguments"; that default
//! is inverted here, because the permissive reading is how an allowlist becomes
//! a shell.

use core::fmt;
use std::collections::BTreeSet;

use bstr::ByteSlice;
use serde::{Deserialize, Serialize};

use crate::argv::{Arg, Argv};

/// Upper bound on a compiled pattern's memory, in bytes.
///
/// Bounds both the compiled program and its lazy DFA cache so a rule file
/// cannot exhaust memory. `regex`'s engine is a linear-time hybrid NFA/DFA with
/// no backtracking, so there is no exponential-blowup risk to bound as well.
const PATTERN_SIZE_LIMIT: usize = 64 * 1024;

/// Upper bound on how many arguments one variadic spec may consume.
///
/// Bounds the matcher's work and, more importantly, bounds blast radius: a rule
/// permitting "some package names" should not silently accept ten thousand.
pub const MAX_REPEAT: usize = 64;

/// How many arguments one [`ArgSpec`] consumes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum Repeat {
    /// Exactly one argument. The default.
    #[default]
    One,
    /// Zero or one argument.
    Optional,
    /// Between `min` and `max` arguments, inclusive.
    Between {
        /// Fewest arguments accepted.
        min: usize,
        /// Most arguments accepted. Clamped to [`MAX_REPEAT`] at compile time.
        max: usize,
    },
}

impl Repeat {
    /// Returns the inclusive `(min, max)` bounds, clamped to [`MAX_REPEAT`].
    pub(crate) fn bounds(self) -> (usize, usize) {
        match self {
            Self::One => (1, 1),
            Self::Optional => (0, 1),
            Self::Between { min, max } => {
                let max = max.min(MAX_REPEAT);
                (min.min(max), max)
            }
        }
    }
}

/// A named validator for a class of identifier.
///
/// Each variant exists to make a specific escape unreachable rather than to be
/// tidy. The package-name kinds, for instance, all reject `/`, `=`, and `:`,
/// which is what makes `apt-get install ./local.deb`, a version-pinned
/// downgrade, and a URL install unrepresentable in a rule that only meant to
/// name a package from a configured repository. `deb-name` and `apk-name`
/// also reject a trailing `-`: `apt-get install pkg-` removes `pkg`. A
/// trailing `+` stays, because `g++` is a real package name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum NameKind {
    /// A Debian binary package name.
    ///
    /// A trailing `-` is rejected. `apt-get install name-` removes `name`,
    /// so the install rule would skip the confirmation a removal demands.
    /// A trailing `+` is kept: `g++` and `libstdc++6` are real names, and
    /// `name+` asks apt to install `name`.
    DebName,
    /// A Debian package name with no `.` and no `+` anywhere.
    ///
    /// [`Self::DebName`], plus those two refusals. `apt-get` reads a name
    /// containing either, when it is not an exact cache hit, as an unanchored
    /// regular expression. The remove rule uses this kind so one confirmed
    /// token cannot select many packages, and so `name+` cannot install.
    /// A real name that contains `.` or `+` (`python3.12`, `g++`,
    /// `libstdc++6`) is not removable through xudo.
    DebNameLiteral,
    /// An RPM package name.
    RpmName,
    /// An Arch package name.
    ArchName,
    /// An Alpine package name.
    ///
    /// The same bytes as [`Self::DebName`], including the refusal of a
    /// trailing `-`. One check, so a name apt would remove is not an Alpine
    /// name either.
    ApkName,
    /// A systemd unit name with an explicit unit suffix.
    ///
    /// Accepts `.service`, `.socket`, `.timer`, `.target`, `.path`, and
    /// `.mount`, including template instances (`@`) and systemd escapes
    /// (`\`). The journal rules use this kind, because reading any unit's
    /// log is the point. Lifecycle rules must not: a `.target` or a template
    /// is a different act from restarting a service. Those use
    /// [`Self::ServiceUnitName`].
    UnitName,
    /// A plain systemd service name.
    ///
    /// The same shape rules as [`Self::UnitName`], except the name must end
    /// in `.service` and must not contain `@` or `\`. `poweroff.target`,
    /// `modprobe@dummy.service`, and `a\x2db.service` are not a service
    /// restart.
    ServiceUnitName,
    /// A DNS hostname label sequence.
    Hostname,
    /// A dotted `sysctl` key.
    SysctlKey,
}

impl NameKind {
    /// Validates `bytes` against this identifier class.
    fn accepts(self, bytes: &[u8]) -> bool {
        if bytes.is_empty() || bytes.len() > 255 {
            return false;
        }
        // Universally rejected, for every kind: a leading `-` (which every
        // getopt parser reads as a flag), a path separator, an `=` (version
        // pins and option assignment), and a `:` (URLs, architecture
        // qualifiers). Rejecting these once here is what makes the per-kind
        // rules below simple enough to audit.
        if bytes.first() == Some(&b'-')
            || bytes.iter().any(|b| matches!(b, b'/' | b'=' | b':'))
            || bytes.contains_str("..")
        {
            return false;
        }

        match self {
            // A trailing `-` is how `apt-get install pkg-` removes `pkg`.
            // A trailing `+` is a real name (`g++`) and asks apt to install.
            Self::DebName | Self::ApkName => {
                bytes.last() != Some(&b'-')
                    && bytes.iter().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'+' | b'.' | b'-' | b'_')
                    })
            }
            // `.` and `+` are how apt-get turns a name that is not an exact
            // cache hit into an unanchored regular expression. Removal uses
            // this kind so one confirmed token cannot select many packages.
            Self::DebNameLiteral => {
                !bytes.contains(&b'.') && !bytes.contains(&b'+') && Self::DebName.accepts(bytes)
            }
            Self::RpmName | Self::ArchName => bytes.iter().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-' | b'_' | b'@')
            }),
            Self::UnitName => Self::accepts_unit(bytes),
            Self::ServiceUnitName => Self::accepts_service_unit(bytes),
            Self::Hostname => {
                bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                    && bytes.last() != Some(&b'-')
            }
            Self::SysctlKey => {
                bytes.iter().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_')
                }) && !bytes.starts_with(b".")
                    && !bytes.ends_with(b".")
            }
        }
    }

    /// A unit name must carry an explicit, known suffix.
    ///
    /// Requiring the suffix is not cosmetic: `systemctl restart foo` will
    /// happily resolve `foo` to `foo.service`, so a rule matching a
    /// suffix-less name matches more units than it appears to.
    fn accepts_unit(bytes: &[u8]) -> bool {
        const SUFFIXES: [&[u8]; 6] = [
            b".service",
            b".socket",
            b".timer",
            b".target",
            b".path",
            b".mount",
        ];
        if !SUFFIXES.iter().any(|s| bytes.ends_with(s)) {
            return false;
        }
        bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@' | b'\\'))
    }

    /// A service the operator named, not a target, a socket, or a template.
    ///
    /// `@` starts a template instance (`modprobe@dummy.service` loads a
    /// kernel module). `\` is a systemd escape, which can hide either of
    /// those. Both are rejected here. [`Self::accepts_unit`] still allows
    /// them, on purpose.
    fn accepts_service_unit(bytes: &[u8]) -> bool {
        if !bytes.ends_with(b".service") {
            return false;
        }
        bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    }
}

/// A pattern anchored and size-bounded at construction time.
///
/// The anchors are injected here rather than written by the rule author,
/// because an unanchored pattern is a substring match: `systemctl` written
/// without anchors also matches `evil-systemctl-wrapper`.
#[derive(Clone)]
pub struct AnchoredPattern {
    source: String,
    compiled: regex::bytes::Regex,
}

impl AnchoredPattern {
    /// Compiles `source` as a fully-anchored, size-bounded byte pattern.
    ///
    /// # Errors
    ///
    /// Returns [`MatchError::Pattern`] when the expression is invalid, exceeds
    /// [`PATTERN_SIZE_LIMIT`], or already carries its own anchors (which would
    /// otherwise nest confusingly with the injected ones).
    pub fn new(source: &str) -> Result<Self, MatchError> {
        if source.starts_with('^') || source.ends_with('$') {
            return Err(MatchError::Pattern {
                pattern: source.to_owned(),
                reason: "patterns are anchored automatically; remove the explicit ^ or $".into(),
            });
        }
        let compiled = regex::bytes::RegexBuilder::new(&format!("^(?:{source})$"))
            .size_limit(PATTERN_SIZE_LIMIT)
            .dfa_size_limit(PATTERN_SIZE_LIMIT)
            .unicode(false)
            .build()
            .map_err(|e| MatchError::Pattern {
                pattern: source.to_owned(),
                reason: e.to_string(),
            })?;
        Ok(Self {
            source: source.to_owned(),
            compiled,
        })
    }

    /// The bytes that identify this pattern in a canonical encoding.
    ///
    /// Destructures exhaustively, so a field added to the pattern (a flag, a
    /// size bound) stops this compiling until it is either encoded or named as
    /// derived. `compiled` is built from `source` alone by [`Self::new`].
    pub(crate) fn canonical_form(&self) -> &[u8] {
        let Self {
            source,
            compiled: _,
        } = self;
        source.as_bytes()
    }

    /// Returns the pattern as written by the rule author, without anchors.
    pub fn source(&self) -> &str {
        &self.source
    }

    fn accepts(&self, bytes: &[u8]) -> bool {
        self.compiled.is_match(bytes)
    }
}

impl fmt::Debug for AnchoredPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AnchoredPattern({:?})", self.source)
    }
}

impl PartialEq for AnchoredPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for AnchoredPattern {}

impl Serialize for AnchoredPattern {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.source)
    }
}

impl<'de> Deserialize<'de> for AnchoredPattern {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::new(&raw).map_err(serde::de::Error::custom)
    }
}

fn deserialize_int_range_prefix<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let prefix = Option::<String>::deserialize(d)?;
    if let Some(value) = &prefix {
        let valid = value.len() <= 128
            && value.ends_with('=')
            && value[..value.len().saturating_sub(1)].bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/')
            })
            && !value[..value.len().saturating_sub(1)].is_empty();
        if !valid {
            return Err(serde::de::Error::custom(
                "invalid int-range prefix: expected a non-empty ASCII key of at most 127 bytes followed by exactly one '='; key bytes may be letters, digits, '.', '_', '-', or '/'",
            ));
        }
    }
    Ok(prefix)
}

/// What a single argument position accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum Matcher {
    /// Exactly these bytes.
    Literal(String),
    /// Exactly one of these byte strings.
    OneOf(Vec<String>),
    /// A base-10 integer within an inclusive range, optionally after a fixed
    /// prefix in the same argument (`vm.max_map_count=` then `262144`).
    IntRange {
        /// Bytes the argument must start with; the integer follows them.
        ///
        /// For a tool that reads one `key=value` operand. The value is parsed
        /// strictly, so a second `=` (`k=1=2`) is never an integer.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_int_range_prefix"
        )]
        prefix: Option<String>,
        /// Lowest accepted value.
        lo: i64,
        /// Highest accepted value.
        hi: i64,
    },
    /// An absolute path lexically beneath `prefix`.
    ///
    /// Lexical only. Nothing in xudo enforces containment for argument paths.
    /// Never use it for a program that opens the path as root. It cannot see
    /// symlinks, bind mounts, or hardlinks, because this crate performs no
    /// I/O, and a match here is never sufficient authority to open anything.
    PathUnder {
        /// Absolute directory the argument must sit beneath.
        prefix: String,
    },
    /// A named identifier class.
    Name(NameKind),
    /// An anchored, size-bounded pattern.
    Pattern(AnchoredPattern),
}

impl Matcher {
    /// Returns `true` when `arg` satisfies this matcher.
    pub fn accepts(&self, arg: &Arg) -> bool {
        let bytes = arg.as_bytes();
        match self {
            Self::Literal(want) => bytes == want.as_bytes(),
            Self::OneOf(options) => options.iter().any(|o| bytes == o.as_bytes()),
            Self::IntRange { prefix, lo, hi } => bytes
                .strip_prefix(prefix.as_deref().unwrap_or_default().as_bytes())
                .and_then(parse_i64)
                .is_some_and(|v| v >= *lo && v <= *hi),
            Self::PathUnder { prefix } => path_is_under(bytes, prefix.as_bytes()),
            Self::Name(kind) => kind.accepts(bytes),
            Self::Pattern(p) => p.accepts(bytes),
        }
    }

    /// A short human-readable description, used in `xudo explain` traces.
    pub fn describe(&self) -> String {
        match self {
            Self::Literal(want) => format!("literal {want:?}"),
            Self::OneOf(options) => format!("one of {options:?}"),
            Self::IntRange {
                prefix: None,
                lo,
                hi,
            } => format!("integer in {lo}..={hi}"),
            Self::IntRange {
                prefix: Some(prefix),
                lo,
                hi,
            } => {
                format!("{prefix:?} then an integer in {lo}..={hi}")
            }
            Self::PathUnder { prefix } => format!("path under {prefix:?}"),
            Self::Name(kind) => format!("{kind:?}"),
            Self::Pattern(p) => format!("pattern {:?}", p.source()),
        }
    }

    /// Arguments worth trying when looking for one this matcher shares with
    /// another.
    ///
    /// For a finite matcher, everything it accepts. For the others, the
    /// arguments that [`exhausts`] relies on: if two matchers share any
    /// argument at all, they share one of these, for every pair of types it
    /// claims to decide.
    fn probes(&self) -> Vec<Arg> {
        match self {
            Self::Literal(want) => vec![Arg::from(want.as_str())],
            Self::OneOf(options) => options.iter().map(|o| Arg::from(o.as_str())).collect(),
            Self::IntRange { prefix, lo, hi } => {
                let head = prefix.as_deref().unwrap_or_default();
                // `parse_i64` never yields `i64::MIN`, so the lowest value a
                // range can accept is `-i64::MAX`. Two ranges that intersect
                // share the larger of their floors; a range that reaches zero
                // or above holds a bare decimal, which most name kinds accept.
                let floor = (*lo).max(i64::MAX.saturating_neg());
                [floor, floor.max(0)]
                    .into_iter()
                    .filter(|value| value <= hi)
                    .map(|value| Arg::new(format!("{head}{value}")))
                    .collect()
            }
            Self::PathUnder { prefix } => {
                // Two prefixes that share a path share the longer prefix
                // itself, or the path just beneath it.
                let base = prefix.strip_suffix('/').unwrap_or(prefix);
                vec![Arg::from(base), Arg::new(format!("{base}/x"))]
            }
            // Every name kind accepts one of these. Not relied on to prove two
            // kinds disjoint; see `exhausts`.
            Self::Name(_) => vec![Arg::from("a"), Arg::from("a.service")],
            // A pattern's language cannot be enumerated here.
            Self::Pattern(_) => Vec::new(),
        }
    }
}

/// What two matchers have in common, as far as this crate can decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Meet {
    /// No argument satisfies both.
    Disjoint,
    /// This argument satisfies both.
    Common(Arg),
    /// Could not be decided. Treated as a possible overlap, never as disjoint:
    /// silence from the overlap report must mean there is none.
    Undecided,
}

/// Whether one argument can satisfy both matchers.
///
/// Tries every probe either matcher offers against both, through the same
/// [`Matcher::accepts`] the engine matches with, so a [`Meet::Common`] is
/// checked rather than inferred.
pub(crate) fn meet(a: &Matcher, b: &Matcher) -> Meet {
    let mut probes = a.probes().into_iter().chain(b.probes());
    match probes.find(|probe| a.accepts(probe) && b.accepts(probe)) {
        Some(common) => Meet::Common(common),
        None if exhausts(a, b) => Meet::Disjoint,
        None => Meet::Undecided,
    }
}

/// Whether two matchers that share none of their probes share nothing at all.
///
/// Each arm is an argument about what the two accept, and the probes are
/// chosen to make it hold. The name-kind arms rest on three facts about
/// [`NameKind::accepts`] — no kind accepts a leading `-`, no kind accepts a
/// `/`, and every kind but unit-name and service-unit-name accepts a bare
/// decimal — which `name_kinds_hold_what_overlap_detection_relies_on` pins,
/// so a change to a kind fails a test before it can make this lie.
fn exhausts(a: &Matcher, b: &Matcher) -> bool {
    use Matcher::{IntRange, Literal, Name, OneOf, PathUnder, Pattern};

    if let Some(settled) = prefixed_range_settles(a, b) {
        return settled;
    }
    match (a, b) {
        // A finite matcher's probes are everything it accepts.
        (Literal(_) | OneOf(_), _)
        | (_, Literal(_) | OneOf(_))
        // Ranges: both probe their floor, and the larger floor lies in both
        // whenever they intersect. Against a name kind: names never start
        // with `-`, so only a value of zero or more can be shared, and the
        // smallest such value is probed; unit-name and service-unit-name
        // accept no decimal at all.
        // Against a path: a path starts with `/`, an integer never does.
        | (IntRange { .. }, IntRange { .. } | Name(_) | PathUnder { .. })
        | (Name(_) | PathUnder { .. }, IntRange { .. })
        // Paths: every name kind refuses `/`. Two prefixes share a path only
        // if one lies beneath the other, and then the longer prefix, or the
        // path just under it when it ends in `/`, is accepted by both.
        | (PathUnder { .. }, PathUnder { .. } | Name(_))
        | (Name(_), PathUnder { .. }) => true,
        // Two name kinds are compared through representatives only, and a
        // pattern not at all: failing the probes proves nothing.
        (Name(_), Name(_)) | (Pattern(_), _) | (_, Pattern(_)) => false,
    }
}

/// Whether a prefixed range settles a pair that shares no probe: `Some(true)`
/// for disjoint, `Some(false)` for undecided, `None` when it has no say.
///
/// Equal prefixes: the probes decide, as for plain ranges. Prefixes that
/// neither start the other differ at a byte inside both, so no argument starts
/// with both. A plain range holds only digits and `-`, so a prefix with any
/// other byte excludes it. A prefix against a name or a path is left
/// undecided: the report then shows a possible overlap rather than hiding one.
fn prefixed_range_settles(a: &Matcher, b: &Matcher) -> Option<bool> {
    use Matcher::{IntRange, Name, PathUnder};

    match (a, b) {
        (IntRange { prefix: pa, .. }, IntRange { prefix: pb, .. }) => {
            let (pa, pb) = (
                pa.as_deref().unwrap_or_default(),
                pb.as_deref().unwrap_or_default(),
            );
            let plain = |s: &str| s.bytes().all(|c| c.is_ascii_digit() || c == b'-');
            Some(match (pa.is_empty(), pb.is_empty()) {
                (true, true) => true,
                (true, false) => !plain(pb),
                (false, true) => !plain(pa),
                (false, false) => pa == pb || !(pa.starts_with(pb) || pb.starts_with(pa)),
            })
        }
        (
            IntRange {
                prefix: Some(p), ..
            },
            Name(_) | PathUnder { .. },
        )
        | (
            Name(_) | PathUnder { .. },
            IntRange {
                prefix: Some(p), ..
            },
        ) => Some(p.is_empty()),
        _ => None,
    }
}

/// Parses a strict base-10 integer.
///
/// Deliberately stricter than [`str::parse`]: no leading `+`, no surrounding
/// whitespace, no underscores. Anything the target program would parse
/// differently than this must not match, or the value the matcher checked is
/// not the value the program uses.
fn parse_i64(bytes: &[u8]) -> Option<i64> {
    let (negative, digits) = match bytes.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, bytes),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // Reject a leading zero on a multi-digit number: "010" is octal to some
    // parsers and decimal to others, and a matcher must not have to guess.
    if digits.len() > 1 && digits.first() == Some(&b'0') {
        return None;
    }
    let mut value: i64 = 0;
    for d in digits {
        value = value.checked_mul(10)?;
        value = value.checked_add(i64::from(d.saturating_sub(b'0')))?;
    }
    if negative {
        value.checked_neg()
    } else {
        Some(value)
    }
}

/// Lexical containment test for an absolute path.
///
/// Rejects any relative path, any path containing a `..` component, and any
/// path containing an embedded NUL. Requires the candidate to equal the prefix
/// or to continue with a `/`, so `/etc/nginx-evil` is not "under" `/etc/nginx`.
fn path_is_under(candidate: &[u8], prefix: &[u8]) -> bool {
    if !candidate.starts_with(b"/") || !prefix.starts_with(b"/") || candidate.contains(&0) {
        return false;
    }
    if candidate.split_str("/").any(|c| c == b"..") {
        return false;
    }
    let prefix = prefix.strip_suffix(b"/").unwrap_or(prefix);
    if candidate == prefix {
        return true;
    }
    candidate
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with(b"/") && rest.len() > 1)
}

/// One position (or run of positions) in a rule's argument list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgSpec {
    /// A name for this position, used in traces and audit records.
    pub name: String,
    /// What the position accepts.
    pub matcher: Matcher,
    /// How many arguments the position consumes.
    #[serde(default)]
    pub repeat: Repeat,
}

impl ArgSpec {
    /// Builds a spec consuming exactly one argument.
    pub fn one(name: impl Into<String>, matcher: Matcher) -> Self {
        Self {
            name: name.into(),
            matcher,
            repeat: Repeat::One,
        }
    }

    /// Builds a spec with an explicit repeat.
    pub fn repeated(name: impl Into<String>, matcher: Matcher, repeat: Repeat) -> Self {
        Self {
            name: name.into(),
            matcher,
            repeat,
        }
    }
}

/// Why a match failed, or why a rule could not be compiled.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MatchError {
    /// The argv did not fit the spec list.
    #[error("argv does not match the rule's argument list: {reason}")]
    Shape {
        /// A human-readable account of the mismatch.
        reason: String,
    },
    /// A pattern could not be compiled.
    #[error("invalid pattern {pattern:?}: {reason}")]
    Pattern {
        /// The pattern as written.
        pattern: String,
        /// Why it was rejected.
        reason: String,
    },
    /// The argv exceeded the matcher's work bound.
    #[error("argv has {len} arguments, over the limit of {limit}")]
    TooManyArgs {
        /// How many arguments were supplied.
        len: usize,
        /// The limit.
        limit: usize,
    },
}

/// One argument position bound to the value that satisfied it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Binding {
    /// The [`ArgSpec::name`] that matched.
    pub name: String,
    /// The values it consumed, rendered for display.
    pub values: Vec<String>,
}

/// Total argv length accepted by the matcher, independent of the spec list.
///
/// A bound on the matcher's own work, so a pathological argv cannot be used to
/// stall the broker.
pub const MAX_ARGV_LEN: usize = 512;

/// Matches `argv` against `specs`, returning the bound positions.
///
/// # Algorithm
///
/// Reachability dynamic programming over `(spec index, argv index)`. This is
/// deliberately not a backtracking matcher: DP is `O(specs × argv × MAX_REPEAT)`
/// with no input that can make it blow up, whereas a backtracking matcher over
/// variadic positions has pathological cases an attacker chooses the input for.
///
/// # Errors
///
/// Returns [`MatchError::TooManyArgs`] when `argv` is longer than
/// [`MAX_ARGV_LEN`], and [`MatchError::Shape`] when no assignment of arguments
/// to specs consumes the argv exactly.
pub fn match_argv(specs: &[ArgSpec], argv: &Argv) -> Result<Vec<Binding>, MatchError> {
    let supplied = argv.as_slice();
    if supplied.len() > MAX_ARGV_LEN {
        return Err(MatchError::TooManyArgs {
            len: supplied.len(),
            limit: MAX_ARGV_LEN,
        });
    }
    let n_args = supplied.len();

    // `levels[i]` is every argv offset the first `i` specs can consume up to.
    // Sets rather than a flat table so there is no index arithmetic and no
    // "this bound cannot be exceeded" branch to leave untested.
    let mut levels: Vec<BTreeSet<usize>> = Vec::with_capacity(specs.len().saturating_add(1));
    levels.push(BTreeSet::from([0usize]));

    for spec in specs {
        let (min, max) = spec.repeat.bounds();
        let mut next: BTreeSet<usize> = BTreeSet::new();
        for start in levels.last().into_iter().flatten().copied() {
            for k in min..=max {
                let end = start.saturating_add(k);
                if end > n_args {
                    break;
                }
                if !run_matches(spec, supplied, start, end) {
                    break;
                }
                next.insert(end);
            }
        }
        levels.push(next);
    }

    let accepted = levels.last().is_some_and(|set| set.contains(&n_args));
    if !accepted {
        return Err(MatchError::Shape {
            reason: describe_failure(specs, supplied),
        });
    }

    Ok(backtrack(specs, supplied, &levels))
}

/// Whether every argument in `start..end` satisfies `spec`'s matcher.
fn run_matches(spec: &ArgSpec, supplied: &[Arg], start: usize, end: usize) -> bool {
    supplied
        .get(start..end)
        .is_some_and(|run| run.iter().all(|a| spec.matcher.accepts(a)))
}

/// Reconstructs one accepting assignment from the reachability levels.
///
/// Walks backwards, preferring the longest run at each step so a variadic
/// position reports every value it consumed. Any accepting path yields the same
/// verdict; this one is chosen for a legible trace.
fn backtrack(specs: &[ArgSpec], supplied: &[Arg], levels: &[BTreeSet<usize>]) -> Vec<Binding> {
    let mut bindings: Vec<Binding> = Vec::with_capacity(specs.len());
    let mut end = supplied.len();

    for (i, spec) in specs.iter().enumerate().rev() {
        let (min, max) = spec.repeat.bounds();
        let prior = levels.get(i);
        let mut chosen = min;
        for k in (min..=max).rev() {
            if k > end {
                continue;
            }
            let start = end.saturating_sub(k);
            if prior.is_some_and(|set| set.contains(&start))
                && run_matches(spec, supplied, start, end)
            {
                chosen = k;
                break;
            }
        }
        let start = end.saturating_sub(chosen);
        let values = supplied
            .get(start..end)
            .unwrap_or_default()
            .iter()
            .map(Arg::display)
            .collect();
        bindings.push(Binding {
            name: spec.name.clone(),
            values,
        });
        end = start;
    }

    bindings.reverse();
    bindings
}

/// Builds the operator-facing explanation for a failed match.
fn describe_failure(specs: &[ArgSpec], args: &[Arg]) -> String {
    if specs.is_empty() {
        return format!(
            "rule permits zero arguments, got {} ({})",
            args.len(),
            args.iter().map(Arg::display).collect::<Vec<_>>().join(" ")
        );
    }
    // Report the first position whose own matcher rejects the argument sitting
    // at its earliest possible offset. That is the position an operator should
    // look at first, even though the DP considered every alignment.
    let mut offset = 0usize;
    for spec in specs {
        let (min, _) = spec.repeat.bounds();
        match args.get(offset) {
            Some(arg) if !spec.matcher.accepts(arg) && min > 0 => {
                return format!(
                    "argument {} ({:?}) does not satisfy {} ({})",
                    offset,
                    arg.display(),
                    spec.name,
                    spec.matcher.describe()
                );
            }
            None if min > 0 => {
                return format!(
                    "argv ends before required position {} ({})",
                    spec.name,
                    spec.matcher.describe()
                );
            }
            _ => {}
        }
        offset = offset.saturating_add(min);
    }
    format!(
        "argv length {} cannot be split across {} argument positions",
        args.len(),
        specs.len()
    )
}

#[cfg(test)]
mod tests {
    // Tests are allowed to panic loudly: a failed `unwrap` here is a reported
    // test failure, whereas in the crate proper it would be undefined policy.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn lit(s: &str) -> Matcher {
        Matcher::Literal(s.to_owned())
    }

    fn prefixed(prefix: &str, lo: i64, hi: i64) -> Matcher {
        Matcher::IntRange {
            prefix: Some(prefix.to_owned()),
            lo,
            hi,
        }
    }

    #[test]
    fn a_prefix_range_accepts_the_joined_form_only() {
        let m = prefixed("vm.max_map_count=", 65530, 2_147_483_647);
        assert!(m.accepts(&Arg::from("vm.max_map_count=262144")));
        assert!(m.accepts(&Arg::from("vm.max_map_count=65530")));
        for refused in [
            "vm.max_map_count",
            "vm.max_map_count=",
            "vm.max_map_count=65529",
            "vm.max_map_count=0262144",
            "vm.max_map_count= 262144",
            "vm.max_map_count=+262144",
            "262144",
            "vm.max_map_count=262144 ",
            "VM.max_map_count=262144",
            "vm.max_map_count=2621440000000000000000",
        ] {
            assert!(!m.accepts(&Arg::from(refused)), "{refused}");
        }
    }

    #[test]
    fn a_prefix_range_refuses_a_second_equals() {
        let m = prefixed("k=", 0, 100);
        assert!(m.accepts(&Arg::from("k=1")));
        for refused in ["k=1=2", "k==1", "k=1=", "k=-=1"] {
            assert!(!m.accepts(&Arg::from(refused)), "{refused}");
        }
    }

    #[test]
    fn a_prefix_range_reads_from_toml_and_describes_itself() {
        let m: Matcher =
            serde_json::from_str(r#"{"int-range":{"prefix":"k=","lo":1,"hi":2}}"#).unwrap();
        assert_eq!(m, prefixed("k=", 1, 2));
        assert_eq!(m.describe(), "\"k=\" then an integer in 1..=2");
        assert!(
            serde_json::to_string(&m)
                .unwrap()
                .contains("\"prefix\":\"k=\"")
        );
        let plain: Matcher = serde_json::from_str(r#"{"int-range":{"lo":1,"hi":2}}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"int-range":{"lo":1,"hi":2}}"#
        );
    }

    fn load_rule_with_prefix(
        prefix: &str,
    ) -> Result<crate::rule::RuleSet, crate::rule::RuleSetError> {
        let encoded = serde_json::to_string(prefix).unwrap();
        load_rule_with_prefix_value(&encoded)
    }

    fn load_rule_with_prefix_value(
        prefix: &str,
    ) -> Result<crate::rule::RuleSet, crate::rule::RuleSetError> {
        crate::rule::RuleSet::from_toml(
            "prefix.toml",
            &format!(
                "[[action]]\nid = \"test.prefix\"\ntier = \"diag-read\"\nexe = \"/usr/bin/foo\"\nargs = [{{ name = \"value\", matcher = {{ int-range = {{ prefix = {prefix}, lo = 1, hi = 2 }} }} }}]\n"
            ),
        )
    }

    #[test]
    fn a_prefix_with_an_inner_equals_fails_to_load() {
        let err = load_rule_with_prefix("k==").unwrap_err();
        assert!(err.to_string().contains("invalid int-range prefix"));
    }

    #[test]
    fn a_prefix_without_a_trailing_equals_fails_to_load() {
        let err = load_rule_with_prefix("key").unwrap_err();
        assert!(err.to_string().contains("invalid int-range prefix"));
    }

    #[test]
    fn a_prefix_with_nul_or_space_or_non_ascii_fails_to_load() {
        for prefix in ["k\0=", "k x=", "clé="] {
            let err = load_rule_with_prefix(prefix).unwrap_err();
            assert!(
                err.to_string().contains("invalid int-range prefix"),
                "{prefix:?}"
            );
        }
        let err =
            serde_json::from_str::<Matcher>(r#"{"int-range":{"prefix":"k x=","lo":1,"hi":2}}"#)
                .unwrap_err();
        assert!(err.to_string().contains("invalid int-range prefix"));
    }

    #[test]
    fn an_overlong_prefix_fails_to_load() {
        let err = load_rule_with_prefix(&format!("{}=", "k".repeat(128))).unwrap_err();
        assert!(err.to_string().contains("invalid int-range prefix"));
    }

    #[test]
    fn an_empty_key_prefix_fails_to_load() {
        let err = load_rule_with_prefix("=").unwrap_err();
        assert!(err.to_string().contains("invalid int-range prefix"));
    }

    #[test]
    fn the_valid_shipped_prefixes_still_load() {
        for prefix in [
            "vm.max_map_count=",
            "fs.inotify.max_user_watches=",
            "sysctl/a-b=",
        ] {
            assert!(load_rule_with_prefix(prefix).is_ok(), "{prefix}");
        }
    }

    #[test]
    fn a_null_int_range_prefix_deserializes_as_unprefixed() {
        let matcher: Matcher =
            serde_json::from_str(r#"{"int-range":{"prefix":null,"lo":1,"hi":2}}"#).unwrap();
        assert_eq!(
            matcher,
            Matcher::IntRange {
                prefix: None,
                lo: 1,
                hi: 2
            }
        );
    }

    #[test]
    fn a_non_string_int_range_prefix_fails_to_load() {
        let err = load_rule_with_prefix_value("7").unwrap_err();
        assert!(err.to_string().contains("invalid type"));
        let err = serde_json::from_str::<Matcher>(r#"{"int-range":{"prefix":7,"lo":1,"hi":2}}"#)
            .unwrap_err();
        assert!(err.to_string().contains("invalid type"));
    }

    #[test]
    fn prefixed_ranges_meet_only_where_the_prefixes_allow() {
        let plain = Matcher::IntRange {
            prefix: None,
            lo: 1,
            hi: 9,
        };
        // Same prefix: the probes decide.
        assert_eq!(
            meet(&prefixed("k=", 1, 9), &prefixed("k=", 5, 20)),
            Meet::Common("k=5".into())
        );
        assert_eq!(
            meet(&prefixed("k=", 1, 4), &prefixed("k=", 5, 9)),
            Meet::Disjoint
        );
        // Neither prefix starts the other: no argument fits both.
        assert_eq!(
            meet(&prefixed("a=", 1, 9), &prefixed("b=", 1, 9)),
            Meet::Disjoint
        );
        // One starts the other: `a=1` then `5` is `a=15` under `a=` as well,
        // found when a probe lands on it; with no shared value, left undecided.
        assert_eq!(
            meet(&prefixed("a=1", 5, 5), &prefixed("a=", 15, 15)),
            Meet::Common("a=15".into())
        );
        assert_eq!(
            meet(&prefixed("a=1", 5, 5), &prefixed("a=", 16, 16)),
            Meet::Undecided
        );
        // Against a plain range: a prefix with a non-digit excludes it.
        assert_eq!(meet(&prefixed("k=", 1, 9), &plain), Meet::Disjoint);
        assert_eq!(meet(&plain, &prefixed("k=", 1, 9)), Meet::Disjoint);
        assert_eq!(meet(&prefixed("1", 1, 9), &plain), Meet::Undecided);
        assert_eq!(meet(&plain, &prefixed("1", 1, 9)), Meet::Undecided);
        assert_eq!(meet(&plain, &prefixed("", 1, 9)), Meet::Common("1".into()));
        // Against a name or a path: left undecided, never called disjoint.
        let name = Matcher::Name(NameKind::SysctlKey);
        let path = Matcher::PathUnder {
            prefix: "/etc".into(),
        };
        assert_eq!(meet(&prefixed("k=", 1, 9), &name), Meet::Undecided);
        assert_eq!(meet(&name, &prefixed("k=", 1, 9)), Meet::Undecided);
        assert_eq!(meet(&prefixed("/", 1, 9), &path), Meet::Undecided);
        assert_eq!(meet(&path, &prefixed("/", 1, 9)), Meet::Undecided);
        assert_eq!(meet(&prefixed("", 1, 9), &path), Meet::Disjoint);
    }

    #[test]
    fn repeat_default_is_exactly_one() {
        assert_eq!(Repeat::default(), Repeat::One);
        assert_eq!(Repeat::One.bounds(), (1, 1));
        assert_eq!(Repeat::Optional.bounds(), (0, 1));
        assert_eq!(Repeat::Between { min: 1, max: 3 }.bounds(), (1, 3));
    }

    #[test]
    fn repeat_clamps_max_to_the_work_bound() {
        assert_eq!(
            Repeat::Between {
                min: 0,
                max: 10_000
            }
            .bounds(),
            (0, MAX_REPEAT)
        );
    }

    #[test]
    fn repeat_clamps_min_to_max_rather_than_becoming_unsatisfiable() {
        assert_eq!(Repeat::Between { min: 9, max: 2 }.bounds(), (2, 2));
    }

    #[test]
    fn literal_matches_byte_exactly() {
        assert!(lit("install").accepts(&Arg::from("install")));
        assert!(!lit("install").accepts(&Arg::from("Install")));
        assert!(!lit("install").accepts(&Arg::from("install ")));
    }

    #[test]
    fn one_of_matches_any_option_and_nothing_else() {
        let m = Matcher::OneOf(vec!["start".into(), "stop".into()]);
        assert!(m.accepts(&Arg::from("start")));
        assert!(m.accepts(&Arg::from("stop")));
        assert!(!m.accepts(&Arg::from("mask")));
    }

    #[test]
    fn int_range_is_inclusive() {
        let m = Matcher::IntRange {
            prefix: None,
            lo: 1,
            hi: 10,
        };
        assert!(m.accepts(&Arg::from("1")));
        assert!(m.accepts(&Arg::from("10")));
        assert!(!m.accepts(&Arg::from("0")));
        assert!(!m.accepts(&Arg::from("11")));
    }

    #[test]
    fn int_range_accepts_negative_values_in_range() {
        let m = Matcher::IntRange {
            prefix: None,
            lo: -3,
            hi: 3,
        };
        assert!(m.accepts(&Arg::from("-3")));
        assert!(!m.accepts(&Arg::from("-4")));
    }

    #[test]
    fn int_parsing_rejects_forms_a_target_program_would_read_differently() {
        // Each of these is accepted by some parser somewhere. If the matcher
        // checked a different value than the program uses, the range is a lie.
        for bad in [
            " 1", "1 ", "+1", "0x10", "1_0", "010", "", "-", "--1", "1.0",
        ] {
            assert!(parse_i64(bad.as_bytes()).is_none(), "accepted {bad:?}");
        }
        assert_eq!(parse_i64(b"0"), Some(0));
        assert_eq!(parse_i64(b"-0"), Some(0));
        assert_eq!(parse_i64(b"9223372036854775807"), Some(i64::MAX));
    }

    #[test]
    fn int_parsing_rejects_overflow_instead_of_wrapping() {
        assert!(parse_i64(b"9223372036854775808").is_none());
        assert!(parse_i64(b"99999999999999999999999").is_none());
    }

    #[test]
    fn path_under_requires_a_real_directory_boundary() {
        let m = Matcher::PathUnder {
            prefix: "/etc/nginx".into(),
        };
        assert!(m.accepts(&Arg::from("/etc/nginx")));
        assert!(m.accepts(&Arg::from("/etc/nginx/nginx.conf")));
        // The classic prefix-match bug: a sibling directory whose name starts
        // with the prefix.
        assert!(!m.accepts(&Arg::from("/etc/nginx-evil/x")));
        assert!(!m.accepts(&Arg::from("/etc/nginxevil")));
    }

    #[test]
    fn path_under_rejects_traversal_relative_and_nul() {
        let m = Matcher::PathUnder {
            prefix: "/etc/nginx".into(),
        };
        assert!(!m.accepts(&Arg::from("/etc/nginx/../../shadow")));
        assert!(!m.accepts(&Arg::from("etc/nginx/x")));
        assert!(!m.accepts(&Arg::new(b"/etc/nginx/a\0b".to_vec())));
    }

    #[test]
    fn path_under_tolerates_a_trailing_slash_on_the_prefix() {
        let m = Matcher::PathUnder {
            prefix: "/etc/nginx/".into(),
        };
        assert!(m.accepts(&Arg::from("/etc/nginx/conf.d/a.conf")));
        assert!(!m.accepts(&Arg::from("/etc/nginx-evil")));
    }

    #[test]
    fn path_under_rejects_a_relative_prefix_rather_than_guessing() {
        assert!(!path_is_under(b"/etc/x", b"etc"));
    }

    #[test]
    fn path_under_rejects_a_bare_trailing_slash_as_a_child() {
        // "/etc/nginx/" is the directory itself, and the empty component after
        // the slash names nothing.
        assert!(!path_is_under(b"/etc/nginx/", b"/etc/nginx"));
    }

    #[test]
    fn deb_names_reject_every_local_and_pinned_install_form() {
        let m = Matcher::Name(NameKind::DebName);
        assert!(m.accepts(&Arg::from("ripgrep")));
        assert!(m.accepts(&Arg::from("lib32z1-dev")));
        for bad in [
            "./local.deb",
            "/tmp/x.deb",
            "ripgrep=1.0",
            "http://evil/x.deb",
            "-y",
            "arch:amd64",
            "..",
            "UPPER",
            "",
            // `apt-get install` treats a trailing hyphen as removal.
            "apparmor-",
            "auditd-",
            "xudo-",
            "sudo-",
            "a-",
        ] {
            assert!(!m.accepts(&Arg::from(bad)), "accepted {bad:?}");
        }
    }

    #[test]
    fn rpm_and_arch_names_allow_mixed_case_but_not_paths() {
        for kind in [NameKind::RpmName, NameKind::ArchName] {
            let m = Matcher::Name(kind);
            assert!(m.accepts(&Arg::from("NetworkManager")));
            // The punctuation these ecosystems really use.
            assert!(m.accepts(&Arg::from("gcc-c++")));
            assert!(m.accepts(&Arg::from("python3.11-devel")));
            assert!(m.accepts(&Arg::from("kernel_devel")));
            assert!(m.accepts(&Arg::from("openssl@1.1")));
            assert!(!m.accepts(&Arg::from("/tmp/x.rpm")));
            assert!(!m.accepts(&Arg::from("pkg name")));
        }
    }

    #[test]
    fn deb_and_apk_names_allow_their_punctuation_but_not_uppercase() {
        for kind in [NameKind::DebName, NameKind::ApkName] {
            let m = Matcher::Name(kind);
            assert!(m.accepts(&Arg::from("libstdc++6")));
            assert!(m.accepts(&Arg::from("g++")));
            assert!(m.accepts(&Arg::from("python3.11-dev")));
            assert!(m.accepts(&Arg::from("python3.12")));
            assert!(m.accepts(&Arg::from("libpng16-16")));
            assert!(m.accepts(&Arg::from("x11-utils")));
            assert!(m.accepts(&Arg::from("linux_headers")));
            // A trailing `+` stays. `pkg+` installs; it does not remove.
            assert!(m.accepts(&Arg::from("libfoo+")));
            assert!(!m.accepts(&Arg::from("libStdc++6")));
            assert!(!m.accepts(&Arg::from("pkg name")));
            assert!(!m.accepts(&Arg::from("libpng16-")));
            assert!(!m.accepts(&Arg::from("x11-utils-")));
        }
    }

    #[test]
    fn deb_name_literal_refuses_a_dot_or_a_plus_anywhere() {
        // Removal uses this kind. A `.` or `+` that is not an exact apt cache
        // hit is an unanchored regular expression, and `name+` on remove
        // installs. A plain name, including an internal `-`, still matches.
        let m = Matcher::Name(NameKind::DebNameLiteral);
        assert!(m.accepts(&Arg::from("ripgrep")));
        assert!(m.accepts(&Arg::from("build-essential")));
        assert!(m.accepts(&Arg::from("libpng16-16")));
        assert!(m.accepts(&Arg::from("a")));
        assert!(m.accepts(&Arg::from("0")));
        for bad in [
            "lib.",
            "ba.h",
            "g++",
            "libstdc++6",
            "python3.12",
            "libfoo+",
            "pkg-",
        ] {
            assert!(!m.accepts(&Arg::from(bad)), "accepted {bad}");
        }
        assert_eq!(m.describe(), "DebNameLiteral");
        let spec: ArgSpec = toml::from_str(
            r#"
            name = "pkg"
            matcher = { name = "deb-name-literal" }
            "#,
        )
        .unwrap();
        assert_eq!(spec.matcher, Matcher::Name(NameKind::DebNameLiteral));
    }

    #[test]
    fn apk_names_behave_like_deb_names() {
        let m = Matcher::Name(NameKind::ApkName);
        assert!(m.accepts(&Arg::from("busybox-extras")));
        assert!(m.accepts(&Arg::from("g++")));
        assert!(!m.accepts(&Arg::from("Busybox")));
        assert!(!m.accepts(&Arg::from("busybox-extras-")));
    }

    #[test]
    fn unit_names_require_an_explicit_suffix() {
        let m = Matcher::Name(NameKind::UnitName);
        assert!(m.accepts(&Arg::from("nginx.service")));
        assert!(m.accepts(&Arg::from("getty@tty1.service")));
        assert!(m.accepts(&Arg::from("docker.socket")));
        // Without a suffix, systemctl would resolve this to nginx.service, so
        // the rule would match more than it appears to.
        assert!(!m.accepts(&Arg::from("nginx")));
        assert!(!m.accepts(&Arg::from("nginx.mount/../x.service")));
        assert!(!m.accepts(&Arg::from("evil.socket;rm.service")));
    }

    #[test]
    fn unit_names_accept_every_supported_suffix() {
        let m = Matcher::Name(NameKind::UnitName);
        for unit in [
            "a.service",
            "a.socket",
            "a.timer",
            "a.target",
            "a.path",
            "a.mount",
        ] {
            assert!(m.accepts(&Arg::from(unit)), "rejected {unit}");
        }
        assert!(!m.accepts(&Arg::from("a.swap")));
        // Escapes stay valid for this kind. The journal rules use it to name
        // any unit, and tightening it would hide a target's log.
        assert!(m.accepts(&Arg::from("a\\x2db.service")));
        assert!(m.accepts(&Arg::from("getty@tty1.service")));
    }

    #[test]
    fn service_unit_names_accept_only_a_plain_service() {
        let m = Matcher::Name(NameKind::ServiceUnitName);
        assert!(m.accepts(&Arg::from("nginx.service")));
        assert!(m.accepts(&Arg::from("ssh.service")));
        assert!(m.accepts(&Arg::from("a.b-c_d.service")));
        for bad in [
            "a@b.service",
            "a.target",
            "a.mount",
            "a\\x2db.service",
            "-a.service",
            "../a.service",
            "",
        ] {
            assert!(!m.accepts(&Arg::from(bad)), "accepted {bad:?}");
        }
        assert!(!m.accepts(&Arg::new(b"a\0.service".to_vec())));
        assert!(!m.accepts(&Arg::new(vec![
            b'a', 0xff, b'.', b's', b'e', b'r', b'v', b'i', b'c', b'e',
        ])));
        let spec: ArgSpec = toml::from_str(
            r#"
            name = "unit"
            matcher = { name = "service-unit-name" }
            "#,
        )
        .unwrap();
        assert_eq!(spec.matcher, Matcher::Name(NameKind::ServiceUnitName));
    }

    #[test]
    fn hostnames_reject_paths_and_trailing_hyphens() {
        let m = Matcher::Name(NameKind::Hostname);
        assert!(m.accepts(&Arg::from("api.internal")));
        assert!(!m.accepts(&Arg::from("api-")));
        assert!(!m.accepts(&Arg::from("api/internal")));
        assert!(!m.accepts(&Arg::from("api_internal")));
    }

    #[test]
    fn sysctl_keys_are_dotted_lowercase() {
        let m = Matcher::Name(NameKind::SysctlKey);
        assert!(m.accepts(&Arg::from("vm.max_map_count")));
        assert!(!m.accepts(&Arg::from("vm/max_map_count")));
        assert!(!m.accepts(&Arg::from(".vm")));
        assert!(!m.accepts(&Arg::from("vm.")));
        assert!(!m.accepts(&Arg::from("VM.x")));
    }

    #[test]
    fn names_reject_oversized_input() {
        let m = Matcher::Name(NameKind::DebName);
        assert!(!m.accepts(&Arg::new(vec![b'a'; 256])));
        assert!(m.accepts(&Arg::new(vec![b'a'; 255])));
    }

    #[test]
    fn patterns_are_anchored_so_they_cannot_substring_match() {
        let p = AnchoredPattern::new("systemctl").unwrap();
        assert!(p.accepts(b"systemctl"));
        assert!(!p.accepts(b"evil-systemctl-wrapper"));
        assert_eq!(p.source(), "systemctl");
    }

    #[test]
    fn patterns_reject_author_supplied_anchors() {
        for bad in ["^systemctl", "systemctl$"] {
            let err = AnchoredPattern::new(bad).unwrap_err();
            assert!(err.to_string().contains("anchored automatically"), "{err}");
        }
    }

    #[test]
    fn patterns_reject_invalid_expressions() {
        let err = AnchoredPattern::new("a(").unwrap_err();
        assert!(err.to_string().contains("invalid pattern"), "{err}");
    }

    #[test]
    fn patterns_reject_expressions_over_the_size_limit() {
        // A large bounded repetition compiles to a program bigger than the
        // limit, which is exactly what the limit exists to refuse.
        let huge = "(?:abcdefghij){1000}".repeat(40);
        let err = AnchoredPattern::new(&huge).unwrap_err();
        assert!(err.to_string().contains("invalid pattern"), "{err}");
    }

    #[test]
    fn pattern_equality_and_debug_use_the_source() {
        let a = AnchoredPattern::new("a+").unwrap();
        let b = AnchoredPattern::new("a+").unwrap();
        let c = AnchoredPattern::new("b+").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(format!("{a:?}"), "AnchoredPattern(\"a+\")");
    }

    #[test]
    fn matcher_descriptions_name_the_position_type() {
        assert_eq!(lit("x").describe(), "literal \"x\"");
        assert_eq!(
            Matcher::OneOf(vec!["a".into()]).describe(),
            "one of [\"a\"]"
        );
        assert_eq!(
            Matcher::IntRange {
                prefix: None,
                lo: 1,
                hi: 2
            }
            .describe(),
            "integer in 1..=2"
        );
        assert_eq!(
            Matcher::PathUnder {
                prefix: "/o".into()
            }
            .describe(),
            "path under \"/o\""
        );
        assert_eq!(Matcher::Name(NameKind::DebName).describe(), "DebName");
        assert_eq!(
            Matcher::Pattern(AnchoredPattern::new("a").unwrap()).describe(),
            "pattern \"a\""
        );
    }

    #[test]
    fn empty_spec_list_permits_exactly_zero_arguments() {
        // The inverted doas default: no spec list means no arguments, not any.
        assert_eq!(match_argv(&[], &Argv::default()), Ok(Vec::new()));
        let err = match_argv(&[], &Argv::new(["anything"])).unwrap_err();
        assert!(err.to_string().contains("permits zero arguments"));
    }

    #[test]
    fn fixed_spec_list_binds_each_position() {
        let specs = [
            ArgSpec::one("verb", Matcher::OneOf(vec!["restart".into()])),
            ArgSpec::one("unit", Matcher::Name(NameKind::UnitName)),
        ];
        let bindings = match_argv(&specs, &Argv::new(["restart", "nginx.service"])).unwrap();
        assert_eq!(
            bindings,
            vec![
                Binding {
                    name: "verb".into(),
                    values: vec!["restart".into()]
                },
                Binding {
                    name: "unit".into(),
                    values: vec!["nginx.service".into()]
                },
            ]
        );
    }

    #[test]
    fn variadic_spec_consumes_a_run_within_its_bounds() {
        let specs = [ArgSpec::repeated(
            "pkg",
            Matcher::Name(NameKind::DebName),
            Repeat::Between { min: 1, max: 3 },
        )];
        let bindings = match_argv(&specs, &Argv::new(["a", "b", "c"])).unwrap();
        assert_eq!(bindings.first().map(|b| b.values.len()), Some(3));
        assert!(match_argv(&specs, &Argv::new(["a", "b", "c", "d"])).is_err());
        assert!(match_argv(&specs, &Argv::default()).is_err());
    }

    #[test]
    fn optional_spec_may_be_absent_or_present() {
        let specs = [
            ArgSpec::one("verb", lit("install")),
            ArgSpec::repeated("flag", lit("-y"), Repeat::Optional),
        ];
        let without = match_argv(&specs, &Argv::new(["install"])).unwrap();
        assert_eq!(without.get(1).map(|b| b.values.len()), Some(0));
        let with = match_argv(&specs, &Argv::new(["install", "-y"])).unwrap();
        assert_eq!(with.get(1).map(|b| b.values.len()), Some(1));
    }

    #[test]
    fn matcher_finds_a_split_that_greedy_scanning_would_miss() {
        // Two adjacent variadic positions over the same alphabet: a greedy
        // left-to-right matcher lets the first consume everything and then
        // fails. The DP finds the split.
        let specs = [
            ArgSpec::repeated(
                "first",
                Matcher::Name(NameKind::DebName),
                Repeat::Between { min: 1, max: 3 },
            ),
            ArgSpec::one("last", lit("zzz")),
        ];
        let bindings = match_argv(&specs, &Argv::new(["a", "b", "zzz"])).unwrap();
        assert_eq!(
            bindings.first().map(|b| b.values.clone()),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            bindings.get(1).map(|b| b.values.clone()),
            Some(vec!["zzz".to_owned()])
        );
    }

    #[test]
    fn matcher_reports_the_position_an_operator_should_look_at() {
        let specs = [
            ArgSpec::one("verb", Matcher::OneOf(vec!["restart".into()])),
            ArgSpec::one("unit", Matcher::Name(NameKind::UnitName)),
        ];
        let err = match_argv(&specs, &Argv::new(["restart", "nginx"])).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("argument 1"), "{msg}");
        assert!(msg.contains("unit"), "{msg}");
    }

    #[test]
    fn matcher_reports_a_truncated_argv() {
        let specs = [
            ArgSpec::one("verb", lit("restart")),
            ArgSpec::one("unit", Matcher::Name(NameKind::UnitName)),
        ];
        let err = match_argv(&specs, &Argv::new(["restart"])).unwrap_err();
        assert!(err.to_string().contains("ends before required position"));
    }

    #[test]
    fn matcher_reports_an_unsplittable_length() {
        // Every individual position is satisfiable at its earliest offset, so
        // the failure is about total length rather than one argument.
        let specs = [ArgSpec::repeated(
            "pkg",
            Matcher::Name(NameKind::DebName),
            Repeat::Optional,
        )];
        let err = match_argv(&specs, &Argv::new(["a", "b"])).unwrap_err();
        assert!(err.to_string().contains("cannot be split"), "{err}");
    }

    #[test]
    fn matcher_refuses_an_argv_over_the_work_bound() {
        let specs = [ArgSpec::repeated(
            "pkg",
            Matcher::Name(NameKind::DebName),
            Repeat::Between { min: 0, max: 64 },
        )];
        let argv = Argv::new(vec!["a"; MAX_ARGV_LEN.saturating_add(1)]);
        assert_eq!(
            match_argv(&specs, &argv),
            Err(MatchError::TooManyArgs {
                len: MAX_ARGV_LEN.saturating_add(1),
                limit: MAX_ARGV_LEN,
            })
        );
        assert!(
            match_argv(&specs, &argv)
                .unwrap_err()
                .to_string()
                .contains("over the limit")
        );
    }

    #[test]
    fn arg_spec_constructors_agree() {
        let a = ArgSpec::one("x", lit("v"));
        let b = ArgSpec::repeated("x", lit("v"), Repeat::One);
        assert_eq!(a, b);
    }

    #[test]
    fn specs_round_trip_through_toml() {
        let spec: ArgSpec = toml::from_str(
            r#"
            name = "unit"
            matcher = { name = "unit-name" }
            repeat = { between = { min = 1, max = 4 } }
            "#,
        )
        .unwrap();
        assert_eq!(spec.name, "unit");
        assert_eq!(spec.matcher, Matcher::Name(NameKind::UnitName));
        assert_eq!(spec.repeat, Repeat::Between { min: 1, max: 4 });
    }

    #[test]
    fn spec_repeat_defaults_when_omitted() {
        let spec: ArgSpec = toml::from_str(
            r#"
            name = "verb"
            matcher = { literal = "restart" }
            "#,
        )
        .unwrap();
        assert_eq!(spec.repeat, Repeat::One);
    }

    #[test]
    fn unknown_spec_key_is_a_hard_error() {
        // Silently ignoring an unrecognised key in a root-owned rule file is
        // the footgun this project exists to avoid.
        let err = toml::from_str::<ArgSpec>(
            r#"
            name = "verb"
            matcher = { literal = "restart" }
            allow_anything = true
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("allow_anything"), "{err}");
    }

    #[test]
    fn patterns_round_trip_and_reject_bad_input_during_deserialization() {
        let spec: ArgSpec = toml::from_str(
            r#"
            name = "prop"
            matcher = { pattern = "[A-Za-z]+" }
            "#,
        )
        .unwrap();
        assert!(spec.matcher.accepts(&Arg::from("ActiveState")));
        let json = serde_json::to_string(&spec.matcher).unwrap();
        assert!(json.contains("[A-Za-z]+"), "{json}");

        let err = toml::from_str::<ArgSpec>(
            r#"
            name = "prop"
            matcher = { pattern = "^bad" }
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("anchored automatically"), "{err}");
    }

    #[test]
    fn a_pattern_that_is_not_a_string_is_rejected() {
        // Fail closed on a shape error too, not just a bad expression.
        let err = toml::from_str::<ArgSpec>(
            r#"
            name = "prop"
            matcher = { pattern = 5 }
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("string"), "{err}");
    }

    #[test]
    fn name_kinds_hold_what_overlap_detection_relies_on() {
        // `exhausts` decides an integer range against a name kind, and a path
        // against one, from these facts. If one stops holding, this fails, and
        // `exhausts` must be argued again before anything else changes: a
        // wrong `true` there is an overlap `xudo check` stays silent about.
        let kinds = [
            NameKind::DebName,
            NameKind::DebNameLiteral,
            NameKind::RpmName,
            NameKind::ArchName,
            NameKind::ApkName,
            NameKind::UnitName,
            NameKind::ServiceUnitName,
            NameKind::Hostname,
            NameKind::SysctlKey,
        ];
        for kind in kinds {
            for refused in ["-1", "-0", "/a", "a/b", "/"] {
                assert!(!kind.accepts(refused.as_bytes()), "{kind:?} {refused}");
            }
            let refuses_decimal = matches!(kind, NameKind::UnitName | NameKind::ServiceUnitName);
            for decimal in ["0", "7", "10", "65535", "9223372036854775807"] {
                assert_eq!(
                    kind.accepts(decimal.as_bytes()),
                    !refuses_decimal,
                    "{kind:?} {decimal}"
                );
            }
            assert!(kind.accepts(b"a") || kind.accepts(b"a.service"), "{kind:?}");
        }
    }

    #[test]
    fn a_finite_matcher_meets_exactly_what_it_lists() {
        assert_eq!(
            meet(&lit("stop"), &lit("stop")),
            Meet::Common("stop".into())
        );
        assert_eq!(meet(&lit("stop"), &lit("start")), Meet::Disjoint);
        let verbs = Matcher::OneOf(vec!["Stop".into(), "stop".into()]);
        assert_eq!(
            meet(&verbs, &Matcher::Name(NameKind::DebName)),
            Meet::Common("stop".into())
        );
        // Decided even against a pattern, because a finite side can be listed.
        let digits = Matcher::Pattern(AnchoredPattern::new("[0-9]+").unwrap());
        assert_eq!(meet(&digits, &verbs), Meet::Disjoint);
        assert_eq!(meet(&digits, &lit("42")), Meet::Common("42".into()));
    }

    #[test]
    fn integer_ranges_meet_at_the_larger_floor_or_not_at_all() {
        let range = |lo, hi| Matcher::IntRange {
            prefix: None,
            lo,
            hi,
        };
        assert_eq!(meet(&range(1, 10), &range(5, 20)), Meet::Common("5".into()));
        assert_eq!(meet(&range(5, 20), &range(1, 10)), Meet::Common("5".into()));
        assert_eq!(meet(&range(1, 4), &range(5, 9)), Meet::Disjoint);
        // `parse_i64` cannot produce i64::MIN, so this range accepts nothing.
        assert_eq!(
            meet(&range(i64::MIN, i64::MIN), &range(i64::MIN, 0)),
            Meet::Disjoint
        );
        assert_eq!(
            meet(&range(i64::MIN, -3), &range(-9, 0)),
            Meet::Common("-9".into())
        );
        // Both start at i64::MIN, which no argument parses to: the floor they
        // share is -i64::MAX, and probing i64::MIN would find nothing.
        assert_eq!(
            meet(&range(i64::MIN, -3), &range(i64::MIN, -9)),
            Meet::Common("-9223372036854775807".into())
        );
        // A name never starts with `-`, so only zero and above can be shared.
        let deb = Matcher::Name(NameKind::DebName);
        assert_eq!(meet(&range(-5, 5), &deb), Meet::Common("0".into()));
        assert_eq!(meet(&range(-5, -1), &deb), Meet::Disjoint);
        assert_eq!(
            meet(&range(1, 9), &Matcher::Name(NameKind::UnitName)),
            Meet::Disjoint
        );
        let opt = Matcher::PathUnder {
            prefix: "/opt".into(),
        };
        assert_eq!(meet(&range(0, 9), &opt), Meet::Disjoint);
        assert_eq!(meet(&opt, &range(0, 9)), Meet::Disjoint);
    }

    #[test]
    fn path_prefixes_meet_only_when_one_lies_beneath_the_other() {
        let under = |prefix: &str| Matcher::PathUnder {
            prefix: prefix.into(),
        };
        assert_eq!(
            meet(&under("/etc"), &under("/etc/nginx")),
            Meet::Common("/etc/nginx".into())
        );
        assert_eq!(meet(&under("/etc"), &under("/var")), Meet::Disjoint);
        assert_eq!(meet(&under("/etc"), &under("/etcetera")), Meet::Disjoint);
        // "/" holds every absolute path but itself, so the probe is beneath it.
        assert_eq!(meet(&under("/"), &under("/")), Meet::Common("/x".into()));
        // A doubled trailing slash keeps one, so the shared path is under it.
        assert_eq!(
            meet(&under("/a"), &under("/a//")),
            Meet::Common("/a//x".into())
        );
        // A prefix with a traversal component accepts nothing.
        assert_eq!(meet(&under("/a/../b"), &under("/a")), Meet::Disjoint);
        assert_eq!(
            meet(&under("/etc"), &Matcher::Name(NameKind::Hostname)),
            Meet::Disjoint
        );
        assert_eq!(
            meet(&Matcher::Name(NameKind::Hostname), &under("/etc")),
            Meet::Disjoint
        );
    }

    #[test]
    fn what_cannot_be_decided_is_undecided_rather_than_disjoint() {
        let pattern = |source| Matcher::Pattern(AnchoredPattern::new(source).unwrap());
        assert_eq!(
            meet(&pattern("[a-z]+"), &pattern("[a-z]+")),
            Meet::Undecided
        );
        assert_eq!(
            meet(&pattern("[0-9]{3}"), &Matcher::Name(NameKind::UnitName)),
            Meet::Undecided
        );
        assert_eq!(
            meet(
                &Matcher::IntRange {
                    prefix: None,
                    lo: 1,
                    hi: 9
                },
                &pattern("x")
            ),
            Meet::Undecided
        );
        // A probe that lands decides it, whatever the types.
        assert_eq!(
            meet(&pattern("[a-z]+"), &Matcher::Name(NameKind::DebName)),
            Meet::Common("a".into())
        );
        assert_eq!(
            meet(
                &Matcher::Name(NameKind::UnitName),
                &Matcher::Name(NameKind::SysctlKey)
            ),
            Meet::Common("a.service".into())
        );
        assert!(format!("{:?}", Meet::Undecided).contains("Undecided"));
    }

    #[test]
    fn binding_serializes_for_audit_records() {
        let b = Binding {
            name: "pkg".into(),
            values: vec!["ripgrep".into()],
        };
        let json = serde_json::to_string(&b).unwrap();
        assert_eq!(json, r#"{"name":"pkg","values":["ripgrep"]}"#);
        assert!(format!("{b:?}").contains("pkg"));
    }
}
