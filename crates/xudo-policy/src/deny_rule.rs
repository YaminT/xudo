//! Operator-authored deny rules. These rules can only turn an accepted command
//! into a refusal; they never create an allow.
//!
//! `any-arg` compares each argv element exactly. Option spellings are not
//! unified: clustered short options, GNU long-option abbreviations, and
//! `--option=value` are distinct elements and must be listed separately.

use serde::{Deserialize, Serialize};

use crate::argv::{Arg, Argv};
use crate::matcher::{Matcher, NameKind};
use crate::rule::{ActionId, Source};

/// Maximum number of configured deny rules in one ruleset.
pub const MAX_DENY_RULES: usize = if cfg!(miri) { 8 } else { 256 };
/// Maximum number of conjunctive clauses in one deny rule.
pub const MAX_DENY_CLAUSES: usize = 4;
/// Maximum number of members in one clause.
pub const MAX_DENY_MEMBERS: usize = 64;
/// Maximum encoded byte length of one member.
pub const MAX_DENY_MEMBER_BYTES: usize = 255;

/// One position-free clause in a configured deny rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DenyClause {
    /// Matches when any argv element exactly equals one listed value.
    #[serde(default)]
    pub any_arg: Option<Vec<String>>,
    /// Matches when any argv element normalizes to one listed Debian package name.
    #[serde(default)]
    pub any_deb_name: Option<Vec<String>>,
}

impl DenyClause {
    /// Whether this clause matches any argument. With `regex_names`, the
    /// program reads a name that is no exact package as a regular expression
    /// (`apt-get` does; `apt` does not), so a name that, read that way, could
    /// select a listed package matches too.
    pub fn matches(&self, argv: &Argv, regex_names: bool) -> bool {
        match (&self.any_arg, &self.any_deb_name) {
            (Some(values), None) => argv
                .as_slice()
                .iter()
                .any(|arg| values.iter().any(|v| arg.as_bytes() == v.as_bytes())),
            (None, Some(values)) => argv.as_slice().iter().any(|arg| {
                let normalized = deb_name(arg.as_bytes());
                is_ambiguous_deb_pattern(normalized)
                    || is_ambiguous_arch(arg.as_bytes())
                    || values.iter().any(|v| normalized == v.as_bytes())
                    || (regex_names && apt_regex_selects(arg.as_bytes(), values))
            }),
            _ => false,
        }
    }

    /// The single matcher kind and its members, if the clause is well formed.
    pub fn kind_and_values(&self) -> Option<(&'static [u8], &[String])> {
        match (&self.any_arg, &self.any_deb_name) {
            (Some(values), None) => Some((b"any-arg", values)),
            (None, Some(values)) => Some((b"any-deb-name", values)),
            _ => None,
        }
    }
}

fn deb_name(argument: &[u8]) -> &[u8] {
    let argument = argument
        .strip_suffix(b"-")
        .or_else(|| argument.strip_suffix(b"+"))
        .unwrap_or(argument);
    argument
        .split(|byte| matches!(byte, b':' | b'=' | b'/'))
        .next()
        .unwrap_or(argument)
}

/// Whether the `:arch` qualifier of `argument` could be read as a pattern.
/// apt cuts a version or release at the last `=` or `/`, then keeps
/// `pkg:arch` whole, and `apt-get` reads it as a regex, when the part after
/// the last `:` holds a regex character: `zzz:a|gpgv` selects `gpgv`, and
/// `x:|` every package. An epoch's `:` (`pkg=1:2.3`) is in the cut-off
/// version. An architecture is ASCII lowercase letters, digits and `-`
/// (`amd64`, `i386`); a qualifier with any other byte counts as a match.
/// Options are not operands.
fn is_ambiguous_arch(argument: &[u8]) -> bool {
    if argument.starts_with(b"-") {
        return false;
    }
    let argument = argument
        .strip_suffix(b"-")
        .or_else(|| argument.strip_suffix(b"+"))
        .unwrap_or(argument);
    let mut cut = argument.rsplitn(2, |byte| matches!(byte, b'=' | b'/'));
    let package = cut.nth(1).unwrap_or(argument);
    let mut qualified = package.rsplitn(2, |byte| *byte == b':');
    match (qualified.next(), qualified.next()) {
        (Some(arch), Some(_)) => !arch
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-'),
        _ => false,
    }
}

/// Whether `apt-get` could select one of `names` for the operand
/// `argument`. When no package has an operand's exact name, `apt-get` strips a
/// trailing `+` or `-` and an `:arch`, `=version` or `/release`, and reads
/// what is left as an unanchored, case-insensitive POSIX regular expression
/// (`su.o` selects `sudo`, `openssh-s.rver` selects `openssh-server`, `sud+o`
/// selects `sudo`). Both the stripped and the unstripped operand are tried,
/// since which one `apt-get` reads depends on the archive. A plain name's
/// only metacharacters are `.` and `+` (one with any other is denied as
/// ambiguous before this). Anything else that gets here with a byte no
/// package name has (see [`plain_name_regex_matches`]) counts as a match,
/// as does a pattern glibc would refuse (a leading `+`).
fn apt_regex_selects(argument: &[u8], names: &[String]) -> bool {
    let unstripped = argument
        .split(|byte| matches!(byte, b':' | b'=' | b'/'))
        .next()
        .unwrap_or(argument);
    [deb_name(argument), unstripped]
        .iter()
        .filter(|operand| operand.iter().any(|byte| matches!(byte, b'.' | b'+')))
        .any(|operand| plain_name_regex_matches(operand, names))
}

/// Longest operand read as a regex. A longer one counts as a match: the
/// `regex` crate this replaced refused 66 dots under its 64 KiB size limit,
/// and an operand it could not compile counted as a match, so every operand
/// it refused is still refused, and the work per name stays bounded.
pub const MAX_REGEX_OPERAND: usize = 64;

/// `operand`, read the way glibc's `regcomp(REG_EXTENDED | REG_ICASE)` reads a
/// plain package name (`.` any byte, `+` one or more of what precedes it, a
/// run of `+` one `+`), searched for anywhere in each of `names`. ASCII
/// letters, digits, `_`, `@` and `-` are themselves, letters in either case.
/// Any other byte counts as a match without reading: glibc gives `\`, `{`,
/// `}`, `(` and `|` a meaning, and under a UTF-8 locale folds the case of a
/// byte above ASCII (`ſ` matches `s`). So does a leading `+`, which repeats
/// nothing, and an operand longer than [`MAX_REGEX_OPERAND`]. `names` are
/// deb-name-literals, so they are ASCII with no newline.
pub fn plain_name_regex_matches(operand: &[u8], names: &[String]) -> bool {
    let mut steps = 0;
    selects(operand, names, &mut steps)
}

fn selects(operand: &[u8], names: &[String], steps: &mut usize) -> bool {
    regex_tokens(operand).is_none_or(|tokens| {
        names
            .iter()
            .any(|name| search(&tokens, name.as_bytes(), steps))
    })
}

/// What one pattern position consumes: exactly one byte of the name.
#[derive(Clone, Copy)]
enum Atom {
    /// `.`: any byte but a newline.
    Any,
    /// A letter, digit, `_`, `@` or `-`, held lowercase, compared without case.
    Byte(u8),
}

impl Atom {
    fn accepts(self, byte: u8) -> bool {
        match self {
            Self::Any => byte != b'\n',
            Self::Byte(own) => byte.to_ascii_lowercase() == own,
        }
    }
}

#[derive(Clone, Copy)]
struct Token {
    atom: Atom,
    /// Followed by `+`: one or more.
    repeat: bool,
}

/// The pattern, or `None` (a match) where the old regex failed to compile or
/// a byte is outside what this reader knows glibc reads as itself.
fn regex_tokens(operand: &[u8]) -> Option<Vec<Token>> {
    if operand.len() > MAX_REGEX_OPERAND {
        return None;
    }
    let mut tokens: Vec<Token> = Vec::new();
    let mut previous = None;
    for &byte in operand {
        match (byte, previous) {
            (b'+', Some(b'+')) => {}
            // A leading `+` repeats nothing: `?` ends the read.
            (b'+', _) => tokens.last_mut()?.repeat = true,
            (b'.', _) => tokens.push(Token {
                atom: Atom::Any,
                repeat: false,
            }),
            _ if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'-') => {
                tokens.push(Token {
                    atom: Atom::Byte(byte.to_ascii_lowercase()),
                    repeat: false,
                });
            }
            // `\`, `{`, `|`, a byte above ASCII: glibc may read it as more.
            _ => return None,
        }
        previous = Some(byte);
    }
    Some(tokens)
}

/// Unanchored search of `name` for `tokens`, one pass, no backtracking.
/// `live[j]` says the first `j` tokens match a run of the name ending at the
/// current byte; every byte costs one step per token, so the work is
/// `name.len() * tokens.len()` at most. `steps` only counts that work, for
/// the tests; nothing here stops at a budget. The bounds are structural: at
/// most [`MAX_REGEX_OPERAND`] tokens, names of at most
/// [`MAX_DENY_MEMBER_BYTES`] bytes, at most [`MAX_DENY_MEMBERS`] names per
/// clause, and deny rules run only on an argv an action accepted, so at most
/// [`crate::matcher::MAX_ARGV_LEN`] operands.
fn search(tokens: &[Token], name: &[u8], steps: &mut usize) -> bool {
    let mut live: Vec<bool> = std::iter::once(true)
        .chain(tokens.iter().map(|_| false))
        .collect();
    if live.last() == Some(&true) {
        // No tokens: the empty pattern matches every name.
        return true;
    }
    for &byte in name {
        let next: Vec<bool> = std::iter::once(true)
            .chain(tokens.iter().zip(&live).zip(live.iter().skip(1)).map(
                |((token, &before), &after)| {
                    *steps = steps.saturating_add(1);
                    token.atom.accepts(byte) && (before || (token.repeat && after))
                },
            ))
            .collect();
        if next.last() == Some(&true) {
            return true;
        }
        live = next;
    }
    false
}

/// Apt accepts several pattern syntaxes in package operands. A token that is
/// not a plain Debian package name may select a protected package, so a
/// package-name clause treats it as a match. Valid literal names (including
/// names with `.` and `+`) retain exact matching.
fn is_ambiguous_deb_pattern(value: &[u8]) -> bool {
    if is_plain_deb_name(value) || value.starts_with(b"-") || value.is_empty() {
        return false;
    }
    value.iter().any(|byte| {
        matches!(
            byte,
            b'^' | b'$' | b'?' | b'~' | b'*' | b'[' | b'(' | b'|' | b'.'
        )
    })
}

fn is_plain_deb_name(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'+')
        && value.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'+' | b'.' | b'-')
        })
}

/// A root-authored refusal that only narrows an already accepted action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DenyRule {
    /// Stable identifier, unique across actions and deny rules.
    pub id: ActionId,
    /// User-visible explanation of the refusal.
    pub reason: String,
    /// Executable basenames to which this rule applies.
    pub program: Vec<String>,
    /// Every clause must match; an empty list applies to every call of `program`.
    pub all: Vec<DenyClause>,
    /// Loader-assigned origin of this rule.
    #[serde(skip)]
    pub source: Source,
}

impl DenyRule {
    /// Whether this rule matches the executable basename and canonical argv.
    pub fn matches(&self, exe: &[u8], argv: &Argv) -> bool {
        let basename = exe.rsplit(|byte| *byte == b'/').next().unwrap_or(exe);
        // `apt` turns `APT::Cmd::Pattern-Only` on, keyed on its own name;
        // `apt-get` reads a name that is no exact package as a regex.
        let regex_names = basename == b"apt-get";
        self.program
            .iter()
            .any(|program| program.as_bytes() == basename)
            && self
                .all
                .iter()
                .all(|clause| clause.matches(argv, regex_names))
    }

    /// Validates all bounds and grammar constraints.
    ///
    /// # Errors
    ///
    /// Returns a reason when the rule violates a grammar or size bound.
    pub fn validate(&self) -> Result<(), String> {
        if self.reason.is_empty() || self.reason.len() > 200 || self.reason.chars().any(is_control)
        {
            return Err("reason must be 1–200 bytes and contain no control characters".into());
        }
        if self.program.is_empty()
            || self.program.len() > 8
            || self.program.iter().any(|p| {
                p.is_empty()
                    || p == "."
                    || p == ".."
                    || p.contains('/')
                    || p.as_bytes().contains(&0)
            })
        {
            return Err("program must contain 1–8 nonempty basenames".into());
        }
        if self.all.len() > MAX_DENY_CLAUSES {
            return Err(format!(
                "all may contain at most {MAX_DENY_CLAUSES} clauses"
            ));
        }
        for clause in &self.all {
            let Some((kind, values)) = clause.kind_and_values() else {
                return Err("each clause must contain exactly one matcher".into());
            };
            if values.is_empty() {
                let label = if kind == b"any-arg" {
                    "any-arg"
                } else {
                    "any-deb-name"
                };
                return Err(format!("{label} must contain at least one member"));
            }
            if values.len() > MAX_DENY_MEMBERS {
                let label = if kind == b"any-arg" {
                    "any-arg"
                } else {
                    "any-deb-name"
                };
                return Err(format!(
                    "{label} may contain at most {MAX_DENY_MEMBERS} members"
                ));
            }
            for value in values {
                if value.len() > MAX_DENY_MEMBER_BYTES || value.as_bytes().contains(&0) {
                    return Err("members must be at most 255 bytes and contain no NUL".into());
                }
                if clause.any_deb_name.is_some()
                    && !Matcher::Name(NameKind::DebNameLiteral)
                        .accepts(&Arg::new(value.as_bytes().to_vec()))
                {
                    return Err(format!("{value:?} is not a deb-name-literal"));
                }
            }
        }
        Ok(())
    }
}

fn is_control(character: char) -> bool {
    let value = u32::from(character);
    value <= 0x1f
        || (0x7f..=0x9f).contains(&value)
        || matches!(
            value,
            0x00ad
                | 0x0600..=0x0605
                | 0x061c
                | 0x06dd
                | 0x070f
                | 0x0890..=0x0891
                | 0x08e2
                | 0x180e
                | 0x200b..=0x200f
                | 0x202a..=0x202e
                | 0x2060..=0x206f
                | 0xfeff
                | 0xfff9..=0xfffb
                | 0x110bd..=0x110cd
                | 0x13430..=0x1343f
                | 0x1bca0..=0x1bca3
                | 0x1d173..=0x1d17a
                | 0xe0001
                | 0xe0020..=0xe007f
        )
}

/// Trace payload for a configured deny rule that matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyRuleMatch {
    /// Stable rule identifier.
    pub id: ActionId,
    /// Loader-assigned source location.
    pub source: Source,
    /// User-visible reason for refusing the command.
    pub reason: String,
}

/// Returns every deny rule matching the executable and argument vector.
pub fn evaluate_deny_rules<'a>(
    rules: &'a [DenyRule],
    exe: &[u8],
    argv: &Argv,
) -> Vec<&'a DenyRule> {
    rules
        .iter()
        .filter(|rule| rule.matches(exe, argv))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::integer_division
    )]

    use super::*;

    fn rule(all: Vec<DenyClause>) -> DenyRule {
        DenyRule {
            id: ActionId::new("xudo.protect.test"),
            reason: "protected package".into(),
            program: vec!["apt-get".into(), "apt".into()],
            all,
            source: Source::new("00-protect.toml", 3),
        }
    }

    #[test]
    fn deb_name_clauses_refuse_local_arch_version_and_repository_variants() {
        let deny = rule(vec![DenyClause {
            any_arg: None,
            any_deb_name: Some(vec!["xudo".into()]),
        }]);
        for name in [
            "xudo",
            "xudo-",
            "xudo+",
            "xudo:arm64",
            "xudo=0.1",
            "xudo/stable",
        ] {
            assert!(
                deny.matches(b"/usr/bin/apt-get", &Argv::new([name])),
                "{name}"
            );
        }
        for name in ["xudoo", "xudoish", "other-xudo", "xudo2"] {
            assert!(
                !deny.matches(b"/usr/bin/apt-get", &Argv::new([name])),
                "{name}"
            );
        }
    }

    fn pattern_denied(name: &str) -> bool {
        let deny = rule(vec![DenyClause {
            any_arg: None,
            any_deb_name: Some(vec!["xudo".into()]),
        }]);
        deny.matches(b"/usr/bin/apt-get", &Argv::new(["install", name]))
    }

    #[test]
    fn denies_removal_via_apt_name_pattern_caret() {
        assert!(pattern_denied("^xudo"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_dollar() {
        assert!(pattern_denied("xudo$"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_question() {
        assert!(pattern_denied("?name(^xudo$)"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_tilde() {
        assert!(pattern_denied("~nxudo"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_star() {
        assert!(pattern_denied("xud*"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_bracket() {
        assert!(pattern_denied("xudo[0-9]"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_parenthesis() {
        assert!(pattern_denied("xudo(foo)"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_pipe() {
        assert!(pattern_denied("xudo|other"));
    }
    #[test]
    fn denies_removal_via_apt_name_pattern_dot() {
        assert!(pattern_denied("xudo."));
    }

    #[test]
    fn install_deb_name_clauses_refuse_removal_suffix_with_architecture() {
        let deny = rule(vec![
            DenyClause {
                any_arg: Some(vec!["install".into()]),
                any_deb_name: None,
            },
            DenyClause {
                any_arg: None,
                any_deb_name: Some(vec!["xudo".into()]),
            },
        ]);
        assert!(deny.matches(b"/usr/bin/apt-get", &Argv::new(["install", "xudo:amd64-"])));
    }

    #[test]
    fn install_deb_name_clauses_refuse_removal_suffix_with_suite() {
        let deny = rule(vec![
            DenyClause {
                any_arg: Some(vec!["install".into()]),
                any_deb_name: None,
            },
            DenyClause {
                any_arg: None,
                any_deb_name: Some(vec!["sudo".into()]),
            },
        ]);
        assert!(deny.matches(b"/usr/bin/apt-get", &Argv::new(["install", "sudo/stable-"])));
    }

    #[test]
    fn valid_debian_names_with_dot_and_plus_match_exactly() {
        for protected in ["python3.12", "libstdc++6"] {
            let deny = rule(vec![DenyClause {
                any_arg: None,
                any_deb_name: Some(vec![protected.into()]),
            }]);
            assert!(deny.matches(b"/usr/bin/apt-get", &Argv::new([protected])));
        }
        assert!(!pattern_denied("python3.12"));
    }

    /// The shipped install-as-removal clause's names, under `exe`.
    fn protected_install_denied(exe: &[u8], name: &str) -> bool {
        let deny = rule(vec![
            DenyClause {
                any_arg: Some(vec!["install".into(), "reinstall".into()]),
                any_deb_name: None,
            },
            DenyClause {
                any_arg: None,
                any_deb_name: Some(
                    ["xudo", "sudo", "rsyslog", "openssh-server"]
                        .map(String::from)
                        .to_vec(),
                ),
            },
        ]);
        deny.matches(exe, &Argv::new(["-y", "install", "--", name]))
    }

    #[test]
    fn denies_install_via_interior_dot_pattern_su_dot_o() {
        // apt-get finds no package `su.o`, reads it as a regex, and selects
        // sudo (Ubuntu 26.04 plans 611 installs, sudo among them).
        assert!(protected_install_denied(b"/usr/bin/apt-get", "su.o"));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "SU.O"));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "x.do"));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "su.o:amd64"));
    }

    #[test]
    fn denies_install_via_interior_plus_pattern_sud_plus_o() {
        assert!(protected_install_denied(b"/usr/bin/apt-get", "sud+o"));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "sud++o"));
        // With the install marker stripped, and without: both are tried.
        assert!(protected_install_denied(b"/usr/bin/apt-get", "su.o+"));
    }

    #[test]
    fn denies_install_via_openssh_s_dot_rver() {
        assert!(protected_install_denied(
            b"/usr/bin/apt-get",
            "openssh-s.rver"
        ));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "h-s.r"));
    }

    #[test]
    fn apt_reads_the_same_names_literally_and_installs_unrelated_ones() {
        // `apt` keeps `APT::Cmd::Pattern-Only` on: no regex, so no match.
        for name in ["su.o", "sud+o", "openssh-s.rver"] {
            assert!(!protected_install_denied(b"/usr/bin/apt", name), "{name}");
        }
        // Names whose regex reading selects nothing protected.
        for name in ["python3.13", "libstdc++6", "ba.h", "ripgrep", "x11-utils"] {
            assert!(
                !protected_install_denied(b"/usr/bin/apt-get", name),
                "{name}"
            );
        }
        // `g++` stripped is `g+`, which selects `rsyslog` if no `g++` exists:
        // through apt-get the safety net withholds it; through apt it is a name.
        assert!(protected_install_denied(b"/usr/bin/apt-get", "g++"));
        assert!(!protected_install_denied(b"/usr/bin/apt", "g++"));
    }

    #[test]
    fn a_plain_name_reads_as_glibcs_extended_regex() {
        let names = ["sudo".to_owned()];
        assert!(plain_name_regex_matches(b"s.d", &names));
        assert!(plain_name_regex_matches(b"su+d", &names));
        assert!(plain_name_regex_matches(b"su++d", &names));
        assert!(plain_name_regex_matches(b"S", &names));
        assert!(!plain_name_regex_matches(b"s-d", &names));
        assert!(!plain_name_regex_matches(b"sud.o", &names));
        // Only operands with `.` or `+` are read as a regex at all.
        assert!(!apt_regex_selects(b"sud", &names));
    }

    #[test]
    fn su_o_and_sud_plus_o_still_select_sudo() {
        let names = ["xudo", "sudo", "rsyslog", "openssh-server"].map(String::from);
        for operand in [
            "su.o",
            "sud+o",
            "sud++o",
            "SU.O",
            "openssh-s.rver",
            "s.+o",
            "x.do",
        ] {
            assert!(
                plain_name_regex_matches(operand.as_bytes(), &names),
                "{operand}"
            );
        }
        for operand in [
            "su.do",
            "sudd+o",
            "openssh-s.rvers",
            "python3.13",
            "libstdc++6",
        ] {
            assert!(
                !plain_name_regex_matches(operand.as_bytes(), &names),
                "{operand}"
            );
        }
    }

    #[test]
    fn a_leading_plus_operand_counts_as_a_match() {
        // glibc and the regex crate refuse a `+` that repeats nothing; such an
        // operand was always denied, and still is, whatever follows it.
        let names = ["sudo".to_owned()];
        for operand in ["+", "++", "+zzz", "++.q"] {
            assert!(
                plain_name_regex_matches(operand.as_bytes(), &names),
                "{operand}"
            );
        }
        assert!(protected_install_denied(b"/usr/bin/apt-get", "+"));
    }

    #[test]
    fn a_long_dot_plus_run_stays_linear() {
        // A backtracking engine takes exponential time on `.+` runs against a
        // name they cannot match; this one costs one step per token per byte.
        let name = "a".repeat(255);
        let names = [name.clone()];
        let operand = ".+".repeat(MAX_REGEX_OPERAND / 2).into_bytes();
        let tokens = regex_tokens(&operand).unwrap();
        assert_eq!(tokens.len(), MAX_REGEX_OPERAND / 2);
        let mut steps = 0;
        assert!(!search(&tokens, &name.as_bytes()[..31], &mut steps));
        assert_eq!(steps, 31 * tokens.len());
        let mut steps = 0;
        assert!(selects(&operand, &names, &mut steps));
        assert!(steps <= name.len() * tokens.len(), "{steps}");
        // One byte over the cap is not read at all: it is a match, for free.
        let mut steps = 0;
        let long = ".+".repeat(MAX_REGEX_OPERAND / 2 + 1).into_bytes();
        assert!(selects(&long[..=MAX_REGEX_OPERAND], &names, &mut steps));
        assert_eq!(steps, 0);
    }

    #[test]
    fn hand_matcher_atoms_read_each_byte_as_the_regex_did() {
        let names = ["sudo".to_owned()];
        // The empty pattern matches every name; a newline is no `.`.
        assert!(plain_name_regex_matches(b"", &names));
        assert!(!plain_name_regex_matches(b".", &["\n".to_owned()]));
        assert!(plain_name_regex_matches(b"\n", &["\n".to_owned()]));
        // Case folds for letters only, and both ways; `_` and `@` are bytes.
        assert!(plain_name_regex_matches(b"SuD.", &names));
        assert!(plain_name_regex_matches(b"d", &["D".to_owned()]));
        assert!(!plain_name_regex_matches(b"_", &["-".to_owned()]));
        assert!(plain_name_regex_matches(b"@", &["a@b".to_owned()]));
        assert!(!plain_name_regex_matches(b"@", &names));
        // A name shorter than the pattern, and no names at all.
        assert!(!plain_name_regex_matches(b"sudo.", &names));
        assert!(!plain_name_regex_matches(b"s.", &[]));
    }

    #[test]
    fn a_backslash_operand_counts_as_a_match() {
        // glibc reads `\w` as a word character: real apt-get selects gpgv
        // with `g\wg+v`, and `ss+\w` selects openssh-server.
        assert!(plain_name_regex_matches(b"g\\wg+v", &["gpgv".to_owned()]));
        assert!(plain_name_regex_matches(b"zzz\\", &["sudo".to_owned()]));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "ss+\\w"));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "s\\.do"));
    }

    #[test]
    fn a_brace_operand_counts_as_a_match() {
        // `{1}` is an interval in an extended regex: `gpg+v{1}` selects gpgv.
        assert!(plain_name_regex_matches(b"gpg+v{1}", &["gpgv".to_owned()]));
        assert!(plain_name_regex_matches(b"q}", &["sudo".to_owned()]));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "ss+{1}"));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "su.o{0}"));
    }

    #[test]
    fn a_non_ascii_operand_counts_as_a_match() {
        // Under a UTF-8 locale glibc folds `ſ` (U+017F) to `s`: real apt-get
        // with LANG=C.UTF-8 removes libsepol2 for `libſepol.`.
        let names = ["sudo".to_owned()];
        assert!(plain_name_regex_matches("ſud.".as_bytes(), &names));
        assert!(plain_name_regex_matches(b"su\xe4o", &names));
        assert!(plain_name_regex_matches(b"s\xe4+", &names));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "ſud."));
        assert!(protected_install_denied(b"/usr/bin/apt-get", "\u{212a}+"));
        // A newline is no package byte either.
        assert!(plain_name_regex_matches(b"zz\n.", &names));
    }

    #[test]
    fn a_pipe_after_a_colon_counts_as_a_match() {
        // apt keeps `pkg:arch` whole when the arch holds a regex character,
        // and apt-get reads it: `zzz:a|gpgv` selects gpgv, `x:|` everything.
        for name in [
            "zzz:a|gpgv",
            "x:|",
            "x:|-",
            "zzz:a|sudo=1.0",
            "zzz=x:a|sudo=1",
            "zzz:amd64/x:a|sudo/stable",
            "zzz:a.",
            "zzz:a+b",
            "zzz:AMD64",
        ] {
            for exe in [&b"/usr/bin/apt-get"[..], b"/usr/bin/apt"] {
                assert!(protected_install_denied(exe, name), "{name}");
            }
        }
        // A plain architecture, a version with an epoch, an empty qualifier,
        // and an option are no pattern.
        for name in [
            "ripgrep:amd64",
            "ripgrep:i386",
            "ripgrep:amd64=1:2.3-4",
            "ripgrep=1:2.3-4",
            "ripgrep/bookworm-backports",
            "ripgrep:",
            "--x:a|b",
        ] {
            for exe in [&b"/usr/bin/apt-get"[..], b"/usr/bin/apt"] {
                assert!(!protected_install_denied(exe, name), "{name}");
            }
        }
    }

    #[test]
    fn a_shipped_package_name_keeps_its_decision() {
        // Real names with `.` or `+` read only package bytes, so the narrower
        // reader leaves them as they were: matched through apt-get only where
        // the previous release documented it (`g++`), never through apt.
        for name in [
            "libstdc++6",
            "python3.12",
            "python3.13",
            "libsigc++-2.0-0v5",
            "ba.h",
            "x11-utils",
            "libpng16-16",
        ] {
            for exe in [&b"/usr/bin/apt-get"[..], b"/usr/bin/apt"] {
                assert!(!protected_install_denied(exe, name), "{name}");
            }
        }
        assert!(protected_install_denied(b"/usr/bin/apt-get", "g++"));
        assert!(!protected_install_denied(b"/usr/bin/apt", "g++"));
    }

    #[test]
    fn any_arg_keeps_option_spellings_byte_exact() {
        let deny = rule(vec![DenyClause {
            any_arg: Some(vec![
                "--purge".into(),
                "-Br".into(),
                "--option=value".into(),
            ]),
            any_deb_name: None,
        }]);
        assert!(deny.matches(b"/usr/bin/apt-get", &Argv::new(["--purge"])));
        assert!(!deny.matches(b"/usr/bin/apt-get", &Argv::new(["--purg"])));
        assert!(!deny.matches(b"/usr/bin/apt-get", &Argv::new(["--option", "value"])));
        assert!(!deny.matches(b"/usr/bin/apt-get", &Argv::new(["-B", "-r"])));
    }

    #[test]
    fn all_empty_refuses_every_call_to_a_named_program() {
        assert!(rule(Vec::new()).matches(b"/usr/bin/apt", &Argv::default()));
        assert!(!rule(Vec::new()).matches(b"/usr/bin/dpkg", &Argv::default()));
    }

    #[test]
    fn malformed_clauses_never_match() {
        let none = DenyClause {
            any_arg: None,
            any_deb_name: None,
        };
        let both = DenyClause {
            any_arg: Some(vec!["x".into()]),
            any_deb_name: Some(vec!["x".into()]),
        };
        let argv = Argv::new(["x"]);
        assert!(!none.matches(&argv, true));
        assert!(!both.matches(&argv, true));
    }

    #[test]
    fn program_basename_is_byte_exact_and_not_a_path_prefix() {
        let deny = rule(Vec::new());
        assert!(deny.matches(b"/usr/local/bin/apt", &Argv::default()));
        assert!(!deny.matches(b"/usr/bin/aptitude", &Argv::default()));
        assert!(!deny.matches(b"/usr/bin/apt\xff", &Argv::default()));
    }

    #[test]
    fn clauses_are_conjoined_but_each_matches_at_any_position() {
        let deny = rule(vec![
            DenyClause {
                any_arg: Some(vec!["remove".into()]),
                any_deb_name: None,
            },
            DenyClause {
                any_arg: None,
                any_deb_name: Some(vec!["xudo".into()]),
            },
        ]);
        assert!(deny.matches(
            b"/usr/bin/apt",
            &Argv::new(["-y", "remove", "--", "xudo:arm64"])
        ));
        assert!(!deny.matches(b"/usr/bin/apt", &Argv::new(["remove", "sudo"])));
    }

    #[test]
    fn deny_rule_bounds_and_member_grammar_are_validated() {
        let mut deny = rule(Vec::new());
        deny.reason.clear();
        assert!(deny.validate().is_err());
        deny.reason = "x".repeat(201);
        assert!(deny.validate().is_err());
        deny.reason = "bad\u{001b}reason".into();
        assert!(deny.validate().is_err());
        deny.reason = "bad\u{0085}reason".into();
        assert!(deny.validate().is_err());
        deny.reason = "bad\u{202e}reason".into();
        assert!(deny.validate().is_err());
        deny.reason = "ok".into();
        deny.program = vec!["/usr/bin/apt".into()];
        assert!(deny.validate().is_err());
        deny.program = vec![String::new()];
        assert!(deny.validate().is_err());
        deny.program = vec![".".into()];
        assert!(deny.validate().is_err());
        deny.program = vec!["..".into()];
        assert!(deny.validate().is_err());
        deny.program = (0..9).map(|i| format!("apt{i}")).collect();
        assert!(deny.validate().is_err());
        deny.program = vec!["apt".into()];
        deny.all = (0..=MAX_DENY_CLAUSES)
            .map(|_| DenyClause {
                any_arg: Some(Vec::new()),
                any_deb_name: None,
            })
            .collect();
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: None,
            any_deb_name: Some(vec!["xudo:arm64".into()]),
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: None,
            any_deb_name: Some(vec!["Xudo".into()]),
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: None,
            any_deb_name: Some((0..=MAX_DENY_MEMBERS).map(|i| format!("pkg{i}")).collect()),
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: None,
            any_deb_name: Some(vec![String::new()]),
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: Some(Vec::new()),
            any_deb_name: Some(Vec::new()),
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: Some(Vec::new()),
            any_deb_name: None,
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: None,
            any_deb_name: Some(Vec::new()),
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: None,
            any_deb_name: None,
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: Some(vec!["nul\0value".into()]),
            any_deb_name: None,
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: Some((0..=MAX_DENY_MEMBERS).map(|i| format!("arg{i}")).collect()),
            any_deb_name: None,
        }];
        assert!(deny.validate().is_err());
        deny.all = vec![DenyClause {
            any_arg: Some(vec!["x".repeat(MAX_DENY_MEMBER_BYTES + 1)]),
            any_deb_name: None,
        }];
        assert!(deny.validate().is_err());
    }

    #[test]
    fn deny_rule_reasons_reject_unicode_format_characters() {
        let mut deny = rule(Vec::new());
        for character in [
            '\u{00ad}',
            '\u{0600}',
            '\u{061c}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{08e2}',
            '\u{180e}',
            '\u{200b}',
            '\u{202a}',
            '\u{2060}',
            '\u{feff}',
            '\u{fff9}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0020}',
        ] {
            deny.reason = format!("reason{character}text");
            assert!(deny.validate().is_err());
        }
    }
}
