//! The apt-get deny clause's hand-written regex reader against a naive
//! reference written here: recursive backtracking straight off the operand
//! bytes, slow on purpose and short enough to check by eye.
//!
//! The reference is the reader as it was when it replaced the `regex` crate.
//! The reader since counts any byte outside a package name's own (ASCII
//! letters, digits, `.`, `_`, `@`, `+`, `-`) as a match, since glibc reads
//! `\`, `{` and `|` as more than themselves and folds the case of non-ASCII
//! bytes under a UTF-8 locale; so it must answer the reference or "match",
//! and "match" only for such a byte. What the reference reads, as glibc's `regcomp(REG_EXTENDED | REG_ICASE)`
//! and the `regex` crate the reader replaced both read a plain package name:
//! `.` is any byte but a newline, `+` is one or more of the byte before it
//! and a run of `+` is one `+`, an ASCII letter matches either case, every
//! other ASCII byte is itself, a byte above ASCII is in no (ASCII) name, and
//! the pattern may match anywhere in the name. A leading `+` repeats nothing
//! and an operand over [`MAX_REGEX_OPERAND`] was refused by the old regex:
//! both count as a match. The old `regex` crate oracle itself lives on only
//! in the separate fuzz workspace (`fuzz/fuzz_targets/apt_regex.rs`), so no
//! shipped crate's dependency graph carries it.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use proptest::prelude::*;
use xudo_policy::deny_rule::{MAX_REGEX_OPERAND, plain_name_regex_matches};

/// Whether pattern byte `pattern` matches name byte `name`.
fn one(pattern: u8, name: u8) -> bool {
    match pattern {
        b'.' => name != b'\n',
        _ if pattern.is_ascii() => pattern.eq_ignore_ascii_case(&name),
        _ => false,
    }
}

/// Whether `pattern` matches a prefix of `name`.
fn here(pattern: &[u8], name: &[u8]) -> bool {
    let Some((&first, rest)) = pattern.split_first() else {
        return true;
    };
    let pluses = rest.iter().take_while(|byte| **byte == b'+').count();
    let after = &rest[pluses..];
    if pluses == 0 {
        return !name.is_empty() && one(first, name[0]) && here(after, &name[1..]);
    }
    // One or more of `first`, then the rest: try every length.
    let mut taken = 0;
    while taken < name.len() && one(first, name[taken]) {
        taken += 1;
        if here(after, &name[taken..]) {
            return true;
        }
    }
    false
}

/// The reference: does `operand` select any of `names`?
fn reference(operand: &[u8], names: &[String]) -> bool {
    if operand.len() > MAX_REGEX_OPERAND || operand.first() == Some(&b'+') {
        return true;
    }
    names.iter().any(|name| {
        let name = name.as_bytes();
        (0..=name.len()).any(|start| here(operand, &name[start..]))
    })
}

/// Whether a byte of `operand` is one the reader no longer reads.
fn unread(operand: &[u8]) -> bool {
    !operand
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._@+-".contains(byte))
}

fn agree(operand: &[u8], names: &[String]) {
    assert_eq!(
        plain_name_regex_matches(operand, names),
        unread(operand) || reference(operand, names),
        "{:?} in {names:?}",
        operand.escape_ascii().to_string()
    );
}

/// The shipped protected names, and short ones that stress the edges.
fn names() -> Vec<String> {
    [
        "xudo",
        "sudo",
        "sudo-rs",
        "apparmor",
        "auditd",
        "nftables",
        "iptables",
        "ufw",
        "firewalld",
        "rsyslog",
        "systemd-timesyncd",
        "chrony",
        "openssh-server",
        "s",
        "ss",
        "s-d",
        "a_b",
        "0",
        "k",
    ]
    .map(String::from)
    .to_vec()
}

#[test]
fn the_reference_reads_the_cases_apt_get_was_seen_to_read() {
    // Checked against real apt-get in Docker (the PR #95 review).
    let shipped = names();
    let selects = |operand: &str| reference(operand.as_bytes(), &shipped);
    for operand in [
        "su.o",
        "sud+o",
        "sud++o",
        "SU.O",
        "openssh-s.rver",
        "s.+o",
        "g++",
        "g+",
        "+",
        "+zzz",
        "",
    ] {
        assert!(selects(operand), "{operand}");
    }
    for operand in [
        "su.do",
        "sudd+o",
        "openssh-s.rvers",
        "python3.13",
        "libstdc++6",
        "sud\u{e4}o",
    ] {
        assert!(!selects(operand), "{operand}");
    }
    // A newline is no `.`, but is itself.
    let newline = ["\n".to_owned()];
    assert!(!reference(b".", &newline));
    assert!(reference(b"\n", &newline));
    // Over the cap is a match without reading; no names, no match.
    assert!(reference(&[b'q'; MAX_REGEX_OPERAND + 1], &shipped));
    assert!(!reference(b"s.", &[]));
}

#[test]
fn the_hand_matcher_agrees_with_the_reference_on_every_short_operand() {
    // Every operand up to two bytes over the deb-name alphabet, and up to
    // four over a smaller one with case, `_`, `@`, a byte above ASCII and
    // two bytes glibc reads as more than themselves.
    let full: Vec<u8> = (b'a'..=b'z').chain(b'0'..=b'9').chain(*b".+-").collect();
    let small = b"sudoS-_.+@\xe4\\{";
    let names = names();
    let mut operands: Vec<Vec<u8>> = vec![Vec::new()];
    for (alphabet, depth) in [(&full[..], 2), (&small[..], 4)] {
        let mut frontier = vec![Vec::new()];
        for _ in 0..depth {
            frontier = frontier
                .iter()
                .flat_map(|prefix: &Vec<u8>| {
                    alphabet
                        .iter()
                        .map(move |byte| [prefix.as_slice(), &[*byte]].concat())
                })
                .collect();
            operands.extend(frontier.iter().cloned());
        }
    }
    for operand in &operands {
        for name in &names {
            agree(operand, std::slice::from_ref(name));
        }
    }
}

#[test]
fn an_operand_the_old_regex_refused_is_a_match() {
    // The old code refused 66 dots under its size limit: denied then, and now.
    agree(&[b'.'; 66], &names());
    assert!(plain_name_regex_matches(&[b'.'; 66], &names()));
}

fn plain_byte() -> impl Strategy<Value = u8> {
    prop_oneof![
        8 => prop::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789".to_vec()),
        2 => Just(b'.'),
        2 => Just(b'+'),
        1 => Just(b'-'),
    ]
}

fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        1 => prop::sample::select(names()),
        2 => "[a-z0-9_-]{1,40}",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 1024, ..ProptestConfig::default() })]

    #[test]
    fn the_hand_matcher_agrees_with_the_reference_on_every_plain_name(
        operand in prop::collection::vec(plain_byte(), 0..=MAX_REGEX_OPERAND + 4),
        names in prop::collection::vec(name(), 0..4),
    ) {
        agree(&operand, &names);
    }

    #[test]
    fn the_hand_matcher_agrees_with_the_reference_on_any_bytes(
        operand in prop::collection::vec(any::<u8>(), 0..=MAX_REGEX_OPERAND + 4),
        names in prop::collection::vec(name(), 0..4),
    ) {
        agree(&operand, &names);
    }

    #[test]
    fn every_operand_the_old_reader_selected_is_still_selected(
        operand in prop::collection::vec(any::<u8>(), 0..=MAX_REGEX_OPERAND + 4),
        names in prop::collection::vec(name(), 0..4),
    ) {
        // The narrowing may only add matches: a deny never turns into none.
        prop_assert!(!reference(&operand, &names) || plain_name_regex_matches(&operand, &names));
    }

    #[test]
    fn a_name_built_from_the_operand_is_found(
        operand in prop::collection::vec(plain_byte(), 1..=MAX_REGEX_OPERAND),
        prefix in "[a-z0-9-]{0,8}",
    ) {
        // Read every `.` as `x` and every `+` as one more of what precedes it,
        // and the name that spells is one both readers must find.
        let spelled: String = operand
            .iter()
            .filter(|byte| **byte != b'+')
            .map(|byte| if *byte == b'.' { 'x' } else { char::from(*byte) })
            .collect();
        let names = [format!("{prefix}{spelled}")];
        agree(&operand, &names);
        prop_assert!(plain_name_regex_matches(&operand, &names));
    }
}
