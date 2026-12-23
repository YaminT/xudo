//! The apt-get deny clause's hand-written regex reader against the `regex`
//! crate it replaced, which stays here as the oracle and nowhere else.
//!
//! The oracle is the old code, byte for byte: escape every byte but `.` and
//! `+`, collapse a run of `+`, case-insensitive, 64 KiB size limit, and a
//! pattern that fails to compile counts as a match.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use proptest::prelude::*;
use xudo_policy::deny_rule::{MAX_REGEX_OPERAND, plain_name_regex_matches};

fn oracle_regex(operand: &[u8]) -> Option<regex::bytes::Regex> {
    let mut pattern = String::new();
    let mut previous = None;
    for byte in operand {
        match (byte, previous) {
            (b'+', Some(b'+')) => {}
            (b'.' | b'+', _) => pattern.push(char::from(*byte)),
            _ => pattern.push_str(&regex::escape(&char::from(*byte).to_string())),
        }
        previous = Some(*byte);
    }
    regex::bytes::RegexBuilder::new(&pattern)
        .case_insensitive(true)
        .size_limit(1 << 16)
        .build()
        .ok()
}

fn oracle(operand: &[u8], names: &[String]) -> bool {
    oracle_regex(operand)
        .is_none_or(|regex| names.iter().any(|name| regex.is_match(name.as_bytes())))
}

/// Within the cap the two agree exactly. Past it the hand reader always says
/// "match", which covers everything the oracle refused to compile.
fn agree(operand: &[u8], names: &[String]) {
    let hand = plain_name_regex_matches(operand, names);
    if operand.len() <= MAX_REGEX_OPERAND {
        assert_eq!(
            hand,
            oracle(operand, names),
            "{:?} in {names:?}",
            operand.escape_ascii().to_string()
        );
    } else {
        assert!(
            hand,
            "{:?} over the cap",
            operand.escape_ascii().to_string()
        );
    }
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
fn the_hand_matcher_agrees_with_regex_on_every_short_operand() {
    // Every operand up to two bytes over the deb-name alphabet, and up to
    // four over a smaller one with case, `_`, and a byte above ASCII.
    let full: Vec<u8> = (b'a'..=b'z').chain(b'0'..=b'9').chain(*b".+-").collect();
    let small = b"sudoS-_.+\xe4";
    let names = names();
    let mut operands: Vec<Vec<u8>> = vec![Vec::new()];
    let mut frontier = operands.clone();
    for _ in 0..2 {
        frontier = frontier
            .iter()
            .flat_map(|prefix| {
                full.iter()
                    .map(move |byte| [prefix.as_slice(), &[*byte]].concat())
            })
            .collect();
        operands.extend(frontier.iter().cloned());
    }
    let mut frontier = vec![Vec::new()];
    for _ in 0..4 {
        frontier = frontier
            .iter()
            .flat_map(|prefix| {
                small
                    .iter()
                    .map(move |byte| [prefix.as_slice(), &[*byte]].concat())
            })
            .collect();
        operands.extend(frontier.iter().cloned());
    }
    for operand in &operands {
        // One compile per operand, then each name on its own.
        let regex = oracle_regex(operand);
        for name in &names {
            let want = regex
                .as_ref()
                .is_none_or(|regex| regex.is_match(name.as_bytes()));
            let got = plain_name_regex_matches(operand, std::slice::from_ref(name));
            assert_eq!(
                got,
                want,
                "{:?} in {name}",
                operand.escape_ascii().to_string()
            );
        }
    }
}

#[test]
fn every_operand_within_the_cap_compiles_in_the_oracle() {
    // The costliest bytes the old regex knew, at the cap: if one of these
    // failed to compile, the hand reader would answer a regex the old code
    // refused, and the cap would be too high.
    let cap = MAX_REGEX_OPERAND;
    for unit in [&b"."[..], b".+", b".k", b"k.", b".s+", b"\xe4.", b"k"] {
        let operand: Vec<u8> = unit.iter().copied().cycle().take(cap).collect();
        assert!(
            oracle_regex(&operand).is_some(),
            "{:?}",
            operand.escape_ascii().to_string()
        );
    }
    // And the old code refused 66 dots: those were denied, and are.
    assert!(oracle_regex(&[b'.'; 66]).is_none());
    agree(&[b'.'; 66], &names());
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
    fn the_hand_matcher_agrees_with_regex_on_every_plain_name(
        operand in prop::collection::vec(plain_byte(), 0..=MAX_REGEX_OPERAND + 4),
        names in prop::collection::vec(name(), 0..4),
    ) {
        agree(&operand, &names);
    }

    #[test]
    fn the_hand_matcher_agrees_with_regex_on_any_bytes(
        operand in prop::collection::vec(any::<u8>(), 0..=MAX_REGEX_OPERAND + 4),
        names in prop::collection::vec(name(), 0..4),
    ) {
        agree(&operand, &names);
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
        if operand.first() != Some(&b'+') {
            prop_assert!(plain_name_regex_matches(&operand, &names));
        }
    }
}
