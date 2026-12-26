//! Fuzz the apt-get deny clause's hand-written regex reader against the
//! `regex` crate it replaced: the operand, then NUL-separated names. The
//! reader counts a byte outside a package name's own as a match without
//! reading; every other operand within the cap gets the regex's answer.

#![no_main]

use libfuzzer_sys::fuzz_target;
use xudo_policy::deny_rule::{MAX_REGEX_OPERAND, plain_name_regex_matches};
use xudo_policy::{Arg, Matcher, NameKind};

fn oracle(operand: &[u8], names: &[String]) -> bool {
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
        .map_or(true, |regex| names.iter().any(|name| regex.is_match(name.as_bytes())))
}

fuzz_target!(|data: &[u8]| {
    let mut parts = data.split(|byte| *byte == 0);
    let operand = parts.next().unwrap_or_default();
    // A clause's names passed validation as deb-name-literals.
    let literal = Matcher::Name(NameKind::DebNameLiteral);
    let names: Vec<String> = parts
        .filter(|name| literal.accepts(&Arg::new(name.to_vec())))
        .filter_map(|name| String::from_utf8(name.to_vec()).ok())
        .collect();
    let hand = plain_name_regex_matches(operand, &names);
    let unread = !operand
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._@+-".contains(byte));
    if unread {
        assert!(hand, "an operand with a byte the reader does not read must match");
    } else if operand.len() <= MAX_REGEX_OPERAND {
        assert_eq!(hand, oracle(operand, &names), "hand reader and regex disagree");
    } else {
        assert!(hand, "an operand over the cap must count as a match");
    }
});
