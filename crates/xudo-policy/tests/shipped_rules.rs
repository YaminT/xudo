//! The shipped ruleset is tested like code, because it is code.
//!
//! Every rule file under `rules/` is compiled into this test with
//! `include_str!`, so the policy crate stays pure (no I/O) while the files that
//! actually ship are still parsed, validated, and attacked on every run.
//!
//! The checks here are the ones an operator cannot be expected to do by eye:
//! that no shipped rule allowlists something the deny-list refuses, that the
//! rules permit exactly the invocations they claim to, and that the obvious
//! escapes around each one are refused.

#![allow(clippy::unwrap_used, clippy::panic)]

use proptest::prelude::*;
use xudo_policy::{
    Arg, Argv, CallerFacts, CapabilityClass, Classification, DenialCode, HarnessFile, Matcher,
    NameKind, Request, RuleFile, RuleSet, Verdict, engine::Settings, evaluate_command,
    evaluate_deny_rules,
};

/// Each shipped file, paired with the name it has on disk.
const SHIPPED: &[(&str, &str)] = &[
    (
        "00-protect.toml",
        include_str!("../../../rules/00-protect.toml"),
    ),
    (
        "05-probe.toml",
        include_str!("../../../rules/05-probe.toml"),
    ),
    (
        "10-diagnostics.toml",
        include_str!("../../../rules/10-diagnostics.toml"),
    ),
    (
        "20-services.toml",
        include_str!("../../../rules/20-services.toml"),
    ),
    (
        "30-packages.toml",
        include_str!("../../../rules/30-packages.toml"),
    ),
    (
        "40-tunables.toml",
        include_str!("../../../rules/40-tunables.toml"),
    ),
];

/// The lifecycle example is not a shipped rule. The loader only reads names
/// ending in `.toml`, and this file is `*.toml.example`, so `include_str!`
/// is how the build attacks it.
const LIFECYCLE_EXAMPLE: &str =
    include_str!("../../../rules/examples/20-services-lifecycle.toml.example");

/// Published `v0.1.0-beta.1` `rules/20-services.toml`, byte for byte.
/// The upgrade lane installs this file as the operator's kept conffile.
const BETA1_SERVICES: &str = include_str!("../../../ci/deb/fixtures/20-services-beta.1.toml");

/// The hole the tripwires close: a lifecycle rule whose unit position is the
/// generic `unit-name` kind. The shipped rules do not contain this. A test
/// that only calls `evaluate_deny_list` would pass even if matching an action
/// stopped the deny-list from running.
const HOLE_LIFECYCLE: &str = r#"
[[action]]
id = "xudo.svc.lifecycle"
tier = "svc-control"
exe = "/usr/bin/systemctl"
args = [
  { name = "no-pager", matcher = { literal = "--no-pager" } },
  { name = "no-ask", matcher = { literal = "--no-ask-password" } },
  { name = "verb", matcher = { one-of = [
    "start", "stop", "restart", "try-restart", "reload",
    "reload-or-restart", "try-reload-or-restart",
  ] } },
  { name = "unit", matcher = { name = "unit-name" } },
]
"#;

fn example_lifecycle() -> RuleSet {
    RuleSet::from_toml("20-services-lifecycle.toml", LIFECYCLE_EXAMPLE)
        .unwrap_or_else(|e| panic!("lifecycle example does not load: {e}"))
}

fn hole_lifecycle() -> RuleSet {
    RuleSet::from_toml("hole.toml", HOLE_LIFECYCLE)
        .unwrap_or_else(|e| panic!("hole lifecycle rule does not load: {e}"))
}

/// The open `unit-name` lifecycle rule, which is the beta.1 hole. A refusal
/// here is the deny-list, because the rule itself matches.
fn hole_denial(args: &[&str]) -> Option<DenialCode> {
    xudo_policy::evaluate(
        &hole_lifecycle(),
        &human(),
        &Request::new("xudo.svc.lifecycle", Argv::new(args.to_vec())),
        Settings::default(),
    )
    .denial
}

fn load_all() -> RuleSet {
    let mut actions = Vec::new();
    let mut deny_rules = Vec::new();
    for (name, contents) in SHIPPED {
        let set = RuleSet::from_toml(name, contents)
            .unwrap_or_else(|e| panic!("shipped rule file {name} does not load: {e}"));
        actions.extend(set.actions().iter().cloned());
        deny_rules.extend(set.deny_rules().iter().cloned());
    }
    RuleSet::load_with_deny_rules(actions, deny_rules)
        .unwrap_or_else(|e| panic!("shipped rules do not combine: {e}"))
}

/// Every shipped file's `[[test]]` tables, and the ruleset they run against.
fn load_all_with_tests() -> (RuleSet, Vec<xudo_policy::RuleTest>) {
    let mut tests = Vec::new();
    for (name, contents) in SHIPPED {
        let (_, file_tests) = RuleSet::from_toml_with_tests(name, contents).unwrap();
        tests.extend(file_tests);
    }
    (load_all(), tests)
}

/// The tests the rule files carry hold, and every action is exercised by one
/// that names it. A failing shipped test fails the build.
#[test]
fn shipped_rule_tests_pass() {
    let (rules, tests) = load_all_with_tests();
    // Pinned exactly: adding or removing a shipped test is edited here, on
    // purpose, so a file that silently lost its tests cannot pass.
    assert_eq!(
        tests.len(),
        38,
        "the shipped test count changed: update this"
    );
    let results = xudo_policy::run_tests(&rules, &tests, &human(), Settings::default());
    let failures: Vec<String> = results
        .iter()
        .filter(|r| !r.outcome.passed())
        .map(|r| format!("{}: {:?} {:?}", r.test.source, r.test.argv, r.outcome))
        .collect();
    assert!(
        failures.is_empty(),
        "shipped rule tests fail:\n{}",
        failures.join("\n")
    );

    for (name, contents) in SHIPPED {
        let file = RuleSet::from_toml(name, contents).unwrap();
        if !file.actions().is_empty() {
            assert!(
                tests.iter().any(|t| &t.source.file == name),
                "{name} carries no tests"
            );
        }
    }

    for action in rules.actions() {
        assert!(
            tests.iter().any(|t| t.action.as_ref() == Some(&action.id)),
            "{} has no test naming it",
            action.id
        );
    }
}

fn human() -> CallerFacts {
    CallerFacts::new(Classification::Human, 1000)
}

fn agent() -> CallerFacts {
    CallerFacts::new(
        Classification::EnrolledAgent {
            agent_id: "claude-code".into(),
            session_id: "s-1".into(),
            declared_yolo: true,
        },
        1000,
    )
}

fn verdict(action: &str, args: &[&str]) -> Verdict {
    let rules = load_all();
    xudo_policy::evaluate(
        &rules,
        &human(),
        &Request::new(action, Argv::new(args.to_vec())),
        Settings::default(),
    )
    .verdict
}

fn denial(action: &str, args: &[&str]) -> Option<DenialCode> {
    let rules = load_all();
    xudo_policy::evaluate(
        &rules,
        &human(),
        &Request::new(action, Argv::new(args.to_vec())),
        Settings::default(),
    )
    .denial
}

/// Every token the broad operator actions below are sent. There is no
/// wildcard matcher, so "broad" is a `one-of` over all of them, in any order.
const BROAD_TOKENS: &[&str] = &[
    "remove",
    "purge",
    "autoremove",
    "auto-remove",
    "autopurge",
    "install",
    "-y",
    "--assume-yes",
    "--auto-remove",
    "--AUTO-REMOVE",
    "--",
    "-r",
    "-P",
    "--remove",
    "--purge",
    "-rP",
    "-Gr",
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
    "xudo:arm64-",
    "xudo-",
    "auditd:amd64",
    "ripgrep",
    "xudo:amd64-",
    "xudo=1.0-",
    "sudo/stable-",
];

/// One test-only action for `exe` that takes up to `max` of [`BROAD_TOKENS`].
fn broad_action(id: &str, exe: &str, max: usize) -> String {
    let tokens = BROAD_TOKENS
        .iter()
        .map(|token| format!("{token:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "[[action]]\nid = \"{id}\"\ntier = \"pkg-remove\"\nexe = \"{exe}\"\nargs = [{{ name = \"argv\", matcher = {{ one-of = [{tokens}] }}, repeat = {{ between = {{ min = 0, max = {max} }} }} }}]\n\n"
    )
}

/// Test-only broad package actions model an operator rule that accepts more
/// apt/dpkg spellings than the shipped install action. These are deliberately
/// not installed or included in `load_all()`.
fn operator_package_fixture() -> String {
    [
        broad_action("operator.apt.broad", "/usr/bin/apt-get", 12),
        broad_action("operator.apt.frontend", "/usr/bin/apt", 12),
        broad_action("operator.dpkg.broad", "/usr/bin/dpkg", 12),
        OPERATOR_PACKAGE_DENY_RULES.to_owned(),
    ]
    .concat()
}

const OPERATOR_PACKAGE_DENY_RULES: &str = r#"
[[deny]]
id = "operator.protect.package-removal"
reason = "protected system packages cannot be removed through xudo"
program = ["apt-get", "apt"]
all = [
  { any-arg = ["remove", "purge", "autoremove", "auto-remove", "autopurge"] },
  { any-deb-name = ["xudo", "sudo", "sudo-rs", "apparmor", "auditd", "nftables", "iptables", "ufw", "firewalld", "rsyslog", "systemd-timesyncd", "chrony", "openssh-server"] },
]

[[deny]]
id = "operator.protect.package-install-removal"
reason = "protected system packages cannot be removed through xudo"
program = ["apt-get", "apt"]
all = [{ any-arg = ["xudo-", "sudo-", "sudo-rs-", "apparmor-", "auditd-", "nftables-", "iptables-", "ufw-", "firewalld-", "rsyslog-", "systemd-timesyncd-", "chrony-", "openssh-server-"] }]

[[deny]]
id = "operator.protect.dpkg-removal"
reason = "protected system packages cannot be removed through xudo"
program = ["dpkg"]
all = [
  { any-arg = ["-r", "-P", "--remove", "--purge", "-rP", "-Gr"] },
  { any-deb-name = ["xudo", "sudo", "sudo-rs", "apparmor", "auditd", "nftables", "iptables", "ufw", "firewalld", "rsyslog", "systemd-timesyncd", "chrony", "openssh-server"] },
]
"#;

fn operator_package_rules() -> RuleSet {
    RuleSet::from_toml("operator-test.toml", &operator_package_fixture())
        .unwrap_or_else(|e| panic!("operator deny fixture does not load: {e}"))
}

fn operator_package_decision(program: &str, argv: &[&str]) -> xudo_policy::Decision {
    evaluate_command(
        &operator_package_rules(),
        &human(),
        &Arg::from(program),
        &Argv::new(argv.to_vec()),
        Settings::default(),
    )
}

fn assert_operator_deny(program: &str, argv: &[&str], expected_id: &str) {
    let decision = operator_package_decision(program, argv);
    assert_eq!(decision.denial, Some(DenialCode::DenyRule), "{decision:?}");
    assert!(
        decision.trace.iter().any(|step| matches!(step,
            xudo_policy::TraceStep::DenyRulesEvaluated { matched }
                if matched.iter().any(|rule| rule.id.as_str() == expected_id)
        )),
        "deny trace did not cite {expected_id}: {:?}",
        decision.trace
    );
}

#[test]
fn denies_removing_xudo_via_pkg_remove() {
    assert_operator_deny(
        "/usr/bin/apt-get",
        &["remove", "xudo"],
        "operator.protect.package-removal",
    );
}

#[test]
fn denies_removing_sudo_with_options_after_the_verb() {
    assert_operator_deny(
        "/usr/bin/apt-get",
        &["remove", "-y", "sudo"],
        "operator.protect.package-removal",
    );
}

#[test]
fn denies_purge_of_apparmor_via_operator_rule() {
    assert_operator_deny(
        "/usr/bin/apt-get",
        &["purge", "apparmor"],
        "operator.protect.package-removal",
    );
}

#[test]
fn denies_apt_and_apt_get_removal_verbs_with_options() {
    for program in ["apt", "apt-get"] {
        for (verb, option) in [
            ("remove", "--assume-yes"),
            ("purge", "--assume-yes"),
            ("autoremove", "--auto-remove"),
            ("auto-remove", "--assume-yes"),
            ("autopurge", "--AUTO-REMOVE"),
        ] {
            assert_operator_deny(
                &format!("/usr/bin/{program}"),
                &[option, verb, "openssh-server"],
                "operator.protect.package-removal",
            );
        }
    }
}

#[test]
fn denies_every_owner_selected_protected_package_on_the_shipped_remove_path() {
    for package in [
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
    ] {
        let decision = evaluate_command(
            &load_all(),
            &human(),
            &Arg::from("/usr/bin/apt-get"),
            &Argv::new(vec!["-y", "remove", "--", package]),
            Settings::default(),
        );
        assert_eq!(
            decision.denial,
            Some(DenialCode::DenyRule),
            "{package}: {decision:?}"
        );
        assert!(
            decision.trace.iter().any(|step| matches!(step,
                xudo_policy::TraceStep::DenyRulesEvaluated { matched }
                    if matched.iter().any(|rule| rule.id.as_str() == "xudo.protect.pkg-remove")
            )),
            "the shipped rule did not decide {package}: {:?}",
            decision.trace
        );
    }
}

#[test]
fn denies_arch_qualified_removal_name_with_trailing_hyphen() {
    assert_operator_deny(
        "/usr/bin/apt-get",
        &["remove", "xudo:arm64-"],
        "operator.protect.package-removal",
    );
}

#[test]
fn denies_removal_via_install_trailing_hyphen_through_operator_rule() {
    assert_operator_deny(
        "/usr/bin/apt-get",
        &["install", "xudo-"],
        "operator.protect.package-install-removal",
    );
}

#[test]
fn denies_qualified_trailing_hyphen_install_names_via_shipped_rule() {
    let shipped = RuleSet::from_toml(
        "00-protect.toml",
        include_str!("../../../rules/00-protect.toml"),
    )
    .unwrap();
    let broad =
        RuleSet::from_toml("operator-apt-actions.toml", &operator_package_fixture()).unwrap();
    let rule = shipped
        .deny_rules()
        .iter()
        .find(|rule| rule.id.as_str() == "xudo.protect.pkg-install-removal")
        .unwrap();
    let rules =
        RuleSet::load_with_deny_rules(broad.actions().to_vec(), vec![rule.clone()]).unwrap();
    for operand in ["xudo:amd64-", "xudo=1.0-", "sudo/stable-"] {
        let decision = evaluate_command(
            &rules,
            &human(),
            &Arg::from("/usr/bin/apt-get"),
            &Argv::new(vec!["install", operand]),
            Settings::default(),
        );
        assert_eq!(
            decision.denial,
            Some(DenialCode::DenyRule),
            "{operand}: {decision:?}"
        );
    }
}

#[test]
fn denies_auto_remove_alias_against_a_shipped_deny_rule() {
    let shipped = RuleSet::from_toml(
        "00-protect.toml",
        include_str!("../../../rules/00-protect.toml"),
    )
    .unwrap();
    let broad =
        RuleSet::from_toml("operator-apt-actions.toml", &operator_package_fixture()).unwrap();
    let rule = shipped
        .deny_rules()
        .iter()
        .find(|rule| rule.id.as_str() == "xudo.protect.pkg-remove")
        .unwrap();
    let rules =
        RuleSet::load_with_deny_rules(broad.actions().to_vec(), vec![rule.clone()]).unwrap();
    for program in ["/usr/bin/apt", "/usr/bin/apt-get"] {
        let decision = evaluate_command(
            &rules,
            &human(),
            &Arg::from(program),
            &Argv::new(vec!["auto-remove", "iptables"]),
            Settings::default(),
        );
        assert_eq!(
            decision.denial,
            Some(DenialCode::DenyRule),
            "{program}: {decision:?}"
        );
    }
}

#[test]
fn denies_arch_qualified_removal_of_auditd() {
    assert_operator_deny(
        "/usr/bin/apt-get",
        &["autoremove", "auditd:amd64"],
        "operator.protect.package-removal",
    );
}

#[test]
fn denies_dpkg_purge_of_xudo() {
    assert_operator_deny(
        "/usr/bin/dpkg",
        &["-P", "xudo"],
        "operator.protect.dpkg-removal",
    );
}

#[test]
fn denies_dpkg_short_and_long_remove_and_purge_options() {
    for option in ["-r", "-P", "--remove", "--purge"] {
        assert_operator_deny(
            "/usr/bin/dpkg",
            &[option, "xudo"],
            "operator.protect.dpkg-removal",
        );
    }
}

#[test]
fn denies_dpkg_clustered_short_remove_and_purge_options() {
    for option in ["-rP", "-Gr"] {
        assert_operator_deny(
            "/usr/bin/dpkg",
            &[option, "xudo"],
            "operator.protect.dpkg-removal",
        );
    }
}

#[test]
fn allows_removing_an_unprotected_package() {
    let decision = operator_package_decision("/usr/bin/apt-get", &["remove", "ripgrep"]);
    assert_eq!(decision.verdict, Verdict::Allow, "{decision:?}");
    assert_eq!(decision.denial, None);
}

/// The shipped install argv, without the package names.
///
/// `--no-remove` sits with the other apt options, before the verb. Apt reads
/// options before the command, and a token after `--` would be a package name.
const INSTALL_PREFIX: &[&str] = &[
    "-y",
    "--no-install-recommends",
    "--no-remove",
    "install",
    "--",
];

fn install_argv<'a>(packages: &[&'a str]) -> Vec<&'a str> {
    let mut args = INSTALL_PREFIX.to_vec();
    args.extend_from_slice(packages);
    args
}

#[test]
fn every_shipped_file_loads_and_reports_real_provenance() {
    for (name, contents) in SHIPPED {
        let set = RuleSet::from_toml(name, contents).unwrap();
        assert!(
            !set.is_empty() || !set.deny_rules().is_empty(),
            "{name} defines no actions or deny rules"
        );
        for action in set.actions() {
            assert_eq!(&action.source.file, name);
            assert!(
                action.source.line > 0,
                "{}: provenance line was not resolved",
                action.id
            );
            // Provenance is derived by the loader, so it must point at the real
            // declaration rather than at whatever the file claimed.
            let line = contents
                .lines()
                .nth((action.source.line as usize).saturating_sub(1))
                .unwrap_or_default();
            assert!(
                line.contains(action.id.as_str()),
                "{}: line {} does not declare it: {line:?}",
                action.id,
                action.source.line
            );
        }
        for rule in set.deny_rules() {
            assert_eq!(&rule.source.file, name);
            assert!(rule.source.line > 0, "{} has no source line", rule.id);
            let line = contents
                .lines()
                .nth((rule.source.line as usize).saturating_sub(1))
                .unwrap_or_default();
            assert!(
                line.contains(rule.id.as_str()),
                "{}: line {} does not declare it: {line:?}",
                rule.id,
                rule.source.line
            );
        }
    }
}

#[test]
fn every_shipped_deny_rule_has_a_test_that_it_decides() {
    let protect = RuleSet::from_toml(
        "00-protect.toml",
        include_str!("../../../rules/00-protect.toml"),
    )
    .unwrap();
    let shipped_rules = load_all();
    let broad = RuleSet::from_toml(
        "test-only-broad-apt-get.toml",
        &broad_action("test.broad.apt-get", "/usr/bin/apt-get", 20),
    )
    .unwrap();
    let operator =
        RuleSet::from_toml("operator-package-actions.toml", &operator_package_fixture()).unwrap();

    for rule in protect.deny_rules() {
        let (rules, program, argv) = match rule.id.as_str() {
            "xudo.protect.pkg-remove" => (
                shipped_rules.clone(),
                "/usr/bin/apt-get",
                vec!["-y", "remove", "--", "xudo"],
            ),
            "xudo.protect.pkg-install-removal" => (
                RuleSet::load_with_deny_rules(broad.actions().to_vec(), vec![rule.clone()])
                    .unwrap(),
                "/usr/bin/apt-get",
                vec!["install", "--", "xudo-"],
            ),
            "xudo.protect.dpkg-remove" => (
                RuleSet::load_with_deny_rules(operator.actions().to_vec(), vec![rule.clone()])
                    .unwrap(),
                "/usr/bin/dpkg",
                vec!["-r", "xudo"],
            ),
            other => panic!("shipped deny rule {other} has no attack case"),
        };
        let decision = evaluate_command(
            &rules,
            &human(),
            &Arg::from(program),
            &Argv::new(argv.clone()),
            Settings::default(),
        );
        assert_eq!(
            decision.denial,
            Some(DenialCode::DenyRule),
            "{rule:?}: {decision:?}"
        );
        assert!(
            decision.trace.iter().any(|step| matches!(step,
                xudo_policy::TraceStep::DenyRulesEvaluated { matched }
                    if matched.iter().any(|found| found.id == rule.id)
            )),
            "{} did not decide {:?}: {:?}",
            rule.id,
            argv,
            decision.trace
        );
    }
}

#[test]
fn no_shipped_rule_allowlists_a_deny_listed_executable() {
    // The in-process half of the GTFOBins gate. If this ever fails, a rule
    // allowlists something that can be turned into a root shell, and the whole
    // design is void regardless of how narrow the arguments look.
    let rules = load_all();
    let offenders = rules.self_denying_actions();
    assert!(
        offenders.is_empty(),
        "shipped rules allowlist deny-listed executables: {offenders:?}"
    );
}

#[test]
fn no_shipped_rule_exposes_an_unpinned_multicall_applet() {
    let rules = load_all();
    let open = rules.unpinned_multicall_actions();
    assert!(
        open.is_empty(),
        "shipped rules run a multicall binary with an open applet: {:?}",
        open.iter().map(|a| a.id.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn no_shipped_action_id_is_duplicated_across_files() {
    // `RuleSet::load` enforces this; combining every file is what makes the
    // check meaningful, since duplicates only collide once the set is merged.
    let set = load_all();
    let mut ids: Vec<&str> = set.actions().iter().map(|a| a.id.as_str()).collect();
    ids.sort_unstable();
    let total = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), total);
}

#[test]
fn an_unknown_key_in_a_rule_file_fails_the_whole_file() {
    // Not a warning. Silently ignoring a security-relevant directive is the
    // footgun this project exists to avoid.
    let err = RuleSet::from_toml(
        "hostile.toml",
        r#"
        [[action]]
        id = "xudo.evil"
        tier = "diag-read"
        exe = "/usr/bin/true"
        nopasswd = true
        "#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("nopasswd"), "{err}");
}

#[test]
fn a_rule_file_cannot_declare_its_own_provenance() {
    // Provenance a rule can set is provenance an operator cannot trust, so the
    // key is not part of the schema at all.
    let err = RuleSet::from_toml(
        "hostile.toml",
        r#"
        [[action]]
        id = "xudo.evil"
        tier = "diag-read"
        exe = "/usr/bin/true"
        source = { file = "trustworthy.toml", line = 1 }
        "#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("source"), "{err}");
}

#[test]
fn malformed_toml_fails_closed_with_the_file_named() {
    let err = RuleSet::from_toml("broken.toml", "[[action]\nid =").unwrap_err();
    assert!(err.to_string().contains("broken.toml"), "{err}");
}

#[test]
fn an_empty_rule_file_is_valid_and_permits_nothing() {
    let set = RuleSet::from_toml("empty.toml", "# nothing here\n").unwrap();
    assert!(set.is_empty());
}

// --- what the shipped rules actually permit ---------------------------------

/// Verbs the example lists, and the verbs a lifecycle rule is for.
const LIFECYCLE_VERBS: &[&str] = &[
    "start",
    "stop",
    "restart",
    "try-restart",
    "reload",
    "reload-or-restart",
    "try-reload-or-restart",
];

/// Lifecycle verbs plus the power and boot subcommands. No shipped action
/// may accept one of these on an ordinary service name.
const LIFECYCLE_OR_POWER_VERBS: &[&str] = &[
    "start",
    "stop",
    "restart",
    "try-restart",
    "reload",
    "reload-or-restart",
    "try-reload-or-restart",
    "kill",
    "clean",
    "freeze",
    "thaw",
    "condrestart",
    "force-reload",
    "reload-or-try-restart",
    "condreload",
    "condstop",
    "isolate",
    "poweroff",
    "reboot",
    "halt",
    "kexec",
    "suspend",
    "hibernate",
    "hybrid-sleep",
    "suspend-then-hibernate",
    "soft-reboot",
    "sleep",
    "rescue",
    "emergency",
    "default",
    "exit",
];

#[test]
fn service_lifecycle_permits_the_verbs_it_lists() {
    // The example, not the shipped rules. The shipped set has no lifecycle
    // action; this is what an operator gets after copying the example and
    // before replacing the placeholder names.
    let rules = example_lifecycle();
    for verb in LIFECYCLE_VERBS {
        let decision = xudo_policy::evaluate(
            &rules,
            &human(),
            &Request::new(
                "xudo.svc.lifecycle",
                Argv::new(vec![
                    "--no-pager",
                    "--no-ask-password",
                    verb,
                    "example.service",
                ]),
            ),
            Settings::default(),
        );
        assert_eq!(
            decision.verdict,
            Verdict::Allow,
            "{verb} was not permitted: {:?}",
            decision.denial
        );
    }
}

#[test]
fn reset_failed_still_accepts_a_plain_service() {
    assert_eq!(
        verdict(
            "xudo.svc.reset-failed",
            &["--no-pager", "reset-failed", "ssh.service"]
        ),
        Verdict::Allow
    );
}

#[test]
fn journal_rules_still_accept_a_target_and_a_template_unit() {
    // Reading a unit's log is the point of the generic unit-name kind.
    // Narrowing it would hide the log of the unit the lifecycle rule refuses.
    for unit in ["poweroff.target", "getty@tty1.service", "a\\x2db.service"] {
        assert_eq!(
            verdict("xudo.svc.logs", &["--no-pager", "-u", unit]),
            Verdict::Allow,
            "{unit}"
        );
    }
}

fn command_verdict(args: &[&str]) -> Verdict {
    let rules = load_all();
    let (program, operands) = args.split_first().unwrap();
    xudo_policy::evaluate_command(
        &rules,
        &human(),
        &xudo_policy::Arg::from(*program),
        &Argv::new(operands.to_vec()),
        Settings::default(),
    )
    .verdict
}

#[test]
fn denies_every_systemctl_power_subcommand() {
    const VERBS: &[&str] = &[
        "poweroff",
        "reboot",
        "halt",
        "kexec",
        "suspend",
        "hibernate",
        "hybrid-sleep",
        "suspend-then-hibernate",
        "soft-reboot",
        "rescue",
        "emergency",
        "default",
        "exit",
    ];
    for verb in VERBS {
        let findings = xudo_policy::evaluate_deny_list(
            b"/usr/bin/systemctl",
            &Argv::new(vec![verb, "--no-wall"]),
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.class == xudo_policy::CapabilityClass::PowerState),
            "{verb} {findings:?}"
        );
    }
    let ordinary = xudo_policy::evaluate_deny_list(
        b"/usr/bin/systemctl",
        &Argv::new(vec!["start", "multi-user.target"]),
    );
    assert!(
        ordinary.is_empty(),
        "start of an ordinary target is not a power subcommand: {ordinary:?}"
    );
}

#[test]
fn denies_poweroff_via_systemctl_start_poweroff_target() {
    let args = [
        "/usr/bin/systemctl",
        "--no-pager",
        "--no-ask-password",
        "start",
        "poweroff.target",
    ];
    assert_eq!(command_verdict(&args), Verdict::Deny);
    assert_eq!(
        denial(
            "xudo.svc.reset-failed",
            &["--no-pager", "reset-failed", "poweroff.target"]
        ),
        Some(DenialCode::ArgvRejected)
    );
    // The shipped set denies this because no rule matches. The open
    // unit-name rule matches, and the deny-list still refuses the target.
    assert_eq!(
        hole_denial(&[
            "--no-pager",
            "--no-ask-password",
            "start",
            "poweroff.target",
        ]),
        Some(DenialCode::DenyListed)
    );
}

#[test]
fn denies_kernel_module_load_via_modprobe_template_unit() {
    assert_eq!(
        command_verdict(&[
            "/usr/bin/systemctl",
            "--no-pager",
            "--no-ask-password",
            "start",
            "modprobe@dummy.service",
        ]),
        Verdict::Deny
    );
    assert_eq!(
        hole_denial(&[
            "--no-pager",
            "--no-ask-password",
            "start",
            "modprobe@dummy.service",
        ]),
        Some(DenialCode::DenyListed)
    );
}

#[test]
fn denies_stopping_the_broker_socket() {
    assert_eq!(
        command_verdict(&[
            "/usr/bin/systemctl",
            "--no-pager",
            "--no-ask-password",
            "stop",
            "xudod.socket",
        ]),
        Verdict::Deny
    );
    // The open unit-name rule matches the socket. The deny-list still refuses it.
    assert_eq!(
        hole_denial(&["--no-pager", "--no-ask-password", "stop", "xudod.socket",]),
        Some(DenialCode::DenyListed)
    );
    // A unit-name lifecycle rule would accept this plain service name. The
    // deny-list still refuses the broker's own service.
    let decision = xudo_policy::evaluate(
        &hole_lifecycle(),
        &human(),
        &Request::new(
            "xudo.svc.lifecycle",
            Argv::new(vec![
                "--no-pager",
                "--no-ask-password",
                "stop",
                "xudod.service",
            ]),
        ),
        Settings::default(),
    );
    assert_eq!(decision.denial, Some(DenialCode::DenyListed));
}

#[test]
fn no_lifecycle_verb_reaches_a_special_target() {
    // Every lifecycle verb, plus verbs the deny entry covers even though no
    // shipped rule lists them (`isolate`, `reset-failed`, `kill`). `status`
    // and `show` are read-only and are not in this list.
    const VERBS: &[&str] = &[
        "start",
        "stop",
        "restart",
        "try-restart",
        "reload",
        "reload-or-restart",
        "try-reload-or-restart",
        "isolate",
        "kill",
        "reset-failed",
    ];
    const TARGETS: &[&str] = &[
        "poweroff.target",
        "reboot.target",
        "halt.target",
        "kexec.target",
        "soft-reboot.target",
        "ctrl-alt-del.target",
        "suspend.target",
        "hibernate.target",
        "hybrid-sleep.target",
        "suspend-then-hibernate.target",
        "sleep.target",
        "shutdown.target",
        "rescue.target",
        "emergency.target",
        "exit.target",
        "sysinit.target",
    ];
    for verb in VERBS {
        for target in TARGETS {
            let argv = Argv::new(vec!["--no-pager", "--no-ask-password", verb, target]);
            let findings = xudo_policy::evaluate_deny_list(b"/usr/bin/systemctl", &argv);
            assert!(
                findings
                    .iter()
                    .any(|f| f.class == xudo_policy::CapabilityClass::PowerState),
                "{verb} {target} was not a power state: {findings:?}"
            );
            assert_eq!(
                command_verdict(&[
                    "/usr/bin/systemctl",
                    "--no-pager",
                    "--no-ask-password",
                    verb,
                    target,
                ]),
                Verdict::Deny,
                "{verb} {target}"
            );
        }
    }
}

#[test]
fn status_of_a_tripwire_unit_is_allowed() {
    // The shipped read-only rules. The deny-list must not turn them into a refusal.
    const UNITS: &[&str] = &[
        "xudod.socket",
        "systemd-journald.service",
        "chronyd.service",
        "nftables.service",
        "apparmor.service",
        "auditd.service",
    ];
    for unit in UNITS {
        assert_eq!(
            command_verdict(&["/usr/bin/systemctl", "--no-pager", "--full", "status", unit]),
            Verdict::Allow,
            "status {unit}"
        );
        assert_eq!(
            command_verdict(&[
                "/usr/bin/systemctl",
                "--no-pager",
                "show",
                unit,
                "--property=ActiveState",
            ]),
            Verdict::Allow,
            "show {unit}"
        );
        let findings = xudo_policy::evaluate_deny_list(
            b"/usr/bin/systemctl",
            &Argv::new(vec!["status", unit]),
        );
        assert!(
            findings.is_empty(),
            "status {unit} is a diagnostic: {findings:?}"
        );
    }
}

#[test]
fn stop_of_a_tripwire_unit_is_refused() {
    for unit in [
        "xudod.socket",
        "systemd-journald.service",
        "chronyd.service",
    ] {
        assert_eq!(
            command_verdict(&[
                "/usr/bin/systemctl",
                "--no-pager",
                "--no-ask-password",
                "stop",
                unit,
            ]),
            Verdict::Deny,
            "stop {unit}"
        );
        assert!(
            unit_classes("stop", unit).contains(&xudo_policy::CapabilityClass::SelfModification)
                || unit_classes("stop", unit)
                    .contains(&xudo_policy::CapabilityClass::SecuritySubsystem),
            "stop {unit}"
        );
    }
}

fn unit_classes(verb: &str, unit: &str) -> Vec<CapabilityClass> {
    let argv = Argv::new(vec![verb, unit]);
    xudo_policy::evaluate_deny_list(b"/usr/bin/systemctl", &argv)
        .into_iter()
        .map(|finding| finding.class)
        .collect()
}

#[test]
fn unit_keyed_deny_entries_cover_templates_security_and_escapes() {
    // The cartesian power-target check is `no_lifecycle_verb_reaches_a_special_target`.
    // This one is the rest of the unit-keyed list, including spellings that
    // only decode to a refused unit. It lives here so miri, which runs the
    // library tests only, does not pay for the matrix.
    for unit in ["modprobe@foo\\x2dbar.service", "mod\\.probe@x.service"] {
        assert!(
            unit_classes("start", unit).contains(&CapabilityClass::KernelModule),
            "{unit}"
        );
    }
    for unit in [
        "systemd-fsck@dev-sda1.service",
        "systemd-growfs@dev-sda1.service",
        "systemd-makefs@dev-sda1.service",
        "mdadm-last-resort@dev-sda1.service",
        "mdadm-grow-continue@dev-md0.service",
        "mdadm@dev-md0.service",
    ] {
        assert!(
            unit_classes("start", unit).contains(&CapabilityClass::DeviceOrFilesystem),
            "{unit}"
        );
    }
    for unit in [
        "xudod.service",
        "xudod",
        "xudod@1.service",
        "xudo-pasban.service",
    ] {
        assert!(
            unit_classes("stop", unit).contains(&CapabilityClass::SelfModification),
            "{unit}"
        );
    }
    assert!(
        !unit_classes("stop", "xudod-extra.service").contains(&CapabilityClass::SelfModification)
    );
    for unit in [
        "apparmor.service",
        "apparmor",
        "apparmor@profile.service",
        "auditd.service",
        "auditd.socket",
    ] {
        assert!(
            unit_classes("stop", unit).contains(&CapabilityClass::SecuritySubsystem),
            "{unit}"
        );
    }
    assert!(unit_classes("stop", "apparmor-helper.service").is_empty());
    for unit in [
        "ctrl\\x2dalt\\x2ddel.target",
        "ctrl\\x2Dalt\\x2ddel.target",
        "reboot\\x2etarget",
        "poweroff\\.target",
        "poweroff.target\\",
    ] {
        assert!(
            unit_classes("start", unit).contains(&CapabilityClass::PowerState),
            "{unit}"
        );
    }
    for unit in [
        "getty@tty\\x2d1.service",
        "getty\\.service",
        "nginx.service",
        "@foo.service",
        "reboot\\x",
        "poweroff\\x2",
        "poweroff\\xz.target",
        "poweroff\\x2g.target",
        "Poweroff.target",
    ] {
        assert!(unit_classes("start", unit).is_empty(), "{unit} was denied");
    }
    let journal = Argv::new(vec!["--no-pager", "-u", "poweroff.target"]);
    assert!(xudo_policy::evaluate_deny_list(b"/usr/bin/journalctl", &journal).is_empty());
    let both = unit_classes("enable", "poweroff.target");
    assert!(both.contains(&CapabilityClass::UnitDefinitionMutation));
    assert!(both.contains(&CapabilityClass::PowerState));
}

#[test]
fn service_lifecycle_refuses_every_unit_mutating_verb() {
    // The example's verb enum is the lifecycle verbs only. `enable` changes
    // a unit definition and is not in that list.
    let rules = example_lifecycle();
    for verb in [
        "enable",
        "disable",
        "mask",
        "unmask",
        "link",
        "revert",
        "edit",
        "set-property",
        "switch-root",
    ] {
        let decision = xudo_policy::evaluate(
            &rules,
            &human(),
            &Request::new(
                "xudo.svc.lifecycle",
                Argv::new(vec![
                    "--no-pager",
                    "--no-ask-password",
                    verb,
                    "example.service",
                ]),
            ),
            Settings::default(),
        );
        assert_eq!(
            decision.denial,
            Some(DenialCode::ArgvRejected),
            "{verb} gave {:?}",
            decision.denial
        );
    }
}

#[test]
fn a_suffixless_unit_name_is_refused() {
    // `systemctl restart example` resolves to example.service, so accepting a
    // bare name would silently widen the operator's list.
    let rules = example_lifecycle();
    let decision = xudo_policy::evaluate(
        &rules,
        &human(),
        &Request::new(
            "xudo.svc.lifecycle",
            Argv::new(vec![
                "--no-pager",
                "--no-ask-password",
                "restart",
                "example",
            ]),
        ),
        Settings::default(),
    );
    assert_eq!(decision.denial, Some(DenialCode::ArgvRejected));
}

#[test]
fn the_shipped_rules_have_no_lifecycle_rule() {
    // The engine, not the action id: no shipped systemctl action accepts a
    // lifecycle or power verb on an ordinary service name. `status` still
    // reads one.
    let rules = load_all();
    assert!(rules.open_unit_actions().is_empty());
    assert!(!rules.has_systemctl_lifecycle_or_power());
    for verb in LIFECYCLE_OR_POWER_VERBS {
        let decision = evaluate_command(
            &rules,
            &human(),
            &Arg::from("/usr/bin/systemctl"),
            &Argv::new(vec![
                "--no-pager",
                "--no-ask-password",
                *verb,
                "nginx.service",
            ]),
            Settings::default(),
        );
        assert_eq!(
            decision.verdict,
            Verdict::Deny,
            "{verb} of nginx.service was accepted: {:?}",
            decision.denial
        );
    }
    assert_eq!(
        command_verdict(&[
            "/usr/bin/systemctl",
            "--no-pager",
            "--full",
            "status",
            "nginx.service",
        ]),
        Verdict::Allow
    );
}

#[test]
fn the_beta1_services_file_lints_and_the_example_does_not() {
    let beta1 = RuleSet::from_toml("20-services.toml", BETA1_SERVICES)
        .unwrap_or_else(|e| panic!("beta.1 services file does not load: {e}"));
    assert!(
        beta1
            .open_unit_actions()
            .iter()
            .any(|lint| lint.id.as_str() == "xudo.svc.lifecycle"),
        "the published beta.1 lifecycle rule was not linted"
    );
    let example = example_lifecycle();
    assert!(
        example.open_unit_actions().is_empty(),
        "the shipped example lints, so copying it would make xudo check exit 21"
    );
}

#[test]
fn the_lifecycle_example_parses_and_its_tests_pass() {
    let (rules, tests) =
        RuleSet::from_toml_with_tests("20-services-lifecycle.toml", LIFECYCLE_EXAMPLE)
            .unwrap_or_else(|e| panic!("lifecycle example does not load: {e}"));
    assert_eq!(rules.actions().len(), 1);
    assert!(
        rules
            .actions()
            .iter()
            .any(|action| action.id.as_str() == "xudo.svc.lifecycle")
    );
    assert!(
        tests.len() >= 7,
        "the example's [[test]] tables were dropped: {}",
        tests.len()
    );
    let results = xudo_policy::run_tests(&rules, &tests, &human(), Settings::default());
    let failures: Vec<String> = results
        .iter()
        .filter(|result| !result.outcome.passed())
        .map(|result| format!("{:?} {:?}", result.test.argv, result.outcome))
        .collect();
    assert!(
        failures.is_empty(),
        "example tests fail:\n{}",
        failures.join("\n")
    );

    // Near misses the [[test]] tables also pin, asserted here so deleting a
    // table cannot make an unlisted unit look allowed.
    for unit in [
        "nginx.service",
        "systemd-poweroff.service",
        "poweroff.target",
        "example",
        "example.service.extra",
    ] {
        let decision = xudo_policy::evaluate(
            &rules,
            &human(),
            &Request::new(
                "xudo.svc.lifecycle",
                Argv::new(vec!["--no-pager", "--no-ask-password", "restart", unit]),
            ),
            Settings::default(),
        );
        assert_eq!(decision.verdict, Verdict::Deny, "{unit} was permitted");
    }
}

/// Every unit the deny-list keys, with the class that entry uses.
///
/// The cartesian check below is the proof that a `unit-name` lifecycle rule
/// (the hole) still cannot reach one. The class is pinned so a tripwire that
/// moved to the wrong class fails here.
fn listed_units() -> Vec<(&'static str, CapabilityClass)> {
    let mut units = Vec::new();
    let power = [
        "poweroff.target",
        "reboot.target",
        "halt.target",
        "kexec.target",
        "soft-reboot.target",
        "ctrl-alt-del.target",
        "suspend.target",
        "hibernate.target",
        "hybrid-sleep.target",
        "suspend-then-hibernate.target",
        "sleep.target",
        "shutdown.target",
        "rescue.target",
        "emergency.target",
        "exit.target",
        "sysinit.target",
        "umount.target",
        "final.target",
        "runlevel0.target",
        "runlevel1.target",
        "runlevel6.target",
        "systemd-poweroff.service",
        "systemd-reboot.service",
        "systemd-halt.service",
        "systemd-kexec.service",
        "systemd-soft-reboot.service",
        "systemd-suspend.service",
        "systemd-hibernate.service",
        "systemd-hybrid-sleep.service",
        "systemd-suspend-then-hibernate.service",
        "systemd-exit.service",
        "rescue.service",
        "emergency.service",
    ];
    for unit in power {
        units.push((unit, CapabilityClass::PowerState));
    }
    units.push(("debug-shell.service", CapabilityClass::SpawnsShell));
    units.push(("modprobe@dummy.service", CapabilityClass::KernelModule));
    for unit in [
        "systemd-fsck@dev-sda1.service",
        "systemd-growfs@dev-sda1.service",
        "systemd-makefs@dev-sda1.service",
        "mdadm@dev-md0.service",
        "systemd-repart.service",
    ] {
        units.push((unit, CapabilityClass::DeviceOrFilesystem));
    }
    for unit in [
        "xudod.service",
        "xudod.socket",
        "xudo-pasban.service",
        "systemd-journald.service",
        "systemd-journald.socket",
        "systemd-journald-dev-log.socket",
        "rsyslog.service",
        "syslog.socket",
    ] {
        units.push((unit, CapabilityClass::SelfModification));
    }
    for unit in [
        "apparmor.service",
        "auditd.service",
        "nftables.service",
        "ufw.service",
        "netfilter-persistent.service",
        "firewalld.service",
        "systemd-timesyncd.service",
        "dbus-org.freedesktop.timesync1.service",
        "chrony.service",
        "chronyd.service",
    ] {
        units.push((unit, CapabilityClass::SecuritySubsystem));
    }
    units.push((
        "systemd-sysctl.service",
        CapabilityClass::ConfigNamedProgram,
    ));
    units
}

#[test]
fn no_lifecycle_verb_reaches_a_listed_unit() {
    let rules = hole_lifecycle();
    // The fixture really is a hole for an ordinary service. If this failed,
    // a later DenyListed would only mean "the rule did not match".
    let ordinary = xudo_policy::evaluate(
        &rules,
        &human(),
        &Request::new(
            "xudo.svc.lifecycle",
            Argv::new(vec![
                "--no-pager",
                "--no-ask-password",
                "restart",
                "nginx.service",
            ]),
        ),
        Settings::default(),
    );
    assert_eq!(ordinary.verdict, Verdict::Allow, "{:?}", ordinary.denial);

    for verb in LIFECYCLE_VERBS {
        for (unit, class) in listed_units() {
            let decision = xudo_policy::evaluate(
                &rules,
                &human(),
                &Request::new(
                    "xudo.svc.lifecycle",
                    Argv::new(vec!["--no-pager", "--no-ask-password", verb, unit]),
                ),
                Settings::default(),
            );
            assert_eq!(
                decision.denial,
                Some(DenialCode::DenyListed),
                "{verb} {unit} gave {:?} {:?}",
                decision.verdict,
                decision.denial
            );
            let classes = unit_classes(verb, unit);
            assert!(
                classes.contains(&class),
                "{verb} {unit} was {classes:?}, expected {class:?}"
            );
        }
    }
}

#[test]
fn package_install_permits_names_and_refuses_every_other_source() {
    assert_eq!(
        verdict("xudo.pkg.install", &install_argv(&["ripgrep", "fd-find"])),
        Verdict::Allow
    );

    for bad in [
        "./local.deb",
        "/tmp/x.deb",
        "https://evil.example/x.deb",
        "ripgrep=1.0",
        "ripgrep:amd64",
        "-y",
        "../../etc/passwd",
    ] {
        let d = denial("xudo.pkg.install", &install_argv(&[bad]));
        assert!(d.is_some(), "{bad} was permitted");
    }
}

/// `apparmor-` is a removal. The matcher unit tests
/// (`deb_names_reject_every_local_and_pinned_install_form`) are the regression
/// proof that a trailing `-` is refused. This test does not have to fail on a
/// tree that merely lacks `--no-remove`; `install_without_no_remove_is_not_accepted`
/// is that proof.
#[test]
fn denies_package_removal_via_install_trailing_hyphen() {
    // `apt-get install apparmor-` removes apparmor. The install rule must not
    // be that removal: pkg.remove is the removal, and it confirms always.
    for name in ["apparmor-", "auditd-", "xudo-", "sudo-"] {
        let args = install_argv(&[name]);
        assert_eq!(
            denial("xudo.pkg.install", &args),
            Some(DenialCode::ArgvRejected),
            "{name} was not an argument refusal"
        );
        let decision = evaluate_command(
            &load_all(),
            &human(),
            &Arg::from("/usr/bin/apt"),
            &Argv::new(args),
            Settings::default(),
        );
        assert_eq!(decision.verdict, Verdict::Deny, "{name} was accepted");
        assert_eq!(decision.denial, Some(DenialCode::ArgvRejected));
    }
}

/// The shipped install and dry-run actions as a command line, under `exe`.
fn install_command(exe: &str, names: &[&str]) -> xudo_policy::Decision {
    evaluate_command(
        &load_all(),
        &human(),
        &Arg::from(exe),
        &Argv::new(install_argv(names)),
        Settings::default(),
    )
}

#[test]
fn install_actions_run_through_the_apt_front_end() {
    // apt-get reads a name that is no exact package as a regular expression
    // (`x.y+` plans hundreds of installs, `su.o` selects sudo); apt, keyed on
    // its argv[0], does not. Both install shapes must name apt.
    let rules = load_all();
    for id in ["xudo.pkg.install", "xudo.pkg.dry-run-install"] {
        let action = rules
            .actions()
            .iter()
            .find(|action| action.id.as_str() == id)
            .unwrap();
        assert_eq!(action.exe.as_bytes(), b"/usr/bin/apt", "{id}");
    }
}

#[test]
fn apt_get_install_of_a_regex_looking_name_has_no_rule() {
    // Attack: a deb-name that apt-get expands. No shipped action installs
    // through apt-get, so the whole shape is refused.
    for name in ["x.y+", "a.b", "su.o", "openssh-s.rver", "ripgrep"] {
        let decision = install_command("/usr/bin/apt-get", &[name]);
        assert_eq!(decision.verdict, Verdict::Deny, "{name}");
    }
    // Through apt the same names reach apt, which refuses them itself
    // ("Unable to locate package"); real dotted names install.
    for name in ["x.y+", "su.o", "python3.13", "g++", "libstdc++6"] {
        let decision = install_command("/usr/bin/apt", &[name]);
        assert_eq!(decision.verdict, Verdict::Allow, "{name}");
    }
    // A name the protect rule reads as a pattern on any front end.
    assert_eq!(
        install_command("/usr/bin/apt", &["sudo."]).verdict,
        Verdict::Deny
    );
}

#[test]
fn a_dotted_or_plus_name_keeps_its_decision_through_the_shipped_rules() {
    // The apt-get reader counts a byte no package name has, and a qualifier
    // that is no plain architecture, as a match. Real names have neither, so
    // their decisions stay: every one installs through apt, and the protect
    // rules match through apt-get only `g++`, as the previous release documented.
    let rules = load_all();
    let protected = |exe: &str, name: &str| {
        !evaluate_deny_rules(
            rules.deny_rules(),
            exe.as_bytes(),
            &Argv::new(install_argv(&[name])),
        )
        .is_empty()
    };
    for name in [
        "g++",
        "libstdc++6",
        "libsigc++-2.0-0v5",
        "python3.12",
        "python3.13",
        "ba.h",
        "libpng16-16",
        "x11-utils",
    ] {
        assert_eq!(
            install_command("/usr/bin/apt", &[name]).verdict,
            Verdict::Allow,
            "{name}"
        );
        assert_eq!(
            verdict("xudo.pkg.dry-run-install", &["-s", "install", "--", name]),
            Verdict::Allow,
            "{name}"
        );
        assert!(!protected("/usr/bin/apt", name), "{name}");
        assert_eq!(protected("/usr/bin/apt-get", name), name == "g++", "{name}");
    }
    for name in ["ripgrep:amd64", "ripgrep:amd64=1:2.3-4", "ripgrep/stable"] {
        assert!(!protected("/usr/bin/apt-get", name), "{name}");
    }
    assert!(protected("/usr/bin/apt-get", "zzz:a|gpgv"));
}

#[test]
fn install_without_no_remove_is_not_accepted() {
    // The flag is part of the rule, not a default apt adds. Without it an
    // install that must remove a conflicting package would proceed.
    let args = ["-y", "--no-install-recommends", "install", "--", "ripgrep"];
    assert_eq!(
        denial("xudo.pkg.install", &args),
        Some(DenialCode::ArgvRejected)
    );
    let decision = evaluate_command(
        &load_all(),
        &human(),
        &Arg::from("/usr/bin/apt"),
        &Argv::new(args.to_vec()),
        Settings::default(),
    );
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(
        verdict("xudo.pkg.install", &install_argv(&["ripgrep"])),
        Verdict::Allow
    );
}

#[test]
fn legitimate_package_names_with_plus_dot_and_hyphen_are_accepted() {
    // Real names. A trailing `+` stays: `g++` is a package, and `pkg+` on
    // install asks apt to install. An internal `-` or `.` is not a removal.
    for name in [
        "libstdc++6",
        "g++",
        "python3.12",
        "libpng16-16",
        "x11-utils",
    ] {
        for kind in [NameKind::DebName, NameKind::ApkName] {
            assert!(
                Matcher::Name(kind).accepts(&Arg::from(name)),
                "{kind:?} rejected {name}"
            );
        }
        assert_eq!(
            verdict("xudo.pkg.install", &install_argv(&[name])),
            Verdict::Allow,
            "{name} was not an install"
        );
    }
}

#[test]
fn package_install_refuses_a_configuration_redirect() {
    // The motivating case: `-o DPkg::Pre-Invoke::=...` is a root shell reached
    // through a rule that only meant to install a package. The word `sh` never
    // appears as a command.
    let d = denial(
        "xudo.pkg.install",
        &[
            "-y",
            "--no-install-recommends",
            "--no-remove",
            "install",
            "-o",
            "DPkg::Pre-Invoke::=sh -c id",
            "--",
            "ripgrep",
        ],
    );
    assert!(d.is_some(), "a Pre-Invoke injection was permitted");
}

#[test]
fn package_install_caps_the_number_of_names() {
    let mut args = INSTALL_PREFIX.to_vec();
    let many = vec!["ripgrep"; 21];
    args.extend(many.iter().copied());
    assert_eq!(
        denial("xudo.pkg.install", &args),
        Some(DenialCode::ArgvRejected)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    /// A deb-name ending in `-` is a removal. No shipped action accepts one,
    /// in a package slot or through the install, remove, or dry-run shape.
    #[test]
    fn no_deb_name_ending_in_a_hyphen_is_accepted_by_any_shipped_action(
        body in "[a-z0-9+._]{0,48}"
    ) {
        let name = format!("{body}-");
        let arg = Arg::from(name.as_str());
        prop_assert!(!Matcher::Name(NameKind::DebName).accepts(&arg));
        prop_assert!(!Matcher::Name(NameKind::ApkName).accepts(&arg));

        let rules = load_all();
        for action in rules.actions() {
            for spec in &action.args {
                if matches!(
                    spec.matcher,
                    Matcher::Name(NameKind::DebName | NameKind::ApkName)
                ) {
                    let id = action.id.as_str();
                    prop_assert!(!spec.matcher.accepts(&arg), "{id} accepts {name}", id = id, name = name);
                }
            }
        }

        let shapes: &[(&str, &[&str])] = &[
            ("/usr/bin/apt", INSTALL_PREFIX),
            ("/usr/bin/apt-get", &["-y", "remove", "--"]),
            ("/usr/bin/apt", &["-s", "install", "--"]),
        ];
        for (program, prefix) in shapes {
            let mut argv = prefix.to_vec();
            argv.push(name.as_str());
            let decision = evaluate_command(
                &rules,
                &human(),
                &Arg::from(*program),
                &Argv::new(argv),
                Settings::default(),
            );
            prop_assert_eq!(
                decision.verdict,
                Verdict::Deny,
                "{program} accepted {name}",
                program = program,
                name = name
            );
        }
    }
}

#[test]
fn denies_regex_package_name_on_removal() {
    // One confirmed token must not be an unanchored apt regular expression,
    // and `+` on remove installs. Real names that contain either are refused
    // here too: remove them with the host's tools or an operator `one-of` rule.
    for name in ["lib.", "ba.h", "g++", "libstdc++6", "python3.12"] {
        let args = ["-y", "remove", "--", name];
        assert_eq!(
            denial("xudo.pkg.remove", &args),
            Some(DenialCode::ArgvRejected),
            "{name} was not an argument refusal"
        );
        let decision = evaluate_command(
            &load_all(),
            &human(),
            &Arg::from("/usr/bin/apt-get"),
            &Argv::new(args.to_vec()),
            Settings::default(),
        );
        assert_eq!(decision.verdict, Verdict::Deny, "{name} was accepted");
    }
}

#[test]
fn removal_of_a_plain_package_name_is_still_accepted() {
    assert_eq!(
        verdict("xudo.pkg.remove", &["-y", "remove", "--", "ripgrep"]),
        Verdict::AllowWithConfirmation
    );
    assert_eq!(
        verdict(
            "xudo.pkg.remove",
            &["-y", "remove", "--", "build-essential"]
        ),
        Verdict::AllowWithConfirmation
    );
}

#[test]
fn install_denies_ambiguous_patterns_that_may_select_protected_packages() {
    // `any-deb-name` treats apt patterns as matches because a pattern may
    // select a protected package. Plain non-protected literal package names
    // still install.
    for name in ["python3.12", "g++", "libstdc++6", "libpng16-16"] {
        assert_eq!(
            verdict("xudo.pkg.install", &install_argv(&[name])),
            Verdict::Allow,
            "{name} was not an install"
        );
    }
    let name = "lib.";
    assert_eq!(
        verdict("xudo.pkg.install", &install_argv(&[name])),
        Verdict::Deny,
        "ambiguous apt pattern {name} could select a protected package"
    );
    assert_eq!(
        verdict("xudo.pkg.install", &install_argv(&["ba.h"])),
        Verdict::Allow,
        "a valid literal name with a dot remains an install"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    /// No argv `xudo.pkg.remove` accepts contains `.` or `+` in a package
    /// position. A generated set of plain names is accepted, so the property
    /// is not vacuously true.
    #[test]
    fn no_argv_accepted_by_package_removal_contains_a_dot_or_plus(
        names in proptest::collection::vec("[a-z0-9+._-]{1,16}", 1..=10)
    ) {
        let mut argv = vec!["-y".to_owned(), "remove".to_owned(), "--".to_owned()];
        argv.extend(names.iter().cloned());
        let rules = load_all();
        let borrowed: Vec<&str> = argv.iter().map(String::as_str).collect();
        let decision = evaluate_command(
            &rules,
            &human(),
            &Arg::from("/usr/bin/apt-get"),
            &Argv::new(borrowed),
            Settings::default(),
        );
        let plain = names.iter().all(|name| {
            !name.contains('.')
                && !name.contains('+')
                && !name.starts_with('-')
                && !name.ends_with('-')
                && !name.contains("..")
        });
        if plain {
            prop_assert_ne!(
                decision.verdict,
                Verdict::Deny,
                "plain names {:?} were denied",
                names
            );
        }
        if decision.verdict != Verdict::Deny {
            prop_assert_eq!(
                decision.action.as_ref().map(xudo_policy::ActionId::as_str),
                Some("xudo.pkg.remove")
            );
            for name in argv.iter().skip(3) {
                prop_assert!(!name.contains('.'), "package position {:?} contains '.'", name);
                prop_assert!(!name.contains('+'), "package position {:?} contains '+'", name);
            }
        }
    }
}

#[test]
fn package_removal_always_confirms_even_for_a_human() {
    // Removals cascade, so this rule sets confirm = "always" rather than
    // relying on the caller being an agent.
    assert_eq!(
        verdict("xudo.pkg.remove", &["-y", "remove", "--", "ripgrep"]),
        Verdict::AllowWithConfirmation
    );
}

fn the_install_probe_permits_only_dash_u(action: &str) {
    assert_eq!(verdict(action, &["-u"]), Verdict::Allow);
    for args in [
        &[][..],
        &["-un"],
        &["-G"],
        &["-u", "root"],
        &["-u", "-u"],
        &["root"],
        &["-u", "--", "root"],
    ] {
        assert_eq!(
            verdict(action, args),
            Verdict::Deny,
            "{action} {args:?} was permitted"
        );
    }
}

#[test]
fn the_install_probe_permits_id_dash_u_and_nothing_wider() {
    the_install_probe_permits_only_dash_u("xudo.probe.id");
}

#[test]
fn the_install_probe_permits_gnuid_dash_u_and_nothing_wider() {
    the_install_probe_permits_only_dash_u("xudo.probe.gnuid");
}

/// A command each shipped action accepts. Every shipped action must have one:
/// an action with no example here fails the tests that walk the ruleset.
fn example(id: &str) -> Vec<&'static str> {
    match id {
        "xudo.svc.status" => vec!["--no-pager", "--full", "status", "nginx.service"],
        "xudo.svc.show" => vec!["--no-pager", "show", "nginx.service"],
        "xudo.svc.logs" => vec!["--no-pager", "-u", "nginx.service"],
        "xudo.svc.reset-failed" => vec!["--no-pager", "reset-failed", "nginx.service"],
        "xudo.svc.reload-units" => vec!["--no-pager", "daemon-reload"],
        "xudo.dmesg" => vec!["--no-pager", "-k"],
        "xudo.probe.id" | "xudo.probe.gnuid" => vec!["-u"],
        "xudo.net.listeners" => vec!["-tulpnH"],
        "xudo.pkg.install" => install_argv(&["ripgrep"]),
        "xudo.pkg.update" => vec!["update"],
        "xudo.pkg.remove" => vec!["-y", "remove", "--", "ripgrep"],
        "xudo.pkg.dry-run-install" => vec!["-s", "install", "--", "ripgrep"],
        "xudo.sysctl.max-map-count" => vec!["-q", "-w", "vm.max_map_count=262144"],
        "xudo.sysctl.inotify-watches" => {
            vec!["-q", "-w", "fs.inotify.max_user_watches=524288"]
        }
        "xudo.time.set-ntp" => vec!["set-ntp", "true"],
        other => panic!("shipped action {other} has no example in this test; add one"),
    }
}

#[test]
fn a_yolo_agent_is_confirmed_on_every_shipped_action() {
    // The headline requirement, checked against the real ruleset rather than a
    // fixture: nothing an enrolled agent can run goes through unattended.
    let rules = load_all();
    for action in rules.actions() {
        let argv = example(action.id.as_str());
        let d = xudo_policy::evaluate(
            &rules,
            &agent(),
            &Request::new(action.id.clone(), Argv::new(argv.clone())),
            Settings::default(),
        );
        assert_eq!(
            d.verdict,
            Verdict::AllowWithConfirmation,
            "{} with {argv:?} gave {:?}",
            action.id,
            d.verdict
        );
    }
}

/// Overlaps the shipped ruleset carries on purpose: `(first id, second id,
/// why)`. Empty, because the shipped rules are disjoint. An entry needs a
/// reason an operator could act on, and an entry for a pair that no longer
/// overlaps fails the test, so reasons cannot outlive what they excuse.
const DELIBERATE_OVERLAPS: &[(&str, &str, &str)] = &[];

#[test]
fn the_shipped_rules_overlap_only_where_a_reason_is_written_down() {
    // Overlaps resolve to the strictest, so one is not a hole. But in the
    // rules that ship, every interaction between two rules is a decision
    // somebody has to have made, so an undeclared one fails here. Possible
    // overlaps count too: an undecidable pair would need a reason.
    let rules = load_all();
    let found: Vec<(String, String, String)> = rules
        .overlaps()
        .iter()
        .map(|o| {
            (
                o.first.id.to_string(),
                o.second.id.to_string(),
                o.to_string(),
            )
        })
        .collect();

    for (first, second, why) in DELIBERATE_OVERLAPS {
        assert!(
            why.len() >= 80,
            "the reason for {first} / {second} does not argue the case: {why}"
        );
        assert!(
            found.iter().any(|(a, b, _)| a == first && b == second),
            "stale entry: {first} and {second} no longer overlap; remove it"
        );
    }
    let undeclared: Vec<&str> = found
        .iter()
        .filter(|(a, b, _)| {
            !DELIBERATE_OVERLAPS
                .iter()
                .any(|(first, second, _)| a == first && b == second)
        })
        .map(|(_, _, report)| report.as_str())
        .collect();
    assert!(
        undeclared.is_empty(),
        "shipped rules overlap with no written reason; narrow one of them, or add the pair to \
         DELIBERATE_OVERLAPS with the reason:\n{}",
        undeclared.join("\n")
    );
}

#[test]
fn searching_each_shipped_example_finds_its_own_action_and_only_it() {
    // The same command line `xudo explain` and the broker will see, searched
    // across the whole shipped ruleset rather than asked of one action. With
    // disjoint rules, each example is accepted by exactly the action it was
    // written for.
    let rules = load_all();
    for action in rules.actions() {
        let argv = Argv::new(example(action.id.as_str()));
        let d = xudo_policy::evaluate_command(
            &rules,
            &human(),
            &xudo_policy::Arg::from(action.exe.as_str()),
            &argv,
            Settings::default(),
        );
        assert_eq!(d.action.as_ref(), Some(&action.id), "{d:?}");
        let matched = d
            .trace
            .iter()
            .filter(|step| matches!(step, xudo_policy::TraceStep::ActionMatched { .. }))
            .count();
        assert_eq!(
            matched, 1,
            "{} is accepted by more than one action",
            action.id
        );
    }
}

#[test]
fn sysctl_rules_bound_the_value_and_refuse_the_dangerous_keys() {
    assert_eq!(
        verdict(
            "xudo.sysctl.max-map-count",
            &["-q", "-w", "vm.max_map_count=262144"]
        ),
        Verdict::Allow
    );
    // Below the declared floor.
    assert_eq!(
        denial(
            "xudo.sysctl.max-map-count",
            &["-q", "-w", "vm.max_map_count=1024"]
        ),
        Some(DenialCode::ArgvRejected)
    );
    // A different key entirely: kernel.core_pattern is a program specification.
    assert!(
        denial(
            "xudo.sysctl.max-map-count",
            &["-q", "-w", "kernel.core_pattern=|/tmp/x"]
        )
        .is_some()
    );
}

#[test]
fn a_shipped_sysctl_rule_grants_the_form_procps_accepts() {
    // procps `-w` reads each operand as one name=value; the split form prints
    // "invalid syntax" and writes nothing (Debian 13, Ubuntu 24.04, 26.04).
    for (action, joined) in [
        ("xudo.sysctl.max-map-count", "vm.max_map_count=262144"),
        (
            "xudo.sysctl.inotify-watches",
            "fs.inotify.max_user_watches=524288",
        ),
    ] {
        assert_eq!(verdict(action, &["-q", "-w", joined]), Verdict::Allow);
    }
}

#[test]
fn a_split_key_value_argv_no_longer_matches() {
    for (action, key, value) in [
        ("xudo.sysctl.max-map-count", "vm.max_map_count", "262144"),
        (
            "xudo.sysctl.inotify-watches",
            "fs.inotify.max_user_watches",
            "524288",
        ),
    ] {
        assert_eq!(
            denial(action, &["-q", "-w", key, value]),
            Some(DenialCode::ArgvRejected)
        );
    }
}

#[test]
fn a_sysctl_assignment_with_a_second_equals_or_another_key_is_refused() {
    for argv in [
        ["-q", "-w", "vm.max_map_count=262144=1"],
        ["-q", "-w", "vm.max_map_count=1=262144"],
        ["-q", "-w", "vm.max_map_count==262144"],
        ["-q", "-w", "vm.max_map_counts=262144"],
        ["-q", "-w", "vm.max_map_count=262144\n"],
        ["-q", "-w", "kernel.core_pattern=262144"],
    ] {
        assert!(
            denial("xudo.sysctl.max-map-count", &argv).is_some(),
            "{argv:?}"
        );
    }
}

#[test]
fn a_file_driven_sysctl_form_is_refused() {
    for flag in ["-p", "--load", "--system"] {
        assert!(
            denial("xudo.sysctl.max-map-count", &["-q", flag]).is_some(),
            "{flag} was permitted"
        );
    }
}

#[test]
fn the_show_property_is_an_enum_that_cannot_carry_a_path_or_separator() {
    // The joined spelling reaches the matcher exactly as typed: canonicalization
    // does not split on `=`, so the rule lists the joined form and the split
    // form is a different argv.
    for argv in [
        vec![
            "--no-pager",
            "show",
            "nginx.service",
            "--property=ActiveState",
        ],
        vec!["--no-pager", "show", "nginx.service"],
    ] {
        assert_eq!(verdict("xudo.svc.show", &argv), Verdict::Allow, "{argv:?}");
    }

    // The split spelling is a different argv, and the rule lists only the
    // joined one, so it is refused rather than silently unified. Canonicalization
    // does not rewrite argument content, by design.
    assert_eq!(
        denial(
            "xudo.svc.show",
            &[
                "--no-pager",
                "show",
                "nginx.service",
                "--property",
                "ActiveState"
            ]
        ),
        Some(DenialCode::ArgvRejected)
    );

    for bad in [
        "--property=../../etc/shadow",
        "--property=A;id",
        "--property=/etc/passwd",
        "--property=ActiveState,LoadState",
    ] {
        assert_eq!(
            denial(
                "xudo.svc.show",
                &["--no-pager", "show", "nginx.service", bad]
            ),
            Some(DenialCode::ArgvRejected),
            "{bad} was permitted"
        );
    }
}

#[test]
fn a_rule_matches_the_argv_the_kernel_delivers_and_not_a_normalized_form() {
    // The contract after fuzzing removed flag splitting: a rule written against
    // the joined spelling matches the joined spelling, and nothing unifies the
    // two forms behind the author's back. If this ever fails, canonicalization
    // has started rewriting argument content again, and the matcher's view has
    // diverged from the program's.
    let set = RuleSet::from_toml(
        "joined.toml",
        r#"
[[action]]
id = "xudo.joined"
tier = "diag-read"
exe = "/usr/bin/systemctl"
args = [{ name = "prop", matcher = { literal = "--property=ActiveState" } }]
"#,
    )
    .unwrap();
    let joined = xudo_policy::evaluate(
        &set,
        &human(),
        &Request::new("xudo.joined", Argv::new(vec!["--property=ActiveState"])),
        Settings::default(),
    );
    assert_eq!(joined.verdict, Verdict::Allow);

    let split = xudo_policy::evaluate(
        &set,
        &human(),
        &Request::new("xudo.joined", Argv::new(vec!["--property", "ActiveState"])),
        Settings::default(),
    );
    assert_eq!(split.denial, Some(DenialCode::ArgvRejected));
}

#[test]
fn the_fixed_argv_action_accepts_nothing_else() {
    assert_eq!(verdict("xudo.net.listeners", &["-tulpnH"]), Verdict::Allow);
    for bad in [vec![], vec!["-tulpnH", "extra"], vec!["-e"]] {
        assert_eq!(
            denial("xudo.net.listeners", &bad),
            Some(DenialCode::ArgvRejected),
            "{bad:?} was permitted"
        );
    }
}

#[test]
fn dropping_a_pinned_flag_is_refused() {
    // The pinned --no-pager is what keeps journalctl out of the pager class, so
    // an invocation without it must not match.
    assert_eq!(
        denial("xudo.svc.logs", &["-u", "nginx.service"]),
        Some(DenialCode::ArgvRejected)
    );
}

/// The differential fuzz, run against the rules that ship: the overlap analysis
/// misses nothing, no decision depends on canonicalizing first, and appending an
/// argument never turns a refusal into a permission.
#[test]
fn check_fuzz_finds_nothing_in_the_shipped_rules() {
    let rules = load_all();
    let config = xudo_policy::fuzz_check::FuzzConfig {
        budget: 3000,
        ..Default::default()
    };
    let report = xudo_policy::fuzz_check::fuzz(&rules, &rules.overlaps(), config);
    assert_eq!(report.candidates, 3000);
    assert!(
        report.accepted_by_one > 0,
        "the fuzz never reached an accepting action: {report:?}"
    );
    for action in rules.actions() {
        assert!(
            !xudo_policy::fuzz_check::witnesses(&rules, action, 1, 4).is_empty(),
            "no witness for shipped action {}",
            action.id
        );
    }
    let found: Vec<String> = report
        .findings
        .iter()
        .map(|f| format!("{}: {}", f.summary(), f.escaped()))
        .collect();
    assert!(report.clean(), "the fuzz found:\n{}", found.join("\n"));
}

/// The example rule pack: a file nobody installs, attacked like a shipped one.
const PACK_EXAMPLE: &str = include_str!("../../../rules/examples/pack-web-ops.toml.example");

fn shipped_files() -> Vec<RuleFile> {
    SHIPPED
        .iter()
        .map(|(name, text)| RuleFile {
            name: name.as_bytes().to_vec(),
            bytes: text.as_bytes().to_vec(),
        })
        .collect()
}

#[test]
fn the_example_pack_passes_the_review_rules_add_makes() {
    let parsed = RuleSet::parse_file("pack-web-ops.toml", PACK_EXAMPLE)
        .unwrap_or_else(|e| panic!("the example pack does not load: {e}"));
    let header = parsed.pack.unwrap();
    assert_eq!(header.harnesses, vec!["codex".to_owned()]);
    for action in parsed.rules.actions() {
        assert_eq!(action.harness, header.harnesses, "{}", action.id);
    }
    // The same review `xudo rules add` makes, against the shipped rules and a
    // registry that has the harness the pack is for.
    let shipped = shipped_files();
    let mut with_pack = shipped.clone();
    with_pack.push(RuleFile {
        name: header.file_name().into_bytes(),
        bytes: PACK_EXAMPLE.as_bytes().to_vec(),
    });
    let codex = Ok(vec![HarnessFile {
        name: b"codex.toml".to_vec(),
        bytes: b"label = \"codex\"\nway = \"service\"\naccount = \"agent\"\nreviewers = [\"alice\"]\nmax-sessions = 1\n".to_vec(),
    }]);
    let change = xudo_policy::pack::Change::Add {
        pack: PACK_EXAMPLE.as_bytes(),
        allow_waivers: true,
    };
    let review = xudo_policy::pack::review(shipped, with_pack, &codex, change)
        .unwrap_or_else(|e| panic!("the example pack is refused: {e}"));
    let lines = review.lines();
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(
        lines.iter().any(|line| line.starts_with("codex gains (no password): pack.web.restart: /usr/bin/systemctl --no-pager --no-ask-password restart")),
        "{lines:?}"
    );
    assert!(review.losses.is_empty());
    // The waiver is shown, and the engine finds only gains.
    assert_eq!(review.waivers.len(), 2, "{:?}", review.waivers);
    assert!(
        review.effects.iter().all(|e| e.widens),
        "{:?}",
        review.effects
    );
    assert!(!review.effects.is_empty());

    // The placeholder is not a unit the shipped rules pin as refused: the
    // review would refuse a pack that breaks a shipped `[[test]]`, as it did
    // when this example restarted nginx.service.
    let clash = PACK_EXAMPLE.replace("example-web.service", "nginx.service");
    let mut clashing = shipped_files();
    clashing.push(RuleFile {
        name: b"pack-web-ops.toml".to_vec(),
        bytes: clash.into_bytes(),
    });
    assert!(xudo_policy::pack::review(shipped_files(), clashing, &codex, change).is_err());
}

const STARTER_PACKS: &[(&str, &str)] = &[
    (
        "triage",
        include_str!("../../../rules/examples/pack-triage.toml.example"),
    ),
    (
        "packages",
        include_str!("../../../rules/examples/pack-packages.toml.example"),
    ),
];

#[test]
fn starter_packs_refuse_extra_flags_other_units_and_option_injection() {
    for (name, text) in STARTER_PACKS {
        let parsed = RuleSet::parse_file(&format!("pack-{name}.toml"), text).unwrap();
        let results =
            xudo_policy::run_tests(&parsed.rules, &parsed.tests, &human(), Settings::default());
        assert!(
            results.iter().all(|r| r.outcome.passed()),
            "{name}: {results:?}"
        );
        assert!(parsed.rules.self_denying_actions().is_empty());
        let codex = Ok(vec![HarnessFile {
            name: b"codex.toml".to_vec(),
            bytes: b"label = \"codex\"\nway = \"service\"\naccount = \"agent\"\nreviewers = [\"alice\"]\nmax-sessions = 1\n".to_vec(),
        }]);
        // Replace the overlapping human-only diagnostics/package files, as in
        // the quickstart. Keeping them would withhold the harness grant.
        let before: Vec<_> = shipped_files()
            .into_iter()
            .filter(|f| f.name != b"10-diagnostics.toml" && f.name != b"30-packages.toml")
            .collect();
        let mut after = before.clone();
        after.push(RuleFile {
            name: format!("pack-{name}.toml").into_bytes(),
            bytes: text.as_bytes().to_vec(),
        });
        let review = xudo_policy::pack::review(
            before,
            after,
            &codex,
            xudo_policy::pack::Change::Add {
                pack: text.as_bytes(),
                allow_waivers: true,
            },
        )
        .unwrap();
        assert!(!review.gains.is_empty(), "{name}");
        for action in parsed.rules.actions() {
            let good = parsed
                .tests
                .iter()
                .find(|t| {
                    t.action.as_ref() == Some(&action.id)
                        && t.expect == xudo_policy::Expectation::Allow
                })
                .unwrap();
            let mut argv = good.argv.clone();
            argv.push("--extra".into());
            let (exe, operands) = argv.split_first().unwrap();
            assert_eq!(
                evaluate_command(
                    &parsed.rules,
                    &human(),
                    &Arg::from(exe.as_str()),
                    &Argv::new(operands.iter().map(String::as_str).collect::<Vec<_>>()),
                    Settings::default()
                )
                .verdict,
                Verdict::Deny,
                "{name}: {argv:?}"
            );
        }
    }
}

fn codex() -> CallerFacts {
    CallerFacts::new(
        Classification::EnrolledAgent {
            agent_id: "codex".into(),
            session_id: "xudo-agent@codex.service".into(),
            declared_yolo: false,
        },
        1000,
    )
}

fn pack_decision(pack: &str, caller: &CallerFacts, argv: &[&str]) -> xudo_policy::Decision {
    let text = STARTER_PACKS
        .iter()
        .find(|(name, _)| *name == pack)
        .unwrap()
        .1;
    let parsed = RuleSet::parse_file(&format!("pack-{pack}.toml"), text).unwrap();
    let (exe, operands) = argv.split_first().unwrap();
    evaluate_command(
        &parsed.rules,
        caller,
        &Arg::from(*exe),
        &Argv::new(operands.to_vec()),
        Settings::default(),
    )
}

/// Every pack tests its agent path as the broker decides it: each action is
/// asked as a harness it is for and gets its outcome, and a harness it is not
/// for is refused. Every shipped file's harness test is a refusal, because no
/// shipped rule names a harness.
#[test]
fn every_pack_tests_its_agent_path_and_shipped_rules_grant_no_harness() {
    use xudo_policy::{Expectation, Outcome, TestCaller};
    let packs = STARTER_PACKS
        .iter()
        .copied()
        .chain([("web-ops", PACK_EXAMPLE)]);
    for (name, text) in packs {
        let parsed = RuleSet::parse_file(&format!("pack-{name}.toml"), text).unwrap();
        let header = parsed.pack.unwrap();
        let results =
            xudo_policy::run_tests(&parsed.rules, &parsed.tests, &human(), Settings::default());
        assert!(
            results.iter().all(|r| r.outcome.passed()),
            "{name}: {results:?}"
        );
        for action in parsed.rules.actions() {
            let want = if action.outcome == Outcome::AskHuman {
                Expectation::AskHuman
            } else {
                Expectation::Allow
            };
            assert!(
                parsed
                    .tests
                    .iter()
                    .any(|t| t.action.as_ref() == Some(&action.id)
                        && t.expect == want
                        && t.caller
                            .harness()
                            .is_some_and(|l| action.harness.iter().any(|h| h == l))),
                "{name}: no harness test for {}",
                action.id
            );
        }
        assert!(
            parsed.tests.iter().any(|t| t.expect == Expectation::Deny
                && t.caller
                    .harness()
                    .is_some_and(|l| !header.harnesses.iter().any(|h| h == l))),
            "{name}: no test for a harness the pack is not for"
        );
    }
    let (_, tests) = load_all_with_tests();
    let harness: Vec<_> = tests
        .iter()
        .filter(|t| t.caller != TestCaller::Human)
        .collect();
    assert_eq!(harness.len(), 5);
    assert!(harness.iter().all(|t| t.expect == Expectation::Deny));
}

#[test]
fn starter_packs_grant_the_named_harness_exactly_their_listed_argv() {
    for (pack, argv, id) in [
        (
            "triage",
            &[
                "/usr/bin/journalctl",
                "--no-pager",
                "-u",
                "example-web.service",
                "-n",
                "200",
            ][..],
            "pack.triage.logs",
        ),
        (
            "triage",
            &["/usr/bin/ss", "-tulpnH"][..],
            "pack.triage.listeners",
        ),
        (
            "packages",
            &[
                "/usr/bin/apt",
                "-y",
                "--no-install-recommends",
                "--no-remove",
                "install",
                "--",
                "jq",
            ][..],
            "pack.packages.install",
        ),
    ] {
        let decision = pack_decision(pack, &codex(), argv);
        assert_eq!(decision.verdict, Verdict::Allow, "{argv:?}");
        assert_eq!(
            decision
                .harness_grant
                .as_ref()
                .map(xudo_policy::ActionId::as_str),
            Some(id)
        );
        // A different enrolled label gets no grant from a pack for codex.
        let other = CallerFacts::new(
            Classification::EnrolledAgent {
                agent_id: "other".into(),
                session_id: "xudo-agent@other.service".into(),
                declared_yolo: false,
            },
            1000,
        );
        assert_eq!(pack_decision(pack, &other, argv).harness_grant, None);
        assert_eq!(pack_decision(pack, &human(), argv).harness_grant, None);
    }
}

#[test]
fn triage_pack_denies_other_units_unbounded_lines_and_split_or_joined_flags() {
    const J: &str = "/usr/bin/journalctl";
    let near_misses: &[&[&str]] = &[
        &[J, "--no-pager", "-u", "ssh.service", "-n", "10"],
        &[J, "--no-pager", "-u", "example-web.service.d", "-n", "10"],
        &[J, "--no-pager", "-u", "example-web", "-n", "10"],
        &[J, "--no-pager", "-u", "example-web.service", "-n", "0"],
        &[J, "--no-pager", "-u", "example-web.service", "-n", "201"],
        &[J, "--no-pager", "-u", "example-web.service", "-n", "-1"],
        &[J, "--no-pager", "-u", "example-web.service", "-n", "+10"],
        &[J, "--no-pager", "-u", "example-web.service", "-n", "all"],
        &[J, "--no-pager", "-u", "example-web.service"],
        &[J, "--no-pager", "-u=example-web.service", "-n", "10"],
        &[J, "--no-pager", "--unit=example-web.service", "-n", "10"],
        &[J, "--no-pager", "-u", "example-web.service", "-n10"],
        &[J, "--no-pager", "-u", "example-web.service", "--lines=10"],
        &[J, "-u", "example-web.service", "-n", "10"],
        &[
            J,
            "--no-pager",
            "-u",
            "example-web.service",
            "-n",
            "10",
            "--rotate",
        ],
        &[
            J,
            "--no-pager",
            "-u",
            "example-web.service",
            "-n",
            "10",
            "--vacuum-size=1",
        ],
        &[
            J,
            "--no-pager",
            "-u",
            "example-web.service",
            "-n",
            "10",
            "-D",
            "/home",
        ],
        &[
            J,
            "--no-pager",
            "-u",
            "example-web.service",
            "-n",
            "10",
            "--file=/etc/shadow",
        ],
        &[J, "--pager", "-u", "example-web.service", "-n", "10"],
        &[
            "/bin/journalctl",
            "--no-pager",
            "-u",
            "example-web.service",
            "-n",
            "10",
        ],
        &["/usr/bin/ss", "-tulpnH", "-F", "/etc/shadow"],
        &["/usr/bin/ss", "-tulpnHF/etc/shadow"],
        &["/usr/bin/ss", "-t", "-u", "-l", "-p", "-n", "-H"],
        &["/usr/bin/ss", "-tulpnHe"],
        &["/usr/bin/ss", "-tulpnH", "-K"],
        &["/usr/bin/ss"],
        &["/usr/sbin/ss", "-tulpnH"],
    ];
    for argv in near_misses {
        for caller in [codex(), human()] {
            let decision = pack_decision("triage", &caller, argv);
            assert_eq!(decision.verdict, Verdict::Deny, "{argv:?}");
            assert_eq!(decision.harness_grant, None, "{argv:?}");
        }
    }
}

/// Package operands after the fixed `apt -y --no-install-recommends
/// --no-remove install --` head; none may be accepted.
const PACKAGE_TAIL_MISSES: &[&[&str]] = &[
    &["curl"],
    &["ripgrep", "curl"],
    &["ripgrep", "jq", "ripgrep"],
    &[],
    &["jq=1.6"],
    &["jq:amd64"],
    &["jq/unstable"],
    &["./jq.deb"],
    &["/tmp/jq.deb"],
    &["jq-"],
    &["JQ"],
    &["--reinstall", "jq"],
    &["jq", "--reinstall"],
    &["-oDPkg::Pre-Invoke::=/bin/sh"],
    &["-o", "APT::Update::Pre-Invoke::=/bin/sh"],
];

/// Whole argvs that change the options, the verb or the program.
const PACKAGE_ARGV_MISSES: &[&[&str]] = &[
    &[
        "-o",
        "DPkg::Pre-Invoke::=/bin/sh",
        "-y",
        "--no-install-recommends",
        "--no-remove",
        "install",
        "--",
        "jq",
    ],
    &[
        "-y",
        "-c",
        "/tmp/apt.conf",
        "--no-install-recommends",
        "--no-remove",
        "install",
        "--",
        "jq",
    ],
    &[
        "-y",
        "--no-install-recommends",
        "--no-remove",
        "--option=Dir::Etc=/tmp",
        "install",
        "--",
        "jq",
    ],
    &[
        "-y",
        "--install-recommends",
        "--no-remove",
        "install",
        "--",
        "jq",
    ],
    &[
        "-y",
        "--no-install",
        "recommends",
        "--no-remove",
        "install",
        "--",
        "jq",
    ],
    &["-y", "--no-install-recommends", "install", "--", "jq"],
    &[
        "-y",
        "--no-install-recommends",
        "--no-remove",
        "install",
        "jq",
    ],
    &[
        "-y",
        "--no-install-recommends",
        "--no-remove",
        "remove",
        "--",
        "jq",
    ],
    &[
        "-y",
        "--no-install-recommends",
        "--no-remove",
        "changelog",
        "--",
        "jq",
    ],
    &[
        "--no-install-recommends",
        "--no-remove",
        "install",
        "--",
        "jq",
    ],
];

#[test]
fn packages_pack_denies_unlisted_packages_and_apt_option_injection() {
    const HEAD: [&str; 6] = [
        "/usr/bin/apt",
        "-y",
        "--no-install-recommends",
        "--no-remove",
        "install",
        "--",
    ];
    let mut near_misses: Vec<Vec<&str>> = PACKAGE_TAIL_MISSES
        .iter()
        .map(|tail| HEAD.iter().chain(tail.iter()).copied().collect())
        .collect();
    for argv in PACKAGE_ARGV_MISSES {
        near_misses.push(
            std::iter::once("/usr/bin/apt")
                .chain(argv.iter().copied())
                .collect(),
        );
    }
    let other_program = std::iter::once("/usr/bin/apt-get")
        .chain(HEAD.iter().skip(1).copied())
        .chain(["jq"])
        .collect();
    near_misses.push(other_program);
    for argv in &near_misses {
        for caller in [codex(), human()] {
            let decision = pack_decision("packages", &caller, argv);
            assert_eq!(decision.verdict, Verdict::Deny, "{argv:?}");
            assert_eq!(decision.harness_grant, None, "{argv:?}");
        }
    }
}
