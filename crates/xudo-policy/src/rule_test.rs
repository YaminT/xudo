//! Executable tests that live inside a rule file.
//!
//! A rule file may carry `[[test]]` tables beside its `[[action]]` tables:
//!
//! ```toml
//! [[test]]
//! argv = ["/usr/bin/apt-get", "install", "ripgrep"]
//! expect = "allow"            # or "deny", "confirm", or "ask-human"
//! action = "xudo.pkg.install" # optional: the action that must decide it
//! as = "harness:codex"        # optional: who asks; "human" when absent
//! reason = "the common case"  # optional: shown when the test fails
//! ```
//!
//! # A test is not policy
//!
//! A test can never change a decision. It is parsed into a [`RuleTest`] that
//! the loader keeps *beside* the [`RuleSet`], never inside it, so nothing the
//! engine reads has a test in it. It is also not part of the ruleset
//! generation (see [`crate::files::Generation`]): editing a test must not
//! invalidate a request the broker minted, because the policy did not change.
//! The property `test_blocks_never_affect_evaluation` pins both.
//!
//! # One engine
//!
//! [`run_tests`] asks the same two functions `xudo explain` asks:
//! [`evaluate_command`] when a test names no action, and [`evaluate`] pinned
//! to the named action when it does. There is no second evaluator to drift.
//!
//! A test is decided for the caller and settings handed in. `xudo check`
//! passes an unattested human and the default settings, so a result never
//! depends on the machine it ran on.
//!
//! # A harness test
//!
//! `as = "harness:<label>"` asks as the verified harness `<label>`: the facts
//! the broker would hold for a live scope whose registry entry names that
//! label. They are built here, inside the runner, and never leave it: only the
//! outcome is returned. They are not kernel-attested (any crate can build
//! facts), and a test table never authorizes a broker request: the broker
//! derives its own facts from the kernel. A harness test is asked as the broker asks, [`evaluate_command`]
//! on the command alone, and `action` then names the action the decision must
//! cite. Its outcome is read with the broker's own predicates:
//! [`Decision::grants_harness`] is `allow`, [`Decision::queues_for_review`] is
//! `ask-human`, and everything else, the password path included, is `deny`,
//! because a harness has no password to type.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::argv::{Arg, Argv};
use crate::caller::{CallerFacts, Classification};
use crate::decision::{Decision, DenialCode, Verdict};
use crate::engine::{Request, Settings, evaluate, evaluate_command};
use crate::rule::{ActionId, RuleSet, Source};

/// What a test expects the engine to decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Expectation {
    /// Permitted with no confirmation; for a harness, without a password.
    Allow,
    /// Refused; for a harness, also the password path it cannot take.
    Deny,
    /// Permitted once a human approves. A human test only.
    Confirm,
    /// Queued for a reviewer. A harness test only.
    AskHuman,
}

impl Expectation {
    /// The word the rule file and the reports use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Confirm => "confirm",
            Self::AskHuman => "ask-human",
        }
    }

    fn of(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Allow => Self::Allow,
            Verdict::AllowWithConfirmation => Self::Confirm,
            Verdict::Deny => Self::Deny,
        }
    }

    /// What a decision made for a harness means to that harness.
    fn for_harness(decision: &Decision) -> Self {
        if decision.grants_harness() {
            Self::Allow
        } else if decision.queues_for_review() {
            Self::AskHuman
        } else {
            Self::Deny
        }
    }

    /// Whether a test asked as `caller` can expect this at all.
    fn fits(self, caller: &TestCaller) -> bool {
        match caller {
            TestCaller::Human => self != Self::AskHuman,
            TestCaller::Harness(_) => self != Self::Confirm,
        }
    }
}

impl fmt::Display for Expectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who a test asks as: the `as` key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum TestCaller {
    /// `"human"`, or no `as` at all: the caller `run_tests` is handed.
    #[default]
    Human,
    /// `"harness:<label>"`: the verified harness with that registry label.
    Harness(String),
}

impl TestCaller {
    /// The harness label, when this is a harness test.
    pub fn harness(&self) -> Option<&str> {
        match self {
            Self::Human => None,
            Self::Harness(label) => Some(label),
        }
    }
}

impl TryFrom<String> for TestCaller {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        if text == "human" {
            return Ok(Self::Human);
        }
        match text.strip_prefix("harness:") {
            Some(label) if crate::harness::valid_harness_label(label) => {
                Ok(Self::Harness(label.to_owned()))
            }
            _ => Err(format!(
                "as = {text:?} is neither \"human\" nor \"harness:<label>\" with a label of [a-z][a-z0-9-]{{0,31}}"
            )),
        }
    }
}

impl From<TestCaller> for String {
    fn from(caller: TestCaller) -> Self {
        caller.to_string()
    }
}

impl fmt::Display for TestCaller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Human => f.write_str("human"),
            Self::Harness(label) => write!(f, "harness:{label}"),
        }
    }
}

/// One `[[test]]` table.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RuleTest {
    /// The program, then its operands, compared byte for byte.
    pub argv: Vec<String>,
    /// What the engine must decide.
    pub expect: Expectation,
    /// The action that must decide it: evaluated pinned to it, as `xudo
    /// explain --action` does, and a permitted command must be cited to it,
    /// not to a stricter action that also accepts the command. Without one,
    /// every action that runs the program takes part, as in `xudo explain`.
    /// A harness test is never pinned: its decision must cite this action.
    #[serde(default)]
    pub action: Option<ActionId>,
    /// The configured deny rule that must decide this test, when pinned.
    #[serde(default)]
    pub deny_rule: Option<ActionId>,
    /// Who asks. A human unless the file says `as = "harness:<label>"`.
    #[serde(default, rename = "as")]
    pub caller: TestCaller,
    /// Human text shown when the test fails. Display only.
    #[serde(default)]
    pub reason: Option<String>,
    /// Where the test is declared. Assigned by the loader, never the file.
    #[serde(skip)]
    pub source: Source,
}

/// Why a test could not be run at all.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "kebab-case")]
pub enum TestError {
    /// The test names no program.
    #[error("argv is empty: a test names a program first")]
    EmptyArgv,
    /// The test names an action the ruleset does not define.
    #[error("unknown action id {0}")]
    UnknownAction(ActionId),
    /// The expectation is one this caller can never be decided.
    #[error(
        "expect = \"{expect}\" cannot hold as {caller}: confirm is for a human, ask-human for a harness"
    )]
    OutcomeNotForCaller {
        /// What the test expected.
        expect: Expectation,
        /// Who it asked as.
        caller: TestCaller,
    },
}

/// What running one test showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestOutcome {
    /// The engine decided what the test expected.
    Pass,
    /// The engine decided otherwise.
    Fail {
        /// What the engine decided.
        actual: Expectation,
        /// The denial code, when it refused.
        denial: Option<DenialCode>,
        /// The action the decision cites, when one matched.
        decided_by: Option<ActionId>,
    },
    /// The test could not be run.
    Error(TestError),
}

impl TestOutcome {
    /// Whether the test passed.
    pub fn passed(&self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// One test with what running it showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestResult {
    /// The test.
    pub test: RuleTest,
    /// The outcome.
    pub outcome: TestOutcome,
}

/// Runs every test against `rules`, in order.
///
/// `caller` decides every human test; a harness test is decided for that
/// harness, with `caller`'s uid. Pure, and read-only: it evaluates, it does
/// not change `rules`.
pub fn run_tests(
    rules: &RuleSet,
    tests: &[RuleTest],
    caller: &CallerFacts,
    settings: Settings,
) -> Vec<TestResult> {
    tests
        .iter()
        .map(|test| TestResult {
            outcome: run_one(rules, test, caller, settings),
            test: test.clone(),
        })
        .collect()
}

fn run_one(
    rules: &RuleSet,
    test: &RuleTest,
    caller: &CallerFacts,
    settings: Settings,
) -> TestOutcome {
    let Some((program, operands)) = test.argv.split_first() else {
        return TestOutcome::Error(TestError::EmptyArgv);
    };
    if let Some(action) = &test.action
        && rules.get(action).is_none()
    {
        return TestOutcome::Error(TestError::UnknownAction(action.clone()));
    }
    if !test.expect.fits(&test.caller) {
        return TestOutcome::Error(TestError::OutcomeNotForCaller {
            expect: test.expect,
            caller: test.caller.clone(),
        });
    }
    let argv = Argv::new(operands.iter().map(String::as_str).collect::<Vec<_>>());
    if let Some(label) = test.caller.harness() {
        return run_harness(rules, test, label, caller.uid, program, &argv, settings);
    }
    let decision = if let Some(action) = &test.action {
        evaluate(
            rules,
            caller,
            &Request::for_program(action.clone(), program.as_str(), argv.clone()),
            settings,
        )
    } else {
        evaluate_command(rules, caller, &Arg::from(program.as_str()), &argv, settings)
    };
    // A named action pins the evaluation to that one action, which refuses an
    // argv it rejects even when another action accepts it. A test that expects
    // a refusal is therefore also put to the engine `xudo explain` asks, so it
    // cannot pass while the real command is permitted.
    if test.expect == Expectation::Deny
        && test.action.is_some()
        && decision.verdict == Verdict::Deny
    {
        let real = evaluate_command(rules, caller, &Arg::from(program.as_str()), &argv, settings);
        if real.verdict != Verdict::Deny {
            return TestOutcome::Fail {
                actual: Expectation::of(real.verdict),
                denial: real.denial,
                decided_by: real.action,
            };
        }
    }
    judge(test, Expectation::of(decision.verdict), decision)
}

/// A harness test: the facts the broker holds for a live scope named `label`,
/// asked as the broker asks, read as the broker reads it.
fn run_harness(
    rules: &RuleSet,
    test: &RuleTest,
    label: &str,
    uid: u32,
    program: &str,
    argv: &Argv,
    settings: Settings,
) -> TestOutcome {
    let harness = CallerFacts::new(
        Classification::EnrolledAgent {
            agent_id: label.to_owned(),
            session_id: "rule-test".to_owned(),
            declared_yolo: false,
        },
        uid,
    );
    let decision = evaluate_command(rules, &harness, &Arg::from(program), argv, settings);
    judge(test, Expectation::for_harness(&decision), decision)
}

/// Compares what the engine decided with what the test expected.
fn judge(test: &RuleTest, actual: Expectation, decision: Decision) -> TestOutcome {
    // `action` is the action that must decide the command. A refusal is judged
    // on the verdict alone (a harness sent to the password path is refused, and
    // that decision still cites an action); a permitted or queued command must
    // be cited to the named action, which it is not when a stricter
    // overlapping action carried the decision.
    let cited_elsewhere = actual != Expectation::Deny
        && test
            .action
            .as_ref()
            .is_some_and(|named| decision.action.as_ref().is_some_and(|by| by != named));
    let cited_deny_rule = test.deny_rule.as_ref().is_none_or(|wanted| {
        decision.denial == Some(DenialCode::DenyRule)
            && decision.trace.iter().any(|step| matches!(step, crate::decision::TraceStep::DenyRulesEvaluated { matched } if matched.iter().any(|rule| &rule.id == wanted)))
    });
    if actual == test.expect && !cited_elsewhere && cited_deny_rule {
        TestOutcome::Pass
    } else {
        TestOutcome::Fail {
            actual,
            denial: decision.denial,
            decided_by: decision.action,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::caller::Classification;

    const RULES: &str = r#"
[[action]]
id = "xudo.pkg.update"
tier = "pkg-install"
exe = "/usr/bin/apt-get"
args = [{ name = "verb", matcher = { literal = "update" } }]

[[action]]
id = "xudo.pkg.purge"
tier = "critical"
exe = "/usr/bin/apt-get"
args = [{ name = "verb", matcher = { literal = "purge" } }]
"#;

    fn load(tests: &str) -> (RuleSet, Vec<RuleTest>) {
        RuleSet::from_toml_with_tests("t.toml", &format!("{RULES}\n{tests}")).unwrap()
    }

    fn run(tests: &str) -> Vec<TestOutcome> {
        let (rules, tests) = load(tests);
        let human = CallerFacts::new(Classification::Human, 1000);
        run_tests(&rules, &tests, &human, Settings::default())
            .into_iter()
            .map(|r| r.outcome)
            .collect()
    }

    #[test]
    fn expectations_render_and_parse_in_kebab_case() {
        for (word, want) in [
            ("allow", Expectation::Allow),
            ("deny", Expectation::Deny),
            ("confirm", Expectation::Confirm),
        ] {
            assert_eq!(want.as_str(), word);
            assert_eq!(want.to_string(), word);
            let parsed: RuleTest =
                toml::from_str(&format!("argv = [\"/x\"]\nexpect = \"{word}\"\n")).unwrap();
            assert_eq!(parsed.expect, want);
        }
        assert_eq!(
            Expectation::of(Verdict::AllowWithConfirmation),
            Expectation::Confirm
        );
    }

    #[test]
    fn a_test_block_with_an_unknown_key_is_a_hard_parse_failure() {
        for body in [
            "argv = [\"/x\"]\nexpect = \"allow\"\nnopasswd = true\n",
            "argv = [\"/x\"]\nexpect = \"allow\"\nsource = { file = \"a\", line = 1 }\n",
        ] {
            let err =
                RuleSet::from_toml_with_tests("t.toml", &format!("[[test]]\n{body}")).unwrap_err();
            assert!(err.to_string().contains("t.toml"));
            // The gate and the broker load through `load_rule_files`, which
            // refuses it too.
            let text = format!("[[test]]\n{body}");
            assert!(RuleSet::from_toml("t.toml", &text).is_err());
            assert!(
                crate::files::load_rule_files(vec![crate::files::RuleFile {
                    name: b"t.toml".to_vec(),
                    bytes: text.into_bytes(),
                }])
                .is_err()
            );
        }
    }

    #[test]
    fn malformed_test_blocks_are_refused() {
        for body in [
            "argv = \"/usr/bin/id\"\nexpect = \"allow\"\n",
            "argv = [\"/x\", 1]\nexpect = \"allow\"\n",
            "argv = [\"/x\"]\nexpect = \"maybe\"\n",
            "argv = [\"/x\"]\nexpect = \"Allow\"\n",
            "argv = [\"/x\"]\n",
            "expect = \"allow\"\n",
        ] {
            assert!(
                RuleSet::from_toml_with_tests("t.toml", &format!("[[test]]\n{body}")).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn a_test_cannot_sit_where_an_action_does() {
        // `test` is a top-level table; one nested in an action is an unknown key.
        let nested = format!("{RULES}\n[[action.test]]\nargv = [\"/x\"]\nexpect = \"deny\"\n");
        assert!(RuleSet::from_toml("t.toml", &nested).is_err());
    }

    #[test]
    fn tests_pass_fail_and_keep_their_provenance() {
        let (rules, tests) = load(
            r#"
[[test]]
argv = ["/usr/bin/apt-get", "update"]
expect = "allow"

[[test]]
argv = ["/usr/bin/apt-get", "update"]
expect = "deny"
reason = "wrong on purpose"

[[test]]
argv = ["/usr/bin/apt-get", "purge"]
expect = "confirm"
action = "xudo.pkg.purge"
"#,
        );
        let human = CallerFacts::new(Classification::Human, 1000);
        let results = run_tests(&rules, &tests, &human, Settings::default());
        assert_eq!(results.len(), 3);
        assert!(results.first().unwrap().outcome.passed());
        assert_eq!(
            results.get(1).unwrap().outcome,
            TestOutcome::Fail {
                actual: Expectation::Allow,
                denial: None,
                decided_by: Some(ActionId::new("xudo.pkg.update")),
            }
        );
        assert!(results.get(2).unwrap().outcome.passed());
        assert_eq!(
            results.get(1).unwrap().test.reason.as_deref(),
            Some("wrong on purpose")
        );
        assert_eq!(results.get(1).unwrap().test.source.line, 19);
    }

    #[test]
    fn a_denied_command_fails_an_allow_test_and_names_the_code() {
        let outcomes = run(
            "[[test]]\nargv = [\"/usr/bin/apt-get\", \"update\", \"-y\"]\nexpect = \"allow\"\n",
        );
        assert_eq!(
            outcomes,
            [TestOutcome::Fail {
                actual: Expectation::Deny,
                denial: Some(DenialCode::ArgvRejected),
                decided_by: None,
            }]
        );
    }

    #[test]
    fn a_test_with_deny_rule_passes_only_for_the_named_configured_refusal() {
        let text = format!(
            "{RULES}\n[[deny]]\nid = \"xudo.protect.update\"\nreason = \"updates are paused\"\nprogram = [\"apt-get\"]\nall = [{{ any-arg = [\"update\"] }}]\n\n[[test]]\nargv = [\"/usr/bin/apt-get\", \"update\"]\nexpect = \"deny\"\ndeny-rule = \"xudo.protect.update\"\n"
        );
        let (rules, tests) = RuleSet::from_toml_with_tests("test.toml", &text).unwrap();
        let human = CallerFacts::new(Classification::Human, 1000);
        let outcomes = run_tests(&rules, &tests, &human, Settings::default());
        assert!(
            outcomes
                .first()
                .is_some_and(|result| result.outcome == TestOutcome::Pass)
        );
        let (wrong_rules, wrong_tests) = RuleSet::from_toml_with_tests(
            "test.toml",
            &text.replace(
                "deny-rule = \"xudo.protect.update\"",
                "deny-rule = \"xudo.protect.other\"",
            ),
        )
        .unwrap();
        let wrong_outcome = run_tests(&wrong_rules, &wrong_tests, &human, Settings::default());
        assert!(
            wrong_outcome
                .first()
                .is_some_and(|result| matches!(result.outcome, TestOutcome::Fail { .. }))
        );
    }

    #[test]
    fn a_test_that_names_an_unknown_action_fails() {
        let outcomes = run(
            "[[test]]\nargv = [\"/usr/bin/apt-get\", \"update\"]\nexpect = \"deny\"\naction = \"xudo.nope\"\n",
        );
        // Not a pass, though the engine would deny an unknown action: the test
        // is wrong, and a wrong test that happens to expect a denial is the
        // quiet kind.
        assert_eq!(
            outcomes,
            [TestOutcome::Error(TestError::UnknownAction(ActionId::new(
                "xudo.nope"
            )))]
        );
        assert!(!outcomes.first().unwrap().passed());
        assert_eq!(
            TestError::UnknownAction(ActionId::new("xudo.nope")).to_string(),
            "unknown action id xudo.nope"
        );
    }

    #[test]
    fn a_test_with_no_program_is_an_error() {
        let outcomes = run("[[test]]\nargv = []\nexpect = \"deny\"\n");
        assert_eq!(outcomes, [TestOutcome::Error(TestError::EmptyArgv)]);
        assert!(TestError::EmptyArgv.to_string().contains("empty"));
    }

    #[test]
    fn a_deny_test_naming_a_rejecting_action_fails_when_the_engine_allows_the_command() {
        // Pinned to the action that does not accept the argv the pinned
        // evaluation refuses, but `xudo explain` (no pin) confirms `purge`
        // under the other action: the test would pass while the command runs.
        let outcomes = run(
            "[[test]]\nargv = [\"/usr/bin/apt-get\", \"purge\"]\nexpect = \"deny\"\naction = \"xudo.pkg.update\"\n",
        );
        assert_eq!(
            outcomes,
            [TestOutcome::Fail {
                actual: Expectation::Confirm,
                denial: None,
                decided_by: Some(ActionId::new("xudo.pkg.purge")),
            }]
        );
    }

    #[test]
    fn a_deny_test_naming_an_action_passes_when_the_engine_denies_too() {
        let outcomes = run(
            "[[test]]\nargv = [\"/usr/bin/apt-get\", \"install\"]\nexpect = \"deny\"\naction = \"xudo.pkg.update\"\n",
        );
        assert_eq!(outcomes, [TestOutcome::Pass]);
    }

    #[test]
    fn a_test_is_located_by_the_parsers_span_not_by_scanning_for_text() {
        let text = "[[ test ]]\nargv = [\"/x\"]\nexpect = \"deny\"\nreason = \"\"\"\n[[test]]\n\"\"\"\n\n[[test]]\nargv = [\"/y\"]\nexpect = \"deny\"\n";
        let (_, tests) = RuleSet::from_toml_with_tests("t.toml", text).unwrap();
        let lines: Vec<u32> = tests.iter().map(|t| t.source.line).collect();
        assert_eq!(lines, [1, 8]);
    }

    #[test]
    fn a_file_over_the_test_bound_is_refused_and_one_at_it_loads() {
        use crate::rule::MAX_TESTS_PER_FILE;
        let one = "[[test]]\nargv = [\"/x\"]\nexpect = \"deny\"\n";
        let (_, tests) =
            RuleSet::from_toml_with_tests("t.toml", &one.repeat(MAX_TESTS_PER_FILE)).unwrap();
        assert_eq!(tests.len(), MAX_TESTS_PER_FILE);
        let err = RuleSet::from_toml_with_tests("t.toml", &one.repeat(MAX_TESTS_PER_FILE + 1))
            .unwrap_err();
        assert_eq!(
            err,
            crate::rule::RuleSetError::TooManyTests {
                file: "t.toml".into(),
                limit: MAX_TESTS_PER_FILE
            }
        );
        // `from_toml` agrees, so `xudo check` and the broker refuse alike.
        assert!(RuleSet::from_toml("t.toml", &one.repeat(MAX_TESTS_PER_FILE + 1)).is_err());
        assert!(
            err.to_string().contains(&MAX_TESTS_PER_FILE.to_string()),
            "{err}"
        );
    }

    /// One program, three verbs: granted to codex, queued for codex, and a
    /// rule that names no harness at all.
    const HARNESS_RULES: &str = r#"
[[action]]
id = "t.restart"
tier = "svc-control"
exe = "/usr/sbin/tool"
harness = ["codex"]
outcome = "allow"
args = [{ name = "verb", matcher = { literal = "restart" } }]

[[action]]
id = "t.reload"
tier = "svc-control"
exe = "/usr/sbin/tool"
harness = ["codex"]
outcome = "ask-human"
args = [{ name = "verb", matcher = { literal = "reload" } }]

[[action]]
id = "t.status"
tier = "diag-read"
exe = "/usr/sbin/tool"
args = [{ name = "verb", matcher = { literal = "status" } }]
"#;

    fn harness_run(extra: &str, tests: &str) -> Vec<TestOutcome> {
        let (rules, tests) =
            RuleSet::from_toml_with_tests("h.toml", &format!("{HARNESS_RULES}\n{extra}\n{tests}"))
                .unwrap();
        let human = CallerFacts::new(Classification::Human, 1000);
        run_tests(&rules, &tests, &human, Settings::default())
            .into_iter()
            .map(|r| r.outcome)
            .collect()
    }

    fn one(verb: &str, caller: &str, expect: &str) -> String {
        format!(
            "[[test]]\nargv = [\"/usr/sbin/tool\", \"{verb}\"]\nexpect = \"{expect}\"\nas = \"{caller}\"\n"
        )
    }

    #[test]
    fn the_as_key_reads_human_or_a_harness_label_and_nothing_else() {
        for (word, want) in [
            ("human", TestCaller::Human),
            ("harness:codex", TestCaller::Harness("codex".into())),
            ("harness:ci-2", TestCaller::Harness("ci-2".into())),
        ] {
            let parsed: RuleTest = toml::from_str(&format!(
                "argv = [\"/x\"]\nexpect = \"deny\"\nas = \"{word}\"\n"
            ))
            .unwrap();
            assert_eq!(parsed.caller, want);
            assert_eq!(want.to_string(), word);
            assert_eq!(String::from(want.clone()), word);
            assert_eq!(serde_json::to_value(&want).unwrap(), word);
        }
        let absent: RuleTest = toml::from_str("argv = [\"/x\"]\nexpect = \"deny\"\n").unwrap();
        assert_eq!(absent.caller, TestCaller::Human);
        assert_eq!(TestCaller::Human.harness(), None);
        assert_eq!(TestCaller::Harness("codex".into()).harness(), Some("codex"));
        // A program name, an environment, a bare label or a bad label is not
        // a caller: the parse fails closed.
        for word in [
            "codex",
            "agent:codex",
            "harness:",
            "harness:Codex",
            "harness:codex ",
            "Harness:codex",
            "harness:a/b",
            "CLAUDECODE=1",
            "root",
        ] {
            let text = format!("[[test]]\nargv = [\"/x\"]\nexpect = \"deny\"\nas = \"{word}\"\n");
            let err = RuleSet::from_toml_with_tests("t.toml", &text).unwrap_err();
            assert!(err.to_string().contains("t.toml"), "{word}: {err}");
        }
        assert!(
            TestCaller::try_from("nobody".to_owned())
                .unwrap_err()
                .contains("harness:<label>")
        );
    }

    #[test]
    fn a_harness_test_for_an_unlisted_harness_is_denied() {
        // `ci` is listed on no rule; `codex` is not listed on t.status.
        for (verb, caller) in [
            ("restart", "harness:ci"),
            ("reload", "harness:ci"),
            ("status", "harness:ci"),
            ("status", "harness:codex"),
        ] {
            assert_eq!(
                harness_run("", &one(verb, caller, "deny")),
                [TestOutcome::Pass],
                "{verb} as {caller}"
            );
            assert!(
                matches!(
                    harness_run("", &one(verb, caller, "allow")).as_slice(),
                    [TestOutcome::Fail {
                        actual: Expectation::Deny,
                        ..
                    }]
                ),
                "{verb} as {caller}"
            );
            assert!(
                matches!(
                    harness_run("", &one(verb, caller, "ask-human")).as_slice(),
                    [TestOutcome::Fail {
                        actual: Expectation::Deny,
                        ..
                    }]
                ),
                "{verb} as {caller}"
            );
        }
        // The listed harness gets exactly what its rule says.
        assert_eq!(
            harness_run("", &one("restart", "harness:codex", "allow")),
            [TestOutcome::Pass]
        );
        assert_eq!(
            harness_run("", &one("reload", "harness:codex", "ask-human")),
            [TestOutcome::Pass]
        );
        // A human asking the same commands is unchanged by the harness lists.
        for verb in ["restart", "reload", "status"] {
            assert_eq!(
                harness_run("", &one(verb, "human", "allow")),
                [TestOutcome::Pass]
            );
        }
    }

    #[test]
    fn a_harness_test_cannot_flip_a_deny_rule_to_allow() {
        let deny = "[[deny]]\nid = \"t.protect.restart\"\nreason = \"not today\"\nprogram = [\"tool\"]\nall = [{ any-arg = [\"restart\"] }]\n";
        let (rules, tests) = RuleSet::from_toml_with_tests(
            "h.toml",
            &format!(
                "{HARNESS_RULES}\n{deny}\n{}",
                one("restart", "harness:codex", "allow")
            ),
        )
        .unwrap();
        let before = rules.clone();
        let human = CallerFacts::new(Classification::Human, 1000);
        let results = run_tests(&rules, &tests, &human, Settings::default());
        assert_eq!(
            results.first().unwrap().outcome,
            TestOutcome::Fail {
                actual: Expectation::Deny,
                denial: Some(DenialCode::DenyRule),
                decided_by: None,
            }
        );
        // Running it changed nothing the engine reads.
        assert_eq!(rules, before);
        // It holds as a deny pinned to that rule, for the harness and the human.
        for caller in ["harness:codex", "human"] {
            let pinned = format!(
                "{}deny-rule = \"t.protect.restart\"\n",
                one("restart", caller, "deny")
            );
            assert_eq!(harness_run(deny, &pinned), [TestOutcome::Pass], "{caller}");
        }
        // A frozen agent path refuses the grant too, and the human is not frozen.
        let frozen = Settings {
            frozen: true,
            ..Settings::default()
        };
        let (rules, tests) = RuleSet::from_toml_with_tests(
            "h.toml",
            &format!(
                "{HARNESS_RULES}\n{}",
                one("restart", "harness:codex", "allow")
            ),
        )
        .unwrap();
        assert_eq!(
            run_tests(&rules, &tests, &human, frozen).remove(0).outcome,
            TestOutcome::Fail {
                actual: Expectation::Deny,
                denial: Some(DenialCode::Frozen),
                decided_by: None,
            }
        );
    }

    #[test]
    fn a_test_outcome_ask_human_matches_the_engine_not_a_copy() {
        // For every verb and every label, the outcome the runner reports is
        // the one the broker's own predicates read from the engine's decision.
        let deny = "[[deny]]\nid = \"t.protect.reload\"\nreason = \"r\"\nprogram = [\"tool\"]\nall = [{ any-arg = [\"reload\"] }]\n";
        for extra in ["", deny] {
            let (rules, _) =
                RuleSet::from_toml_with_tests("h.toml", &format!("{HARNESS_RULES}\n{extra}"))
                    .unwrap();
            for verb in ["restart", "reload", "status", "stop"] {
                for label in ["codex", "ci"] {
                    let facts = CallerFacts::new(
                        Classification::EnrolledAgent {
                            agent_id: label.into(),
                            session_id: "broker".into(),
                            declared_yolo: true,
                        },
                        4242,
                    );
                    let decision = evaluate_command(
                        &rules,
                        &facts,
                        &Arg::from("/usr/sbin/tool"),
                        &Argv::new(vec![verb]),
                        Settings::default(),
                    );
                    let engine = if decision.grants_harness() {
                        Expectation::Allow
                    } else if decision.queues_for_review() {
                        Expectation::AskHuman
                    } else {
                        Expectation::Deny
                    };
                    let caller = format!("harness:{label}");
                    for expect in [Expectation::Allow, Expectation::Deny, Expectation::AskHuman] {
                        let outcome =
                            harness_run(extra, &one(verb, &caller, expect.as_str())).remove(0);
                        assert_eq!(
                            outcome.passed(),
                            expect == engine,
                            "{verb} as {caller} expecting {expect}: {outcome:?}"
                        );
                        if let TestOutcome::Fail { actual, denial, .. } = outcome {
                            assert_eq!(actual, engine);
                            assert_eq!(denial, decision.denial);
                        }
                    }
                }
            }
        }
        // The deny rule turns the queue into a refusal for both.
        assert!(matches!(
            harness_run(deny, &one("reload", "harness:codex", "ask-human")).as_slice(),
            [TestOutcome::Fail {
                actual: Expectation::Deny,
                denial: Some(DenialCode::DenyRule),
                ..
            }]
        ));
    }

    #[test]
    fn an_outcome_the_caller_can_never_get_is_an_error_not_a_fail() {
        let cases = [
            (TestCaller::Harness("codex".into()), Expectation::Confirm),
            (TestCaller::Human, Expectation::AskHuman),
        ];
        for (caller, expect) in cases {
            let word = caller.to_string();
            let error = TestError::OutcomeNotForCaller {
                expect,
                caller: caller.clone(),
            };
            assert_eq!(
                harness_run("", &one("restart", &word, expect.as_str())),
                [TestOutcome::Error(error.clone())]
            );
            assert!(error.to_string().contains(&word), "{error}");
            let wire = serde_json::to_value(&error).unwrap();
            assert_eq!(
                wire.pointer("/outcome-not-for-caller/caller").unwrap(),
                word.as_str()
            );
        }
    }

    #[test]
    fn a_harness_test_names_the_action_its_decision_must_cite() {
        let cite = |verb: &str, expect: &str, action: &str| {
            harness_run(
                "",
                &format!(
                    "{}action = \"{action}\"\n",
                    one(verb, "harness:codex", expect)
                ),
            )
            .remove(0)
        };
        assert_eq!(cite("restart", "allow", "t.restart"), TestOutcome::Pass);
        assert_eq!(cite("reload", "ask-human", "t.reload"), TestOutcome::Pass);
        // Never pinned: naming the reload action does not make restart a
        // refusal, the broker would still grant it, and the citation is wrong.
        assert_eq!(
            cite("restart", "allow", "t.reload"),
            TestOutcome::Fail {
                actual: Expectation::Allow,
                denial: None,
                decided_by: Some(ActionId::new("t.restart")),
            }
        );
        assert!(!cite("restart", "deny", "t.reload").passed());
        // A refusal is judged on the verdict: the password path cites t.status
        // and is still a refusal for the harness.
        assert_eq!(cite("status", "deny", "t.restart"), TestOutcome::Pass);
        assert_eq!(
            cite("restart", "allow", "t.nope"),
            TestOutcome::Error(TestError::UnknownAction(ActionId::new("t.nope")))
        );
        assert_eq!(
            harness_run(
                "",
                "[[test]]\nargv = []\nexpect = \"deny\"\nas = \"harness:codex\"\n"
            ),
            [TestOutcome::Error(TestError::EmptyArgv)]
        );
    }

    /// Every shape a human test can take, passing, failing and in error, in
    /// at most the eight tests a file may hold under miri.
    const HUMAN_CORPUS: &str = r#"
[[deny]]
id = "xudo.protect.purge-xudo"
reason = "xudo stays"
program = ["apt-get"]
all = [{ any-arg = ["xudo"] }]

[[test]]
argv = ["/usr/bin/apt-get", "update"]
expect = "allow"

[[test]]
argv = ["/usr/bin/apt-get", "update"]
expect = "confirm"

[[test]]
argv = ["/usr/bin/apt-get", "purge"]
expect = "confirm"
action = "xudo.pkg.purge"

[[test]]
argv = ["/usr/bin/apt-get", "purge"]
expect = "deny"
action = "xudo.pkg.update"

[[test]]
argv = ["/usr/bin/apt-get", "update"]
expect = "allow"
action = "xudo.nope"

[[test]]
argv = []
expect = "deny"

[[test]]
argv = ["/usr/bin/apt-get", "purge", "xudo"]
expect = "deny"
deny-rule = "xudo.protect.purge-xudo"

[[test]]
argv = ["/bin/sh", "-c", "id"]
expect = "deny"
"#;

    #[test]
    fn a_human_test_is_unchanged() {
        use core::fmt::Write as _;
        use sha2::{Digest, Sha256};
        // Pinned before harness tests existed: a test with no `as` is decided
        // for the human exactly as it was. A deliberate change edits the hex.
        let (rules, tests) = load(HUMAN_CORPUS);
        let human = CallerFacts::new(Classification::Human, 1000);
        let mut rendered = String::new();
        for r in run_tests(&rules, &tests, &human, Settings::default()) {
            let _ = writeln!(
                rendered,
                "{}:{} {:?} {} {:?}",
                r.test.source.file, r.test.source.line, r.test.argv, r.test.expect, r.outcome
            );
        }
        let mut digest = String::new();
        for byte in Sha256::digest(rendered.as_bytes()) {
            let _ = write!(digest, "{byte:02x}");
        }
        assert_eq!(
            digest, "530cdf033a56cbd77d69d055f4f028c95d77fdaf3692743e69b0e1fef9676d76",
            "{rendered}"
        );
    }

    #[test]
    fn a_stricter_overlapping_action_deciding_fails_a_test_that_names_another() {
        let rules = RuleSet::from_toml(
            "t.toml",
            r#"
[[action]]
id = "xudo.a"
tier = "pkg-install"
exe = "/usr/bin/apt-get"
args = [{ name = "verb", matcher = { literal = "update" } }]

[[action]]
id = "xudo.b"
tier = "critical"
exe = "/usr/bin/apt-get"
args = [{ name = "verb", matcher = { literal = "update" } }]
"#,
        )
        .unwrap();
        let human = CallerFacts::new(Classification::Human, 1000);
        let test = |action: &str| RuleTest {
            argv: vec!["/usr/bin/apt-get".into(), "update".into()],
            expect: Expectation::Confirm,
            action: Some(ActionId::new(action)),
            deny_rule: None,
            caller: TestCaller::Human,
            reason: None,
            source: Source::default(),
        };
        let run = |action: &str| {
            run_tests(&rules, &[test(action)], &human, Settings::default())
                .remove(0)
                .outcome
        };
        // The verdicts agree; the citation does not.
        assert_eq!(
            run("xudo.a"),
            TestOutcome::Fail {
                actual: Expectation::Confirm,
                denial: None,
                decided_by: Some(ActionId::new("xudo.b")),
            }
        );
        assert_eq!(run("xudo.b"), TestOutcome::Pass);
    }
}
