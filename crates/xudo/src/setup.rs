//! Validation shared by the ordered `xudo setup` command.

use std::path::Path;

use xudo_backend::paths_to_root::{HostView, Lookup};
use xudo_policy::valid_account_name;
use xudo_sys::Installer;

/// Whether two passwd spellings resolve to the same numeric account.
/// Ambiguous or malformed records are left to `validate_user` and enrol's
/// own fail-closed account checks; an exact spelling is always a collision.
pub(crate) fn same_account(host: &dyn HostView, user: &str, account: &str) -> bool {
    if user == account {
        return true;
    }
    let Lookup::Found(bytes) = host.read(Path::new("/etc/passwd")) else {
        return false;
    };
    matches!(
        (unique_passwd_uid(&bytes, user), unique_passwd_uid(&bytes, account)),
        (Some(a), Some(b)) if a == b
    )
}

fn unique_passwd_uid(bytes: &[u8], name: &str) -> Option<u32> {
    let rows: Vec<_> = bytes
        .split(|byte| *byte == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .filter_map(|line| {
            let (row_name, rest) = line.split_once(':')?;
            let (_password, rest) = rest.split_once(':')?;
            let (uid, _rest) = rest.split_once(':')?;
            if row_name == name {
                uid.parse::<u32>().ok()
            } else {
                None
            }
        })
        .collect();
    match rows.as_slice() {
        [uid] => Some(*uid),
        _ => None,
    }
}

/// Refuses unsafe or unknown targets before an executor can be called.
pub(crate) fn validate_user(
    host: &dyn HostView,
    installer: &dyn Installer,
    user: &str,
) -> Result<(), String> {
    if !valid_account_name(user) {
        return Err("user name must be a plain local account name".to_owned());
    }
    let bytes = match host.read(Path::new("/etc/passwd")) {
        Lookup::Found(bytes) => bytes,
        Lookup::Missing => {
            return Err("/etc/passwd is missing; refusing to guess the account".to_owned());
        }
        Lookup::Unreadable(reason) => {
            return Err(format!("cannot verify /etc/passwd: {reason}"));
        }
    };
    let matches: Vec<Result<u32, ()>> = bytes
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let line = std::str::from_utf8(line).ok()?;
            let (name, rest) = line.split_once(':')?;
            let (_password, rest) = rest.split_once(':')?;
            let (uid, _rest) = rest.split_once(':')?;
            if name != user {
                return None;
            }
            let parsed = if uid.is_empty() || !uid.bytes().all(|byte| byte.is_ascii_digit()) {
                Err(())
            } else {
                uid.parse::<u32>().map_err(|_| ())
            };
            Some(parsed)
        })
        .collect();
    let uid = match matches.as_slice() {
        [] => return Err(format!("{user} is not in /etc/passwd")),
        [uid] => (*uid).map_err(|()| format!("{user} has an invalid uid in /etc/passwd"))?,
        _ => return Err(format!("{user} is ambiguous in /etc/passwd")),
    };
    if uid == 0 {
        return Err("refusing to add uid 0 to the xudo group".to_owned());
    }
    if uid < 1000 {
        return Err(format!("refusing system account {user} (uid {uid})"));
    }
    let agents = installer
        .agent_list()
        .map_err(|error| format!("cannot verify registered harness accounts: {error}"))?;
    let accounts: Vec<_> = agents
        .iter()
        .map(|agent| agent.agent.account.as_str())
        .collect();
    if registered_harness(user, &accounts) {
        return Err(format!("refusing registered harness account {user}"));
    }
    Ok(())
}

fn registered_harness(user: &str, accounts: &[&str]) -> bool {
    accounts.contains(&user)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::{registered_harness, same_account, validate_user};
    use xudo_backend::paths_to_root::{Caller, Lookup, MemoryHost};
    use xudo_sys::RefusingInstaller;

    fn host(passwd: &[u8]) -> MemoryHost {
        MemoryHost::new(Caller {
            uid: 1000,
            gid: 1000,
            groups: Lookup::Found(vec![]),
        })
        .dir("/", 0, 0, 0o755)
        .dir("/etc", 0, 0, 0o755)
        .file("/etc/passwd", 0, 0, 0o644, passwd)
    }

    #[test]
    fn setup_never_adds_root_or_an_unknown_user() {
        let passwd = b"root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n";
        assert!(
            validate_user(&host(passwd), &RefusingInstaller, "root")
                .unwrap_err()
                .contains("uid 0")
        );
        assert!(
            validate_user(&host(passwd), &RefusingInstaller, "missing")
                .unwrap_err()
                .contains("not in /etc/passwd")
        );
    }

    #[test]
    fn setup_user_name_metacharacters_are_refused_before_account_lookup() {
        let host = host(b"alice:x:1000:1000::/home/alice:/bin/sh\n");
        for user in ["", "-alice", "a b", "a\nalice", "a;id", "a$(id)"] {
            let reason = validate_user(&host, &RefusingInstaller, user).unwrap_err();
            assert!(
                reason.contains("plain local account name"),
                "{user:?}: {reason}"
            );
        }
    }

    #[test]
    fn setup_refuses_system_accounts() {
        let machine = host(b"daemon:x:999:999::/usr/sbin:/usr/sbin/nologin\n");
        assert!(
            validate_user(&machine, &RefusingInstaller, "daemon")
                .unwrap_err()
                .contains("system account")
        );
    }

    #[test]
    fn setup_refuses_ambiguous_passwd_names() {
        let machine = host(
            b"alice:x:1000:1000::/home/alice:/bin/sh\nalice:x:1001:1001::/home/alice:/bin/sh\n",
        );
        assert!(
            validate_user(&machine, &RefusingInstaller, "alice")
                .unwrap_err()
                .contains("ambiguous")
        );
    }

    #[test]
    fn setup_refuses_a_malformed_uid() {
        let machine = host(b"alice:x:+1000:1000::/home/alice:/bin/sh\n");
        assert!(
            validate_user(&machine, &RefusingInstaller, "alice")
                .unwrap_err()
                .contains("invalid uid")
        );
    }

    #[test]
    fn setup_account_collision_check_handles_missing_or_unresolved_names() {
        let absent = MemoryHost::new(Caller {
            uid: 1000,
            gid: 1000,
            groups: Lookup::Found(vec![]),
        })
        .dir("/", 0, 0, 0o755)
        .dir("/etc", 0, 0, 0o755);
        assert!(!same_account(&absent, "alice", "agent"));

        let machine = host(b"alice:x:1000:1000::/home/alice:/bin/sh\n");
        assert!(!same_account(&machine, "unknown", "alice"));

        let distinct = host(
            b"alice:x:1000:1000::/home/alice:/bin/sh\nagent:x:1001:1001::/home/agent:/bin/sh\n",
        );
        assert!(!same_account(&distinct, "alice", "agent"));

        assert!(!same_account(&host(b"alice\n"), "alice", "agent"));
        assert!(!same_account(&host(b"alice:x\n"), "alice", "agent"));
        assert!(!same_account(&host(b"alice:x:1000\n"), "alice", "agent"));
    }

    #[test]
    fn setup_ignores_malformed_passwd_records_when_matching_a_user() {
        for passwd in [
            b"alice\n".as_slice(),
            b"alice:x\n".as_slice(),
            b"alice:x:1000\n".as_slice(),
            b"alice:\xff:1000:1000::/home/alice:/bin/sh\n".as_slice(),
        ] {
            let reason = validate_user(&host(passwd), &RefusingInstaller, "alice").unwrap_err();
            assert!(reason.contains("not in /etc/passwd"), "{reason}");
        }
    }

    #[test]
    fn setup_refuses_missing_or_unreadable_passwd_data() {
        let absent = MemoryHost::new(Caller {
            uid: 1000,
            gid: 1000,
            groups: Lookup::Found(vec![]),
        })
        .dir("/", 0, 0, 0o755)
        .dir("/etc", 0, 0, 0o755);
        assert!(
            validate_user(&absent, &RefusingInstaller, "alice")
                .unwrap_err()
                .contains("missing")
        );

        let unreadable = MemoryHost::new(Caller {
            uid: 1000,
            gid: 1000,
            groups: Lookup::Found(vec![]),
        })
        .dir("/", 0, 0, 0o755)
        .dir("/etc", 0, 0, 0o755)
        .fault("/etc/passwd", "denied");
        assert!(
            validate_user(&unreadable, &RefusingInstaller, "alice")
                .unwrap_err()
                .contains("denied")
        );
    }

    #[test]
    fn setup_never_adds_a_harness_account_to_the_group() {
        assert!(registered_harness("agent", &["human", "agent"]));
        assert!(!registered_harness("human", &["agent"]));
    }

    #[test]
    fn setup_fails_closed_when_the_registered_harnesses_cannot_be_read() {
        let machine = host(b"alice:x:1000:1000::/home/alice:/bin/sh\n");
        let reason = validate_user(&machine, &RefusingInstaller, "alice").unwrap_err();
        assert!(reason.contains("cannot verify registered harness accounts"));
    }

    #[test]
    fn setup_never_reads_a_password_or_a_tty() {
        let source = include_str!("cli.rs");
        let start = source.find("fn setup_command(").expect("setup function");
        let end = source[start..]
            .find("\nfn ")
            .map(|offset| start + offset)
            .expect("next function");
        let body = &source[start..end];
        assert!(!body.contains("stdin"), "setup reads stdin");
        assert!(!body.contains("/dev/tty"), "setup opens a tty");
        assert!(
            !body.contains("SUDO_USER"),
            "setup infers the human from the environment"
        );
    }
}
