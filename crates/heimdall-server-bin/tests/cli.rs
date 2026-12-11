//! Runs the real `heimdall-server` binary's admin commands.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(config: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_heimdall-server"))
        // CI and containers often run as root.
        .env("HEIMDALL_ALLOW_ROOT", "1")
        .arg("--config")
        .arg(config)
        .args(args)
        .env_remove("RUST_LOG")
        .env_remove("HEIMDALL_CONFIG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn ok(config: &Path, args: &[&str], stdin: Option<&str>) -> String {
    let out = run(config, args, stdin);
    assert!(
        out.status.success(),
        "{args:?} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn fails(config: &Path, args: &[&str]) -> String {
    fails_with(config, args, None)
}

fn fails_with(config: &Path, args: &[&str], stdin: Option<&str>) -> String {
    let out = run(config, args, stdin);
    assert!(!out.status.success(), "{args:?} should have failed");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn admin_commands() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("heimdall.toml");

    // Without a config file, commands explain how to make one.
    assert!(fails(&config, &["user", "list"]).contains("config init"));

    ok(
        &config,
        &["config", "init", "--domain", "PTT.Example.org"],
        None,
    );
    assert!(fails(&config, &["config", "init", "--domain", "x.example"]).contains("--force"));
    let check = ok(&config, &["config", "check"], None);
    assert!(check.contains("Domain: ptt.example.org"));
    assert!(check.contains("OPAQUE server key: not made yet"), "{check}");

    assert!(ok(&config, &["user", "list"], None).contains("No accounts"));
    ok(
        &config,
        &["user", "add", "Kim", "--admin", "--password-stdin"],
        Some(
            "kim password
",
        ),
    );
    ok(
        &config,
        &["user", "add", "Sam", "--password-stdin"],
        Some(
            "sam password
",
        ),
    );
    assert!(
        fails_with(
            &config,
            &["user", "add", "kim", "--password-stdin"],
            Some(
                "another one
"
            )
        )
        .contains("taken")
    );
    assert!(
        fails_with(
            &config,
            &["user", "add", "Ana", "--password-stdin"],
            Some(
                "short
"
            )
        )
        .contains("at least")
    );
    assert!(ok(&config, &["user", "list"], None).contains("Kim (admin)"));
    ok(&config, &["user", "make-admin", "sam"], None);
    ok(&config, &["user", "remove-admin", "Sam"], None);
    assert!(fails(&config, &["user", "make-admin", "Nobody"]).contains("No account named"));

    // Channels: names and sizes only. There is no command to see who is
    // in one, or what anyone's lists hold.
    assert!(ok(&config, &["channel", "list"], None).contains("No channels"));
    assert!(fails(&config, &["channel", "members", "Hiking"]).contains("unrecognized"));
    assert!(fails(&config, &["channel", "reset-room", "nowhere"]).contains("not a channel"));
    assert!(fails(&config, &["user", "show", "Sam"]).contains("unrecognized"));

    // Sign-ups.
    assert!(ok(&config, &["signups", "list"], None).contains("Sign-ups: closed"));
    assert!(ok(&config, &["signups", "require-approval"], None).contains("an admin approves"));
    assert!(ok(&config, &["signups", "list"], None).contains("No requests waiting"));
    assert!(fails(&config, &["signups", "approve", "Nobody"]).contains("No sign-up request"));

    // Logging out: one account or everyone, browsers or everywhere.
    assert!(
        ok(&config, &["user", "logout", "sam"], None).contains("Logged Sam out of 0 web logins")
    );
    assert!(
        ok(&config, &["user", "logout", "Sam", "--everywhere"], None).contains("out everywhere")
    );
    assert!(ok(&config, &["user", "logout", "--everyone"], None).contains("Apps stay logged in"));
    assert!(
        ok(
            &config,
            &["user", "logout", "--everyone", "--everywhere"],
            None
        )
        .contains("Logged everyone out everywhere")
    );
    assert!(fails(&config, &["user", "logout"]).contains("required"));
    assert!(fails(&config, &["user", "logout", "Sam", "--everyone"]).contains("cannot be used"));
    assert!(fails(&config, &["user", "logout", "Nobody"]).contains("No account named"));
    assert!(!ok(&config, &["user", "list"], None).contains("Sam (disabled)"));

    ok(&config, &["user", "disable", "Sam"], None);
    assert!(ok(&config, &["user", "list"], None).contains("Sam (disabled)"));
    ok(
        &config,
        &["user", "passwd", "Kim", "--password-stdin"],
        Some(
            "new kim password
",
        ),
    );

    // The passwords never leave the program: the database holds OPAQUE
    // records, made with the server's key, which `config check` reports.
    let check = ok(&config, &["config", "check"], None);
    assert!(
        check.contains("OPAQUE server key: set up, fingerprint"),
        "{check}"
    );
    assert!(ok(&config, &["user", "second-factor-off", "kim"], None).contains("Turned off"));
    assert!(fails(&config, &["user", "second-factor-off", "Nobody"]).contains("No account named"));

    ok(&config, &["user", "delete", "Sam"], None);
    assert!(fails(&config, &["user", "delete", "Sam"]).contains("No account named"));

    // The database sits next to the config file.
    assert!(dir.path().join("heimdall.db").exists());
}

#[test]
fn bad_config_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("heimdall.toml");
    std::fs::write(
        &config,
        "[server]\ndomain = \"example.org\"\nbnid = \"0.0.0.0:1\"\n",
    )
    .unwrap();
    let err = fails(&config, &["config", "check"]);
    assert!(err.contains("bnid"), "{err}");
}

#[test]
fn invitations_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("heimdall.toml");
    ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    let made = ok(
        &config,
        &["invite", "create", "--uses", "2", "--days", "3"],
        None,
    );
    assert!(made.contains("Invite 1: 2 people can sign up"), "{made}");
    assert!(
        made.contains("heimdall://invite?domain=example.org"),
        "{made}"
    );
    let listed = ok(&config, &["invite", "list"], None);
    assert!(listed.contains("created by the command line"), "{listed}");
    ok(&config, &["invite", "revoke", "1"], None);
    assert!(!ok(&config, &["invite", "list"], None).contains("created by the command line"));
    assert!(fails(&config, &["invite", "revoke", "1"]).contains("There is no invite"));
}

#[test]
fn server_status_and_migrate() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("heimdall.toml");
    ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    let check = ok(&config, &["config", "check"], None);
    assert!(
        check.contains("Copy before a database update: yes"),
        "{check}"
    );
    assert!(
        check.contains("Restart estimate told to the apps: 10 seconds"),
        "{check}"
    );

    // Before the database exists, status changes nothing and says so.
    let status = ok(&config, &["server", "status"], None);
    assert!(status.starts_with("Heimdall server "), "{status}");
    // Which build, for a bug report.
    assert!(status.contains(", commit "), "{status}");
    let short = ok(&config, &["-V"], None);
    assert!(short.starts_with("heimdall-server 0."), "{short}");
    assert!(!short.contains("commit"), "{short}");
    assert!(ok(&config, &["--version"], None).contains(", commit "));
    assert!(status.contains("not made yet"), "{status}");
    assert!(!dir.path().join("heimdall.db").exists());

    // Migrating makes it, without serving; after that nothing waits.
    let migrated = ok(&config, &["server", "migrate"], None);
    assert!(migrated.contains("Made the database"), "{migrated}");
    assert!(dir.path().join("heimdall.db").exists());
    let status = ok(&config, &["server", "status"], None);
    assert!(status.contains("Migrations waiting: none"), "{status}");
    assert!(!status.contains("Copies kept"), "{status}");
    let again = ok(&config, &["server", "migrate"], None);
    assert!(again.contains("Nothing to do"), "{again}");

    // The commands are in their group, not at the top level.
    assert!(fails(&config, &["status"]).contains("unrecognized"));
    assert!(fails(&config, &["migrate"]).contains("unrecognized"));
}

/// The real program, told to stop as systemd does: it says so in its log,
/// and ends with status 0.
#[cfg(unix)]
#[test]
fn sigterm_stops_the_server_cleanly() {
    use std::io::{BufRead, BufReader};

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("heimdall.toml");
    std::fs::write(
        &config,
        "[server]\ndomain = \"example.org\"\nbind = \"127.0.0.1:0\"\n\
         [quic]\nenabled = false\n[push]\nenabled = false\n[web]\nenabled = false\n",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_heimdall-server"))
        .env("HEIMDALL_ALLOW_ROOT", "1")
        .env_remove("RUST_LOG")
        .env_remove("HEIMDALL_CONFIG")
        .arg("--config")
        .arg(&config)
        .arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut seen = String::new();
    // Once it listens, its signal handlers are in place.
    for line in log.by_ref() {
        let line = line.unwrap();
        seen.push_str(&line);
        seen.push('\n');
        if line.contains("listening on") {
            break;
        }
    }
    assert!(seen.contains("listening on"), "{seen}");
    // A moment for the handlers, which are set as serving starts.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let pid = rustix::process::Pid::from_child(&child);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    for line in log {
        seen.push_str(&line.unwrap());
        seen.push('\n');
    }
    let status = child.wait().unwrap();
    assert!(status.success(), "{status:?}\n{seen}");
    assert!(seen.contains("asked to stop"), "{seen}");
    assert!(seen.contains("stopped"), "{seen}");
}
