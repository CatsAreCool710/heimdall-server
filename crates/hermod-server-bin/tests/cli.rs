//! Runs the real `hermod-server` binary's admin commands.

#[path = "../../hermod-server/tests/common/public.rs"]
mod public;
use hermod_server::db::Db;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(config: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    use tokio::io::AsyncWriteExt;
    use tokio::time::{Duration, timeout};

    let run = async {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_hermod-server"))
            .kill_on_drop(true)
            // CI and containers often run as root.
            .env("HERMOD_ALLOW_ROOT", "1")
            .arg("--config")
            .arg(config)
            .args(args)
            .env_remove("RUST_LOG")
            .env_remove("HERMOD_CONFIG")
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
                .await
                .unwrap();
        }
        child.wait_with_output().await.unwrap()
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(60), run)
                .await
                .unwrap_or_else(|_| panic!("{} command did not exit within a minute", args[0]))
        })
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

/// `hermod-server config check | head -1`: the reader takes its line
/// and goes. The command ends quietly, with the status of a program a
/// closed pipe stopped, and does not panic.
#[test]
fn a_command_whose_reader_went_away_ends_quietly() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    // A pipe that nobody reads: every write to it fails.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = Command::new(env!("CARGO_BIN_EXE_hermod-server"))
        .env("HERMOD_ALLOW_ROOT", "1")
        .arg("--config")
        .arg(&config)
        .args(["config", "check"])
        .env_remove("RUST_LOG")
        .env_remove("HERMOD_CONFIG")
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.is_empty(), "{said}");
    assert_eq!(out.status.code(), Some(141));
}

#[test]
fn admin_commands() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");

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
    assert!(ok(&config, &["user", "list"], None).contains("Kim (Admin)"));
    ok(&config, &["user", "make-admin", "sam"], None);
    ok(&config, &["user", "remove-admin", "Sam"], None);
    assert!(fails(&config, &["user", "make-admin", "Nobody"]).contains("No account named"));

    // Channels: names and sizes only. There is no command to see who is
    // in one, or what anyone's lists hold.
    assert_eq!(
        ok(&config, &["channel", "list"], None).trim(),
        "No public channels."
    );
    assert!(fails(&config, &["channel", "members", "Hiking"]).contains("unrecognized"));
    assert!(fails(&config, &["channel", "reset-room", "nowhere"]).contains("unrecognized"));
    assert!(fails(&config, &["user", "show", "Sam"]).contains("unrecognized"));

    // The servers a public channel takes people from.
    assert!(fails(&config, &["channel", "servers", "Hiking"]).contains("No such public channel."));
    let file = hermod_server::config::FileConfig::load(&config).unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let db = hermod_server::db::Db::open_with_backup(
            &file.database.path,
            hermod_server::db::DATABASE_CONNECTIONS,
            false,
        )
        .await
        .unwrap();
        db.create_channel(
            "Hiking",
            &file.server.domain,
            &public::staff(
                "Hiking",
                &file.server.domain,
                hermod_proto::Reach::Federated,
            ),
            public::operator(&db).await,
            hermod_proto::Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();
        // Closed before the command line opens it: the runtime goes
        // with this block, and the connections it leaves open can keep
        // the database locked, as on Windows.
        db.close().await;
    });
    // A channel is named by its name, with # in front, or by its whole
    // address.
    let whole = format!("#Hiking@{}", file.server.domain);
    assert_eq!(ok(&config, &["channel", "list"], None).trim(), whole);
    for typed in ["#hiking", whole.as_str()] {
        assert!(
            ok(&config, &["channel", "servers", typed], None)
                .contains("Hiking takes people from any server"),
            "{typed}"
        );
    }
    assert!(
        fails(&config, &["channel", "servers", "#Hiking@example.net"]).contains(
            "#Hiking@example.net is on another server. This command is for the channels of"
        )
    );
    assert!(
        fails(
            &config,
            &[
                "channel",
                "servers",
                &format!("Hiking@{}", file.server.domain)
            ]
        )
        .contains("A channel's address starts with #. If you mean the channel, type #Hiking@")
    );
    assert!(
        fails(&config, &["channel", "servers", "@sam@example.net"])
            .contains("@sam@example.net is not a channel.")
    );
    let servers = ok(&config, &["channel", "servers", "hiking"], None);
    assert!(
        servers.contains("Hiking takes people from any server: no list is set here."),
        "{servers}"
    );
    assert!(
        servers.contains("Its staff's rules list no servers."),
        "{servers}"
    );
    let allow = |domain: &str| {
        ok(
            &config,
            &["channel", "allow-server", "Hiking", domain],
            None,
        )
    };
    assert!(
        allow("Example.NET")
            .starts_with("Hiking now takes people on other servers only from example.net.")
    );
    assert!(allow("example.net").contains("is on Hiking's list already"));
    assert!(allow("example.com").starts_with("Hiking takes people from example.com too."));
    assert!(
        ok(&config, &["channel", "servers", "Hiking"], None)
            .contains("Hiking takes people on other servers only from: example.com, example.net.")
    );
    assert!(
        fails(
            &config,
            &["channel", "allow-server", "Hiking", "ptt.example.org"]
        )
        .contains("is this server")
    );
    assert!(
        fails(&config, &["channel", "allow-server", "Hiking", "192.0.2.1"])
            .contains("not a domain")
    );
    let remove = |domain: &str| {
        ok(
            &config,
            &["channel", "remove-server", "Hiking", domain],
            None,
        )
    };
    assert!(remove("example.com").contains("Its people are put out of Hiking."));
    assert!(
        fails(
            &config,
            &["channel", "remove-server", "Hiking", "example.com"]
        )
        .contains("is not on Hiking's list")
    );
    assert!(remove("example.net").contains("takes people from any server again"));
    allow("example.net");
    assert!(
        ok(&config, &["channel", "any-server", "Hiking"], None)
            .starts_with("Deleted Hiking's list.")
    );
    assert!(ok(&config, &["channel", "any-server", "Hiking"], None).contains("had no list"));

    // Invite-only channels and their tickets stay outside staff tools.
    assert!(fails(&config, &["channel", "suspend", "Hiking"]).contains("unrecognized"));
    let private = hermod_e2ee::RoomKey::random();
    let den = private.id();
    let ticket = hermod_proto::JoinTicket::random();
    let ids = tokio::runtime::Runtime::new().unwrap().block_on(async {
        let db = hermod_server::db::Db::open_with_backup(
            &file.database.path,
            hermod_server::db::DATABASE_CONNECTIONS,
            false,
        )
        .await
        .unwrap();
        let kim = db.find_user("Kim").await.unwrap().unwrap();
        let maker = hermod_server::db::Maker {
            user_id: kim.id,
            private_per_account: 0,
            staff: false,
        };
        use hermod_proto::moderation::{Admin, ChannelState, Level, NextRoster};
        let by = format!("kim@{}", file.server.domain);
        let key = hermod_e2ee::AccountSecret::generate();
        assert!(
            db.publish_identity(kim.id, &key.identity_info(), None, None, 0, &[])
                .await
                .unwrap()
        );
        let first = NextRoster::first(&den).roster(vec![Admin {
            address: by.clone(),
            level: Level::Owner,
            key: key.identity_key(),
        }]);
        let state = ChannelState::start(&den, key.sign_roster(&first)).unwrap();
        assert_eq!(
            db.create_private_channel(
                &file.server.domain,
                &private.auth_key(),
                &state,
                maker,
                hermod_proto::Reach::Federated
            )
            .await
            .unwrap(),
            Ok(true)
        );
        let mut ids = Vec::new();
        for (ticket, label, uses) in [
            (ticket.clone(), Some("Choir"), Some(5)),
            (hermod_proto::JoinTicket::random(), None, None),
            (hermod_proto::JoinTicket::random(), None, Some(1)),
        ] {
            ids.push(
                db.create_ticket(&den, &ticket.hash(), &by, label, None, uses)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        // Closed before the command line opens it: the runtime goes
        // with this block, and the connections it leaves open can keep
        // the database locked, as on Windows.
        db.close().await;
        ids
    });
    assert_eq!(ids.len(), 3);
    // A voluntary alias remains visible only through the ordinary directory.
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let db = hermod_server::db::Db::open_with_backup(
            &file.database.path,
            hermod_server::db::DATABASE_CONNECTIONS,
            false,
        )
        .await
        .unwrap();
        let listed = db
            .list_channel(&den, "Den", &file.server.domain, Some("For the choir"))
            .await
            .unwrap();
        assert!(listed.is_ok(), "{listed:?}");
        let asked = db
            .ask_to_join(
                &den,
                &format!("sam@{}", file.server.domain),
                1,
                &file.server.domain,
                &hermod_proto::RequestToken::random(),
                &|_| true,
            )
            .await
            .unwrap();
        assert_eq!(asked, hermod_proto::AskResult::Sent);
        // Closed before the command line opens it: the runtime goes
        // with this block, and the connections it leaves open can keep
        // the database locked, as on Windows.
        db.close().await;
    });
    for args in [
        vec!["channel", "list"],
        vec!["channel", "list", "--rooms"],
        vec!["audit", "list"],
    ] {
        let out = ok(&config, &args, None);
        for hidden in [&den, "Den", "Choir", "For the choir", "invite-only"] {
            assert!(!out.contains(hidden), "{out}");
        }
    }
    for target in [&den, "Den"] {
        for args in [
            vec!["channel", "link", "list", target],
            vec!["channel", "unlist", target],
            vec!["channel", "servers", target],
            vec!["channel", "max-members", target, "3"],
            vec!["channel", "reset-room", target],
            vec!["room", "purge", target],
        ] {
            assert!(!fails(&config, &args).contains(&den));
        }
    }
    assert_eq!(
        ok(&config, &["channel", "capacity"], None).trim(),
        "1 invite-only channel, 0 bytes of stored history."
    );
    // The config that `config init` writes names the two limits, and
    // one that still names the old `members` is refused.
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(
        text.contains("private_members = 100\npublic_members = 1000\n"),
        "{text}"
    );
    assert!(!text.contains("\nmembers = 0"), "{text}");

    for command in ["block", "unblock"] {
        for account in ["Sam", "sam@example.net"] {
            assert!(
                fails(&config, &["channel", command, "Hiking", account]).contains("unrecognized")
            );
        }
    }
    // Sign-ups.
    assert!(ok(&config, &["signups", "list"], None).contains("Sign-ups: closed"));
    assert!(ok(&config, &["signups", "require-approval"], None).contains("an Admin approves"));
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

    let warning = fails(&config, &["user", "delete", "Sam"]);
    assert!(warning.contains("deleted for everyone") && warning.contains("--confirm"));
    ok(&config, &["user", "delete", "Sam", "--confirm"], None);
    assert!(fails(&config, &["user", "delete", "Sam", "--confirm"]).contains("No account named"));

    // A database operator has no case permissions.
    assert!(fails(&config, &["report", "list"]).contains("unrecognized"));
    let record = ok(&config, &["audit", "list"], None);
    assert!(
        record.contains("operator disabled Sam@ptt.example.org."),
        "{record}"
    );
    assert!(
        ok(&config, &["audit", "list", "--about", "kim"], None).contains("Nothing is recorded.")
    );

    // One that Kim made, about someone on another server.
    let id = "019b0f5e-7c3a-7abc-8def-0123456789ab";
    let recording = b"OggS what the reporter's device played";
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        use hermod_proto::{ReportAbout, ReportCategory, ReportedItem, ReportedKind};
        let db = hermod_server::db::Db::open_with_backup(
            &file.database.path,
            hermod_server::db::DATABASE_CONNECTIONS,
            false,
        )
        .await
        .unwrap();
        let kim = db.find_user("Kim").await.unwrap().unwrap();
        let from = |kind| ReportedItem {
            seq: None,
            from: "sam@example.net".into(),
            at: 1_765_400_000,
            kind,
        };
        let added = db
            .add_report(&hermod_server::db::NewReportRow {
                id,
                reporter: Some(kim.id),
                from: &format!("Kim@{}", file.server.domain),
                about: &ReportAbout::Person {
                    address: "sam@example.net".into(),
                },
                category: ReportCategory::Harassment,
                note: "every day",
                items: &[
                    from(ReportedKind::Text {
                        text: "the words".into(),
                    }),
                    from(ReportedKind::Voice {
                        millis: 4000,
                        audio: Some(recording.to_vec()),
                        kept_audio: 0,
                    }),
                ],
                room: None,
                channel: None,
                hub: None,
                forward: true,
                forward_with_name: false,
                forward_note: false,
                forwarded_by: None,
                origin_id: None,
                at: 1_765_400_100,
            })
            .await
            .unwrap();
        assert!(added);
        // Closed before the command line opens it: the runtime goes
        // with this block, and the connections it leaves open can keep
        // the database locked, as on Windows.
        db.close().await;
    });
    for action in ["show", "resolve", "forward", "delete"] {
        let error = fails(&config, &["report", action, id]);
        assert!(error.contains("unrecognized"));
        assert!(!error.contains("reporter's device"));
    }
    assert!(!ok(&config, &["audit", "list"], None).contains(id));
    // An account whose reports the server stops taking, and takes again.
    assert!(
        ok(&config, &["user", "no-reports", "kim"], None)
            .contains("The server no longer takes reports from kim.")
    );
    assert!(
        ok(&config, &["user", "reports-ok", "kim"], None)
            .contains("The server takes reports from kim again.")
    );
    assert!(fails(&config, &["user", "no-reports", "Nobody"]).contains("No account named"));
    assert!(
        ok(&config, &["audit", "list", "--about", "kim"], None)
            .contains("operator stopped taking reports from Kim@")
    );

    // The database sits next to the config file.
    assert!(dir.path().join("hermod.db").exists());
}

#[test]
fn accounts_are_warned_suspended_and_kept_out_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    for (name, role) in [("Rae", Some("--owner")), ("Sam", None)] {
        let mut args = vec!["user", "add", name, "--password-stdin"];
        args.extend(role);
        ok(&config, &args, Some("a long password\n"));
    }

    // A warning, which needs text and an account of this server.
    let done = ok(&config, &["user", "warn", "sam", "Stop shouting."], None);
    assert!(done.starts_with("Warned Sam."), "{done}");
    assert!(fails(&config, &["user", "warn", "Sam", " "]).contains("A warning needs some text."));
    assert!(fails(&config, &["user", "warn", "Nobody", "Stop."]).contains("No account named"));
    assert!(
        fails(&config, &["user", "warn", "sam@example.net", "Stop."]).contains("another server")
    );
    assert!(
        fails(
            &config,
            &["user", "warn", "Sam", "Stop.", "--report", "0199"]
        )
        .contains("unexpected argument")
    );

    // A suspension, for a length of time.
    assert!(fails(&config, &["user", "suspend", "Sam"]).contains("--for"));
    assert!(
        fails(&config, &["user", "suspend", "Sam", "--for", "soon"])
            .contains("is not a length of time: try 7d, 12h or 30m")
    );
    for short_or_long in ["10s", "600 weeks"] {
        assert!(
            fails(&config, &["user", "suspend", "Sam", "--for", short_or_long])
                .contains("from one minute to five years")
        );
    }
    let done = ok(
        &config,
        &["user", "suspend", "Sam", "--for", "7d", "--reason", "Spam."],
        None,
    );
    assert!(done.starts_with("Suspended Sam until "), "{done}");
    assert!(done.contains("UTC. The suspension ends by itself."));
    let list = ok(&config, &["user", "list"], None);
    assert!(list.contains("Sam (suspended until "), "{list}");
    // The command line acts on an owner too.
    ok(&config, &["user", "suspend", "Rae", "--for", "1h"], None);
    assert!(ok(&config, &["user", "unsuspend", "Rae"], None).contains("Rae can log in again."));
    assert!(ok(&config, &["user", "unsuspend", "Sam"], None).contains("Sam can log in again."));
    assert!(fails(&config, &["user", "unsuspend", "Sam"]).contains("Sam is not suspended."));

    // Kept out of public channels: an account of this server, and one
    // of another by its address.
    let done = ok(
        &config,
        &["user", "restrict", "Sam", "--reason", "Spam in Lobby."],
        None,
    );
    assert!(
        done.starts_with("Sam is kept out of public channels until you let them back in."),
        "{done}"
    );
    assert!(fails(&config, &["user", "restrict", "Sam"]).contains("already kept out"));
    let done = ok(&config, &["user", "restrict", "Ana@Example.NET"], None);
    assert!(
        done.starts_with(
            "ana@example.net is kept out of the public channels of example.org until you let them back in."
        ),
        "{done}"
    );
    assert!(fails(&config, &["user", "restrict", "@example.net"]).contains("is not an address"));
    let list = ok(&config, &["user", "list"], None);
    assert!(list.contains("Sam (kept out of public channels)"), "{list}");
    assert!(
        list.contains(
            "ana@example.net (on another server, kept out of this server's public channels)"
        ),
        "{list}"
    );
    assert!(
        ok(&config, &["user", "unrestrict", "Sam"], None)
            .contains("Sam can open public channels again.")
    );
    assert!(
        ok(&config, &["user", "unrestrict", "ana@example.net"], None)
            .contains("ana@example.net can open the public channels of example.org again.")
    );
    assert!(fails(&config, &["user", "unrestrict", "Sam"]).contains("is not kept out"));

    // Local to this server, set by the admins, and able to reach other
    // servers again. Only an account of this server.
    let done = ok(&config, &["user", "local", "sam"], None);
    assert!(
        done.starts_with("Sam is local to example.org now."),
        "{done}"
    );
    assert!(done.contains("The person cannot change this themself."));
    assert!(
        fails(&config, &["user", "local", "Sam"])
            .contains("Sam is already local to example.org, set by the Admins.")
    );
    assert!(
        fails(&config, &["user", "local", "ana@example.net"]).contains(
            "ana@example.net is on another server. Only an account of example.org can be made local to it."
        )
    );
    assert!(fails(&config, &["user", "local", "Nobody"]).contains("No account named Nobody."));
    let list = ok(&config, &["user", "list"], None);
    assert!(
        list.contains("Sam (local to this server, set by the Admins)"),
        "{list}"
    );
    assert!(
        ok(&config, &["user", "federated", "Sam"], None)
            .starts_with("Sam can reach other servers again")
    );
    assert!(
        fails(&config, &["user", "federated", "Sam"])
            .contains("Sam can reach other servers already.")
    );
    let record = ok(&config, &["audit", "list"], None);
    assert!(
        record.contains("made local to this server") && record.contains("let reach other servers"),
        "{record}"
    );

    // Where the configuration starts accounts local, a new one is, and
    // the person can change it: the admins did not set it.
    let file = std::fs::read_to_string(&config).unwrap();
    assert!(file.contains("# new_accounts = \"federated\""), "{file}");
    let file = file.replace("# new_accounts = \"federated\"", "new_accounts = \"local\"");
    let local = dir.path().join("local.toml");
    std::fs::write(&local, file).unwrap();
    ok(
        &local,
        &["user", "add", "Lee", "--password-stdin"],
        Some("a long password\n"),
    );
    let list = ok(&local, &["user", "list"], None);
    assert!(list.contains("Lee (local to this server)"), "{list}");
    assert!(!list.contains("Sam ("), "{list}");

    // The record shows decisions, never free text.
    let record = ok(&config, &["audit", "list", "--about", "sam"], None);
    for line in [
        "operator warned Sam@example.org.",
        "operator suspended Sam@example.org.",
        "operator lifted the suspension of Sam@example.org.",
        "operator closed public channels to Sam@example.org.",
        "operator opened public channels to Sam@example.org.",
    ] {
        assert!(record.contains(line), "{line}: {record}");
    }
    assert!(!record.contains("Spam") && !record.contains("Stop shouting."));
    let record = ok(
        &config,
        &["audit", "list", "--about", "ana@example.net"],
        None,
    );
    assert!(record.contains("2 entries."), "{record}");

    // One account's own number of invite-only channels: a number, no
    // limit, or the server's number again.
    assert!(
        ok(&config, &["user", "channels", "Sam", "40"], None)
            .contains("Sam can have 40 invite-only channels.")
    );
    assert!(
        ok(
            &config,
            &["user", "channels", "@sam@example.org", "0"],
            None
        )
        .contains("Sam can have any number of invite-only channels.")
    );
    assert!(
        ok(&config, &["user", "channels", "Sam", "default"], None)
            .contains("Sam can have as many invite-only channels as the server allows everyone.")
    );
    assert!(
        fails(&config, &["user", "channels", "Sam", "many"])
            .contains("Give a number, 0 for no limit, or default for the server's number.")
    );
    assert!(fails(&config, &["user", "channels", "Sam", "100001"]).contains("at most 100000"));
    assert!(
        fails(&config, &["user", "channels", "ana@example.net", "5"])
            .contains("ana@example.net is on another server.")
    );
    assert!(fails(&config, &["user", "channels", "Nobody", "5"]).contains("No account named"));
    let record = ok(&config, &["audit", "list", "--about", "sam"], None);
    for line in [
        "operator set how many invite-only channels there can be for Sam@example.org: 40.",
        "operator set how many invite-only channels there can be for Sam@example.org: no limit.",
        "operator set how many invite-only channels there can be for Sam@example.org: the server's number.",
    ] {
        assert!(record.contains(line), "{line}: {record}");
    }
}

/// A channel on this server only is shown with `&` in front and no
/// server after it, and takes nobody from another server.
#[test]
fn channels_on_this_server_only_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    let file = hermod_server::config::FileConfig::load(&config).unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let db = hermod_server::db::Db::open_with_backup(
            &file.database.path,
            hermod_server::db::DATABASE_CONNECTIONS,
            false,
        )
        .await
        .unwrap();
        for (name, reach) in [
            ("Camping", hermod_proto::Reach::Local),
            ("Hiking", hermod_proto::Reach::Federated),
        ] {
            db.create_channel(
                name,
                "example.org",
                &public::staff(name, "example.org", reach),
                public::operator(&db).await,
                reach,
            )
            .await
            .unwrap()
            .unwrap();
        }
        // Closed before the command line opens it: the runtime goes
        // with this block, and the connections it leaves open can keep
        // the database locked, as on Windows.
        db.close().await;
    });
    assert_eq!(
        ok(&config, &["channel", "list"], None).trim(),
        "&Camping\n#Hiking@example.org"
    );
    let rooms = ok(&config, &["channel", "list", "--rooms"], None);
    assert!(rooms.contains("&Camping,"), "{rooms}");
    assert!(rooms.contains("#Hiking@example.org,"), "{rooms}");
    assert!(!rooms.contains("room "));
    // Named with either sign or none: a server has one of a name.
    let only = "Camping is on this server only: it takes nobody from another server. One of its Owners opens it to other servers from an app.";
    for typed in ["Camping", "&camping", "#camping", "#Camping@example.org"] {
        assert_eq!(
            ok(&config, &["channel", "servers", typed], None).trim(),
            only,
            "{typed}"
        );
    }
    assert!(
        fails(
            &config,
            &["channel", "allow-server", "Camping", "example.net"]
        )
        .contains(only)
    );
    assert!(
        fails(&config, &["channel", "servers", "&Camping@example.org"])
            .contains("A channel written with & is on one server only")
    );
    assert!(
        ok(&config, &["channel", "servers", "&hiking"], None)
            .contains("Hiking takes people from any server")
    );
    assert!(fails(&config, &["channel", "suspend", "Camping"]).contains("unrecognized"));
}

#[test]
fn a_room_id_that_starts_with_a_dash_is_never_an_operator_target() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    for command in [
        vec!["room", "purge", "-Zabc"],
        vec!["channel", "suspend", "-Zabc"],
        vec!["channel", "suspend", "-Zabc", "--reason", "spam"],
        vec!["channel", "unsuspend", "-Zabc"],
        vec!["channel", "unlist", "-Zabc"],
        vec!["channel", "link", "list", "-Zabc"],
        vec!["channel", "link", "revoke", "-Zabc", "1"],
        vec!["channel", "link", "revoke-all", "-Zabc"],
        vec!["channel", "max-members", "-Zabc", "5"],
        vec!["channel", "block", "-Zabc", "kim"],
        vec!["channel", "unblock", "-Zabc", "kim"],
        vec!["channel", "delete", "-Zabc"],
        vec!["channel", "reset", "-Zabc"],
        vec!["channel", "reset-room", "-Zabc"],
        vec!["channel", "purge", "-Zabc"],
        vec!["channel", "servers", "-Zabc"],
        vec!["channel", "allow-server", "-Zabc", "example.net"],
        vec!["channel", "remove-server", "-Zabc", "example.net"],
        vec!["channel", "any-server", "-Zabc"],
    ] {
        let out = run(&config, &command, None);
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("-Zabc"));
    }
}

#[test]
fn bad_config_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    std::fs::write(
        &config,
        "[server]\ndomain = \"example.org\"\nbnid = \"0.0.0.0:1\"\n",
    )
    .unwrap();
    let err = fails(&config, &["config", "check"]);
    assert!(err.contains("bnid"), "{err}");
}

/// `config check` reads the keys out of the database. Where it cannot,
/// it says so and does not say that there are none yet.
#[test]
fn config_check_says_when_the_keys_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    let database = dir.path().join("hermod.db");
    std::fs::write(&database, "not a database").unwrap();
    std::fs::write(
        &config,
        format!(
            "[server]\ndomain = \"example.org\"\n[database]\npath = '{}'\n[federation]\nenabled = true\n",
            database.display()
        ),
    )
    .unwrap();
    let check = ok(&config, &["config", "check"], None);
    assert!(
        check.contains("OPAQUE server key: could not check"),
        "{check}"
    );
    assert!(
        check.contains("Federation signing key: could not check"),
        "{check}"
    );
}

#[test]
fn invitations_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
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
        made.contains("hermod://invite?domain=example.org"),
        "{made}"
    );
    let listed = ok(&config, &["invite", "list"], None);
    assert!(listed.contains("created by the command line"), "{listed}");
    ok(&config, &["invite", "revoke", "1"], None);
    assert!(!ok(&config, &["invite", "list"], None).contains("created by the command line"));
    assert!(fails(&config, &["invite", "revoke", "1"]).contains("There is no invite"));
}

#[test]
fn a_replayed_proposer_command_never_changes_the_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    let reopen = || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let file = hermod_server::config::FileConfig::load(&config).unwrap();
            let db = hermod_server::db::Db::open_with_backup(
                &file.database.path,
                hermod_server::db::DATABASE_CONNECTIONS,
                true,
            )
            .await
            .unwrap();
            let cfg = std::sync::Arc::new(hermod_server::Config {
                domain: file.server.domain.clone(),
                ..Default::default()
            });
            let log = hermod_server::keylog::KeyLog::open(&db, &cfg)
                .await
                .unwrap();
            drop(log);
            db.close().await;
        })
    };
    reopen();
    assert!(ok(&config, &["server", "proposer"], None).contains("generation 1"));
    let replace = ["server", "proposer", "--rotate", "1", "--revoke"];
    assert!(ok(&config, &replace, None).contains("generation 1"));
    assert!(fails(&config, &["server", "proposer", "--rotate", "1"]).contains("revocation"));
    reopen();
    assert!(fails(&config, &replace).contains("no longer active"));
    assert!(ok(&config, &["server", "proposer"], None).contains("generation 2"));
    fails(&config, &["server", "proposer", "--revoke"]);
}

#[test]
fn server_status_and_migrate() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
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
    assert!(status.starts_with("Hermod server "), "{status}");
    // Which build, for a bug report.
    assert!(status.contains(", commit "), "{status}");
    let short = ok(&config, &["-V"], None);
    assert!(short.starts_with("hermod-server 0."), "{short}");
    assert!(!short.contains("commit"), "{short}");
    assert!(ok(&config, &["--version"], None).contains(", commit "));
    assert!(status.contains("not made yet"), "{status}");
    assert!(!dir.path().join("hermod.db").exists());

    // Migrating makes it, without serving; after that nothing waits.
    let migrated = ok(&config, &["server", "migrate"], None);
    assert!(migrated.contains("Made the database"), "{migrated}");
    assert!(dir.path().join("hermod.db").exists());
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
    let config = dir.path().join("hermod.toml");
    std::fs::write(
        &config,
        "[server]\ndomain = \"example.org\"\nbind = \"127.0.0.1:0\"\n\
         [quic]\nenabled = false\n[push]\nenabled = false\n[web]\nenabled = false\n",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_hermod-server"))
        .env("HERMOD_ALLOW_ROOT", "1")
        .env_remove("RUST_LOG")
        .env_remove("HERMOD_CONFIG")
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

/// A running server, stopped when the test ends.
struct Running {
    child: std::process::Child,
    port: u16,
    log: std::path::PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        let status = self.child.try_wait();
        if matches!(status, Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "test server status {status:?}\n{}",
                std::fs::read_to_string(&self.log).unwrap_or_default()
            );
        }
    }
}

/// Hold both addresses until each child needs its own. The tests
/// start in parallel and can otherwise pick another test's port.
fn start_pair(org: &Path, net: &Path, more: &str) -> (Running, Running) {
    const ORG: &str = "example.org.hermod.test";
    const NET: &str = "example.net.hermod.test";
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let org_port = first.local_addr().unwrap().port();
    let net_port = second.local_addr().unwrap().port();
    let a = start_federating(org, ORG, first, (NET, net_port), more);
    let b = start_federating(net, NET, second, (ORG, org_port), more);
    (a, b)
}
/// Write a federating test server's config and start it.
fn start_federating(
    config: &Path,
    domain: &str,
    reservation: std::net::TcpListener,
    peer: (&str, u16),
    more: &str,
) -> Running {
    let port = reservation.local_addr().unwrap().port();
    std::fs::write(
        config,
        format!(
            "[server]\ndomain = \"{domain}\"\nbind = \"127.0.0.1:{port}\"\n\
             [quic]\nenabled = false\n[push]\nenabled = false\n[web]\nenabled = false\n\
             [federation]\nenabled = true\nendpoint = \"http://127.0.0.1:{port}/s2s/1\"\n\
             test_peers = {{ \"{}\" = \"http://127.0.0.1:{}\" }}\n{more}",
            peer.0, peer.1
        ),
    )
    .unwrap();
    let log = config.with_extension("log");
    let errors = std::fs::File::create(&log).unwrap();
    drop(reservation);
    let child = Command::new(env!("CARGO_BIN_EXE_hermod-server"))
        .env("HERMOD_ALLOW_ROOT", "1")
        .env_remove("RUST_LOG")
        .env_remove("HERMOD_CONFIG")
        .arg("--config")
        .arg(config)
        .arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(errors)
        .spawn()
        .unwrap();
    let mut running = Running { child, port, log };
    for _ in 0..300 {
        assert!(
            running.child.try_wait().unwrap().is_none(),
            "{domain} exited during startup"
        );
        if let Some(document) = discovery(port) {
            let check = ok(config, &["config", "check"], None);
            let key = word_after(&check, "Federation signing key: ");
            assert!(
                key.len() == 22 && document.contains(&format!("\"{key}\"")),
                "wrong listener on {port}"
            );
            return running;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("{domain} did not start");
}

/// A socket can accept connections before the database opens.
/// Require discovery to publish this child process's own signing key.
fn discovery(port: u16) -> Option<String> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    stream
        .write_all(
            b"GET /.well-known/hermod HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .ok()?;
    let mut reply = String::new();
    stream.take(1 << 20).read_to_string(&mut reply).ok()?;
    reply.starts_with("HTTP/1.1 200 ").then_some(reply)
}

#[test]
fn a_listener_answering_one_byte_is_not_a_ready_server() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let unrelated = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0; 512];
        assert!(stream.read(&mut buf).unwrap() > 0);
        stream.write_all(b"H").unwrap();
    });
    assert!(discovery(port).is_none());
    unrelated.join().unwrap();
}

/// The first word after `marker` in `text`, without punctuation after it.
fn word_after<'a>(text: &'a str, marker: &str) -> &'a str {
    let rest = &text[text
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} in {text}"))..];
    rest[marker.len()..]
        .split_whitespace()
        .next()
        .unwrap()
        .trim_end_matches([',', '.', ':'])
}

#[test]
fn federation_is_off_until_turned_on() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("hermod.toml");
    // Nobody to ask, and no flag: off.
    let made = ok(
        &config,
        &["config", "init", "--domain", "example.org"],
        None,
    );
    assert!(made.contains("Federation is off."), "{made}");
    let check = ok(&config, &["config", "check"], None);
    assert!(check.contains("Federation: off"), "{check}");
    let list = ok(&config, &["federation", "list"], None);
    assert!(list.starts_with("Federation is off."), "{list}");
    assert!(list.contains("enabled = true under [federation]"), "{list}");
    assert!(list.contains("No other server"), "{list}");
    for needs_it in [
        vec!["federation", "ping", "example.net"],
        vec!["federation", "rotate-key"],
        // A key's id is base64url: about one in 64 starts with a dash, and
        // is still an id, not an option.
        vec!["federation", "revoke-key", "-Zabc"],
        vec!["federation", "pair", "create"],
        vec!["federation", "pair", "use"],
        vec!["federation", "pair", "list"],
        vec!["federation", "pair", "revoke", "1"],
    ] {
        let error = fails(&config, &needs_it);
        assert!(error.contains("Federation is off."), "{error}");
    }
    // No key was made for a server that does not federate.
    assert!(!ok(&config, &["federation", "list"], None).contains("Signing key"));

    // Asked for: on, with no key until the server first starts.
    let made = ok(
        &config,
        &[
            "config",
            "init",
            "--domain",
            "example.org",
            "--force",
            "--federation",
        ],
        None,
    );
    assert!(made.contains("Federation is on."), "{made}");
    let check = ok(&config, &["config", "check"], None);
    assert!(
        check.contains("Federation: on, with every server that is not blocked"),
        "{check}"
    );
    assert!(
        check.contains("Other servers reach this one at: https://example.org/s2s/1"),
        "{check}"
    );
    assert!(
        check.contains("Federation signing key: not made yet"),
        "{check}"
    );
    // A domain that cannot federate is refused when asked to.
    let error = fails(
        &config,
        &[
            "config",
            "init",
            "--domain",
            "example.org:8443",
            "--force",
            "--federation",
        ],
    );
    assert!(error.contains("cannot federate"), "{error}");

    // The lists are kept whether or not a server runs.
    let blocked = ok(&config, &["federation", "block", "Bad.Example"], None);
    assert!(blocked.starts_with("Blocked bad.example."), "{blocked}");
    let list = ok(&config, &["federation", "list"], None);
    assert!(
        list.contains("bad.example: blocked with the command line. Never talked to."),
        "{list}"
    );
    assert!(
        fails(&config, &["federation", "ping", "bad.example"])
            .contains("this server does not talk to bad.example"),
    );
    ok(&config, &["federation", "unblock", "bad.example"], None);
    assert!(fails(&config, &["federation", "unblock", "bad.example"]).contains("neither blocked"));
    assert!(fails(&config, &["federation", "block", "example.org"]).contains("is this server"));
    assert!(fails(&config, &["federation", "block", "192.0.2.1"]).contains("not a domain"));
    assert!(fails(&config, &["federation", "forget", "example.net"]).contains("Nothing is kept"));
    let allowed = ok(&config, &["federation", "allow", "example.net"], None);
    assert!(allowed.contains("mode is \"open\""), "{allowed}");
}

#[test]
fn two_servers_federate_from_the_command_line() {
    const ORG: &str = "example.org.hermod.test";
    const NET: &str = "example.net.hermod.test";
    let dir = tempfile::tempdir().unwrap();
    let (org_dir, net_dir) = (dir.path().join("org"), dir.path().join("net"));
    std::fs::create_dir_all(&org_dir).unwrap();
    std::fs::create_dir_all(&net_dir).unwrap();
    let (org, net) = (org_dir.join("hermod.toml"), net_dir.join("hermod.toml"));
    let (org_server, _net) = start_pair(&org, &net, "");
    let org_port = org_server.port;
    let check = ok(&org, &["config", "check"], None);
    let key = word_after(&check, "Federation signing key: ").to_string();
    assert_eq!(key.len(), 22, "{check}");
    assert!(
        check.contains(&format!(
            "Other servers reach this one at: http://127.0.0.1:{org_port}/s2s/1"
        )),
        "{check}"
    );

    let pong = ok(&org, &["federation", "ping", NET], None);
    assert!(pong.starts_with(&format!("{NET} answered in ")), "{pong}");
    assert!(
        pong.contains(&format!("accepted this server's key {key}.")),
        "{pong}"
    );
    let list = ok(&org, &["federation", "list"], None);
    assert!(
        list.contains(&format!("Signing key {key}: signs now")),
        "{list}"
    );
    assert!(
        list.contains(&format!("{NET}: allowed. First seen ")),
        "{list}"
    );
    assert!(
        list.contains("This hour: 0 requests from it, 1 to it"),
        "{list}"
    );
    assert!(list.contains("Its keys: "), "{list}");

    // One account there is cut off, and let back.
    let sam = format!("Sam@{NET}");
    let blocked = ok(&org, &["federation", "block-account", &sam], None);
    assert!(
        blocked.starts_with(&format!("Blocked sam@{NET}.")),
        "{blocked}"
    );
    assert!(ok(&org, &["federation", "block-account", &sam], None).contains("is blocked already"));
    assert!(
        ok(&org, &["federation", "list"], None).contains(&format!("Blocked accounts: sam@{NET}.")),
    );
    assert!(
        fails(
            &org,
            &["federation", "block-account", &format!("sam@{ORG}")]
        )
        .contains("is an account on this server")
    );
    assert!(fails(&org, &["federation", "block-account", "sam"]).contains("full address"));
    ok(&org, &["federation", "unblock-account", &sam], None);
    assert!(fails(&org, &["federation", "unblock-account", &sam]).contains("is not blocked"));

    // Blocked: nothing is sent, at once.
    ok(&org, &["federation", "block", NET], None);
    let error = fails(&org, &["federation", "ping", NET]);
    assert!(
        error.contains(&format!("this server does not talk to {NET}")),
        "{error}"
    );
    ok(&org, &["federation", "unblock", NET], None);

    // A new key is published, and the old one keeps signing for now.
    let rotated = ok(&org, &["federation", "rotate-key"], None);
    let new_key = word_after(&rotated, "Made key ").to_string();
    assert_ne!(new_key, key);
    assert!(
        rotated.contains(&format!("Key {key} signs until then")),
        "{rotated}"
    );
    let list = ok(&org, &["federation", "list"], None);
    assert!(
        list.contains(&format!("Signing key {key}: signs now")),
        "{list}"
    );
    assert!(
        list.contains(&format!("Signing key {new_key}: signs from ")),
        "{list}"
    );
    ok(&org, &["federation", "ping", NET], None);

    // The old key is revoked: the new one signs at once, and the running
    // server tells example.net, which then takes the new key.
    let revoked = ok(&org, &["federation", "revoke-key", &key], None);
    assert!(
        revoked.contains(&format!(
            "Revoked key {key}. This server signs with key {new_key}."
        )),
        "{revoked}"
    );
    assert!(fails(&org, &["federation", "revoke-key", &key]).contains("revoked already"));
    let list = ok(&org, &["federation", "list"], None);
    assert!(
        list.contains(&format!("Signing key {key}: revoked ")),
        "{list}"
    );
    let mut pong = String::new();
    for _ in 0..40 {
        let out = run(&org, &["federation", "ping", NET], None);
        if out.status.success() {
            pong = String::from_utf8(out.stdout).unwrap();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert!(
        pong.contains(&format!("accepted this server's key {new_key}.")),
        "{pong}"
    );

    // And the other way, with what example.net keeps of example.org.
    ok(&net, &["federation", "ping", ORG], None);
    let list = ok(&net, &["federation", "list"], None);
    assert!(
        list.contains(&format!("{ORG}: allowed. First seen ")),
        "{list}"
    );
    let forgot = ok(&net, &["federation", "forget", ORG], None);
    assert!(forgot.starts_with(&format!("Forgot {ORG}")), "{forgot}");
}

#[test]
fn two_servers_pair_from_the_command_line() {
    const ORG: &str = "example.org.hermod.test";
    const NET: &str = "example.net.hermod.test";
    let dir = tempfile::tempdir().unwrap();
    let (org_dir, net_dir) = (dir.path().join("org"), dir.path().join("net"));
    std::fs::create_dir_all(&org_dir).unwrap();
    std::fs::create_dir_all(&net_dir).unwrap();
    let (org, net) = (org_dir.join("hermod.toml"), net_dir.join("hermod.toml"));
    // Each talks only to the servers on its allow list.
    let _servers = start_pair(&org, &net, "mode = \"allowlist\"\n");
    let error = fails(&net, &["federation", "ping", ORG]);
    assert!(
        error.contains(&format!("this server does not talk to {ORG}")),
        "{error}"
    );

    // The operator of example.org makes a ticket, printed on a line of
    // its own.
    let made = ok(&org, &["federation", "pair", "create"], None);
    let ticket = made.lines().next().unwrap().to_string();
    assert!(ticket.starts_with(&format!("hermod-pair:{ORG}#")), "{made}");
    assert!(
        made.contains(&format!(
            "That is pairing ticket number 1. It pairs one server with {ORG}, and it ends at "
        )),
        "{made}"
    );
    let list = ok(&org, &["federation", "pair", "list"], None);
    assert!(list.starts_with("1. Made by operator at "), "{list}");
    assert!(!list.contains(&ticket), "{list}");

    // The ticket is entered, never given as an argument.
    let use_it = ["federation", "pair", "use"];
    assert!(
        !run(&net, &["federation", "pair", "use", &ticket], None)
            .status
            .success()
    );
    let error = fails_with(&net, &use_it, Some("hello\n"));
    assert!(error.contains("That is not a pairing ticket."), "{error}");
    let error = fails_with(&org, &use_it, Some(&ticket));
    assert!(error.contains("this server's own"), "{error}");
    assert!(ok(&org, &["federation", "pair", "list"], None).starts_with("1. "));

    // The operator of example.net uses it, and the servers talk both
    // ways.
    let paired = ok(&net, &use_it, Some(&format!("{ticket}\n")));
    assert!(
        paired.starts_with(&format!(
            "Paired with {ORG}. Each server is on the other's allow list."
        )),
        "{paired}"
    );
    assert!(!paired.contains("mode is"), "{paired}");
    ok(&net, &["federation", "ping", ORG], None);
    let mut pong = String::new();
    for _ in 0..40 {
        let out = run(&org, &["federation", "ping", NET], None);
        if out.status.success() {
            pong = String::from_utf8(out.stdout).unwrap();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert!(pong.starts_with(&format!("{NET} answered in ")), "{pong}");
    for (config, other) in [(&org, NET), (&net, ORG)] {
        let list = ok(config, &["federation", "list"], None);
        assert!(
            list.contains(&format!("{other}: allowed with the command line.")),
            "{list}"
        );
    }

    // It is used up.
    let error = fails_with(&net, &use_it, Some(&ticket));
    assert!(
        error.contains(&format!(
            "The pairing failed: {ORG} refused: that pairing ticket was used before. Nothing changed on this server."
        )),
        "{error}"
    );
    let list = ok(&org, &["federation", "pair", "list"], None);
    assert_eq!(list.trim(), "There are no open pairing tickets.");

    // A ticket of another length, revoked before it is used.
    for minutes in ["0", "1441"] {
        let error = fails(
            &org,
            &["federation", "pair", "create", "--minutes", minutes],
        );
        assert!(
            error.contains("at least 1 minute and at most 24 hours"),
            "{error}"
        );
    }
    let made = ok(
        &org,
        &["federation", "pair", "create", "--minutes", "5"],
        None,
    );
    let second = made.lines().next().unwrap().to_string();
    assert!(made.contains("pairing ticket number 2"), "{made}");
    let revoked = ok(&org, &["federation", "pair", "revoke", "2"], None);
    assert_eq!(revoked.trim(), "Revoked pairing ticket number 2.");
    let error = fails(&org, &["federation", "pair", "revoke", "2"]);
    assert!(
        error.contains("There is no open pairing ticket number 2."),
        "{error}"
    );
    let error = fails_with(&net, &use_it, Some(&second));
    assert!(
        error.contains("refused: not a pairing ticket this server made"),
        "{error}"
    );

    // Both records have it, and neither has a ticket.
    let record = ok(&org, &["audit", "list"], None);
    for line in [
        format!("operator made a pairing ticket for {ORG}: number 1."),
        format!("operator paired this server with {NET}: with pairing ticket number 1."),
        format!("operator revoked a pairing ticket for {ORG}: number 2."),
    ] {
        assert!(record.contains(&line), "{record}");
    }
    let theirs = ok(&net, &["audit", "list"], None);
    assert!(
        theirs.contains(&format!(
            "operator paired this server with {ORG}: with a pairing ticket that server made."
        )),
        "{theirs}"
    );
    for secret in [&ticket, &second] {
        let secret = secret.split_once('#').unwrap().1;
        assert!(!record.contains(secret) && !theirs.contains(secret));
    }
}
