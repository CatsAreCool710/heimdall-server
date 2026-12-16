//! Runs the real `hermod-server` binary's admin commands.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn run(config: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hermod-server"))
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
    assert!(ok(&config, &["channel", "list"], None).contains("No channels"));
    assert!(fails(&config, &["channel", "members", "Hiking"]).contains("unrecognized"));
    assert!(fails(&config, &["channel", "reset-room", "nowhere"]).contains("not a channel"));
    assert!(fails(&config, &["user", "show", "Sam"]).contains("unrecognized"));

    // The servers a public channel takes people from.
    assert!(
        fails(&config, &["channel", "servers", "Hiking"])
            .contains("No public channel named Hiking")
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
        db.create_channel(
            "Hiking",
            &file.server.domain,
            None,
            None,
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

    // Suspending a channel, by name, and lifting it.
    assert!(
        fails(&config, &["channel", "suspend", "Climbing"])
            .contains("No channel named Climbing. For an invite-only channel that is not on the public list, give its room id")
    );
    let done = ok(
        &config,
        &[
            "channel",
            "suspend",
            "hiking",
            "--reason",
            "Reports about it",
        ],
        None,
    );
    assert!(
        done.starts_with("Hiking is suspended. Nobody can open it until you lift the suspension."),
        "{done}"
    );
    assert!(done.contains("within 30 seconds"), "{done}");
    assert!(fails(&config, &["channel", "suspend", "Hiking"]).contains("already suspended"));
    let rooms = ok(&config, &["channel", "list", "--rooms"], None);
    let room = hermod_proto::channel_room_id(
        "Hiking",
        &file.server.domain,
        hermod_proto::Reach::Federated,
    );
    assert_eq!(
        rooms.trim(),
        format!("{whole}: room {room}, 0 members, suspended")
    );
    assert!(ok(&config, &["audit", "list"], None).contains(&format!(
        "operator suspended the channel #Hiking@{}: Reports about it.",
        file.server.domain
    )));
    // By its room id, as for an invite-only channel.
    assert!(ok(&config, &["channel", "unsuspend", &room], None).contains("can be opened again"));
    assert!(
        fails(&config, &["channel", "unsuspend", "Hiking"]).contains("Hiking is not suspended.")
    );
    assert!(!ok(&config, &["channel", "list", "--rooms"], None).contains("suspended"));

    // One channel's own number of members: a number, no limit, or the
    // server's number again, by its name, its address or its room id.
    assert!(
        ok(&config, &["channel", "max-members", "Hiking", "40"], None)
            .contains("Hiking can have 40 members.")
    );
    assert!(
        ok(&config, &["channel", "max-members", "#hiking", "0"], None)
            .contains("Hiking can have any number of members.")
    );
    assert!(
        ok(&config, &["channel", "max-members", &room, "default"], None).contains(
            "Hiking can have as many members as the server allows a channel of its kind."
        )
    );
    assert!(
        fails(&config, &["channel", "max-members", "Hiking", "many"])
            .contains("Give a number, 0 for no limit, or default for the server's number.")
    );
    assert!(
        fails(&config, &["channel", "max-members", "Hiking", "100001"]).contains("at most 100000")
    );
    assert!(
        fails(&config, &["channel", "max-members", "Nothing", "5"]).contains("No channel named")
    );
    let record = ok(&config, &["audit", "list"], None);
    for detail in ["40", "no limit", "the server's number"] {
        let line = format!(
            "operator set how many members there can be in #Hiking@{}: {detail}.",
            file.server.domain
        );
        assert!(record.contains(&line), "{line}: {record}");
    }
    // An invite-only channel's invite links: listed with who made
    // each, what is left and when it ends, and revoked one by one or
    // all at once. Never a link or a ticket, which the server has not.
    let den = hermod_proto::keys::room_id(b"an invite-only channel");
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
            per_account: 0,
            private_per_account: 0,
            staff: false,
        };
        let state = hermod_proto::moderation::ChannelState::default();
        assert_eq!(
            db.create_private_channel(&den, &state, maker, hermod_proto::Reach::Federated)
                .await
                .unwrap(),
            Ok(true)
        );
        let by = format!("kim@{}", file.server.domain);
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
    let listed = ok(&config, &["channel", "link", "list", &den], None);
    assert_eq!(listed.lines().count(), 3, "{listed}");
    assert!(
        listed.contains(&format!(
            "{}: made by kim@{} at ",
            ids[0], file.server.domain
        )) && listed.contains(", label Choir, does not end, 5 uses left, used 0 times."),
        "{listed}"
    );
    assert!(listed.contains("any number of uses"), "{listed}");
    assert!(listed.contains("1 use left"), "{listed}");
    let hash = hermod_proto::to_b64(&ticket.hash());
    assert!(
        !listed.contains(&ticket.to_text()) && !listed.contains(&hash),
        "{listed}"
    );
    let first = ids[0].to_string();
    assert!(
        ok(&config, &["channel", "link", "revoke", &den, &first], None)
            .contains(&format!("Revoked invite link {first}."))
    );
    assert!(
        fails(&config, &["channel", "link", "revoke", &den, &first])
            .contains(&format!("no open invite link {first}"))
    );
    assert!(
        ok(&config, &["channel", "link", "revoke-all", &den], None).contains(
            "Revoked 2 invite links. The channel's key did not change, nobody is banned, and its members stay."
        )
    );
    assert!(
        ok(&config, &["channel", "link", "list", &den], None).contains("No open invite links.")
    );
    assert!(
        fails(&config, &["channel", "link", "revoke-all", &den]).contains("no open invite links")
    );
    // The channel's owner put it on the public list: it is shown there
    // with its description, a command takes it by that name, and the
    // operator takes it off the list.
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
    let den_address = format!("#Den@{}", file.server.domain);
    let all = ok(&config, &["channel", "list"], None);
    assert!(
        all.contains(&format!(
            "{den_address}: invite only, on the public list. For the choir"
        )) && !all.contains("not listed"),
        "{all}"
    );
    assert!(
        ok(&config, &["channel", "list", "--rooms"], None).contains(&format!(
            "Invite-only, on the public list as {den_address}: room {den}"
        ))
    );
    assert!(
        ok(&config, &["channel", "link", "list", "den"], None).contains("No open invite links.")
    );
    assert_eq!(
        ok(&config, &["channel", "unlist", "Den"], None).trim(),
        format!(
            "Took {den_address} off the public list. Requests to join it that waited are dropped. Its Owners can list it again."
        )
    );
    assert!(fails(&config, &["channel", "unlist", &den]).contains("is not on the public list"));
    assert!(fails(&config, &["channel", "unlist", "Den"]).contains("No channel named Den"));
    assert!(ok(&config, &["channel", "list"], None).contains("1 invite-only, not listed."));
    let record = ok(&config, &["audit", "list"], None);
    let line = format!("operator took off the public list {den}: {den_address}.");
    assert!(record.contains(&line), "{line}: {record}");
    // A public channel has none, and there is no making one here.
    assert!(
        fails(&config, &["channel", "link", "list", "Hiking"])
            .contains("is a public channel: anyone can join it")
    );
    assert!(fails(&config, &["channel", "link", "create", &den]).contains("unrecognized"));
    let record = ok(&config, &["audit", "list"], None);
    for detail in [format!("link {first}"), "all, 2".to_string()] {
        let line = format!("operator revoked invite links to {den}: {detail}.");
        assert!(record.contains(&line), "{line}: {record}");
    }
    assert!(
        !record.contains(&ticket.to_text()) && !record.contains(&hash),
        "{record}"
    );
    // The config that `config init` writes names the two limits, and
    // one that still names the old `members` is refused.
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(
        text.contains("private_members = 100\npublic_members = 1000\n"),
        "{text}"
    );
    assert!(!text.contains("\nmembers = 0"), "{text}");

    // Blocking an account from one channel: one of this server's by
    // name, one of another server's by its full address.
    let block = |account: &str| ok(&config, &["channel", "block", "Hiking", account], None);
    let done = block("sam");
    assert!(
        done.starts_with("Sam is blocked from that channel until you let them back in."),
        "{done}"
    );
    assert!(done.contains("within 30 seconds"), "{done}");
    assert!(
        block("Ana@Example.NET").starts_with(
            "ana@example.net is blocked from that channel until you let them back in."
        )
    );
    for (account, said) in [
        ("Sam", "Sam is already blocked from that channel."),
        ("ana@example.net", "ana@example.net is already blocked"),
        ("Nobody", "No account named Nobody."),
        // An account may be typed with @ in front. A channel is not one.
        ("@ana@example.net", "ana@example.net is already blocked"),
        (
            "#Hiking",
            "#Hiking is a channel, not a person. A person's address looks like kim@example.org.",
        ),
        (
            "ana@not a server",
            "ana@not a server is not an address. Write it as name@server.",
        ),
    ] {
        let refused = fails(&config, &["channel", "block", "Hiking", account]);
        assert!(refused.contains(said), "{account}: {refused}");
    }
    assert!(
        fails(&config, &["channel", "block", "Climbing", "Sam"])
            .contains("No channel named Climbing.")
    );
    assert_eq!(
        ok(&config, &["channel", "list", "--rooms"], None).trim(),
        format!(
            "{whole}: room {room}, 0 members, blocked: Sam, ana@example.net\nInvite-only: room {den}, 0 members"
        )
    );
    assert!(ok(&config, &["audit", "list"], None).contains(&format!(
        "operator blocked from a channel ana@example.net: #Hiking@{}.",
        file.server.domain
    )));
    // By the channel's room id too.
    assert!(
        ok(
            &config,
            &["channel", "unblock", &room, "ana@example.net"],
            None
        )
        .contains("ana@example.net can open that channel again.")
    );
    assert!(
        ok(&config, &["channel", "unblock", "Hiking", "SAM"], None)
            .contains("Sam can open that channel again.")
    );
    assert!(
        fails(&config, &["channel", "unblock", "Hiking", "Sam"])
            .contains("Sam is not blocked from that channel.")
    );
    assert!(!ok(&config, &["channel", "list", "--rooms"], None).contains("blocked"));
    ok(&config, &["channel", "delete", "Hiking"], None);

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

    ok(&config, &["user", "delete", "Sam"], None);
    assert!(fails(&config, &["user", "delete", "Sam"]).contains("No account named"));

    // Reports: none yet, and none is passed on while federation is off.
    assert!(ok(&config, &["report", "list"], None).contains("No reports are open."));
    assert!(
        ok(&config, &["report", "list", "--all"], None)
            .contains("The server remembers no reports.")
    );
    assert!(fails(&config, &["report", "show", "7"]).contains("There is no report 7."));
    assert!(fails(&config, &["report", "forward", "7"]).contains("Federation is off"));
    // So far the record holds that a channel was suspended and let
    // open again, that it was given its own number of members three
    // times, that invite links were revoked twice, that a channel was
    // taken off the public list, that two accounts were blocked from a
    // channel and let back in, and that Sam was disabled, and nothing
    // about reports.
    let record = ok(&config, &["audit", "list"], None);
    assert!(record.contains("13 entries."), "{record}");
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
    let list = ok(&config, &["report", "list"], None);
    assert!(
        list.contains("1 open report. What a report holds"),
        "{list}"
    );
    assert!(
        list.contains(
            "sam@example.net: 1 open report from 1 reporter since 10 December 2025. Harassment or threats (1)."
        ),
        "{list}"
    );
    assert!(
        list.contains(&format!(
            "Report {id}, 2025-12-10 20:55 UTC: from Kim@{}, Harassment or threats, 2 items, 1 recording, with a note. example.net is another server; the reporter allows passing it on, without their name and without their note.",
            file.server.domain
        )),
        "{list}"
    );
    assert!(
        ok(&config, &["report", "list", "--about", "kim"], None)
            .contains("No reports about kim are open.")
    );
    assert!(
        ok(
            &config,
            &["report", "list", "--about", "SAM@example.net"],
            None
        )
        .contains("1 open report.")
    );

    // The whole report, by the start of its id, with its recording
    // saved to play elsewhere. The server plays nothing itself.
    let audio = dir.path().join("audio");
    let show = ok(
        &config,
        &[
            "report",
            "show",
            "019b0f5e",
            "--save-audio",
            audio.to_str().unwrap(),
        ],
        None,
    );
    for line in [
        format!("Report {id}, open."),
        format!("From: Kim@{}", file.server.domain),
        "About: sam@example.net".to_string(),
        "What happened: Harassment or threats".to_string(),
        "2 items:".to_string(),
        "1. sam@example.net, 2025-12-10 20:53 UTC: the words".to_string(),
        "2. sam@example.net, 2025-12-10 20:53 UTC: a voice message, 4 seconds, with a recording of 1 kilobyte".to_string(),
        "Note: every day".to_string(),
        format!(
            "Kim@{} has sent 1 report: none led to action, none to none, none found false, none withdrawn, 1 open.",
            file.server.domain
        ),
        "It is not proof of what was said.".to_string(),
        "Saved item 2 to ".to_string(),
    ] {
        assert!(show.contains(&line), "{line} is not in: {show}");
    }
    assert_eq!(
        std::fs::read(audio.join(format!("report-{id}-item-2.ogg"))).unwrap(),
        recording
    );

    // What came of it. Its reporter is told only that it was looked at.
    assert!(
        fails(&config, &["report", "resolve", id, "maybe"])
            .contains("maybe is not an outcome. Type acted, no-action or false.")
    );
    let resolved = ok(&config, &["report", "resolve", id, "acted"], None);
    assert!(
        resolved.contains(&format!("Report {id} is resolved: acted on.")),
        "{resolved}"
    );
    assert!(resolved.contains("and not what they did"), "{resolved}");
    assert!(
        fails(&config, &["report", "resolve", id, "false"])
            .contains(&format!("Report {id} is not open."))
    );
    assert!(ok(&config, &["report", "list"], None).contains("No reports are open."));
    let all = ok(&config, &["report", "list", "--all"], None);
    assert!(all.contains("1 report, 0 of them open."), "{all}");
    assert!(all.contains("sam@example.net: no open reports."), "{all}");
    assert!(all.contains("It is resolved, acted on."), "{all}");
    assert!(
        ok(&config, &["report", "show", id], None).contains("Resolved: "),
        "who resolved it and when"
    );

    // What was done with it is recorded, reading it too.
    let record = ok(&config, &["audit", "list"], None);
    for line in [
        "17 entries.",
        &format!("operator read a report about sam@example.net (report {id})."),
        &format!("operator saved the recordings of a report about sam@example.net (report {id})."),
        &format!("operator resolved a report about sam@example.net (report {id}): acted."),
    ] {
        assert!(record.contains(line), "{line} is not in: {record}");
    }
    assert!(
        ok(
            &config,
            &[
                "audit",
                "list",
                "--about",
                "sam@example.net",
                "--admin",
                "operator",
                "--since",
                "2020-01-01"
            ],
            None
        )
        .contains("4 entries.")
    );
    assert!(
        ok(&config, &["audit", "list", "--about", "kim"], None).contains("Nothing is recorded.")
    );
    assert!(
        fails(&config, &["audit", "list", "--since", "yesterday"])
            .contains("yesterday is not a date. Type it as 2026-12-01.")
    );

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

    // Deleted, with what the server remembered of it.
    assert!(
        ok(&config, &["report", "delete", id], None).contains(&format!("Report {id} is deleted"))
    );
    assert!(fails(&config, &["report", "show", id]).contains(&format!("There is no report {id}.")));
    assert!(
        ok(&config, &["report", "list", "--all"], None)
            .contains("The server remembers no reports.")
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
        .contains("There is no report 0199.")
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

    // Each is in the record, the warning with its text and the
    // suspension with its end and reason; the reason for keeping
    // someone out is there too, and nowhere else.
    let record = ok(&config, &["audit", "list", "--about", "sam"], None);
    for line in [
        "operator warned Sam@example.org: Stop shouting..",
        "operator suspended Sam@example.org: until ",
        ": Spam..",
        "operator lifted the suspension of Sam@example.org.",
        "operator closed public channels to Sam@example.org: Spam in Lobby..",
        "operator opened public channels to Sam@example.org.",
    ] {
        assert!(record.contains(line), "{line}: {record}");
    }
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
            db.create_channel(name, "example.org", None, None, reach)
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
    assert!(rooms.contains("&Camping: room "), "{rooms}");
    assert!(rooms.contains("#Hiking@example.org: room "), "{rooms}");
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
    // What the staff did names it as it is written.
    ok(&config, &["channel", "suspend", "Camping"], None);
    let record = ok(&config, &["audit", "list"], None);
    assert!(
        record.contains("operator suspended the channel &Camping"),
        "{record}"
    );
}

/// A room id is base64url: about one in 64 starts with a dash, and is
/// still a room id, not an option. An invite-only channel has no other
/// name to go by.
#[test]
fn a_room_id_that_starts_with_a_dash_is_taken_as_one() {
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
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            !said.contains("unexpected argument") && !said.contains("Usage:"),
            "{command:?}: {said}"
        );
    }
    // Nor is one that begins like `-h` or `-c FILE` read as those.
    for id in ["-hAbc", "-cAbc"] {
        let said = fails(&config, &["channel", "suspend", id]);
        assert!(said.contains(&format!("No channel named {id}.")), "{said}");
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
struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A port nothing listens on, for a server to take.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Writes a federating test server's config and starts it.
fn start_federating(config: &Path, domain: &str, port: u16, peer: (&str, u16)) -> Running {
    start_federating_with(config, domain, port, peer, "")
}

/// As [`start_federating`], with `more` lines under `[federation]`.
fn start_federating_with(
    config: &Path,
    domain: &str,
    port: u16,
    peer: (&str, u16),
    more: &str,
) -> Running {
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
    let child = Command::new(env!("CARGO_BIN_EXE_hermod-server"))
        .env("HERMOD_ALLOW_ROOT", "1")
        .env_remove("RUST_LOG")
        .env_remove("HERMOD_CONFIG")
        .arg("--config")
        .arg(config)
        .arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let running = Running(child);
    for _ in 0..300 {
        if answers(port) {
            return running;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("{domain} did not start");
}

/// Whether the server on `port` answers a request. Its port takes
/// connections as soon as it is bound, before the server has opened its
/// database and made what it makes the first time, such as its signing
/// key for federation: those wait unanswered until it serves.
fn answers(port: u16) -> bool {
    use std::io::{Read, Write};
    let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    if stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut byte = [0; 1];
    matches!(stream.read(&mut byte), Ok(1))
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
    let (org_port, net_port) = (free_port(), free_port());
    let _org = start_federating(&org, ORG, org_port, (NET, net_port));
    let _net = start_federating(&net, NET, net_port, (ORG, org_port));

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
    let (org_port, net_port) = (free_port(), free_port());
    // Each talks only to the servers on its allow list.
    let listed = "mode = \"allowlist\"\n";
    let _org = start_federating_with(&org, ORG, org_port, (NET, net_port), listed);
    let _net = start_federating_with(&net, NET, net_port, (ORG, org_port), listed);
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
