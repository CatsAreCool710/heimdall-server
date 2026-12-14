#[macro_use]
mod output;

mod federation;
mod reports;

use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use hermod_proto::SignupMode;
use hermod_server::config::{self, FileConfig};
use hermod_server::db::{AuthError, Db, NewAccount};
use hermod_server::report_words::{count, plain};
use hermod_server::{BUILD_INFO, VERSION, WebPages, crash, history, logging, serve_until};
use secrecy::{ExposeSecret, SecretString};

/// The config file when neither `--config` nor `HERMOD_CONFIG` names one.
/// Packages set `HERMOD_DEFAULT_CONFIG` at build time, such as
/// `/etc/hermod/hermod.toml`; otherwise it is `hermod.toml` here.
const DEFAULT_CONFIG: &str = match option_env!("HERMOD_DEFAULT_CONFIG") {
    Some(path) => path,
    None => "hermod.toml",
};

/// Hermod push-to-talk server.
///
/// Run with no command (or `serve`) to start the server. The other commands
/// manage accounts, channels and the config file, and work whether or not
/// the server is running.
///
/// First time: `hermod-server config init --domain ptt.example.org`, then
/// `hermod-server user add yourname`, then start it.
#[derive(Parser)]
#[command(name = "hermod-server", version = VERSION, long_version = BUILD_INFO, about)]
struct Args {
    /// Config file.
    #[arg(
        long,
        short,
        global = true,
        default_value = DEFAULT_CONFIG,
        env = "HERMOD_CONFIG"
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the server (the default).
    Serve,
    /// The server program itself: what version it is, and what an update
    /// will do to the database.
    #[command(subcommand)]
    Server(ServerCommand),
    /// Create or check the config file.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Manage accounts.
    #[command(subcommand)]
    User(UserCommand),
    /// The public channel directory. The server does not know who is in a
    /// channel or what is said there.
    #[command(subcommand)]
    Channel(ChannelCommand),
    /// Sign-ups: whether they are allowed, and the requests waiting.
    #[command(subcommand)]
    Signups(SignupsCommand),
    /// Bots: accounts that asked for the bot label, and those that have
    /// it.
    #[command(subcommand)]
    Bots(BotsCommand),
    /// Server invites: codes that let someone sign up from the apps
    /// even when sign-ups are closed or need approval.
    #[command(subcommand)]
    Invite(InviteCommand),
    /// Send an announcement to every user: now to those logged in, at their
    /// next login to the others. It comes from the server, not end-to-end
    /// encrypted.
    Announce { text: String },
    /// Show or set the message of the day, sent at login.
    Motd {
        /// The new message of the day.
        text: Option<String>,
        /// Clear it: no message of the day.
        #[arg(long, conflicts_with_all = ["text", "reset"])]
        clear: bool,
        /// Go back to the one in the config file.
        #[arg(long, conflicts_with = "text")]
        reset: bool,
    },
    /// Stored conversations, which the server keeps sealed and cannot read.
    #[command(subcommand)]
    Room(RoomCommand),
    /// Federation: the servers of other domains this one talks to, and
    /// the keys it signs with. Off unless the config file turns it on.
    #[command(subcommand)]
    Federation(federation::FederationCommand),
    /// Reports people sent the server's Admins: read them, say
    /// what came of one, pass one on to another server's Admins,
    /// or delete one.
    #[command(subcommand)]
    Report(reports::ReportCommand),
    /// The record of what the staff did with reports.
    #[command(subcommand)]
    Audit(reports::AuditCommand),
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Show this program's version, the database it uses, and the changes
    /// to the database's layout (migrations) it would make on starting.
    /// Changes nothing.
    Status,
    /// Make those changes now, without starting the server: the second
    /// step of an update done in two. A copy of the database is kept
    /// first, unless the config turns that off.
    Migrate,
    /// Schedule a restart, so everyone hears in time: when scheduled, ten
    /// minutes, one minute and ten seconds before, and at login. The
    /// server then stops and is started again (by systemd), on a new
    /// version if one was installed meanwhile. With no options, says what
    /// is scheduled.
    Restart {
        /// How long until the restart: 5m, 1h30m, 90s, 2 hours. A bare
        /// number is minutes.
        #[arg(long = "in", value_name = "WAIT", conflicts_with = "cancel")]
        after: Option<String>,
        /// The reason, shown to everyone. It comes from the server, not end-to-end
        /// encrypted.
        #[arg(long, requires = "after")]
        reason: Option<String>,
        /// Cancel the scheduled restart.
        #[arg(long)]
        cancel: bool,
    },
}

#[derive(Subcommand)]
enum RoomCommand {
    /// Delete everything a conversation has stored (its text and voice
    /// messages), by room id. For a channel in the directory, `channel
    /// purge` takes its name; an invite-only channel has only its room id.
    Purge {
        #[arg(allow_hyphen_values = true)]
        room: String,
    },
}

#[derive(Subcommand)]
enum InviteCommand {
    /// Create an invite and show its code and link, this once: only a
    /// hash of the code is kept.
    Create {
        /// How many people it lets in.
        #[arg(long, default_value_t = 1)]
        uses: u32,
        /// Days it lasts; without it, `[invites] days` from the config.
        #[arg(long)]
        days: Option<u32>,
    },
    /// List the unused invites.
    List,
    /// Revoke an invite, by the number `list` shows.
    Revoke { id: i64 },
}

#[derive(Subcommand)]
enum SignupsCommand {
    /// Show the setting and the waiting requests.
    List,
    /// Nobody can sign up; Admins create accounts with `user add`, and
    /// invites still work.
    Close,
    /// Anyone can ask for an account; an Admin approves each one.
    RequireApproval,
    /// Anyone can sign up and use the account at once.
    Open,
    /// Approve a waiting request.
    Approve { name: String },
    /// Reject a waiting request.
    Reject { name: String },
}

#[derive(Subcommand)]
enum BotsCommand {
    /// Show the bots, and the requests waiting with what each bot does.
    List,
    /// Give the bot label to an account that asked for it.
    Approve { name: String },
    /// Reject a request, or remove an account's bot label.
    Reject { name: String },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Write a commented config file to start from.
    Init {
        /// The domain users are addressed under, as in kim@DOMAIN.
        #[arg(long)]
        domain: String,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
        /// Turn federation on: talk to the servers of other domains.
        /// Without this, `config init` asks when run in a terminal, and
        /// leaves it off otherwise.
        #[arg(long)]
        federation: bool,
    },
    /// Read the config file, report mistakes, and show the settings in use.
    Check,
}

#[derive(Subcommand)]
enum UserCommand {
    /// Create an account. Asks for the password, which never leaves this
    /// program: it is turned into an OPAQUE record here, with the server's
    /// key, and only the record is kept.
    Add {
        name: String,
        /// Make it an Admin: Admins approve sign-ups and manage accounts.
        #[arg(long)]
        admin: bool,
        /// Make it an Owner, and so an Admin: Owners also restart the
        /// server, set its talk time limit and sign-up mode, and choose its
        /// staff.
        #[arg(long)]
        owner: bool,
        /// Make it a Moderator: Moderators handle reports, delete channels
        /// and block someone from one.
        #[arg(long, conflicts_with_all = ["admin", "owner"])]
        moderator: bool,
        /// Read the password from the first line of standard input instead
        /// of asking, for scripts.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Set a new password, as `add` does. Asks for it.
    Passwd {
        name: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Turn off an account's two-step verification (authenticator app, passkeys
    /// and backup codes), for someone who lost them. They can log in with
    /// their password alone, then turn them on again.
    SecondFactorOff { name: String },
    /// Let an account approve sign-ups and manage accounts.
    MakeAdmin { name: String },
    /// Remove an account's Admin role. Not an Owner's: remove
    /// their ownership first.
    RemoveAdmin { name: String },
    /// Make an account an Owner of the server, and so an Admin: Owners
    /// can also restart it, set its talk time limit and sign-up mode, and
    /// choose its staff from the app.
    MakeOwner { name: String },
    /// Remove an account's Owner role; it stays an Admin.
    RemoveOwner { name: String },
    /// Make an account one of the server's Moderators: they handle
    /// reports, delete channels and block someone from one.
    MakeModerator { name: String },
    /// Remove an account's Moderator role. An Admin or Owner keeps
    /// theirs.
    RemoveModerator { name: String },
    /// Stop an account from logging in, without deleting it.
    Disable { name: String },
    /// Let a disabled account log in again.
    Enable { name: String },
    /// Delete an account and what the server keeps for it: its keys,
    /// devices and logins, its encrypted contacts and settings, and
    /// messages waiting for it. This cannot be undone.
    Delete { name: String },
    /// Send an account a warning from the server's Admins. The person
    /// is told once: now if they are logged in, at their next login
    /// otherwise. Write the warning yourself: it names no reporter, and
    /// should not quote a report.
    Warn {
        name: String,
        /// What the person is told, at most 1,000 characters.
        text: String,
        /// The id of the report this answers, for the record.
        #[arg(long)]
        report: Option<String>,
    },
    /// Keep an account from logging in for a time. It ends by itself.
    /// The person is told until when, and the reason if you give one.
    Suspend {
        name: String,
        /// How long: 7d, 12h, 30m, "2 weeks" (from one minute to five
        /// years).
        #[arg(long = "for", value_name = "TIME")]
        time: String,
        /// What the person is told, at most 500 characters.
        #[arg(long)]
        reason: Option<String>,
        /// The id of the report this answers, for the record.
        #[arg(long)]
        report: Option<String>,
    },
    /// End an account's suspension early.
    Unsuspend { name: String },
    /// Keep an account out of public channels: it opens none and
    /// creates none. Contacts and invite-only channels are not touched.
    /// With a full address on another server, such as
    /// kim@example.net, keep that account out of this server's public
    /// channels.
    Restrict {
        name: String,
        /// Why, for the record. The person is not told the reason.
        #[arg(long)]
        reason: Option<String>,
        /// The id of the report this answers, for the record.
        #[arg(long)]
        report: Option<String>,
    },
    /// Let an account into public channels again.
    Unrestrict { name: String },
    /// Make an account local to this server. Other servers get the
    /// answer for an account that does not exist when they ask about it
    /// or leave it a note. The account cannot add contacts on other
    /// servers, accept their invitations, join channels they host, or be
    /// in a channel that other servers can reach. It keeps its contacts
    /// on this server and its channels on this server only. The person
    /// cannot change this themself.
    Local { name: String },
    /// Let an account reach other servers again, and let them find it.
    /// The person can then make it local, or not, in their app.
    Federated { name: String },
    /// Give one account its own number of invite-only channels it may
    /// have made and still have, in place of `[channels]
    /// private_per_account`. N is a number, with 0 for no limit, or
    /// `default` to follow the server's number again.
    Channels {
        name: String,
        /// A number, or `default`.
        #[arg(value_name = "N", value_parser = pool_size)]
        most: PoolSize,
    },
    /// Stop taking reports from an account, for someone who files
    /// false ones. Their reports are refused, and they are told so.
    NoReports { name: String },
    /// Take reports from an account again.
    ReportsOk { name: String },
    /// Log an account out of the web pages, or everyone with --everyone.
    /// Add --everywhere to log out its apps and devices too.
    Logout {
        /// The account. Leave it out with --everyone.
        #[arg(required_unless_present = "everyone", conflicts_with = "everyone")]
        name: Option<String>,
        /// Every account on this server.
        #[arg(long)]
        everyone: bool,
        /// Apps, logged-in devices, and open connections too, not
        /// only browsers. Everyone affected logs in again.
        #[arg(long)]
        everywhere: bool,
    },
    /// List accounts.
    List,
}

#[derive(Subcommand)]
enum LinkCommand {
    /// List the channel's open invite links: each one's number, who
    /// made it, its label, when it ends, and how many uses it has left.
    /// ROOM is the invite-only channel's room id, which `channel list
    /// --rooms` shows.
    List {
        #[arg(allow_hyphen_values = true)]
        room: String,
    },
    /// Revoke one invite link, by the number `channel link list` shows.
    /// Nobody can join with it afterwards. Those who joined with it
    /// stay.
    Revoke {
        #[arg(allow_hyphen_values = true)]
        room: String,
        id: u64,
    },
    /// Revoke every invite link of the channel. Its key does not
    /// change, nobody is banned, and its members stay.
    RevokeAll {
        #[arg(allow_hyphen_values = true)]
        room: String,
    },
}

// A room id is base64url, so one in 64 starts with `-`: every NAME and
// ROOM below is taken as it is written.
#[derive(Subcommand)]
enum ChannelCommand {
    /// List channel names, and count invite-only channels, which have none.
    List {
        /// Show each channel with its room id, its Owners, how many
        /// members it has and whether it is suspended. Invite-only
        /// channels are shown too, by room id.
        #[arg(long)]
        rooms: bool,
    },
    /// Suspend a channel: nobody can open it until you lift that, and
    /// those in it are put out. Nothing in it is deleted. NAME is a
    /// public channel's name, or an invite-only channel's room id.
    Suspend {
        #[arg(allow_hyphen_values = true)]
        name: String,
        /// Why, for the record of what the staff did. At most 500
        /// characters.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift a channel's suspension.
    Unsuspend {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
    /// Take an invite-only channel off the server's public list. NAME
    /// is the name it is listed under, or its room id. Requests to join
    /// it that waited are dropped. Its Owners can list it again: to
    /// keep it off the list, suspend the channel.
    Unlist {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
    /// The invite links of an invite-only channel: list those that
    /// still let someone in, or revoke them. The server never has a
    /// link itself, so it cannot make or show one.
    Link {
        #[command(subcommand)]
        command: LinkCommand,
    },
    /// Give one channel its own number of members it may have, in place
    /// of `[channels] private_members` or `public_members`. NAME is a
    /// public channel's name, or an invite-only channel's room id. N is
    /// a number, with 0 for no limit, or `default` to follow the
    /// server's number again.
    MaxMembers {
        #[arg(allow_hyphen_values = true)]
        name: String,
        /// A number, or `default`.
        #[arg(value_name = "N", value_parser = pool_size)]
        most: PoolSize,
    },
    /// Block an account from one channel: it is put out and cannot open
    /// the channel until you unblock it. NAME is a public channel's
    /// name, or an invite-only channel's room id. ACCOUNT is the name of
    /// an account here, or a full address on another server, such as
    /// kim@example.net.
    Block {
        #[arg(allow_hyphen_values = true)]
        name: String,
        account: String,
    },
    /// Let an account you blocked from a channel open it again.
    Unblock {
        #[arg(allow_hyphen_values = true)]
        name: String,
        account: String,
    },
    /// Take a channel out of the directory, and delete its conversation
    /// and stored history. Those in it are removed from the conversation;
    /// a channel created later with the name starts a new one.
    Delete {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
    /// Start a channel's conversation over with a fresh group, for one
    /// that was broken or taken over. Members join the new one the next
    /// time they connect.
    Reset {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
    /// Like `reset`, by room id: for an invite-only channel, whose name the
    /// server does not know.
    ResetRoom {
        #[arg(allow_hyphen_values = true)]
        room: String,
    },
    /// Delete everything a channel's conversation has stored: its text
    /// and voice messages.
    Purge {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
    /// Show which other servers a public channel takes people from: the
    /// list set here, and the list in the rules its staff signed.
    Servers {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
    /// Take people from another server in a public channel. The first
    /// server allowed starts the channel's list: from then on, people on
    /// other servers get in only from the servers on it. This server's
    /// own people are not held to the list. Takes effect within seconds,
    /// without a restart.
    AllowServer {
        #[arg(allow_hyphen_values = true)]
        name: String,
        /// The server's domain, such as example.net.
        domain: String,
    },
    /// Take a server off a public channel's list. Its people are put out
    /// of the channel. Taking the last server off leaves no list, so the
    /// channel takes people from any server again.
    RemoveServer {
        #[arg(allow_hyphen_values = true)]
        name: String,
        /// The server's domain, such as example.net.
        domain: String,
    },
    /// Delete a public channel's list of servers: it takes people from
    /// any server again.
    AnyServer {
        #[arg(allow_hyphen_values = true)]
        name: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.command.unwrap_or(Command::Serve) {
        Command::Serve => run_server(&args.config).await,
        Command::Server(cmd) => {
            logging::init_for_commands();
            server_command(cmd, &args.config).await
        }
        Command::Config(cmd) => config_command(cmd, &args.config).await,
        Command::User(cmd) => {
            logging::init_for_commands();
            let domain = FileConfig::load(&args.config)?.server.domain;
            user_command(cmd, &open_db(&args.config).await?, &domain, &args.config).await
        }
        Command::Channel(cmd) => {
            logging::init_for_commands();
            let domain = FileConfig::load(&args.config)?.server.domain;
            channel_command(cmd, &open_db(&args.config).await?, &domain).await
        }
        Command::Signups(cmd) => {
            logging::init_for_commands();
            signups_command(cmd, &open_db(&args.config).await?).await
        }
        Command::Bots(cmd) => {
            logging::init_for_commands();
            bots_command(cmd, &open_db(&args.config).await?).await
        }
        Command::Invite(cmd) => {
            logging::init_for_commands();
            let config = FileConfig::load(&args.config)?.runtime();
            let db = open_db(&args.config).await?;
            let request = match cmd {
                InviteCommand::Create { uses, days } => hermod_proto::InviteRequest::Create {
                    uses: Some(uses),
                    days,
                },
                InviteCommand::List => hermod_proto::InviteRequest::List,
                InviteCommand::Revoke { id } => hermod_proto::InviteRequest::Revoke { id },
            };
            say!(
                "{}",
                hermod_server::accounts::invite_command(&db, &config, request).await?
            );
            Ok(())
        }
        Command::Announce { text } => {
            logging::init_for_commands();
            let config = FileConfig::load(&args.config)?.runtime();
            let db = open_db(&args.config).await?;
            let keep_days = hermod_server::settings::load(&db, &config)
                .await?
                .announcement_days;
            history::store_announcement(&db, &text, keep_days).await?;
            say!(
                "Announced. Users logged in hear it within a minute; the others when they log in in the next {keep_days} days."
            );
            Ok(())
        }
        Command::Motd { text, clear, reset } => {
            logging::init_for_commands();
            let config = FileConfig::load(&args.config)?;
            let db = open_db(&args.config).await?;
            if reset {
                history::reset_motd(&db).await?;
            } else if clear {
                history::store_motd(&db, "").await?;
            } else if let Some(text) = text {
                history::store_motd(&db, &text).await?;
            }
            let motd = match db.setting("motd").await? {
                Some(set) => Some(set).filter(|m| !m.is_empty()),
                None => config.server.motd.clone(),
            };
            match motd {
                Some(motd) => say!("The message of the day:\n{motd}"),
                None => say!("There is no message of the day."),
            }
            Ok(())
        }
        Command::Federation(cmd) => {
            logging::init_for_commands();
            let config = FileConfig::load(&args.config)?;
            let db = open_db(&args.config).await?;
            federation::command(cmd, &db, &config, &args.config).await
        }
        Command::Report(cmd) => {
            logging::init_for_commands();
            let config = FileConfig::load(&args.config)?;
            let db = open_db(&args.config).await?;
            reports::command(cmd, &db, &config, &args.config).await
        }
        Command::Audit(cmd) => {
            logging::init_for_commands();
            let config = FileConfig::load(&args.config)?;
            let db = open_db(&args.config).await?;
            reports::audit(cmd, &db, &config).await
        }
        Command::Room(RoomCommand::Purge { room }) => {
            logging::init_for_commands();
            let db = open_db(&args.config).await?;
            let gone = db.purge_room(room.trim()).await?;
            say!("Deleted {gone} stored items.");
            Ok(())
        }
    }
}

async fn open_db(config_path: &Path) -> anyhow::Result<Db> {
    not_root()?;
    let config = FileConfig::load(config_path)?;
    Db::open_with_backup(
        &config.database.path,
        hermod_server::db::DATABASE_CONNECTIONS,
        config.database.backup_before_migrate,
    )
    .await
}

/// "1 (initial)", as `server status` and `server migrate` list them.
fn migration_lines(migrations: &[(i64, String)]) -> String {
    migrations
        .iter()
        .map(|(number, name)| format!("  {number} ({name})"))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn server_command(cmd: ServerCommand, config_path: &Path) -> anyhow::Result<()> {
    let config = FileConfig::load(config_path)?;
    let path = &config.database.path;
    // What waits, read without changing anything. A database not made
    // yet has every migration waiting, which is no update.
    let pending = if path.exists() {
        let db = Db::open_read_only(path).await?;
        let pending = db.pending_migrations().await?;
        db.close().await;
        Some(pending)
    } else {
        None
    };
    match cmd {
        ServerCommand::Status => {
            say!("Hermod server {BUILD_INFO}");
            say!("Config: {}", config_path.display());
            match &pending {
                None => say!(
                    "Database: {} (not made yet; the server makes it when it first starts)",
                    path.display()
                ),
                Some(pending) if pending.is_empty() => {
                    say!("Database: {}", path.display());
                    say!("Migrations waiting: none. The database is up to date with this version.");
                }
                Some(pending) => {
                    say!("Database: {}", path.display());
                    say!(
                        "Migrations waiting: {}. Starting this version, or `hermod-server server migrate`, runs:",
                        pending.len()
                    );
                    say!("{}", migration_lines(pending));
                    if config.database.backup_before_migrate {
                        say!(
                            "A copy of the database is kept first, as {}.",
                            hermod_server::db::backup_path(path, pending[0].0).display()
                        );
                    } else {
                        say!(
                            "No copy of the database is kept first: [database] backup_before_migrate is off."
                        );
                    }
                }
            }
            let copies = hermod_server::db::backups(path);
            if !copies.is_empty() {
                say!("Copies kept from earlier updates:");
                for copy in copies {
                    say!("  {}", copy.display());
                }
            }
        }
        ServerCommand::Restart {
            after,
            reason,
            cancel,
        } => {
            use hermod_server::restart;
            let db = open_db(config_path).await?;
            let now = hermod_server::history::now();
            if cancel {
                if restart::cancel(&db).await? {
                    say!(
                        "Planned restart canceled. A running server tells everyone within 15 seconds."
                    );
                } else {
                    say!("No restart is scheduled.");
                }
            } else if let Some(after) = after {
                let seconds = wait_seconds(&after)?;
                let planned = restart::plan(&db, seconds, reason.as_deref())
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                say!(
                    "The server restarts in {}. A running server tells everyone within 15 seconds, and again ten minutes, one minute and ten seconds before.",
                    hermod_proto::duration_words(seconds)
                );
                if let Some(reason) = planned.reason {
                    say!("Reason given: {reason}");
                }
            } else {
                match restart::planned(&db).await? {
                    Some(p) if p.at > now => {
                        let left = u32::try_from(p.at - now).unwrap_or(u32::MAX);
                        say!(
                            "A restart is scheduled in {}.",
                            hermod_proto::duration_words(left)
                        );
                        if let Some(reason) = p.reason {
                            say!("Reason given: {reason}");
                        }
                    }
                    _ => say!("No restart is scheduled."),
                }
            }
            db.close().await;
        }
        ServerCommand::Migrate => {
            let before = hermod_server::db::backups(path);
            let db = open_db(config_path).await?;
            db.close().await;
            match pending {
                None => say!("Made the database {}.", path.display()),
                Some(pending) if pending.is_empty() => {
                    say!("Nothing to do: the database is up to date with this version.")
                }
                Some(pending) => {
                    say!("Ran {} migrations:", pending.len());
                    say!("{}", migration_lines(&pending));
                    for copy in hermod_server::db::backups(path) {
                        if !before.contains(&copy) {
                            say!("The database as it was is kept as {}.", copy.display());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Reads how long to wait: 5m, 1h30m, 90s, "2 hours" (jiff's friendly
/// format), or a bare number of minutes.
fn wait_seconds(text: &str) -> anyhow::Result<u32> {
    let text = text.trim();
    let duration = match text.parse::<u32>() {
        Ok(minutes) => jiff::SignedDuration::from_mins(i64::from(minutes)),
        Err(_) => text
            .parse::<jiff::SignedDuration>()
            .map_err(|_| anyhow::anyhow!("{text:?} is not a wait: try 5m, 1h30m or 90s"))?,
    };
    u32::try_from(duration.as_secs())
        .map_err(|_| anyhow::anyhow!("{text:?} is not a wait: try 5m, 1h30m or 90s"))
}

/// Reads how long a suspension lasts: 7d, 12h, 30m, "2 weeks" (jiff's
/// friendly format). A day is 24 hours and a week seven days; months
/// and years are not taken, since their length depends on the date.
fn suspend_seconds(text: &str) -> anyhow::Result<u64> {
    let text = text.trim();
    let not = || anyhow::anyhow!("{text:?} is not a length of time: try 7d, 12h or 30m");
    let span: jiff::Span = text.parse().map_err(|_| not())?;
    let seconds = span
        .total((
            jiff::Unit::Second,
            jiff::SpanRelativeTo::days_are_24_hours(),
        ))
        .map_err(|_| not())?;
    if !(1.0..=1e12).contains(&seconds) {
        return Err(not());
    }
    Ok(seconds as u64)
}

/// The server and the commands that touch the database run as the server's
/// own user, never root: a root server could do far more harm if broken
/// into, and database files a root command creates would lock the service
/// out of its own database. `HERMOD_ALLOW_ROOT=1` overrides this, for
/// containers that have no other user.
fn not_root() -> anyhow::Result<()> {
    #[cfg(unix)]
    if rustix::process::geteuid().is_root()
        && std::env::var_os("HERMOD_ALLOW_ROOT").is_none_or(|v| v != "1")
    {
        bail!(
            "refusing to run as root. Run it as the server's own user, such as `sudo -u hermod hermod-server ...` \
             (HERMOD_ALLOW_ROOT=1 overrides this)"
        );
    }
    Ok(())
}

async fn run_server(config_path: &Path) -> anyhow::Result<()> {
    not_root()?;
    let file = FileConfig::load(config_path)?;
    let log = logging::init(&file.logging)?;
    // From here on a panic leaves a line in the log and a crash file.
    crash::install(file.logging.directory.clone());

    let db = Db::open_with_backup(
        &file.database.path,
        file.limits.database_connections,
        file.database.backup_before_migrate,
    )
    .await?;
    let listener = tokio::net::TcpListener::bind(file.server.bind)
        .await
        .with_context(|| format!("listening on {}", file.server.bind))?;
    tracing::info!(
        domain = %file.server.domain,
        database = %file.database.path.display(),
        max_talk_seconds = file.talk.max_seconds,
        "Hermod server {BUILD_INFO}, listening on ws://{}/ws",
        listener.local_addr()?
    );
    let web = web_pages(&file.web).await?;

    let reload = tokio::spawn(reload_on_hangup(config_path.to_path_buf(), log));
    // The database is up to date and the listeners are bound: systemd may
    // count the server as started, and watch that it stays alive.
    let watchdog = tokio::spawn(tell_systemd());
    let stop = async {
        shutdown_signal().await;
        tracing::info!("asked to stop");
        systemd_stopping();
    };
    // Returns once the connections are told and closed and the database
    // is closed: the program then ends with status 0, or after a planned
    // restart with PLANNED_RESTART_EXIT, which systemd starts again.
    let served = serve_until(listener, file.runtime(), db, web, stop).await;
    // The log's writer goes with the task that holds it: what is still
    // waiting is written out before the program ends.
    watchdog.abort();
    reload.abort();
    let _ = reload.await;
    if served? == hermod_server::Stopped::PlannedRestart {
        systemd_stopping();
        eprintln!(
            "Stopped for the scheduled restart. Start the server again (systemd does that by itself)."
        );
        std::process::exit(hermod_server::restart::PLANNED_RESTART_EXIT);
    }
    Ok(())
}

/// Tells systemd the server is ready (the unit is `Type=notify`), then
/// pings its watchdog twice in every `WatchdogSec`, so a server that hangs
/// is restarted like one that crashed. Without systemd, or without a
/// watchdog asked for, this does nothing; so too off Linux.
async fn tell_systemd() {
    #[cfg(target_os = "linux")]
    {
        use sd_notify::NotifyState;
        if let Err(e) = sd_notify::notify(&[NotifyState::Ready]) {
            tracing::warn!("could not tell systemd the server is ready: {e}");
        }
        if let Some(every) = sd_notify::watchdog_enabled().filter(|every| !every.is_zero()) {
            let mut tick = tokio::time::interval(every / 2);
            loop {
                tick.tick().await;
                let _ = sd_notify::notify(&[NotifyState::Watchdog]);
            }
        }
    }
}

/// Tells systemd the server is stopping on purpose.
fn systemd_stopping() {
    #[cfg(target_os = "linux")]
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
}

/// Holds the log, and on SIGHUP (`systemctl reload hermod`) reads
/// `[logging] level` from the config file again and logs at that level
/// from then on. Nothing else in the config is read again. Elsewhere than
/// Unix there is no such signal: the level is set at the start.
async fn reload_on_hangup(config_path: PathBuf, log: logging::LogGuard) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut hangup) = signal(SignalKind::hangup()) else {
            return std::future::pending().await;
        };
        while hangup.recv().await.is_some() {
            match FileConfig::load(&config_path) {
                Ok(file) => match log.set_level(&file.logging.level) {
                    Ok(true) => tracing::info!(level = %file.logging.level, "log level read again"),
                    Ok(false) => tracing::info!(
                        "asked to read the log level again, but RUST_LOG is set and wins"
                    ),
                    Err(e) => tracing::warn!("the log level stays as it was: {e:#}"),
                },
                Err(e) => tracing::warn!("the log level stays as it was: {e:#}"),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _hold = (config_path, log);
        std::future::pending().await
    }
}

/// The web pages, as the `[web]` section asks: none, beside the WebSocket,
/// or on their own listener.
#[cfg(feature = "web")]
async fn web_pages(section: &config::WebSection) -> anyhow::Result<Option<WebPages>> {
    if !section.enabled() {
        tracing::info!("the web pages are turned off");
        return Ok(None);
    }
    let listener = match section.bind {
        Some(bind) => {
            let listener = tokio::net::TcpListener::bind(bind)
                .await
                .with_context(|| format!("listening on {bind} for the web pages"))?;
            tracing::info!("web pages on http://{}/", listener.local_addr()?);
            Some(listener)
        }
        None => None,
    };
    Ok(Some(hermod_web::pages(listener)))
}

/// This build has no web pages.
#[cfg(not(feature = "web"))]
async fn web_pages(section: &config::WebSection) -> anyhow::Result<Option<WebPages>> {
    if section.enabled == Some(true) {
        tracing::warn!(
            "the config turns the web pages on, but this build of the server has none: they are off"
        );
    }
    Ok(None)
}

async fn config_command(cmd: ConfigCommand, path: &Path) -> anyhow::Result<()> {
    match cmd {
        ConfigCommand::Init {
            domain,
            force,
            federation,
        } => {
            let domain = hermod_proto::validate_domain(&domain).map_err(anyhow::Error::msg)?;
            if path.exists() && !force {
                bail!(
                    "{} already exists; add --force to overwrite it",
                    path.display()
                );
            }
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            let federation = federation || ask_federation()?;
            if federation {
                hermod_proto::federation::federation_domain(&domain).map_err(|e| {
                    anyhow::anyhow!("a server for this domain cannot federate: {e}")
                })?;
            }
            std::fs::write(path, config::sample(&domain, federation))?;
            say!(
                "Wrote {}. Edit it, then add an account with: hermod-server user add NAME",
                path.display()
            );
            say!(
                "Federation is {}. To change that, set enabled under [federation] in the file.",
                if federation { "on" } else { "off" }
            );
        }
        ConfigCommand::Check => {
            let c = FileConfig::load(path)?;
            say!("{} is valid.", path.display());
            say!("Domain: {}", c.server.domain);
            say!("Listening on: {}", c.server.bind);
            match &c.server.websocket_url {
                Some(url) => say!("Clients connect to: {url}"),
                None => say!(
                    "Clients connect to: wss:// plus the host that serves the discovery document"
                ),
            }
            match (c.web.enabled(), c.web.bind) {
                (false, _) => say!("Web pages: off"),
                (true, Some(bind)) => say!("Web pages: on {bind}"),
                (true, None) => say!("Web pages: beside the WebSocket"),
            }
            if !cfg!(feature = "web") {
                say!("This build has no web pages, whatever the config says.");
            }
            say!("Database: {}", c.database.path.display());
            say!(
                "Copy before a database update: {}",
                if c.database.backup_before_migrate {
                    "yes"
                } else {
                    "no"
                }
            );
            say!(
                "Restart estimate told to the apps: {} seconds",
                c.server.restart_seconds
            );
            say!(
                "Password logins: OPAQUE (ristretto255, 3DH, Argon2id 19 MiB x 2, run by the apps)"
            );
            match opaque_key_state(&c.database.path).await {
                Ok(Some(fingerprint)) => say!(
                    "OPAQUE server key: set up, fingerprint {fingerprint}. It is in the database: back that up, as no password works without it."
                ),
                Ok(None) => say!(
                    "OPAQUE server key: not made yet; the server makes it the first time it starts or an account is added."
                ),
                Err(e) => say!("OPAQUE server key: could not check ({e:#})"),
            }
            if c.federation.enabled {
                match c.federation.mode {
                    config::FederationMode::Open => {
                        say!("Federation: on, with every server that is not blocked")
                    }
                    config::FederationMode::Allowlist => say!(
                        "Federation: on, with the {} servers on the allow list only",
                        c.federation.allow.len()
                    ),
                }
                say!(
                    "Other servers reach this one at: {}",
                    hermod_server::federation::endpoint(&c.runtime())
                );
                match federation_key_state(&c.database.path).await {
                    Ok(Some((id, fingerprint))) => say!(
                        "Federation signing key: {id}, fingerprint {fingerprint}. It is in the database."
                    ),
                    Ok(None) => say!(
                        "Federation signing key: not made yet; the server makes it the first time it starts with federation on."
                    ),
                    Err(e) => say!("Federation signing key: could not check ({e:#})"),
                }
            } else {
                say!("Federation: off");
            }
            say!("Talk time limit: {} seconds", c.talk.max_seconds);
            say!("Highest voice quality: {}", c.talk.quality);
            say!("Log level: {}", c.logging.level);
            match &c.logging.directory {
                Some(dir) => say!("Log files: {}", dir.display()),
                None => say!("Log files: none, standard error only"),
            }
        }
    }
    Ok(())
}

/// The fingerprint of the server's OPAQUE key, if the database exists and
/// has one: read without changing the database.
async fn opaque_key_state(path: &Path) -> anyhow::Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    Db::open_read_only(path)
        .await?
        .opaque_key_fingerprint()
        .await
}

/// Asks whether to turn federation on, when someone is there to answer.
/// No is the answer to anything but yes, and to nobody.
fn ask_federation() -> anyhow::Result<bool> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    output::ask(format_args!(
        "Talk to the servers of other domains (federation)? People here can then add contacts \
         and join channels on other servers. Those servers learn which of your accounts are in \
         conversations with theirs and when, never what is said. [y/N] "
    ));
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// The id and fingerprint of the key the server signs requests to other
/// servers with, if the database exists and has one: read without
/// changing the database.
async fn federation_key_state(path: &Path) -> anyhow::Result<Option<(String, String)>> {
    if !path.exists() {
        return Ok(None);
    }
    let keys = Db::open_read_only(path).await?.federation_keys().await?;
    Ok(
        hermod_server::federation::signing_key(&keys, history::now()).map(|k| {
            (
                k.id.clone(),
                hermod_proto::federation::key_fingerprint(&k.public),
            )
        }),
    )
}

async fn user_command(
    cmd: UserCommand,
    db: &Db,
    domain: &str,
    config: &Path,
) -> anyhow::Result<()> {
    match cmd {
        UserCommand::Add {
            name,
            admin,
            owner,
            moderator,
            password_stdin,
        } => {
            let password = read_new_password(password_stdin)?;
            let account = db
                .create_account(
                    &name,
                    password.expose_secret(),
                    NewAccount::Active {
                        admin: admin || owner,
                    },
                    // How the operator starts new accounts.
                    FileConfig::load(config)?.federation.new_accounts == config::NewAccounts::Local,
                )
                .await
                .map_err(auth_error)?;
            if owner {
                db.set_owner(&account.username, true).await?;
            }
            if moderator {
                db.set_moderator(&account.username, true).await?;
            }
            say!(
                "Created {}{}.",
                account.username,
                if owner {
                    ", the server's Owner"
                } else if admin {
                    ", an Admin"
                } else if moderator {
                    ", a Moderator"
                } else {
                    ""
                }
            );
        }
        UserCommand::Passwd {
            name,
            password_stdin,
        } => {
            if db.find_user(&name).await?.is_none() {
                bail!("No account named {name}.");
            }
            let password = read_new_password(password_stdin)?;
            db.set_password(&name, password.expose_secret())
                .await
                .map_err(auth_error)?;
            say!(
                "Password changed for {name}, and its browsers and devices logged out. If the server is running, connections already open end within 30 seconds."
            );
        }
        UserCommand::SecondFactorOff { name } => {
            if !db.clear_second_factors(&name).await? {
                bail!("No account named {name}.");
            }
            say!(
                "Turned off the authenticator app, passkeys and backup codes of {name}. They log in with their password alone until they turn them on again."
            );
        }
        UserCommand::MakeAdmin { name } => {
            if !db.set_admin(&name, true).await? {
                bail!("No account named {name}.");
            }
            say!(
                "{name} is an Admin. If the server is running, their app offers the Admins' tools within 30 seconds."
            );
        }
        UserCommand::RemoveAdmin { name } => {
            if !db.set_admin(&name, false).await? {
                bail!(
                    "No account named {name}, or they are a server Owner: remove their Owner role first with user remove-owner"
                );
            }
            say!(
                "{name} is no longer an Admin. Admin requests stop working at once; if the server is running, their app stops offering the Admins' tools within 30 seconds."
            );
        }
        UserCommand::Disable { name } => {
            let account = db
                .find_user(&name)
                .await?
                .with_context(|| format!("No account named {name}."))?;
            db.set_disabled(&name, true).await?;
            db.revoke_all_tokens(account.id).await?;
            // Signed for the members of its conversations, who take its
            // devices out of their encryption.
            let runtime = FileConfig::load(config)?.runtime();
            hermod_server::closures::close(
                db,
                &runtime,
                &account,
                hermod_proto::due::ClosureKind::Banned,
            )
            .await?;
            db.audit(
                hermod_server::reports::OPERATOR,
                hermod_server::actions::did::DISABLED,
                &format!("{}@{domain}", account.username),
                None,
                "",
            )
            .await?;
            say!(
                "Disabled {name} and logged out their devices. If the server is running, connections already open end within 30 seconds."
            );
        }
        UserCommand::Enable { name } => {
            let account = db
                .find_user(&name)
                .await?
                .with_context(|| format!("No account named {name}."))?;
            db.set_disabled(&name, false).await?;
            let runtime = FileConfig::load(config)?.runtime();
            hermod_server::closures::reopen(db, &runtime, &account.username).await?;
            db.audit(
                hermod_server::reports::OPERATOR,
                hermod_server::actions::did::ENABLED,
                &format!("{}@{domain}", account.username),
                None,
                "",
            )
            .await?;
            say!("Enabled {name}.");
        }
        UserCommand::Warn { name, text, report } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::warn(db, by, &name, &text, report.as_deref())
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{done} A running server gives it to them within 30 seconds.");
        }
        UserCommand::Suspend {
            name,
            time,
            reason,
            report,
        } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::suspend(
                db,
                by,
                &name,
                suspend_seconds(&time)?,
                reason.as_deref().unwrap_or_default(),
                report.as_deref(),
            )
            .await?
            .map_err(anyhow::Error::msg)?;
            say!(
                "{done} If the server is running, connections already open end within 30 seconds. Lift it early with: hermod-server user unsuspend {name}"
            );
        }
        UserCommand::Unsuspend { name } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::unsuspend(db, by, &name)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{done}");
        }
        UserCommand::Restrict {
            name,
            reason,
            report,
        } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::restrict(
                db,
                by,
                &name,
                reason.as_deref().unwrap_or_default(),
                report.as_deref(),
            )
            .await?
            .map_err(anyhow::Error::msg)?;
            say!(
                "{done} If the server is running, they are put out of the public channels they have open within 30 seconds."
            );
        }
        UserCommand::Unrestrict { name } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::unrestrict(db, by, &name)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{done}");
        }
        UserCommand::Local { name } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::set_local(db, by, &name, true)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!(
                "{done} If the server is running, its devices are told and its channels that other servers can reach are closed within 30 seconds."
            );
        }
        UserCommand::Federated { name } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::set_local(db, by, &name, false)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{done}");
        }
        UserCommand::Channels { name, most } => {
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::set_private_channels(db, by, &name, most.0)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{done}");
        }
        UserCommand::NoReports { name } => {
            let account = db
                .find_user(&name)
                .await?
                .with_context(|| format!("No account named {name}."))?;
            db.set_no_reports(&name, true).await?;
            db.audit(
                hermod_server::reports::OPERATOR,
                hermod_server::reports::did::NO_REPORTS,
                &format!("{}@{domain}", account.username),
                None,
                "",
            )
            .await?;
            say!(
                "The server no longer takes reports from {name}. When they send one, they are told \"Your server does not take reports from your account.\""
            );
        }
        UserCommand::ReportsOk { name } => {
            let account = db
                .find_user(&name)
                .await?
                .with_context(|| format!("No account named {name}."))?;
            db.set_no_reports(&name, false).await?;
            db.audit(
                hermod_server::reports::OPERATOR,
                hermod_server::reports::did::REPORTS_OK,
                &format!("{}@{domain}", account.username),
                None,
                "",
            )
            .await?;
            say!("The server takes reports from {name} again.");
        }
        UserCommand::Delete { name } => {
            let account = db
                .find_user(&name)
                .await?
                .with_context(|| format!("No account named {name}."))?;
            // Signed first, while the server still knows its channels.
            let runtime = FileConfig::load(config)?.runtime();
            hermod_server::closures::close(
                db,
                &runtime,
                &account,
                hermod_proto::due::ClosureKind::Deleted,
            )
            .await?;
            if !db.delete_user(&name).await? {
                bail!("No account named {name}.");
            }
            say!(
                "Deleted {name}. If the server is running, connections already open end within 30 seconds."
            );
        }
        UserCommand::Logout {
            name,
            everyone: _,
            everywhere,
        } => {
            let account = match &name {
                Some(name) => Some(
                    db.find_user(name)
                        .await?
                        .with_context(|| format!("No account named {name}."))?,
                ),
                None => None,
            };
            match (account, everywhere) {
                (Some(account), false) => {
                    let ended = db.end_web_logins(Some(account.id)).await?;
                    say!(
                        "Logged {} out of {}. Their apps stay logged in; add --everywhere to log those out too.",
                        account.username,
                        web_logins(ended)
                    );
                }
                (Some(account), true) => {
                    db.revoke_all_tokens(account.id).await?;
                    say!(
                        "Logged {} out everywhere: browsers, devices and apps. If the server is running, connections already open end within 30 seconds.",
                        account.username
                    );
                }
                (None, false) => {
                    let ended = db.end_web_logins(None).await?;
                    say!(
                        "Ended {} on this server. Apps stay logged in; add --everywhere to log those out too.",
                        web_logins(ended)
                    );
                }
                (None, true) => {
                    db.end_every_login().await?;
                    say!(
                        "Logged everyone out everywhere: browsers, devices and apps. Everyone logs in again. If the server is running, connections already open end within 30 seconds."
                    );
                }
            }
        }
        UserCommand::MakeOwner { name } => {
            if !db.set_owner(&name, true).await? {
                bail!("No account named {name}.");
            }
            say!(
                "{name} owns the server, and is an Admin. If the server is running, their app offers the Owner's commands within 30 seconds."
            );
        }
        UserCommand::RemoveOwner { name } => {
            if !db.set_owner(&name, false).await? {
                bail!("No account named {name}.");
            }
            say!(
                "{name} no longer owns the server, and stays an Admin. If the server is running, their app stops offering the Owner's commands within 30 seconds."
            );
        }
        UserCommand::MakeModerator { name } => {
            if !db.set_moderator(&name, true).await? {
                bail!("No account named {name}.");
            }
            say!(
                "{name} is a Moderator. If the server is running, their app offers the Moderators' tools within 30 seconds."
            );
        }
        UserCommand::RemoveModerator { name } => {
            if !db.set_moderator(&name, false).await? {
                bail!("No account named {name}.");
            }
            say!(
                "{name} is no longer a Moderator. If they are an Admin or Owner, they stay one; if not, and the server is running, their app stops offering the Moderators' tools within 30 seconds."
            );
        }
        UserCommand::List => {
            let users = db.list_users().await?;
            if users.is_empty() {
                say!("No accounts yet. Add one with: hermod-server user add NAME");
            }
            for u in users {
                let mut notes = Vec::new();
                if let Some(role) = u.role {
                    notes.push(hermod_server::db::role_word(role).to_string());
                }
                if u.disabled {
                    notes.push("disabled".to_string());
                }
                if let Some((until, _)) = u.suspension(hermod_server::history::now()) {
                    notes.push(format!(
                        "suspended until {}",
                        hermod_server::clock::utc_words(until)
                    ));
                }
                if u.restricted {
                    notes.push("kept out of public channels".to_string());
                }
                if u.local_locked {
                    notes.push("local to this server, set by the Admins".to_string());
                } else if u.local {
                    notes.push("local to this server".to_string());
                }
                if notes.is_empty() {
                    say!("{}", u.username);
                } else {
                    say!("{} ({})", u.username, notes.join(", "));
                }
            }
            for address in db.restricted_remote().await? {
                say!("{address} (on another server, kept out of this server's public channels)");
            }
        }
    }
    Ok(())
}

async fn channel_command(cmd: ChannelCommand, db: &Db, domain: &str) -> anyhow::Result<()> {
    match cmd {
        ChannelCommand::List { rooms: true } => {
            let channels = db.server_channels(|_| 0).await?;
            if channels.is_empty() {
                say!("No channels yet.");
            }
            for channel in channels {
                let local = db.channel_is_local(&channel.room).await?;
                let mut line = match &channel.name {
                    Some(name) => format!(
                        "{}: room {}",
                        db.shown_address(&channel.room, name, domain).await?,
                        channel.room
                    ),
                    None => match db.listing(&channel.room).await? {
                        Some(listing) => format!(
                            "Invite-only, on the public list as {}: room {}",
                            db.shown_address(&channel.room, &listing.name, domain)
                                .await?,
                            channel.room
                        ),
                        // It has no address to say it with.
                        None if local => {
                            format!("Invite-only, this server only: room {}", channel.room)
                        }
                        None => format!("Invite-only: room {}", channel.room),
                    },
                };
                if !channel.owners.is_empty() {
                    line.push_str(&format!(", owned by {}", channel.owners.join(" and ")));
                }
                let members = usize::try_from(channel.members).unwrap_or(usize::MAX);
                line.push_str(&format!(", {}", count(members, "member", "members")));
                if channel.suspended {
                    line.push_str(", suspended");
                }
                if !channel.removed.is_empty() {
                    line.push_str(&format!(", blocked: {}", channel.removed.join(", ")));
                }
                // The owners' addresses are what their apps wrote.
                say!("{}", plain(&line));
            }
        }
        ChannelCommand::Suspend { name, reason } => {
            let room = any_channel(db, &name, domain).await?;
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::suspend_channel(
                db,
                by,
                &room,
                reason.as_deref().unwrap_or_default(),
            )
            .await?
            .map_err(anyhow::Error::msg)?;
            say!("{done} A running server puts out those who have it open within 30 seconds.");
        }
        ChannelCommand::Block { name, account } => {
            let room = any_channel(db, &name, domain).await?;
            let by = hermod_server::actions::By::operator(domain);
            let (done, _) = hermod_server::actions::remove_from_channel(db, by, &room, &account)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!(
                "{} A running server puts them out within 30 seconds, if they have it open.",
                plain(&done)
            );
        }
        ChannelCommand::Unblock { name, account } => {
            let room = any_channel(db, &name, domain).await?;
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::allow_in_channel(db, by, &room, &account)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{}", plain(&done));
        }
        ChannelCommand::MaxMembers { name, most } => {
            let room = any_channel(db, &name, domain).await?;
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::set_channel_members(db, by, &room, most.0)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{done}");
        }
        ChannelCommand::Link { command } => {
            use hermod_server::actions;
            let (LinkCommand::List { room }
            | LinkCommand::Revoke { room, .. }
            | LinkCommand::RevokeAll { room }) = &command;
            let room = any_channel(db, room, domain).await?;
            let by = actions::By::operator(domain);
            match command {
                LinkCommand::List { .. } => {
                    let links = actions::channel_links(db, &room, domain)
                        .await?
                        .map_err(anyhow::Error::msg)?;
                    if links.is_empty() {
                        say!("No open invite links.");
                    }
                    for link in links {
                        say!("{}", invite_link_line(&link));
                    }
                }
                LinkCommand::Revoke { id, .. } => {
                    let done = actions::revoke_channel_links(db, by, &room, Some(id))
                        .await?
                        .map_err(anyhow::Error::msg)?;
                    say!("{done}");
                }
                LinkCommand::RevokeAll { .. } => {
                    let done = actions::revoke_channel_links(db, by, &room, None)
                        .await?
                        .map_err(anyhow::Error::msg)?;
                    say!("{done}");
                }
            }
        }
        ChannelCommand::Unsuspend { name } => {
            let room = any_channel(db, &name, domain).await?;
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::unsuspend_channel(db, by, &room)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{done}");
        }
        ChannelCommand::Unlist { name } => {
            let room = any_channel(db, &name, domain).await?;
            let by = hermod_server::actions::By::operator(domain);
            let done = hermod_server::actions::unlist_channel(db, by, &room)
                .await?
                .map_err(anyhow::Error::msg)?;
            say!("{}", plain(&done));
        }
        ChannelCommand::List { rooms: false } => {
            // The operator is shown the whole list.
            let listed = db.public_list(0, u32::MAX).await?;
            let private = db.count_private_channels().await?;
            if listed.is_empty() && private == 0 {
                say!("No channels yet.");
            }
            let mut on_the_list = 0;
            for channel in listed {
                // `&General` lives on this server only; other servers can
                // reach `#General@example.org`.
                let address = if channel.local {
                    hermod_proto::local_channel_address(&channel.name)
                } else {
                    hermod_proto::channel_address(&channel.name, domain)
                };
                if !channel.invite_only {
                    say!("{address}");
                    continue;
                }
                on_the_list += 1;
                // The name and the description are what its owner wrote.
                let line = match &channel.description {
                    Some(about) => {
                        format!("{address}: invite only, on the public list. {about}")
                    }
                    None => format!("{address}: invite only, on the public list."),
                };
                say!("{}", plain(&line));
            }
            // A count only: the server knows nothing else to show of them.
            let unlisted = private - on_the_list;
            if unlisted > 0 {
                say!("{unlisted} invite-only, not listed.");
            }
        }
        ChannelCommand::Reset { name } => {
            let name = own_channel(&name, domain)?;
            let room = name_room(db, &name, domain).await?;
            if db.reset_room(&room).await? {
                say!(
                    "Started {} over. Members join the new conversation the next time they connect.",
                    name.trim()
                );
            } else {
                say!("{} had no conversation yet.", name.trim());
            }
        }
        ChannelCommand::ResetRoom { room } => {
            let room = room.trim();
            if db.channel_by_room(room).await?.is_none() {
                anyhow::bail!("{room} is not a channel's room");
            }
            if db.reset_room(room).await? {
                say!(
                    "Started {room} over. Members join the new conversation the next time they connect."
                );
            } else {
                say!("{room} had no conversation yet.");
            }
        }
        ChannelCommand::Purge { name } => {
            let name = own_channel(&name, domain)?;
            let room = name_room(db, &name, domain).await?;
            let gone = db.purge_room(&room).await?;
            say!("Deleted {gone} stored items from {}.", name.trim());
        }
        ChannelCommand::Servers { name } => {
            let (room, name) = public_channel(db, &name, domain).await?;
            if db.channel_is_local(&room).await? {
                say!("{}", local_only(&name));
                return Ok(());
            }
            let listed = db.channel_servers(&room).await?;
            if listed.is_empty() {
                say!("{name} takes people from any server: no list is set here.");
            } else {
                say!(
                    "{name} takes people on other servers only from: {}.",
                    listed.join(", ")
                );
            }
            let signed = db
                .channel_by_room(&room)
                .await?
                .and_then(|(_, state)| state)
                .and_then(|state| state.rules_for(&room, None))
                .map(|rules| rules.servers)
                .unwrap_or_default();
            if signed.is_empty() {
                say!("Its staff's rules list no servers.");
            } else {
                say!(
                    "Its staff's rules take people only from: {}.",
                    signed.join(", ")
                );
            }
        }
        ChannelCommand::AllowServer {
            name,
            domain: server,
        } => {
            let (room, name) = public_channel(db, &name, domain).await?;
            if db.channel_is_local(&room).await? {
                anyhow::bail!("{}", local_only(&name));
            }
            let server = other_server(&server, domain)?;
            let first = db.channel_servers(&room).await?.is_empty();
            if !db.allow_channel_server(&room, &server).await? {
                say!("{server} is on {name}'s list already.");
            } else if first {
                say!(
                    "{name} now takes people on other servers only from {server}. People on any other server are put out of it. A running server follows within seconds."
                );
            } else {
                say!(
                    "{name} takes people from {server} too. A running server follows within seconds."
                );
            }
        }
        ChannelCommand::RemoveServer {
            name,
            domain: server,
        } => {
            let (room, name) = public_channel(db, &name, domain).await?;
            let server = other_server(&server, domain)?;
            if db.remove_channel_server(&room, Some(&server)).await? == 0 {
                anyhow::bail!(
                    "{server} is not on {name}'s list. `hermod-server channel servers {name}` shows the list."
                );
            }
            if db.channel_servers(&room).await?.is_empty() {
                say!(
                    "Took {server} off {name}'s list. The list is empty now, so {name} takes people from any server again."
                );
            } else {
                say!(
                    "Took {server} off {name}'s list. Its people are put out of {name}. A running server follows within seconds."
                );
            }
        }
        ChannelCommand::AnyServer { name } => {
            let (room, name) = public_channel(db, &name, domain).await?;
            if db.remove_channel_server(&room, None).await? == 0 {
                say!("{name} had no list: it takes people from any server.");
            } else {
                say!("Deleted {name}'s list. It takes people from any server again.");
            }
        }
        ChannelCommand::Delete { name } => {
            let name = own_channel(&name, domain)?;
            if db.delete_channel(&name, domain).await? {
                say!(
                    "Took {} out of the directory and deleted its conversation and stored history.",
                    name.trim()
                );
            } else {
                anyhow::bail!("No channel named {}.", name.trim());
            }
        }
    }
    Ok(())
}

/// How many invite-only channels an account may have, or how many
/// members a channel: a number, or none for the server's own number.
#[derive(Debug, Clone, Copy)]
struct PoolSize(Option<u32>);

fn pool_size(typed: &str) -> Result<PoolSize, String> {
    let typed = typed.trim();
    if typed.eq_ignore_ascii_case("default") {
        return Ok(PoolSize(None));
    }
    typed
        .parse()
        .map(|most| PoolSize(Some(most)))
        .map_err(|_| "Give a number, 0 for no limit, or default for the server's number.".into())
}

/// The name of one of this server's channels as it is typed: `General`,
/// `&General`, `#General`, or its whole address, `#General@example.org`.
/// Anything else that has no `@` in it is given back as it is, for a
/// room id. A server has one public channel of a name, so the sign in
/// front does not choose between two.
fn own_channel(raw: &str, domain: &str) -> anyhow::Result<String> {
    let typed = hermod_proto::typed_channel(raw).map_err(anyhow::Error::msg)?;
    match typed.domain {
        Some(other) if !hermod_proto::same_domain(other, domain) => anyhow::bail!(
            "{} is on another server. This command is for the channels of {domain}.",
            raw.trim()
        ),
        _ => Ok(typed.name.to_string()),
    }
}

/// Said of a channel that lives on this server only, where a command is
/// about the servers a channel takes people from.
fn local_only(name: &str) -> String {
    format!(
        "{name} is on this server only: it takes nobody from another server. One of its Owners opens it to other servers from an app."
    )
}

/// The room the public channel called `name` is in: the one its name
/// gives a channel of its reach. With no such channel, the one the name
/// gives a channel that lives on this server only.
async fn name_room(db: &Db, name: &str, domain: &str) -> anyhow::Result<String> {
    let reach = db
        .find_channel(name, domain, None)
        .await?
        .map_or(hermod_proto::Reach::Local, |(_, reach)| reach);
    Ok(hermod_proto::channel_room_id(name, domain, reach))
}

/// The room of the public channel called `name` and the name as the
/// channel spells it.
async fn public_channel(db: &Db, name: &str, domain: &str) -> anyhow::Result<(String, String)> {
    let name = &own_channel(name, domain)?;
    match db.find_channel(name, domain, None).await? {
        Some((found, reach)) => Ok((hermod_proto::channel_room_id(name, domain, reach), found)),
        None => anyhow::bail!(
            "No public channel named {}. An invite-only channel's staff set its servers from the app.",
            name.trim()
        ),
    }
}

/// The room of the channel `name` names: a public channel by its name,
/// or an invite-only one by its room id, which is all the server knows
/// of it.
/// An invite link as `channel link list` shows it: never the link.
fn invite_link_line(link: &hermod_proto::TicketInfo) -> String {
    let when = |at: u64| hermod_server::clock::when(i64::try_from(at).unwrap_or(i64::MAX));
    let mut line = format!(
        "{}: made by {} at {}",
        link.id,
        plain(&link.by),
        when(link.created_at)
    );
    if let Some(label) = &link.label {
        line.push_str(&format!(", label {}", plain(label)));
    }
    line.push_str(&match link.expires_at {
        Some(at) => format!(", ends {}", when(at)),
        None => ", does not end".to_string(),
    });
    line.push_str(&match link.uses_left {
        Some(left) => format!(", {left} use{} left", if left == 1 { "" } else { "s" }),
        None => ", any number of uses".to_string(),
    });
    line.push_str(&format!(
        ", used {} time{}.",
        link.used,
        if link.used == 1 { "" } else { "s" }
    ));
    line
}

async fn any_channel(db: &Db, name: &str, domain: &str) -> anyhow::Result<String> {
    let name = &own_channel(name, domain)?;
    if let Some((_, reach)) = db.find_channel(name, domain, None).await? {
        return Ok(hermod_proto::channel_room_id(name, domain, reach));
    }
    if db.channel_by_room(name).await?.is_some() {
        return Ok(name.to_string());
    }
    // An invite-only channel on the public list has a name there.
    if let Some((room, _)) = db.listed_room(name, domain).await? {
        return Ok(room);
    }
    anyhow::bail!(
        "No channel named {name}. For an invite-only channel that is not on the public list, give its room id, which `channel list --rooms` shows."
    )
}

/// The domain of another server, in lower case.
fn other_server(raw: &str, own: &str) -> anyhow::Result<String> {
    let domain = hermod_proto::federation::federation_domain(raw).map_err(anyhow::Error::msg)?;
    if domain == own {
        anyhow::bail!(
            "{domain} is this server. Its own people are not held to a channel's list of servers."
        );
    }
    Ok(domain)
}

async fn signups_command(cmd: SignupsCommand, db: &Db) -> anyhow::Result<()> {
    let set = |mode: SignupMode| async move {
        db.set_signup_mode(mode).await?;
        say!(
            "Sign-ups: {}.",
            hermod_server::web_api::describe_signups(mode)
        );
        anyhow::Ok(())
    };
    match cmd {
        SignupsCommand::List => {
            say!(
                "Sign-ups: {}.",
                hermod_server::web_api::describe_signups(db.signup_mode().await?)
            );
            let pending = db.pending_signups().await?;
            if pending.is_empty() {
                say!("No requests waiting.");
            }
            for p in pending {
                if p.note.is_empty() {
                    say!("{} is waiting.", p.name);
                } else {
                    say!("{} is waiting, and wrote: {}", p.name, p.note);
                }
            }
        }
        SignupsCommand::Close => set(SignupMode::Closed).await?,
        SignupsCommand::RequireApproval => set(SignupMode::Approval).await?,
        SignupsCommand::Open => set(SignupMode::Open).await?,
        SignupsCommand::Approve { name } => {
            if !db.approve_signup(&name).await? {
                bail!("No sign-up request from {name}.");
            }
            say!("Approved {name}.");
        }
        SignupsCommand::Reject { name } => {
            if !db.reject_signup(&name).await? {
                bail!("No sign-up request from {name}.");
            }
            say!("Rejected {name}.");
        }
    }
    Ok(())
}

async fn bots_command(cmd: BotsCommand, db: &Db) -> anyhow::Result<()> {
    match cmd {
        BotsCommand::List => {
            let bots: Vec<_> = db
                .account_list()
                .await?
                .into_iter()
                .filter(|a| a.bot)
                .map(|a| a.name)
                .collect();
            if bots.is_empty() {
                say!("No accounts have the bot label.");
            } else {
                say!("Bots: {}.", bots.join(", "));
            }
            let pending = db.pending_bots().await?;
            if pending.is_empty() {
                say!("No requests waiting.");
            }
            for p in pending {
                say!("{} asks for the bot label: {}", p.name, p.about);
            }
        }
        BotsCommand::Approve { name } => {
            if db.approve_bot(&name).await?.is_none() {
                bail!("{name} has not asked for the bot label.");
            }
            say!("{name} now has the bot label.");
        }
        BotsCommand::Reject { name } => {
            if db.reject_bot(&name).await?.is_none() {
                bail!("{name} does not have the bot label and has not asked for it.");
            }
            say!("{name} does not have the bot label.");
        }
    }
    Ok(())
}

fn auth_error(e: AuthError) -> anyhow::Error {
    match e {
        AuthError::Internal(inner) => inner,
        other => anyhow::anyhow!("{other}"),
    }
}

/// The new password, held so that it is wiped from memory when dropped
/// and never shows in debug output.
fn read_new_password(from_stdin: bool) -> anyhow::Result<SecretString> {
    if from_stdin {
        let mut line = zeroize::Zeroizing::new(String::new());
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .context("reading password from standard input")?;
        return Ok(line.trim_end_matches(['\r', '\n']).into());
    }
    let first = SecretString::from(rpassword::prompt_password("New password: ")?);
    let second = SecretString::from(rpassword::prompt_password("Confirm password: ")?);
    if first.expose_secret() != second.expose_secret() {
        bail!("The passwords do not match.");
    }
    Ok(first)
}

/// Resolves on Ctrl+C, or on SIGTERM under Linux (systemd stop): the
/// server then stops gracefully ([`serve_until`]).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
}

/// "1 web login" or "3 web logins".
fn web_logins(n: u64) -> String {
    if n == 1 {
        "1 web login".into()
    } else {
        format!("{n} web logins")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspensions_are_read_as_lengths_of_time() {
        assert_eq!(suspend_seconds("7d").unwrap(), 7 * 86_400);
        assert_eq!(suspend_seconds("12h").unwrap(), 12 * 3600);
        assert_eq!(suspend_seconds(" 30m ").unwrap(), 1800);
        assert_eq!(suspend_seconds("2 weeks").unwrap(), 14 * 86_400);
        assert_eq!(suspend_seconds("1d 12h").unwrap(), 36 * 3600);
        // Not a length of time, nothing, a negative one, and months and
        // years, whose length depends on the date.
        for bad in ["", "soon", "7", "-1d", "0s", "1 month", "2y"] {
            assert!(suspend_seconds(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reads_how_long_until_a_restart() {
        assert_eq!(wait_seconds("5m").unwrap(), 300);
        assert_eq!(wait_seconds("1h30m").unwrap(), 5_400);
        assert_eq!(wait_seconds("90s").unwrap(), 90);
        assert_eq!(wait_seconds("2 hours").unwrap(), 7_200);
        assert_eq!(
            wait_seconds(" 5 ").unwrap(),
            300,
            "a bare number is minutes"
        );
        assert!(wait_seconds("soon").is_err());
        assert!(wait_seconds("-5m").is_err());
    }
}
