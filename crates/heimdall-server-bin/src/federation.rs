//! `heimdall-server federation ...`: the servers of other domains this
//! one talks to, and its signing keys. Everything here works on the
//! database; a running server sees the change within seconds.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;

use anyhow::bail;
use clap::Subcommand;
use heimdall_proto::federation::{PairingTicket, federation_domain, key_fingerprint};
use heimdall_server::config::{FederationMode, FederationSection, FileConfig};
use heimdall_server::db::{Db, PAIR_SCOPE};
use heimdall_server::federation::{
    Federation, NEW_KEY_WAIT, SendError, make_ticket, pair_did, pair_with, read_block_file,
    rotate_key, signing_key,
};
use heimdall_server::history;
use heimdall_server::reports::OPERATOR;

#[derive(Subcommand)]
pub enum FederationCommand {
    /// Show whether federation is on, this server's signing keys, and
    /// every other server it has talked to, allowed or blocked: when it
    /// was last seen, its key ids, and this hour's traffic.
    List,
    /// Never talk to a server again: its requests are refused and none
    /// are sent to it. Takes effect within seconds, without a restart.
    Block {
        /// The server's domain, such as example.net.
        domain: String,
    },
    /// Talk to a server when `federation.mode` is "allowlist". Takes
    /// effect within seconds, without a restart.
    Allow {
        /// The server's domain, such as example.net.
        domain: String,
    },
    /// Undo `federation block` or `federation allow` for a server.
    Unblock {
        /// The server's domain, such as example.net.
        domain: String,
    },
    /// Cut one account on another server off from this server: the notes
    /// it leaves for this server's people are dropped, and it opens no
    /// conversation this server hosts. Takes effect within seconds,
    /// without a restart.
    BlockAccount {
        /// The account's address, such as kim@example.net.
        address: String,
    },
    /// Undo `federation block-account`.
    UnblockAccount {
        /// The account's address, such as kim@example.net.
        address: String,
    },
    /// Forget what is kept of a server: its discovery document, when it
    /// was seen and its traffic counts. Its place on the allow and block
    /// lists stays.
    Forget {
        /// The server's domain, such as example.net.
        domain: String,
    },
    /// Replace this server's signing key. The old key stays published
    /// for `federation.key_overlap_days` days, so what it signed just
    /// before still checks out. The server does this by itself every
    /// `federation.key_days` days.
    RotateKey,
    /// Revoke a signing key that may have leaked: nothing it signs is
    /// accepted any more. If it is the key in use, a new one is made.
    /// Every server talked to in the last 30 days is told.
    RevokeKey {
        /// The key's id, as `federation list` shows it.
        id: String,
    },
    /// Send another server a signed request and check its signed-for
    /// answer: proves that the two servers accept each other.
    Ping {
        /// The server's domain, such as example.net.
        domain: String,
    },
    /// Pair this server with another one, with a ticket: each goes on
    /// the other's allow list, and neither operator edits a list.
    #[command(subcommand)]
    Pair(PairCommand),
}

#[derive(Subcommand)]
pub enum PairCommand {
    /// Make a pairing ticket and print it, this once. Give it to the
    /// other server's operator, who runs `federation pair use` there.
    /// The ticket pairs one server and is then used up.
    Create {
        /// How many minutes the ticket lasts, from 1 to 1440.
        #[arg(long, default_value_t = 30)]
        minutes: u32,
    },
    /// Pair with the server that made a ticket. The ticket is read from
    /// standard input, so that it is never on a command line: type or
    /// paste it and press Enter, or pipe it in.
    Use,
    /// List the pairing tickets that still pair a server. The tickets
    /// themselves are not kept, so they are not shown.
    List,
    /// Revoke a pairing ticket that has not been used.
    Revoke {
        /// The ticket's number, as `federation pair list` shows it.
        id: u64,
    },
}

/// A time for an operator to read: `2026-12-11 14:03 UTC`.
fn when(at: i64) -> String {
    jiff::Timestamp::from_second(at)
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|_| at.to_string())
}

/// The address of an account on another server, as addresses are
/// compared, or what is wrong with what was typed.
fn account_of(raw: &str, own: &str) -> anyhow::Result<String> {
    let raw = heimdall_proto::typed_address(raw).map_err(anyhow::Error::msg)?;
    let (name, domain) = heimdall_proto::split_address(raw);
    let Some(domain) = domain.filter(|_| !name.is_empty() && !name.contains(char::is_whitespace))
    else {
        bail!("Give the account's full address, such as kim@example.net.");
    };
    let domain = federation_domain(domain).map_err(anyhow::Error::msg)?;
    if domain == own {
        bail!(
            "{} is an account on this server. To stop it logging in, use `heimdall-server user disable`.",
            raw.trim()
        );
    }
    Ok(heimdall_proto::address_key(name, &domain))
}

/// What to say when a command needs federation and it is off.
fn off(config_path: &Path) -> String {
    format!(
        "Federation is off. To turn it on, set enabled = true under [federation] in {}, then restart the server.",
        config_path.display()
    )
}

/// Where a domain is allowed or blocked, for `federation list`.
#[derive(Default)]
struct Listed {
    blocked: Vec<&'static str>,
    allowed: Vec<&'static str>,
}

/// Every domain on a list, with the lists it is on.
async fn listed(db: &Db, section: &FederationSection) -> anyhow::Result<BTreeMap<String, Listed>> {
    let mut all: BTreeMap<String, Listed> = BTreeMap::new();
    for domain in &section.block {
        let entry = all.entry(domain.clone()).or_default();
        entry.blocked.push("in the config file");
    }
    if let Some(file) = &section.block_file {
        match read_block_file(file) {
            Ok(domains) => {
                for domain in domains {
                    all.entry(domain)
                        .or_default()
                        .blocked
                        .push("in the block file");
                }
            }
            Err(e) => eprintln!(
                "The block file {} could not be read, so nothing in it is blocked: {e}",
                file.display()
            ),
        }
    }
    for domain in &section.allow {
        let entry = all.entry(domain.clone()).or_default();
        entry.allowed.push("in the config file");
    }
    let (allowed, blocked) = db.federation_policy().await?;
    for domain in blocked {
        let entry = all.entry(domain).or_default();
        entry.blocked.push("with the command line");
    }
    for domain in allowed {
        let entry = all.entry(domain).or_default();
        entry.allowed.push("with the command line");
    }
    Ok(all)
}

pub async fn command(
    cmd: FederationCommand,
    db: &Db,
    config: &FileConfig,
    config_path: &Path,
) -> anyhow::Result<()> {
    let section = &config.federation;
    let own = config.server.domain.as_str();
    let domain_of = |raw: &str| -> anyhow::Result<String> {
        let domain = federation_domain(raw).map_err(anyhow::Error::msg)?;
        if domain == own {
            bail!("{domain} is this server.");
        }
        Ok(domain)
    };
    match cmd {
        FederationCommand::List => list(db, section, config_path).await?,
        FederationCommand::Block { domain } => {
            let domain = domain_of(&domain)?;
            db.set_federation_policy(&domain, true).await?;
            println!(
                "Blocked {domain}. Its requests are refused and none are sent to it. A running server follows within seconds."
            );
        }
        FederationCommand::Allow { domain } => {
            let domain = domain_of(&domain)?;
            let lists = listed(db, section).await?;
            let elsewhere: Vec<&str> = lists
                .get(&domain)
                .map(|l| {
                    l.blocked
                        .iter()
                        .copied()
                        .filter(|place| *place != "with the command line")
                        .collect()
                })
                .unwrap_or_default();
            db.set_federation_policy(&domain, false).await?;
            if !elsewhere.is_empty() {
                println!(
                    "Allowed {domain} with the command line, but it is still blocked {}. A block wins: take it out there too.",
                    elsewhere.join(" and ")
                );
            } else if section.mode == FederationMode::Open {
                println!(
                    "Allowed {domain}. This server's mode is \"open\", so it talks to every server that is not blocked; the allow list matters when the mode is \"allowlist\"."
                );
            } else {
                println!("Allowed {domain}. A running server follows within seconds.");
            }
        }
        FederationCommand::BlockAccount { address } => {
            let address = account_of(&address, &config.server.domain)?;
            if db.set_federation_account_blocked(&address, true).await? {
                println!(
                    "Blocked {address}. Its notes to this server's people are dropped, theirs to it are refused, and it opens no conversation this server hosts. The rest of its server is not affected."
                );
            } else {
                println!("{address} is blocked already.");
            }
        }
        FederationCommand::UnblockAccount { address } => {
            let address = account_of(&address, &config.server.domain)?;
            if !db.set_federation_account_blocked(&address, false).await? {
                bail!(
                    "{address} is not blocked. `heimdall-server federation list` shows the blocked accounts."
                );
            }
            println!("Unblocked {address}.");
        }
        FederationCommand::Unblock { domain } => {
            let domain = domain_of(&domain)?;
            let lists = listed(db, section).await?;
            let elsewhere: Vec<&str> = lists
                .get(&domain)
                .map(|l| {
                    l.blocked
                        .iter()
                        .copied()
                        .filter(|place| *place != "with the command line")
                        .collect()
                })
                .unwrap_or_default();
            let cleared = db.clear_federation_policy(&domain, false).await?;
            if !elsewhere.is_empty() {
                bail!(
                    "{domain} is blocked {}. Take it out there; the command line cannot.",
                    elsewhere.join(" and ")
                );
            }
            if !cleared {
                bail!("{domain} was neither blocked nor allowed with the command line.");
            }
            println!(
                "{domain} is no longer blocked or allowed with the command line. A running server follows within seconds."
            );
        }
        FederationCommand::Forget { domain } => {
            let domain = domain_of(&domain)?;
            if !db.forget_federation_peer(&domain).await? {
                bail!("Nothing is kept of {domain}.");
            }
            println!(
                "Forgot {domain}: its discovery document, when it was seen and its traffic counts. It counts as a new server the next time the two talk."
            );
        }
        FederationCommand::RotateKey => {
            if !section.enabled {
                bail!("{}", off(config_path));
            }
            let now = history::now();
            let (key, old) = rotate_key(db, section, now).await?;
            println!(
                "Made key {}, fingerprint {}. It is published at once and signs from {}.",
                key.id,
                key_fingerprint(&key.public),
                when(now + NEW_KEY_WAIT)
            );
            if let Some(old) = old {
                println!(
                    "Key {old} signs until then and stays published until {}, so what it signed still checks out.",
                    when(now + i64::from(section.key_overlap_days) * 86_400)
                );
            }
        }
        FederationCommand::RevokeKey { id } => {
            if !section.enabled {
                bail!("{}", off(config_path));
            }
            if !db.revoke_federation_key(id.trim(), history::now()).await? {
                bail!(
                    "No signing key has the id {}, or it is revoked already. `heimdall-server federation list` shows the keys.",
                    id.trim()
                );
            }
            // Reading the keys makes a new one if the one in use was
            // revoked.
            let federation = Federation::open(db, &config.runtime()).await?;
            db.ask_federation_announce().await?;
            println!(
                "Revoked key {}. This server signs with key {}.",
                id.trim(),
                federation.signing_key()
            );
            println!(
                "The server tells every server it talked to in the last 30 days: within seconds if it is running, when it starts if not. A server that misses that stops accepting the key within 24 hours."
            );
        }
        FederationCommand::Pair(cmd) => pair(cmd, db, config, config_path).await?,
        FederationCommand::Ping { domain } => {
            if !section.enabled {
                bail!("{}", off(config_path));
            }
            let domain = domain_of(&domain)?;
            let federation = Federation::open(db, &config.runtime()).await?;
            if !federation.allows(&domain) {
                bail!("The ping failed: {}.", SendError::NotAllowed(domain));
            }
            federation
                .wait_until_published(config.server.bind, std::time::Duration::from_secs(15))
                .await
                .map_err(|why| anyhow::anyhow!("Cannot ping {domain}: {why}."))?;
            let result = federation.ping(&domain).await;
            federation.flush_counts().await;
            match result {
                Ok((pong, took)) => println!(
                    "{domain} answered in {} ms. It runs {} and accepted this server's key {}.",
                    took.as_millis(),
                    pong.server,
                    pong.key
                ),
                Err(e) => bail!("The ping failed: {e}."),
            }
        }
    }
    Ok(())
}

/// `federation pair ...`: pairing tickets, made here or used here.
async fn pair(
    cmd: PairCommand,
    db: &Db,
    config: &FileConfig,
    config_path: &Path,
) -> anyhow::Result<()> {
    let section = &config.federation;
    if !section.enabled {
        bail!("{}", off(config_path));
    }
    let own = config.server.domain.as_str();
    match cmd {
        PairCommand::Create { minutes } => {
            let seconds = minutes.saturating_mul(60);
            let (ticket, id, expires_at) = make_ticket(db, own, OPERATOR, Some(seconds))
                .await?
                .map_err(anyhow::Error::msg)?;
            // The ticket alone on its line, so that it can be copied
            // or piped.
            println!("{ticket}");
            println!(
                "That is pairing ticket number {id}. It pairs one server with {own}, and it ends at {}.",
                when(expires_at)
            );
            println!(
                "Give it to the other server's operator in a way you trust. There, they run `heimdall-server federation pair use` and enter the ticket. It is shown this once: only its hash is kept."
            );
        }
        PairCommand::Use => {
            // Typed or pasted at a terminal, the ticket is not shown, as
            // a password is not: it stays out of what the terminal
            // keeps of the session.
            let line = if std::io::stdin().is_terminal() {
                rpassword::prompt_password(
                    "Enter the pairing ticket, then press Enter. It is not shown as you type: ",
                )?
            } else {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line
            };
            let ticket: PairingTicket = line.parse().map_err(anyhow::Error::msg)?;
            let domain = ticket.domain.clone();
            if domain == own {
                bail!(
                    "That pairing ticket is this server's own. Give it to the operator of the server to pair with."
                );
            }
            let federation = Federation::open(db, &config.runtime()).await?;
            if federation.blocks(&domain) {
                bail!(
                    "{domain} is blocked on this server, and pairing lifts no block. `heimdall-server federation list` shows where it is blocked."
                );
            }
            federation
                .wait_until_published(config.server.bind, std::time::Duration::from_secs(15))
                .await
                .map_err(|why| anyhow::anyhow!("Cannot pair with {domain}: {why}."))?;
            let result = pair_with(db, &federation, &ticket, OPERATOR).await?;
            federation.flush_counts().await;
            if let Err(e) = result {
                bail!("The pairing failed: {e}. Nothing changed on this server.");
            }
            println!(
                "Paired with {domain}. Each server is on the other's allow list. A running server follows within seconds."
            );
            if section.mode == FederationMode::Open {
                println!(
                    "This server's mode is \"open\", so it talks to every server that is not blocked; the allow list matters when the mode is \"allowlist\"."
                );
            }
        }
        PairCommand::List => {
            let tickets = db.tickets(PAIR_SCOPE, None).await?;
            if tickets.is_empty() {
                println!("There are no open pairing tickets.");
            }
            let at = |seconds: u64| when(i64::try_from(seconds).unwrap_or(i64::MAX));
            for ticket in tickets {
                println!(
                    "{}. Made by {} at {}. Ends at {}.",
                    ticket.id,
                    ticket.by,
                    at(ticket.created_at),
                    ticket.expires_at.map(at).unwrap_or_default()
                );
            }
        }
        PairCommand::Revoke { id } => {
            if !db.revoke_ticket(PAIR_SCOPE, id, None).await? {
                bail!(
                    "There is no open pairing ticket number {id}. `heimdall-server federation pair list` shows them."
                );
            }
            db.audit(
                OPERATOR,
                pair_did::TICKET_REVOKED,
                own,
                None,
                &format!("number {id}"),
            )
            .await?;
            println!("Revoked pairing ticket number {id}.");
        }
    }
    Ok(())
}

async fn list(db: &Db, section: &FederationSection, config_path: &Path) -> anyhow::Result<()> {
    if !section.enabled {
        println!("{}", off(config_path));
    } else {
        match section.mode {
            FederationMode::Open => {
                println!("Federation is on, with every server that is not blocked.")
            }
            FederationMode::Allowlist => {
                println!("Federation is on, with the servers on the allow list only.")
            }
        }
    }
    let now = history::now();
    let keys = db.federation_keys().await?;
    if keys.is_empty() && section.enabled {
        println!("Signing key: not made yet; the server makes it when it starts.");
    }
    let signs = signing_key(&keys, now).map(|k| k.id.clone());
    for key in &keys {
        let state = if let Some(at) = key.revoked_at {
            format!("revoked {}", when(at))
        } else if key.expires_at <= now {
            format!("expired {}", when(key.expires_at))
        } else if signs.as_deref() == Some(key.id.as_str()) {
            format!("signs now, published until {}", when(key.expires_at))
        } else if key.retired_at.is_some() {
            format!("replaced, published until {}", when(key.expires_at))
        } else {
            format!(
                "signs from {}, published until {}",
                when(key.created_at + NEW_KEY_WAIT),
                when(key.expires_at)
            )
        };
        println!(
            "Signing key {}: {state}. Made {}. Fingerprint {}.",
            key.id,
            when(key.created_at),
            key_fingerprint(&key.public)
        );
    }

    let accounts = db.federation_blocked_accounts().await?;
    if !accounts.is_empty() {
        println!("Blocked accounts: {}.", accounts.join(", "));
    }

    let mut lists = listed(db, section).await?;
    let peers = db.federation_peers().await?;
    if peers.is_empty() && lists.is_empty() {
        println!("No other server has been talked to, allowed or blocked.");
        return Ok(());
    }
    let hour = now / 3600;
    for peer in &peers {
        let list = lists.remove(&peer.domain).unwrap_or_default();
        let standing = standing(&list, section);
        let keys = match peer.key_ids() {
            ids if ids.is_empty() => "Its keys are not known yet.".to_string(),
            ids => format!("Its keys: {}.", ids.join(", ")),
        };
        let traffic = if peer.hour == hour {
            format!(
                "This hour: {} requests from it, {} to it, {} refused for being over the limit of {} a second.",
                peer.requests_in,
                peer.requests_out,
                peer.refused,
                section.limits.requests_per_second
            )
        } else {
            "No requests this hour.".to_string()
        };
        // What rooms here keep, held for it while it cannot be reached.
        let waiting = match db.deliveries_waiting(&peer.domain).await? {
            (0, _) => String::new(),
            (1, bytes) => format!(
                " 1 item waits to be sent to it ({} KiB).",
                bytes.div_ceil(1024)
            ),
            (items, bytes) => format!(
                " {items} items wait to be sent to it ({} KiB).",
                bytes.div_ceil(1024)
            ),
        };
        println!(
            "{}: {standing}. First seen {}, last seen {}. {keys} {traffic}{waiting}",
            peer.domain,
            when(peer.first_seen),
            when(peer.last_seen)
        );
    }
    for (domain, list) in &lists {
        println!("{domain}: {}. Never talked to.", standing(list, section));
    }
    Ok(())
}

/// "blocked in the config file", "allowed with the command line", or
/// what the mode makes of a server on no list.
fn standing(list: &Listed, section: &FederationSection) -> String {
    if !list.blocked.is_empty() {
        format!("blocked {}", list.blocked.join(" and "))
    } else if !list.allowed.is_empty() {
        format!("allowed {}", list.allowed.join(" and "))
    } else if section.mode == FederationMode::Allowlist {
        "not on the allow list, so not talked to".to_string()
    } else {
        "allowed".to_string()
    }
}
