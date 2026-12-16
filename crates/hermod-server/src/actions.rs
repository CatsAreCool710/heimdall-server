//! What the server's staff do to accounts, short of disabling them: a
//! warning, a suspension that ends by itself, and keeping an account
//! out of public channels.
//!
//! Staff act on accounts, never on what was said: nothing here reads a
//! conversation, and nothing here is told to anyone but the account
//! itself. A warning and a suspension's reason are written by the staff
//! member; they name no reporter and hold nothing of a report unless the
//! staff member typed it.
//!
//! Each action is carried out on the database, so the command line does
//! the same as the apps and the web page, whether or not the server
//! runs. The running server then makes it so for those logged in
//! ([`enforce`]): it also does that every minute or so, for what the
//! command line did meanwhile. Every action is noted in the record of
//! staff actions ([`crate::db::Db::audit`]).

use hermod_proto::{
    MAX_REASON_CHARS, MAX_SUSPEND_SECONDS, MAX_WARNING_CHARS, MIN_SUSPEND_SECONDS, RoomEvent,
    ServerMessage, ServerRole, split_address,
};

use crate::AppState;
use crate::db::{Account, Db};
use crate::history::now;

/// What staff did to an account, as the record of staff actions words
/// it: "sam@example.org warned kim@example.org".
pub mod did {
    pub const WARNED: &str = "warned";
    pub const SUSPENDED: &str = "suspended";
    pub const UNSUSPENDED: &str = "lifted the suspension of";
    pub const RESTRICTED: &str = "closed public channels to";
    pub const UNRESTRICTED: &str = "opened public channels to";
    pub const MADE_LOCAL: &str = "made local to this server";
    pub const MADE_FEDERATED: &str = "let reach other servers";
    pub const CHANNEL_MEMBERS: &str = "set how many members there can be in";
    pub const LINKS_REVOKED: &str = "revoked invite links to";
    pub const UNLISTED: &str = "took off the public list";
    pub const PRIVATE_CHANNELS: &str = "set how many invite-only channels there can be for";
    pub const CHANNEL_BLOCKED: &str = "blocked from a channel";
    pub const CHANNEL_UNBLOCKED: &str = "let back into a channel";
    pub const CHANNEL_SUSPENDED: &str = "suspended the channel";
    pub const CHANNEL_UNSUSPENDED: &str = "lifted the suspension of the channel";
    pub const DISABLED: &str = "disabled";
    pub const ENABLED: &str = "enabled";
}

/// What an account kept out of public channels is told when it tries to
/// make one.
pub fn restricted_words(domain: &str) -> String {
    format!("An Admin of {domain} keeps your account out of public channels.")
}

/// Who asks: a staff member, or the operator at the command line.
#[derive(Clone, Copy)]
pub struct By<'a> {
    /// The staff member's account. `None` for the command line, which
    /// may act on anyone.
    pub actor: Option<&'a Account>,
    /// This server's domain.
    pub domain: &'a str,
}

impl By<'_> {
    /// The command line, on the server `domain`.
    pub fn operator(domain: &str) -> By<'_> {
        By {
            actor: None,
            domain,
        }
    }

    /// How the record of staff actions names who asks.
    fn name(&self) -> String {
        match self.actor {
            Some(actor) => format!("{}@{}", actor.username, self.domain),
            None => crate::reports::OPERATOR.into(),
        }
    }

    /// Whether who asks may do `what` to `account`, or why not. A staff
    /// member acts on nobody at their own level or above, and not on
    /// themself; owners are acted on only from the command line.
    fn may(&self, account: &Account, what: &str) -> Result<(), String> {
        let Some(actor) = self.actor else {
            return Ok(());
        };
        if actor.id == account.id {
            return Err(format!("You cannot {what} your own account."));
        }
        if account.role == Some(ServerRole::Owner) {
            return Err(format!(
                "{} is a server Owner. Owners are acted on only from the server's command line.",
                account.username
            ));
        }
        below(actor, account)
    }
}

/// Whether `account` is below staff member `actor`: a staff member acts
/// on nobody at their own level or above. Says why not.
pub(crate) fn below(actor: &Account, account: &Account) -> Result<(), String> {
    if account.role >= actor.role {
        return Err(format!(
            "{} is one of the server's staff at your level or above. Ask an Owner.",
            account.username
        ));
    }
    Ok(())
}

/// What staff wrote, trimmed and checked: at most `most` characters, and
/// no control characters but line breaks.
fn written(text: &str, most: usize, what: &str) -> Result<String, String> {
    let text = text.trim();
    if text.chars().count() > most {
        return Err(format!("{what} is too long: at most {most} characters."));
    }
    if text.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("{what} cannot hold control characters."));
    }
    Ok(text.to_string())
}

/// The account of this server that `name` names: a name, or a full
/// address on this server.
async fn local(db: &Db, by: By<'_>, name: &str) -> anyhow::Result<Result<Account, String>> {
    let name = match hermod_proto::typed_address(name) {
        Ok(name) => name,
        Err(problem) => return Ok(Err(problem)),
    };
    let (local, domain) = split_address(name);
    if !hermod_proto::is_own_domain(domain, by.domain) {
        return Ok(Err(format!(
            "{} is on another server. Only an account of {} can be warned or suspended here.",
            name.trim(),
            by.domain
        )));
    }
    Ok(db
        .find_user(local)
        .await?
        .ok_or_else(|| format!("No account named {local}.")))
}

/// The report an action answers, checked: its id, if there is such a
/// report.
async fn answered(db: &Db, report: Option<&str>) -> anyhow::Result<Result<Option<String>, String>> {
    let Some(id) = report.map(str::trim).filter(|id| !id.is_empty()) else {
        return Ok(Ok(None));
    };
    Ok(match db.report(id).await? {
        Some(_) => Ok(Some(id.to_string())),
        None => Err(format!("There is no report {id}.")),
    })
}

/// Sends an account a warning from the server's admins. It waits in the
/// database until one of the person's own apps has it.
pub async fn warn(
    db: &Db,
    by: By<'_>,
    name: &str,
    text: &str,
    report: Option<&str>,
) -> anyhow::Result<Result<String, String>> {
    let text = match written(text, MAX_WARNING_CHARS, "The warning") {
        Ok(text) if text.is_empty() => return Ok(Err("A warning needs some text.".into())),
        Ok(text) => text,
        Err(problem) => return Ok(Err(problem)),
    };
    let account = match local(db, by, name).await? {
        Ok(account) => account,
        Err(problem) => return Ok(Err(problem)),
    };
    if let Err(problem) = by.may(&account, "warn") {
        return Ok(Err(problem));
    }
    let report = match answered(db, report).await? {
        Ok(report) => report,
        Err(problem) => return Ok(Err(problem)),
    };
    db.add_warning(account.id, now(), &text).await?;
    let about = format!("{}@{}", account.username, by.domain);
    db.audit(&by.name(), did::WARNED, &about, report.as_deref(), &text)
        .await?;
    Ok(Ok(format!(
        "Warned {}. They are told now if they are logged in, and at their next login otherwise.",
        account.username
    )))
}

/// Suspends an account for `seconds` from now.
pub async fn suspend(
    db: &Db,
    by: By<'_>,
    name: &str,
    seconds: u64,
    reason: &str,
    report: Option<&str>,
) -> anyhow::Result<Result<String, String>> {
    if !(MIN_SUSPEND_SECONDS..=MAX_SUSPEND_SECONDS).contains(&seconds) {
        return Ok(Err(
            "A suspension lasts from one minute to five years. Disable the account to keep it out for good."
                .into(),
        ));
    }
    let reason = match written(reason, MAX_REASON_CHARS, "The reason") {
        Ok(reason) => reason,
        Err(problem) => return Ok(Err(problem)),
    };
    let account = match local(db, by, name).await? {
        Ok(account) => account,
        Err(problem) => return Ok(Err(problem)),
    };
    if let Err(problem) = by.may(&account, "suspend") {
        return Ok(Err(problem));
    }
    let report = match answered(db, report).await? {
        Ok(report) => report,
        Err(problem) => return Ok(Err(problem)),
    };
    let until = now().saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX));
    db.suspend(&account.username, until, &reason).await?;
    let about = format!("{}@{}", account.username, by.domain);
    let detail = match reason.as_str() {
        "" => format!("until {}", crate::clock::utc_words(until)),
        reason => format!("until {}: {reason}", crate::clock::utc_words(until)),
    };
    db.audit(
        &by.name(),
        did::SUSPENDED,
        &about,
        report.as_deref(),
        &detail,
    )
    .await?;
    Ok(Ok(format!(
        "Suspended {} until {}. The suspension ends by itself.",
        account.username,
        crate::clock::utc_words(until)
    )))
}

/// Ends an account's suspension early.
pub async fn unsuspend(db: &Db, by: By<'_>, name: &str) -> anyhow::Result<Result<String, String>> {
    let account = match local(db, by, name).await? {
        Ok(account) => account,
        Err(problem) => return Ok(Err(problem)),
    };
    // Lifting is an act on the account like any other: not on oneself,
    // and not on someone at the same level or above, whose suspension
    // someone above them may have set.
    if let Err(problem) = by.may(&account, "lift the suspension of") {
        return Ok(Err(problem));
    }
    if !db.unsuspend(&account.username, now()).await? {
        return Ok(Err(format!("{} is not suspended.", account.username)));
    }
    let about = format!("{}@{}", account.username, by.domain);
    db.audit(&by.name(), did::UNSUSPENDED, &about, None, "")
        .await?;
    Ok(Ok(format!("{} can log in again.", account.username)))
}

/// Gives one account of this server its own number of invite-only
/// channels it may have made and still have, in place of the server's:
/// 0 for no limit, none to follow the server's number again. An account
/// of another server makes no channels here, so it has no number.
pub async fn set_private_channels(
    db: &Db,
    by: By<'_>,
    name: &str,
    most: Option<u32>,
) -> anyhow::Result<Result<String, String>> {
    let account = match local(db, by, name).await? {
        Ok(account) => account,
        Err(problem) => return Ok(Err(problem)),
    };
    if let Err(problem) = by.may(&account, "set the number of invite-only channels of") {
        return Ok(Err(problem));
    }
    if most.is_some_and(|most| most > hermod_proto::MOST_CHANNEL_LIMIT) {
        return Ok(Err(format!(
            "An account can have at most {} invite-only channels, or 0 for no limit.",
            hermod_proto::MOST_CHANNEL_LIMIT
        )));
    }
    db.set_private_channels_most(account.id, most).await?;
    let about = format!("{}@{}", account.username, by.domain);
    let (detail, done) = match most {
        None => (
            "the server's number".to_string(),
            format!(
                "{} can have as many invite-only channels as the server allows everyone.",
                account.username
            ),
        ),
        Some(0) => (
            "no limit".to_string(),
            format!(
                "{} can have any number of invite-only channels.",
                account.username
            ),
        ),
        Some(most) => (
            most.to_string(),
            format!("{} can have {most} invite-only channels.", account.username),
        ),
    };
    db.audit(&by.name(), did::PRIVATE_CHANNELS, &about, None, &detail)
        .await?;
    Ok(Ok(done))
}

/// Whom a restriction names: an account of this server, or the full
/// address of one on another.
enum Whom {
    Local(Account),
    Remote(String),
}

async fn whom(db: &Db, by: By<'_>, name: &str) -> anyhow::Result<Result<Whom, String>> {
    let name = match hermod_proto::typed_address(name) {
        Ok(name) => name,
        Err(problem) => return Ok(Err(problem)),
    };
    let (local, domain) = split_address(name);
    match domain.filter(|d| !hermod_proto::same_domain(d, by.domain)) {
        Some(_) if !crate::reports::full_address(name) => Ok(Err(format!(
            "{name} is not an address. Write it as name@server."
        ))),
        Some(_) => Ok(Ok(Whom::Remote(hermod_proto::account_key(name)))),
        None => Ok(db
            .find_user(local)
            .await?
            .map(Whom::Local)
            .ok_or_else(|| format!("No account named {local}."))),
    }
}

/// Keeps an account out of public channels: one of this server's out of
/// every public channel, or one of another server's out of those this
/// server hosts.
pub async fn restrict(
    db: &Db,
    by: By<'_>,
    name: &str,
    reason: &str,
    report: Option<&str>,
) -> anyhow::Result<Result<String, String>> {
    let reason = match written(reason, MAX_REASON_CHARS, "The reason") {
        Ok(reason) => reason,
        Err(problem) => return Ok(Err(problem)),
    };
    let whom = match whom(db, by, name).await? {
        Ok(whom) => whom,
        Err(problem) => return Ok(Err(problem)),
    };
    let report = match answered(db, report).await? {
        Ok(report) => report,
        Err(problem) => return Ok(Err(problem)),
    };
    let (about, said) = match whom {
        Whom::Local(account) => {
            if let Err(problem) = by.may(&account, "restrict") {
                return Ok(Err(problem));
            }
            if !db.set_restricted(&account.username, true).await? {
                return Ok(Err(format!(
                    "{} is already kept out of public channels.",
                    account.username
                )));
            }
            (
                format!("{}@{}", account.username, by.domain),
                format!(
                    "{} is kept out of public channels until you let them back in. Contacts and invite-only channels are not touched.",
                    account.username
                ),
            )
        }
        Whom::Remote(address) => {
            if !db.set_restricted_remote(&address, true).await? {
                return Ok(Err(format!(
                    "{address} is already kept out of the public channels of {}.",
                    by.domain
                )));
            }
            let said = format!(
                "{address} is kept out of the public channels of {} until you let them back in.",
                by.domain
            );
            (address, said)
        }
    };
    db.audit(
        &by.name(),
        did::RESTRICTED,
        &about,
        report.as_deref(),
        &reason,
    )
    .await?;
    Ok(Ok(said))
}

/// Lets an account into public channels again.
pub async fn unrestrict(db: &Db, by: By<'_>, name: &str) -> anyhow::Result<Result<String, String>> {
    let whom = match whom(db, by, name).await? {
        Ok(whom) => whom,
        Err(problem) => return Ok(Err(problem)),
    };
    let (about, said) = match whom {
        Whom::Local(account) => {
            if let Err(problem) = by.may(&account, "open public channels to") {
                return Ok(Err(problem));
            }
            if !db.set_restricted(&account.username, false).await? {
                return Ok(Err(format!(
                    "{} is not kept out of public channels.",
                    account.username
                )));
            }
            (
                format!("{}@{}", account.username, by.domain),
                format!("{} can open public channels again.", account.username),
            )
        }
        Whom::Remote(address) => {
            if !db.set_restricted_remote(&address, false).await? {
                return Ok(Err(format!(
                    "{address} is not kept out of the public channels of {}.",
                    by.domain
                )));
            }
            let said = format!(
                "{address} can open the public channels of {} again.",
                by.domain
            );
            (address, said)
        }
    };
    db.audit(&by.name(), did::UNRESTRICTED, &about, None, "")
        .await?;
    Ok(Ok(said))
}

/// How a channel is named to the staff and in their record: a public
/// channel by its address, an invite-only one by its room, which is all
/// the server knows of it. `None` if `room` is no channel's.
async fn channel_named(
    db: &Db,
    room: &str,
    domain: &str,
) -> anyhow::Result<Option<(String, String)>> {
    Ok(match db.channel_by_room(room).await? {
        Some((Some(name), _)) => {
            let address = db.shown_address(room, &name, domain).await?;
            Some((name, address))
        }
        Some((None, _)) => Some(("That invite-only channel".to_string(), room.to_string())),
        None => None,
    })
}

/// Whom the staff keep out of a channel, for putting them out of its
/// room: an account of this server by id, or one of another server by
/// its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptOut {
    Local(i64),
    Remote(String),
}

/// Keeps an account out of the channel in `room`: one of this server's
/// by name, or one of another server's by its full address. It cannot
/// open the channel until [`allow_in_channel`]. Says what was done, and
/// whom to put out of the room.
pub async fn remove_from_channel(
    db: &Db,
    by: By<'_>,
    room: &str,
    name: &str,
) -> anyhow::Result<Result<(String, KeptOut), String>> {
    let Some((_, channel)) = channel_named(db, room, by.domain).await? else {
        return Ok(Err("That channel no longer exists.".into()));
    };
    let whom = match whom(db, by, name).await? {
        Ok(whom) => whom,
        Err(problem) => return Ok(Err(problem)),
    };
    let (about, said, out) = match whom {
        Whom::Local(account) => {
            if by.actor.is_some_and(|actor| actor.id == account.id) {
                return Ok(Err("You cannot block yourself from a channel.".into()));
            }
            if let Err(problem) = by.may(&account, "block") {
                return Ok(Err(problem));
            }
            if !db.remove_from_channel(room, account.id).await? {
                return Ok(Err(format!(
                    "{} is already blocked from that channel.",
                    account.username
                )));
            }
            (
                format!("{}@{}", account.username, by.domain),
                account.username,
                KeptOut::Local(account.id),
            )
        }
        Whom::Remote(address) => {
            if !db.remove_remote_from_channel(room, &address).await? {
                return Ok(Err(format!(
                    "{address} is already blocked from that channel."
                )));
            }
            (address.clone(), address.clone(), KeptOut::Remote(address))
        }
    };
    // A ticket ends with its maker's place.
    db.revoke_tickets_of(room, &about).await?;
    db.audit(&by.name(), did::CHANNEL_BLOCKED, &about, None, &channel)
        .await?;
    Ok(Ok((
        format!("{said} is blocked from that channel until you let them back in."),
        out,
    )))
}

/// Lets an account the staff kept out of the channel in `room` open it
/// again.
pub async fn allow_in_channel(
    db: &Db,
    by: By<'_>,
    room: &str,
    name: &str,
) -> anyhow::Result<Result<String, String>> {
    let channel = channel_named(db, room, by.domain)
        .await?
        .map(|(_, channel)| channel)
        .unwrap_or_else(|| room.to_string());
    let whom = match whom(db, by, name).await? {
        Ok(whom) => whom,
        Err(problem) => return Ok(Err(problem)),
    };
    let (about, said) = match whom {
        Whom::Local(account) => {
            if let Err(problem) = by.may(&account, "unblock") {
                return Ok(Err(problem));
            }
            if !db.allow_in_channel(room, account.id).await? {
                return Ok(Err(format!(
                    "{} is not blocked from that channel.",
                    account.username
                )));
            }
            (
                format!("{}@{}", account.username, by.domain),
                account.username,
            )
        }
        Whom::Remote(address) => {
            if !db.allow_remote_in_channel(room, &address).await? {
                return Ok(Err(format!("{address} is not blocked from that channel.")));
            }
            (address.clone(), address)
        }
    };
    db.audit(&by.name(), did::CHANNEL_UNBLOCKED, &about, None, &channel)
        .await?;
    Ok(Ok(format!("{said} can open that channel again.")))
}

/// Suspends the channel in `room`, public or invite-only: nobody opens
/// it until [`unsuspend_channel`]. Nothing of it is deleted. A running
/// server puts out those who have it open ([`enforce`]).
pub async fn suspend_channel(
    db: &Db,
    by: By<'_>,
    room: &str,
    reason: &str,
) -> anyhow::Result<Result<String, String>> {
    let reason = match written(reason, MAX_REASON_CHARS, "The reason") {
        Ok(reason) => reason,
        Err(problem) => return Ok(Err(problem)),
    };
    let Some((name, about)) = channel_named(db, room, by.domain).await? else {
        return Ok(Err("That channel no longer exists.".into()));
    };
    if !db.set_channel_suspended(room, true).await? {
        return Ok(Err(format!("{name} is already suspended.")));
    }
    db.audit(&by.name(), did::CHANNEL_SUSPENDED, &about, None, &reason)
        .await?;
    Ok(Ok(format!(
        "{name} is suspended. Nobody can open it until you lift the suspension. Nothing in it is deleted."
    )))
}

/// Lifts a channel's suspension.
pub async fn unsuspend_channel(
    db: &Db,
    by: By<'_>,
    room: &str,
) -> anyhow::Result<Result<String, String>> {
    let Some((name, about)) = channel_named(db, room, by.domain).await? else {
        return Ok(Err("That channel no longer exists.".into()));
    };
    if !db.set_channel_suspended(room, false).await? {
        return Ok(Err(format!("{name} is not suspended.")));
    }
    db.audit(&by.name(), did::CHANNEL_UNSUSPENDED, &about, None, "")
        .await?;
    Ok(Ok(format!("{name} can be opened again.")))
}

/// Gives the channel in `room` its own number of members it may have,
/// in place of the server's number for its kind: 0 for no limit, none
/// to follow the server's number again. Those who are members already
/// stay, whatever the number.
pub async fn set_channel_members(
    db: &Db,
    by: By<'_>,
    room: &str,
    most: Option<u32>,
) -> anyhow::Result<Result<String, String>> {
    let Some((name, about)) = channel_named(db, room, by.domain).await? else {
        return Ok(Err("That channel no longer exists.".into()));
    };
    if most.is_some_and(|most| most > hermod_proto::MOST_CHANNEL_LIMIT) {
        return Ok(Err(format!(
            "A channel can have at most {} members, or 0 for no limit.",
            hermod_proto::MOST_CHANNEL_LIMIT
        )));
    }
    if !db.set_channel_members_most(room, most).await? {
        return Ok(Err("That channel no longer exists.".into()));
    }
    let (detail, done) = match most {
        None => (
            "the server's number".to_string(),
            format!("{name} can have as many members as the server allows a channel of its kind."),
        ),
        Some(0) => (
            "no limit".to_string(),
            format!("{name} can have any number of members."),
        ),
        Some(most) => (most.to_string(), format!("{name} can have {most} members.")),
    };
    db.audit(&by.name(), did::CHANNEL_MEMBERS, &about, None, &detail)
        .await?;
    Ok(Ok(done))
}

/// The invite links of the invite-only channel in `room` that still let
/// someone in: each one's number, who made it, its label, when it ends
/// and how many uses it has left. Never a link itself, or its ticket,
/// which the server does not have.
pub async fn channel_links(
    db: &Db,
    room: &str,
    domain: &str,
) -> anyhow::Result<Result<Vec<hermod_proto::TicketInfo>, String>> {
    match invite_only(db, room, domain).await? {
        Ok(_) => Ok(Ok(db.tickets(room, None).await?)),
        Err(problem) => Ok(Err(problem)),
    }
}

/// The room's name for the record, if it is an invite-only channel's:
/// otherwise why it has no invite links.
async fn invite_only(db: &Db, room: &str, domain: &str) -> anyhow::Result<Result<String, String>> {
    Ok(match db.channel_by_room(room).await? {
        None => Err("That channel no longer exists.".into()),
        Some((Some(name), _)) => Err(format!(
            "{} is a public channel: anyone can join it, and it has no invite links.",
            db.shown_address(room, &name, domain).await?
        )),
        Some((None, _)) => Ok(room.to_string()),
    })
}

/// Revokes invite link `id` of the invite-only channel in `room`, or
/// all of its links when no number is given. Nobody joins with a
/// revoked link. The channel's key stays, nobody is banned, and those
/// who are members stay.
pub async fn revoke_channel_links(
    db: &Db,
    by: By<'_>,
    room: &str,
    id: Option<u64>,
) -> anyhow::Result<Result<String, String>> {
    let about = match invite_only(db, room, by.domain).await? {
        Ok(about) => about,
        Err(problem) => return Ok(Err(problem)),
    };
    let (detail, done) = match id {
        Some(id) => {
            if !db.revoke_ticket(room, id, None).await? {
                return Ok(Err(format!("That channel has no open invite link {id}.")));
            }
            (
                format!("link {id}"),
                format!(
                    "Revoked invite link {id}. Nobody can join with it now. Those who joined with it stay."
                ),
            )
        }
        None => {
            let count = db.revoke_tickets(room).await?;
            if count == 0 {
                return Ok(Err("That channel has no open invite links.".into()));
            }
            (
                format!("all, {count}"),
                format!(
                    "Revoked {count} invite link{}. The channel's key did not change, nobody is banned, and its members stay.",
                    if count == 1 { "" } else { "s" }
                ),
            )
        }
    };
    db.audit(&by.name(), did::LINKS_REVOKED, &about, None, &detail)
        .await?;
    Ok(Ok(done))
}

/// Takes the invite-only channel in `room` off the server's public
/// list. Requests to join it that waited are dropped. Nothing else of
/// the channel changes, and its owners can list it again: suspending
/// the channel keeps it off the list.
pub async fn unlist_channel(
    db: &Db,
    by: By<'_>,
    room: &str,
) -> anyhow::Result<Result<String, String>> {
    let Some(listing) = db.listing(room).await? else {
        return Ok(Err("That channel is not on the public list.".into()));
    };
    // Read before it is unlisted: the listing does not outlive it.
    let name = db.shown_address(room, &listing.name, by.domain).await?;
    db.unlist_channel(room).await?;
    db.audit(&by.name(), did::UNLISTED, room, None, &name)
        .await?;
    Ok(Ok(format!(
        "Took {name} off the public list. Requests to join it that waited are dropped. Its Owners can list it again."
    )))
}

/// Makes what the database says so for those logged in: ends the
/// sessions of suspended accounts, puts accounts kept out of public
/// channels out of those they have open, empties suspended channels,
/// puts those the staff keep out of a channel out of it, and gives
/// waiting warnings to the accounts that are logged in.
pub(crate) async fn enforce(state: &AppState) -> anyhow::Result<()> {
    end_suspended(state).await?;
    put_out_restricted(state).await?;
    empty_suspended(state).await?;
    put_out_removed(state).await?;
    tell_local(state).await?;
    tell_warnings(state).await;
    Ok(())
}

/// Tells each logged-in connection whether its account is local to this
/// server, where that changed since it was last told: set by an admin,
/// from the command line, or by the person on another device.
///
/// One at a time, with a login's welcome: each reads the database and
/// then tells the connections, and one that read before a change would
/// otherwise tell them after a later one had told them of it. The last
/// word is then always the newest reading.
pub(crate) async fn tell_local(state: &AppState) -> anyhow::Result<()> {
    let _telling = state.local_telling.lock().await;
    let sessions = state.hub.lock().sessions();
    let mut ids: Vec<i64> = sessions.iter().map(|s| s.user_id).collect();
    ids.sort_unstable();
    ids.dedup();
    let local = state.db.local_accounts_among(&ids).await?;
    #[cfg(test)]
    tests::held_after_reading().await;
    let mut became: Vec<i64> = Vec::new();
    {
        let mut hub = state.hub.lock();
        for session in sessions {
            let (on, locked) = match local.get(&session.user_id) {
                Some(locked) => (true, *locked),
                None => (false, false),
            };
            if hub.tell_local(session.conn, on, locked) {
                became.push(session.user_id);
            }
        }
    }
    became.sort_unstable();
    became.dedup();
    if became.is_empty() {
        return Ok(());
    }
    put_out_local(state, &became).await
}

/// Closes, for the accounts `local` that became local to this server,
/// every room they have open that another server can reach: a channel
/// here that is not on this server only, a room here that another
/// server follows, and every room at another server. Each device is told
/// why, as when it asks to open one.
async fn put_out_local(state: &AppState, local: &[i64]) -> anyhow::Result<()> {
    let db = &state.db;
    let open = state.rooms.lock().open_rooms_of(local, &[]);
    let mut unwatch = Vec::new();
    for room in open {
        let reached = (db.channel_by_room(&room).await?.is_some()
            && !db.room_is_local(&room).await?)
            || !db.room_followers(&room).await?.is_empty();
        if !reached {
            continue;
        }
        let event = RoomEvent::Unreachable {
            room: room.clone(),
            hub: state.config.domain.clone(),
            problem: hermod_proto::LookupProblem::LocalAccount,
        };
        let watches = state
            .rooms
            .lock()
            .put_out_restricted(&room, local, &[], &event);
        unwatch.extend(watches.into_iter().map(|w| (room.clone(), w)));
    }
    for (room, watch) in unwatch {
        db.unwatch(&room, &watch).await?;
    }
    if let Some(federation) = &state.federation {
        crate::federation::put_out_local(state, federation, local).await?;
    }
    Ok(())
}

/// Puts the accounts that are local to this server out of `room`, which
/// a server follows from now on: one of its accounts opened the room.
/// Each device is told why, as when it asks to open such a room.
pub(crate) async fn put_local_out_of(state: &AppState, room: &str) -> anyhow::Result<()> {
    let inside = state.rooms.lock().users_in(room);
    if inside.is_empty() {
        return Ok(());
    }
    let local: Vec<i64> = state
        .db
        .local_accounts_among(&inside)
        .await?
        .into_keys()
        .collect();
    if local.is_empty() {
        return Ok(());
    }
    let event = RoomEvent::Unreachable {
        room: room.to_string(),
        hub: state.config.domain.clone(),
        problem: hermod_proto::LookupProblem::LocalAccount,
    };
    let watches = state
        .rooms
        .lock()
        .put_out_restricted(room, &local, &[], &event);
    for watch in watches {
        state.db.unwatch(room, &watch).await?;
    }
    Ok(())
}

/// Makes one of this server's accounts local to it, or lets it reach
/// other servers again, for the server's admins and the command line.
/// Set this way, the person cannot change it themself.
pub async fn set_local(
    db: &Db,
    by: By<'_>,
    name: &str,
    local: bool,
) -> anyhow::Result<Result<String, String>> {
    if !hermod_proto::is_own_domain(split_address(name.trim()).1, by.domain) {
        return Ok(Err(format!(
            "{} is on another server. Only an account of {} can be made local to it.",
            name.trim(),
            by.domain
        )));
    }
    let account = match self::local(db, by, name).await? {
        Ok(account) => account,
        Err(problem) => return Ok(Err(problem)),
    };
    if by.actor.is_some_and(|actor| actor.id == account.id) {
        return Ok(Err(
            "Change this for your own account in your app, with Local to this server.".into(),
        ));
    }
    if let Err(problem) = by.may(&account, "change") {
        return Ok(Err(problem));
    }
    let (was, locked) = db.local_account(account.id).await?;
    if was == local && (locked || !local) {
        return Ok(Err(if local {
            format!(
                "{} is already local to {}, set by the Admins.",
                account.username, by.domain
            )
        } else {
            format!("{} can reach other servers already.", account.username)
        }));
    }
    db.set_local_account(account.id, local, true).await?;
    let about = format!("{}@{}", account.username, by.domain);
    let (did, said) = if local {
        (
            did::MADE_LOCAL,
            format!(
                "{} is local to {} now. Other servers get the answer for an account that does not exist, and the account cannot reach other servers or be in a channel they can reach. Its contacts on other servers stay in its list as not reachable. The person cannot change this themself.",
                account.username, by.domain
            ),
        )
    } else {
        (
            did::MADE_FEDERATED,
            format!(
                "{} can reach other servers again, and they can find the account. Channels it left have to be joined again.",
                account.username
            ),
        )
    };
    db.audit(&by.name(), did, &about, None, "").await?;
    Ok(Ok(said))
}

/// Ends the sessions of the accounts that are suspended, telling each
/// until when and what the staff said.
async fn end_suspended(state: &AppState) -> anyhow::Result<()> {
    let sessions = state.hub.lock().sessions();
    let mut ids: Vec<i64> = sessions.iter().map(|s| s.user_id).collect();
    ids.sort_unstable();
    ids.dedup();
    let accounts = state.db.accounts_by_ids(&ids).await?;
    let at = now();
    let mut hub = state.hub.lock();
    for session in sessions {
        if let Some((until, reason)) = accounts
            .get(&session.user_id)
            .and_then(|a| a.suspension(at))
        {
            hub.end_conn(
                session.conn,
                &ServerMessage::Suspended {
                    until,
                    reason: reason.to_string(),
                },
            );
        }
    }
    Ok(())
}

/// Puts the accounts kept out of public channels out of those they have
/// open: this server's own accounts out of every public channel, here
/// and at other servers, and other servers' accounts out of the public
/// channels hosted here.
async fn put_out_restricted(state: &AppState) -> anyhow::Result<()> {
    let db = &state.db;
    let local = db.restricted_ids().await?;
    let remote = db.restricted_remote().await?;
    if local.is_empty() && remote.is_empty() {
        return Ok(());
    }
    let open = state.rooms.lock().open_rooms_of(&local, &remote);
    let public = db.public_channels_among(&open).await?;
    let event = |room: &str| RoomEvent::Restricted {
        room: room.to_string(),
        server: state.config.domain.clone(),
    };
    let mut unwatch = Vec::new();
    for room in &public {
        let watches = state
            .rooms
            .lock()
            .put_out_restricted(room, &local, &remote, &event(room));
        unwatch.extend(watches.into_iter().map(|w| (room.clone(), w)));
    }
    for (room, watch) in unwatch {
        db.unwatch(&room, &watch).await?;
    }
    if let Some(federation) = &state.federation
        && !local.is_empty()
    {
        crate::federation::put_out_restricted(state, federation, &local).await?;
    }
    Ok(())
}

/// Puts everyone out of the channels that are suspended, people of
/// other servers included, telling each whose staff did it.
pub(crate) async fn empty_suspended(state: &AppState) -> anyhow::Result<()> {
    let suspended = state.db.suspended_rooms().await?;
    if suspended.is_empty() {
        return Ok(());
    }
    let mut rooms = state.rooms.lock();
    for room in &suspended {
        rooms.suspended(room, &state.config.domain);
    }
    Ok(())
}

/// Puts the accounts the staff keep out of a channel out of its room,
/// for those kept out from the command line while they had it open.
async fn put_out_removed(state: &AppState) -> anyhow::Result<()> {
    let (local, remote) = state.db.channel_removals().await?;
    let mut unwatch = Vec::new();
    {
        let mut rooms = state.rooms.lock();
        for (room, user_id) in &local {
            let watches = rooms.put_out(room, *user_id);
            unwatch.extend(watches.into_iter().map(|w| (room.clone(), w)));
        }
        for (room, address) in &remote {
            rooms.put_out_address(room, address);
        }
    }
    for (room, watch) in unwatch {
        state.db.unwatch(&room, &watch).await?;
    }
    // A server whose only people in a channel are kept out of it by
    // this server's staff follows it no more.
    if state.federation.is_some() {
        for room in state.db.followed_with_kept_out().await? {
            crate::rooms::drop_emptied_alone(state, &room).await?;
        }
    }
    Ok(())
}

/// Gives the warnings that wait to the accounts that are logged in on
/// one of their own apps: each once.
pub(crate) async fn tell_warnings(state: &AppState) {
    let waiting = match state.db.waiting_warnings(None).await {
        Ok(waiting) => waiting,
        Err(e) => {
            tracing::error!("reading waiting warnings: {e:#}");
            return;
        }
    };
    for warning in waiting {
        let told = {
            let mut hub = state.hub.lock();
            let conns: Vec<_> = hub
                .sessions()
                .into_iter()
                .filter(|s| s.user_id == warning.user_id && s.first_party)
                .map(|s| s.conn)
                .collect();
            let msg = ServerMessage::Warning {
                id: warning.id,
                at: warning.at,
                text: warning.text.clone(),
            };
            for conn in &conns {
                hub.send(*conn, &msg);
            }
            !conns.is_empty()
        };
        if told && let Err(e) = state.db.warning_told(warning.id).await {
            tracing::error!("noting a warning was given: {e:#}");
        }
    }
}

/// The warnings an account that logs in is given, with their ids to
/// note as given once it has them.
pub(crate) async fn at_login(state: &AppState, user_id: i64) -> (Vec<i64>, Vec<ServerMessage>) {
    match state.db.waiting_warnings(Some(user_id)).await {
        Ok(waiting) => waiting
            .into_iter()
            .map(|w| {
                (
                    w.id,
                    ServerMessage::Warning {
                        id: w.id,
                        at: w.at,
                        text: w.text,
                    },
                )
            })
            .unzip(),
        Err(e) => {
            tracing::error!("reading waiting warnings: {e:#}");
            Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::{LoginInfo, Outbound, SendBudget, out_queue};
    use std::sync::Arc;
    use tokio::sync::Notify;

    /// The next [`tell_local`] to read the database stops after reading,
    /// says so on the first, and goes on when the second is notified.
    static HOLD: parking_lot::Mutex<Option<Arc<(Notify, Notify)>>> = parking_lot::Mutex::new(None);

    pub(super) async fn held_after_reading() {
        let hold = HOLD.lock().take();
        if let Some(hold) = hold {
            hold.0.notify_one();
            hold.1.notified().await;
        }
    }

    /// A sweep that read the database before the account became local,
    /// and reaches the connections after the change was told, does not
    /// tell them it is not local: the newest reading is the last word.
    #[tokio::test]
    async fn a_sweep_read_before_a_change_does_not_undo_it() {
        let config = crate::Config {
            domain: "example.org".into(),
            ..crate::Config::default()
        };
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("kim", "a long secret").await.unwrap();
        let state = AppState::open(Arc::new(config), db, false).await.unwrap();
        let global = SendBudget::new(1 << 20);
        let (tx, mut rx) = out_queue(1 << 20, &global);
        let conn = state.hub.lock().login(
            tx,
            LoginInfo {
                id: kim.id,
                name: "kim".into(),
                role: None,
                may_admin: false,
                device: None,
                auth_generation: 0,
                first_party: true,
            },
        );
        // Its login found it not local, and said nothing.
        assert!(state.hub.lock().told_local(conn, false, false));
        assert!(state.hub.lock().welcome(conn, &[]));

        // The sweep reads: not local. It is held there.
        let hold = Arc::new((Notify::new(), Notify::new()));
        *HOLD.lock() = Some(hold.clone());
        let sweep = tokio::spawn({
            let state = state.clone();
            async move { tell_local(&state).await.unwrap() }
        });
        hold.0.notified().await;

        // The person makes the account local, and its devices are told.
        state
            .db
            .set_local_account(kim.id, true, false)
            .await
            .unwrap();
        let mut told = tokio::spawn({
            let state = state.clone();
            async move { tell_local(&state).await.unwrap() }
        });
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), &mut told).await;

        // The sweep goes on with what it read.
        hold.1.notify_one();
        sweep.await.unwrap();
        if !told.is_finished() {
            told.await.unwrap();
        }

        let mut last = None;
        while let Some(Outbound::Text(text)) = rx.try_next() {
            if let Ok(ServerMessage::LocalAccount { on, .. }) = ServerMessage::from_json(&text) {
                last = Some(on);
            }
        }
        assert_eq!(
            last,
            Some(true),
            "the devices were last told it is not local"
        );
    }
}
