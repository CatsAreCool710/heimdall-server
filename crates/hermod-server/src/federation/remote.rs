//! Accounts, channels and inboxes on other servers: what this server asks
//! of them for its own people.
//!
//! A lookup does not say who asks. Answers are kept for a few minutes, so
//! a server is not asked the same thing over and over, and the newest
//! signed device list seen of each account is remembered, so an older one
//! is never handed out. Devices check everything in an answer themselves,
//! as for an account on their own server.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hermod_proto::federation::{
    AskAnswer, AskQuery, ChannelAnswer, ChannelListAnswer, ChannelListQuery, ChannelQuery,
    DirectoryAnswer, DirectoryQuery, KeyLogAnswer, KeyLogQuery, MAX_DIRECTORY_BATCH, Note,
    RemoteAccount,
};
use hermod_proto::{FRESH_LOOKUP_SECONDS, Reach};
use hermod_proto::{LookupProblem, address_key, user_key};
use parking_lot::Mutex;
use tokio::sync::oneshot;

use super::{Federation, SendError, peers};
use crate::db::{RemoteAnswer, StoredRemote};
use crate::history::now;

/// How long an answer about an account or a channel on another server is
/// used again, in seconds.
pub(crate) const LOOKUP_FRESH: i64 = 300;

/// How long lookups on one server are gathered, to go in one request.
const GATHER: Duration = Duration::from_millis(20);

/// How long an account on another server is remembered after anyone here
/// last asked about it, in seconds.
const REMEMBER: i64 = 30 * 86_400;

/// How often a lookup that is answered from memory is written down as
/// asked, at most, in seconds.
const NOTE_ASKED: i64 = 86_400;

/// The longest name another server is asked about, in bytes.
pub(crate) const MAX_ASKED_NAME: usize = 256;

type Asked = Result<RemoteAccount, LookupProblem>;

/// The names asked about on one server, and who waits for each.
/// The names asked about, the size of the other server's key log the
/// device that asked kept, and who waits for each.
type Waiting = Vec<(String, Option<u64>, oneshot::Sender<Asked>)>;

/// A channel found, or not, on another server: when it was asked, and
/// its name as spelled there, with whether it is an invite-only channel
/// on that server's public list.
type Found = (i64, Option<(String, bool)>);

/// The most channels found lately that are remembered: what this
/// server's own accounts asked about in the last [`LOOKUP_FRESH`]
/// seconds, the newest of them.
const MAX_CHANNELS_FOUND: u64 = 10_000;

/// Lookups on their way, and channels found lately.
pub(crate) struct Lookups {
    /// By domain: the names asked about and who waits for each.
    waiting: Mutex<HashMap<String, Waiting>>,
    /// By domain and the room a channel's name gives: when it was asked,
    /// and the name as spelled, if there is such a channel. moka
    /// forgets each once it is too old to be used again.
    channels: moka::sync::Cache<(String, String), Found>,
}

impl Default for Lookups {
    fn default() -> Self {
        Self {
            waiting: Mutex::default(),
            channels: moka::sync::Cache::builder()
                .max_capacity(MAX_CHANNELS_FOUND)
                .time_to_live(std::time::Duration::from_secs(LOOKUP_FRESH as u64))
                .build(),
        }
    }
}

impl Lookups {
    /// Forgets the channels of servers this server no longer talks to.
    pub(crate) fn keep_only(&self, allowed: impl Fn(&str) -> bool) {
        for (key, _) in &self.channels {
            if !allowed(&key.0) {
                self.channels.invalidate(&*key);
            }
        }
    }
}

/// An account that is not there, as asked.
fn nobody(name: &str) -> RemoteAccount {
    RemoteAccount {
        name: name.trim().to_string(),
        identity: None,
        devices: Vec::new(),
        device_list: None,
        profile: None,
        bot: false,
        log: None,
    }
}

/// An answer kept, as handed to a device that kept a head of the other
/// server's log of `log_size` entries: its log's first entry only for a
/// device that kept none. `None` if the answer cannot do for it: its
/// head is of another size, and the device needs a consistency proof
/// from its own, which only the other server can make.
fn for_device(mut entry: RemoteAccount, log_size: Option<u64>) -> Option<RemoteAccount> {
    match (&mut entry.log, log_size) {
        (None, _) | (Some(_), None) => Some(entry),
        (Some(log), Some(size)) if log.head.size == size => {
            log.start = None;
            log.consistency = Vec::new();
            Some(entry)
        }
        (Some(_), Some(_)) => None,
    }
}

/// What a person is told when their server could not ask another.
pub(crate) fn problem(error: &SendError) -> LookupProblem {
    match error {
        SendError::NotAllowed(_) => LookupProblem::NotFederating,
        SendError::Refused { status: 403, .. } => LookupProblem::Refused,
        // Its discovery document says it talks to no other server.
        SendError::Unreachable { why, .. } if why == peers::NO_FEDERATION => LookupProblem::Refused,
        _ => LookupProblem::Unreachable,
    }
}

/// Whether `entry` is an answer about the name asked that a device could
/// use: the same account name, and no more than an account can have.
fn fits(asked: &str, entry: &RemoteAccount) -> bool {
    user_key(&entry.name) == user_key(asked)
        && !entry.name.contains('@')
        && entry.name.len() <= MAX_ASKED_NAME
        && entry.devices.len() <= hermod_proto::keys::MAX_DEVICES
        && entry
            .profile
            .as_ref()
            .is_none_or(|p| p.len() <= hermod_proto::MAX_PROFILE)
}

impl StoredRemote {
    /// The answer kept, for someone who asked about `name`.
    fn answer(&self, name: &str) -> Option<RemoteAccount> {
        if !self.present {
            return Some(nobody(name));
        }
        serde_json::from_str(self.entry.as_deref()?).ok()
    }
}

impl Federation {
    /// What `domain` publishes of its account `name`: its keys, device
    /// certificates, signed device list and sealed profile. An account
    /// that is not there has no identity. What `domain` answered last is
    /// used again for [`LOOKUP_FRESH`] seconds, unless the asker wants a
    /// `fresh` answer: a device asks so when a member shows keys or a
    /// device the last answer did not have. `domain` is asked then, once
    /// the last answer is [`FRESH_LOOKUP_SECONDS`] old.
    pub(crate) async fn lookup(self: &Arc<Self>, name: &str, domain: &str, fresh: bool) -> Asked {
        self.lookup_since(name, domain, fresh, None).await
    }

    /// As [`Federation::lookup`], for a device that kept a head of
    /// `domain`'s key log of `log_size` entries: the answer's proof grows
    /// from it. An answer kept whose head is of another size does not do:
    /// `domain` is asked again, as for a `fresh` answer.
    pub(crate) async fn lookup_since(
        self: &Arc<Self>,
        name: &str,
        domain: &str,
        fresh: bool,
        log_size: Option<u64>,
    ) -> Asked {
        if !self.allows(domain) {
            return Err(LookupProblem::NotFederating);
        }
        if name.trim().is_empty() || name.len() > MAX_ASKED_NAME || name.contains('@') {
            return Ok(nobody(name));
        }
        let address = address_key(name, domain);
        let at = now();
        match self.db.remote_account(&address).await {
            // A fresh answer is one asked for after the device asked: one
            // asked for a moment ago waits until it may ask again.
            Ok(Some(stored)) if fresh => {
                let wait = stored.fetched_at + FRESH_LOOKUP_SECONDS - at;
                if wait > 0 {
                    tokio::time::sleep(Duration::from_secs(wait.unsigned_abs())).await;
                }
            }
            Ok(Some(stored)) if at < stored.fetched_at + LOOKUP_FRESH => {
                let kept = stored.answer(name);
                let usable = kept.clone().and_then(|a| for_device(a, log_size));
                if kept.is_some() && usable.is_none() {
                    // Kept with another head: asked again, at most as
                    // often as a fresh answer is.
                    let wait = stored.fetched_at + FRESH_LOOKUP_SECONDS - at;
                    if wait > 0 {
                        tokio::time::sleep(Duration::from_secs(wait.unsigned_abs())).await;
                    }
                }
                if let Some(answer) = usable {
                    if stored.asked_at + NOTE_ASKED < at
                        && let Err(e) = self.db.asked_remote_account(&address, at).await
                    {
                        tracing::warn!("noting a lookup on another server: {e:#}");
                    }
                    return Ok(answer);
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("reading what is kept of another server's account: {e:#}"),
        }
        let (tell, told) = oneshot::channel();
        let first = {
            let mut waiting = self.lookups.waiting.lock();
            let list = waiting.entry(domain.to_string()).or_default();
            list.push((name.trim().to_string(), log_size, tell));
            list.len() == 1
        };
        if first {
            let federation = self.clone();
            let domain = domain.to_string();
            tokio::spawn(async move { federation.ask_gathered(domain).await });
        }
        let mut answer = told.await.unwrap_or(Err(LookupProblem::Unreachable));
        // The log's first entry only for a device that kept no head.
        if log_size.is_some()
            && let Ok(RemoteAccount { log: Some(log), .. }) = &mut answer
        {
            log.start = None;
        }
        answer
    }

    /// Asks `domain` about the names gathered for it, a request's worth at
    /// a time, until none wait.
    async fn ask_gathered(self: Arc<Self>, domain: String) {
        tokio::time::sleep(GATHER).await;
        loop {
            // Each name once, however many wait for it. One request
            // carries one size of the key log, for its proofs.
            let mut names: Vec<String> = Vec::new();
            let mut batch: Vec<(usize, oneshot::Sender<Asked>)> = Vec::new();
            let log_size;
            {
                let mut waiting = self.lookups.waiting.lock();
                let Some(list) = waiting.get_mut(&domain) else {
                    return;
                };
                let Some((_, first_size, _)) = list.first() else {
                    waiting.remove(&domain);
                    return;
                };
                log_size = *first_size;
                let mut later = Vec::new();
                for (name, size, tell) in list.drain(..) {
                    let key = user_key(&name);
                    match names.iter().position(|n| user_key(n) == key) {
                        _ if size != log_size => later.push((name, size, tell)),
                        Some(at) => batch.push((at, tell)),
                        None if names.len() < MAX_DIRECTORY_BATCH => {
                            names.push(name);
                            batch.push((names.len() - 1, tell));
                        }
                        None => later.push((name, size, tell)),
                    }
                }
                *list = later;
            }
            let answers = self.ask(&domain, &names, log_size, true).await;
            for (at, tell) in batch {
                // Nobody waits any more: their connection went.
                let _ = tell.send(answers[at].clone());
            }
        }
    }

    /// A private session check must never populate the shared lookup
    /// cache. A subsequent directory request could otherwise disclose
    /// an account which has since switched to local access.
    pub(crate) async fn binding_directory(&self, name: &str, domain: &str) -> Asked {
        if !self.allows(domain)
            || name.trim().is_empty()
            || name.len() > MAX_ASKED_NAME
            || name.contains('@')
        {
            return Err(LookupProblem::NotFederating);
        }
        self.ask(domain, &[name.to_owned()], None, false)
            .await
            .pop()
            .unwrap_or(Err(LookupProblem::Unreachable))
    }

    /// One request to `domain` about `names`: an answer for each, in
    /// order.
    async fn ask(
        &self,
        domain: &str,
        names: &[String],
        log_size: Option<u64>,
        cache: bool,
    ) -> Vec<Asked> {
        let query = DirectoryQuery {
            names: names.to_vec(),
            log_size,
        };
        let answer: DirectoryAnswer = match self.post(domain, "/directory", &query).await {
            Ok(answer) => answer,
            Err(e) => {
                tracing::debug!(peer = domain, "looking accounts up: {e}");
                return vec![Err(problem(&e)); names.len()];
            }
        };
        if answer.entries.len() != names.len() {
            tracing::warn!(
                peer = domain,
                "a directory answer with the wrong number of entries"
            );
            return vec![Err(LookupProblem::Unreachable); names.len()];
        }
        let mut answers = Vec::with_capacity(names.len());
        for (name, entry) in names.iter().zip(answer.entries) {
            answers.push(if fits(name, &entry) {
                if cache {
                    self.remember(domain, name, entry).await
                } else {
                    Ok(entry)
                }
            } else {
                tracing::warn!(
                    peer = domain,
                    "a directory answer about another name than asked"
                );
                Err(LookupProblem::Unreachable)
            });
        }
        answers
    }

    /// Keeps what `domain` just answered about `name`, and gives what to
    /// hand out: the answer, or the newer one kept if this one carries an
    /// older device list under the same identity key.
    pub(super) async fn remember(&self, domain: &str, name: &str, entry: RemoteAccount) -> Asked {
        let address = address_key(name, domain);
        let at = now();
        let save = |answer| self.db.save_remote_account(&address, domain, answer, at);
        let Some(identity) = &entry.identity else {
            if let Err(e) = save(RemoteAnswer::Gone).await {
                tracing::warn!("keeping another server's answer: {e:#}");
            }
            return Ok(entry);
        };
        // Only a list the identity key signed, for this account, counts.
        let version = entry
            .device_list
            .as_ref()
            .and_then(|list| list.open(&identity.identity_key))
            .filter(|list| hermod_proto::same_address(&list.address, &address))
            .map_or(0, |list| list.version);
        let stored = match self.db.remote_account(&address).await {
            Ok(stored) => stored,
            Err(e) => {
                tracing::warn!("reading what is kept of another server's account: {e:#}");
                None
            }
        };
        if let Some(stored) = stored
            && stored.identity_key.as_deref() == Some(identity.identity_key.as_slice())
            && version < stored.list_version
        {
            tracing::warn!(
                peer = domain,
                "an older device list than one already seen: handing out the newer"
            );
            if let Err(e) = save(RemoteAnswer::Same).await {
                tracing::warn!("keeping another server's answer: {e:#}");
            }
            return stored
                .entry
                .as_deref()
                .and_then(|kept| serde_json::from_str(kept).ok())
                .ok_or(LookupProblem::Unreachable);
        }
        // Kept for others, whose devices kept other heads: without the
        // proof from this device's.
        let mut keep = entry.clone();
        if let Some(log) = &mut keep.log {
            log.consistency = Vec::new();
        }
        match serde_json::to_string(&keep) {
            Ok(json) => {
                let newer = RemoteAnswer::Newer {
                    entry: &json,
                    identity_key: &identity.identity_key,
                    list_version: version,
                };
                if let Err(e) = save(newer).await {
                    tracing::warn!("keeping another server's answer: {e:#}");
                }
            }
            Err(e) => tracing::warn!("keeping another server's answer: {e:#}"),
        }
        Ok(entry)
    }

    /// `domain`'s key log's newest head and a consistency proof from each
    /// of `sizes` to it, as `domain` gives them: a device checks them
    /// against heads `domain` signed.
    pub(crate) async fn key_log(
        &self,
        domain: &str,
        sizes: &[u64],
    ) -> Result<KeyLogAnswer, LookupProblem> {
        if !self.allows(domain) {
            return Err(LookupProblem::NotFederating);
        }
        let query = KeyLogQuery {
            sizes: sizes.to_vec(),
        };
        let answer: KeyLogAnswer = self.post(domain, "/key-log", &query).await.map_err(|e| {
            tracing::debug!(peer = domain, "asking about a key log: {e}");
            problem(&e)
        })?;
        if answer.proofs.len() != sizes.len()
            || !hermod_proto::same_domain(&answer.head.domain, domain)
        {
            return Err(LookupProblem::Unreachable);
        }
        Ok(answer)
    }

    /// The public channel `name` on `domain`, as it is spelled there, if
    /// there is one.
    #[cfg(test)]
    pub(crate) async fn find_channel(
        &self,
        name: &str,
        domain: &str,
    ) -> Result<Option<String>, LookupProblem> {
        Ok(self
            .lookup_channel(name, domain)
            .await?
            .filter(|(_, invite_only)| !invite_only)
            .map(|(name, _)| name))
    }

    /// The public list of `domain`, as it gives it to this server: the
    /// channels, and whether it has more. Entries that are no channel
    /// names are dropped, and what an entry says is cut to what one may
    /// say.
    pub(crate) async fn list_channels(
        &self,
        domain: &str,
    ) -> Result<(Vec<hermod_proto::ListedChannel>, bool), LookupProblem> {
        if !self.allows(domain) {
            return Err(LookupProblem::NotFederating);
        }
        let answer: ChannelListAnswer = self
            .post(domain, "/channels", &ChannelListQuery {})
            .await
            .map_err(|e| {
                tracing::debug!(peer = domain, "asking for the public list: {e}");
                problem(&e)
            })?;
        let more = answer.more || answer.channels.len() > hermod_proto::MOST_LISTED_CHANNELS;
        let channels = answer
            .channels
            .into_iter()
            .take(hermod_proto::MOST_LISTED_CHANNELS)
            .filter(|c| {
                c.name.len() <= MAX_ASKED_NAME
                    && hermod_proto::validate_channel_name(&c.name).is_ok_and(|n| n == c.name)
            })
            .map(|c| hermod_proto::ListedChannel {
                description: c
                    .description
                    .map(|d| {
                        d.chars()
                            .filter(|ch| !ch.is_control())
                            .take(hermod_proto::MAX_CHANNEL_DESCRIPTION)
                            .collect::<String>()
                            .trim()
                            .to_string()
                    })
                    .filter(|d| c.invite_only && !d.is_empty()),
                requests: c.invite_only && c.requests,
                ..c
            })
            .collect();
        Ok((channels, more))
    }

    /// Passes on the request of this server's account `from` to join
    /// the listed invite-only channel `name` on `domain`.
    pub(crate) async fn ask_to_join(
        &self,
        from: &str,
        name: &str,
        domain: &str,
        token: hermod_proto::RequestToken,
    ) -> Result<hermod_proto::AskResult, LookupProblem> {
        if !self.allows(domain) {
            return Err(LookupProblem::NotFederating);
        }
        if name.trim().is_empty() || name.len() > MAX_ASKED_NAME {
            return Ok(hermod_proto::AskResult::NotListed);
        }
        let query = AskQuery {
            from: from.to_string(),
            name: name.trim().to_string(),
            token,
        };
        let answer: Result<AskAnswer, _> = self.post(domain, "/ask", &query).await;
        match answer {
            Ok(answer) => Ok(answer.result),
            // That server takes no more from here for now: from this
            // account, or from this server.
            Err(super::SendError::Busy { .. }) => Ok(hermod_proto::AskResult::TooMany),
            Err(e) => {
                tracing::debug!(peer = domain, "passing a request to join on: {e}");
                Err(problem(&e))
            }
        }
    }

    /// The channel `name` on `domain`, as it is spelled there, if it is
    /// a public channel or an invite-only one on that server's public
    /// list: the second says which.
    pub(crate) async fn lookup_channel(
        &self,
        name: &str,
        domain: &str,
    ) -> Result<Option<(String, bool)>, LookupProblem> {
        if !self.allows(domain) {
            return Err(LookupProblem::NotFederating);
        }
        if name.trim().is_empty() || name.len() > MAX_ASKED_NAME {
            return Ok(None);
        }
        // Another server's channel is one that other servers can reach.
        let room = hermod_proto::channel_room_id(name, domain, Reach::Federated);
        let key = (domain.to_string(), room.clone());
        if let Some((asked, found)) = self.lookups.channels.get(&key)
            && now() < asked + LOOKUP_FRESH
        {
            return Ok(found);
        }
        let query = ChannelQuery {
            name: name.trim().to_string(),
        };
        let answer: ChannelAnswer = self.post(domain, "/channel", &query).await.map_err(|e| {
            tracing::debug!(peer = domain, "looking a channel up: {e}");
            problem(&e)
        })?;
        // The channel asked about, however it is spelled, or nothing.
        if let Some(found) = &answer.name
            && (found.len() > MAX_ASKED_NAME
                || hermod_proto::channel_room_id(found, domain, Reach::Federated) != room)
        {
            tracing::warn!(peer = domain, "an answer about another channel than asked");
            return Err(LookupProblem::Unreachable);
        }
        let found = answer.name.map(|name| (name, answer.invite_only));
        self.lookups.channels.insert(key, (now(), found.clone()));
        Ok(found)
    }

    /// Leaves the sealed note `data` from this server's account `from`
    /// (its address) in the inbox of `to` on `domain`.
    pub(crate) async fn leave_note(
        &self,
        from: &str,
        to: &str,
        domain: &str,
        data: Vec<u8>,
    ) -> Result<(), SendError> {
        let note = Note {
            to: to.trim().to_string(),
            from: from.to_string(),
            data,
        };
        let body = serde_json::to_vec(&note).map_err(|_| SendError::BadAnswer {
            domain: domain.to_string(),
        })?;
        self.post_bytes(domain, "/inbox", body.into()).await?;
        Ok(())
    }

    /// Forgets what is kept from servers this one no longer talks to: the
    /// accounts looked up on them, the channels found there, and the notes
    /// they left that still wait in inboxes.
    pub(crate) async fn drop_unwelcome(&self) -> anyhow::Result<()> {
        self.lookups.keep_only(|domain| self.allows(domain));
        for domain in self.db.remote_domains().await? {
            if !self.allows(&domain) {
                let notes = self.db.drop_remote_domain(&domain).await?;
                tracing::info!(
                    peer = domain,
                    notes,
                    "dropped what was kept from a server this one does not talk to"
                );
            }
        }
        // Nothing waits for it any more, and nothing more is queued.
        for domain in self.db.follower_domains().await? {
            if !self.allows(&domain) {
                self.db.drop_follower(&domain).await?;
            }
        }
        Ok(())
    }

    /// Forgets the accounts on other servers nobody here asked about for
    /// a long time.
    pub(crate) async fn tidy_remote(&self) {
        if let Err(e) = self.db.tidy_remote_accounts(now() - REMEMBER).await {
            tracing::warn!("forgetting other servers' accounts: {e:#}");
        }
    }
}
