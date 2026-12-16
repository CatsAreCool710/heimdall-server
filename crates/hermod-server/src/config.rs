//! The server's config file, `hermod.toml`.
//!
//! Unknown keys are an error, so a typo is caught at startup instead of
//! being silently ignored.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use hermod_proto::moderation::{PacketLength, VoiceQuality};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub database: DatabaseSection,
    #[serde(default)]
    pub talk: TalkSection,
    #[serde(default)]
    pub push: PushSection,
    #[serde(default)]
    pub quic: QuicSection,
    #[serde(default)]
    pub logging: LoggingSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub history: HistorySection,
    #[serde(default)]
    pub announcements: AnnouncementsSection,
    #[serde(default)]
    pub keys: KeysSection,
    #[serde(default)]
    pub invites: InvitesSection,
    #[serde(default)]
    pub reports: ReportsSection,
    #[serde(default)]
    pub channels: ChannelsSection,
    #[serde(default)]
    pub web: WebSection,
    #[serde(default)]
    pub federation: FederationSection,
}

/// Talking to the servers of other domains. Off unless turned on.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FederationSection {
    /// Whether this server talks to other servers at all.
    pub enabled: bool,
    /// Which servers it talks to.
    pub mode: FederationMode,
    /// The domains it talks to, when `mode` is `allowlist`.
    pub allow: Vec<String>,
    /// Domains it never talks to, whatever `mode` is.
    pub block: Vec<String>,
    /// A file of more domains to block, one on each line; lines starting
    /// with `#` are comments. Read again when it changes.
    pub block_file: Option<PathBuf>,
    /// The base URL of the server-to-server API, as other servers reach
    /// it. `None`: `/s2s/1` on the host of `server.websocket_url`, or on
    /// the domain.
    pub endpoint: Option<String>,
    /// Where other servers' operators can write: a `mailto:` or
    /// `https://` URL.
    pub contact: Option<String>,
    /// Days a signing key signs before a new one replaces it.
    pub key_days: u32,
    /// Days a replaced key stays published, so what it signed just before
    /// still checks out.
    pub key_overlap_days: u32,
    /// How a new account starts: able to reach other servers, or local
    /// to this one.
    pub new_accounts: NewAccounts,
    pub limits: FederationLimits,
    /// For tests only: where test servers are, by domain, as base URLs
    /// such as `http://127.0.0.1:7474`. Only names under `.test` or
    /// `.localhost` are taken, and only they may be plain HTTP or local.
    pub test_peers: std::collections::BTreeMap<String, String>,
}

/// How an account starts ([`FederationSection::new_accounts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NewAccounts {
    /// It can reach other servers, and they can find it.
    #[default]
    Federated,
    /// It is local to this server until its owner or an admin says
    /// otherwise.
    Local,
}

/// Which servers a federating server talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FederationMode {
    /// Every server that is not blocked.
    #[default]
    Open,
    /// Only the servers in `allow`.
    Allowlist,
}

impl Default for FederationSection {
    fn default() -> Self {
        FederationSection {
            enabled: false,
            mode: FederationMode::Open,
            allow: Vec::new(),
            block: Vec::new(),
            block_file: None,
            endpoint: None,
            contact: None,
            key_days: 365,
            key_overlap_days: 7,
            new_accounts: NewAccounts::Federated,
            limits: FederationLimits::default(),
            test_peers: Default::default(),
        }
    }
}

/// What one other server may ask of this one. A server this one has not
/// talked to before gets `new_peer_percent` of each for its first day.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FederationLimits {
    /// Requests a second over HTTPS, after a burst of ten seconds' worth.
    pub requests_per_second: u32,
    /// Accounts and channels it may look up a minute.
    pub lookups_per_minute: u32,
    /// Notes, such as invitations, it may leave in inboxes a minute.
    pub notes_per_minute: u32,
    /// Notes one of its accounts may leave a minute.
    pub notes_per_sender_per_minute: u32,
    /// Room requests a second it may pass on from its people's devices
    /// over its live link, after a burst of ten seconds' worth.
    pub link_requests_per_second: u32,
    /// Kilobytes a second it may send over its live link, requests and
    /// audio together, after a burst of ten seconds' worth.
    pub link_kilobytes_per_second: u32,
    /// Devices of its people that may have rooms open here at once.
    pub link_connections: u32,
    /// Reports its staff may pass on to this server's an hour.
    pub reports_per_hour: u32,
    /// Megabytes of sealed items kept for it while it cannot be reached.
    /// Past that the oldest are dropped, and it is told of the gap.
    pub queue_megabytes: u32,
    /// Megabytes of sealed items kept for all servers together. Past
    /// that, the server most is kept for loses its oldest.
    pub queue_total_megabytes: u32,
    /// The share of each limit, in percent, a server gets on its first
    /// day.
    pub new_peer_percent: u32,
    /// Room events a second a server that hosts conversations may send
    /// for this server's people over its link, after a burst of ten
    /// seconds' worth.
    pub hub_events_per_second: u32,
    /// Kilobytes a second it may send over that link, after a burst of
    /// ten seconds' worth. Audio does not count: it comes on the voice
    /// link, where each talker has a limit.
    pub hub_kilobytes_per_second: u32,
    /// Stored messages, voice messages and deletions it may deliver a
    /// minute.
    pub hub_deliveries_per_minute: u32,
    /// Kilobytes a second of encrypted groups' ratchet trees one server
    /// may send over a link, either way, after a burst of ten seconds'
    /// worth: apart from `link_kilobytes_per_second` and
    /// `hub_kilobytes_per_second`, so that a large group's tree, sent to
    /// a device that joins it or from one, does not close the link for
    /// everyone else on it.
    pub tree_kilobytes_per_second: u32,
}

impl Default for FederationLimits {
    fn default() -> Self {
        FederationLimits {
            requests_per_second: 20,
            lookups_per_minute: 600,
            notes_per_minute: 60,
            notes_per_sender_per_minute: 6,
            link_requests_per_second: 100,
            link_kilobytes_per_second: 1024,
            link_connections: 2000,
            reports_per_hour: 20,
            queue_megabytes: 64,
            queue_total_megabytes: 1024,
            new_peer_percent: 25,
            hub_events_per_second: 500,
            hub_kilobytes_per_second: 1024,
            hub_deliveries_per_minute: 6000,
            tree_kilobytes_per_second: 8192,
        }
    }
}

impl FederationLimits {
    fn check(&self) -> anyhow::Result<()> {
        let within = |name: &str, value: u32, max: u32| {
            if value == 0 || value > max {
                bail!("federation.limits.{name} must be between 1 and {max}");
            }
            Ok(())
        };
        within("requests_per_second", self.requests_per_second, 100_000)?;
        within("lookups_per_minute", self.lookups_per_minute, 1_000_000)?;
        within("notes_per_minute", self.notes_per_minute, 1_000_000)?;
        within(
            "notes_per_sender_per_minute",
            self.notes_per_sender_per_minute,
            1_000_000,
        )?;
        within(
            "link_requests_per_second",
            self.link_requests_per_second,
            100_000,
        )?;
        within(
            "link_kilobytes_per_second",
            self.link_kilobytes_per_second,
            100_000,
        )?;
        within("link_connections", self.link_connections, 1_000_000)?;
        within("reports_per_hour", self.reports_per_hour, 100_000)?;
        within("queue_megabytes", self.queue_megabytes, 100_000)?;
        within("hub_events_per_second", self.hub_events_per_second, 100_000)?;
        within(
            "tree_kilobytes_per_second",
            self.tree_kilobytes_per_second,
            1_000_000,
        )?;
        within(
            "hub_kilobytes_per_second",
            self.hub_kilobytes_per_second,
            100_000,
        )?;
        within(
            "queue_total_megabytes",
            self.queue_total_megabytes,
            1_000_000,
        )?;
        within(
            "hub_deliveries_per_minute",
            self.hub_deliveries_per_minute,
            1_000_000,
        )?;
        within("new_peer_percent", self.new_peer_percent, 100)
    }
}

impl FederationSection {
    /// Checks the section, and puts its domains in the form they are
    /// compared in.
    fn check(&mut self, domain: &str) -> anyhow::Result<()> {
        use hermod_proto::federation::{federation_domain, is_test_domain};
        for (name, list) in [("allow", &mut self.allow), ("block", &mut self.block)] {
            for entry in list.iter_mut() {
                *entry = federation_domain(entry)
                    .map_err(|e| anyhow::anyhow!("federation.{name}: {e}"))?;
            }
        }
        if let Some(endpoint) = &self.endpoint {
            let url = url::Url::parse(endpoint)
                .map_err(|_| anyhow::anyhow!("federation.endpoint is not a URL"))?;
            let plain_test = url.scheme() == "http" && is_test_domain(domain);
            if url.scheme() != "https" && !plain_test {
                bail!(
                    "federation.endpoint must start with https://, like https://hermod.example.org/s2s/1"
                );
            }
            if url.host_str().is_none()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path().trim_end_matches('/') != hermod_proto::federation::S2S_PATH
            {
                bail!(
                    "federation.endpoint must end in /s2s/1 and have nothing after it, like https://hermod.example.org/s2s/1"
                );
            }
        }
        if let Some(contact) = &self.contact
            && !(contact.starts_with("mailto:") || contact.starts_with("https://"))
        {
            bail!("federation.contact must be a mailto: or https:// URL");
        }
        // Other servers take no discovery document with a longer one.
        if self
            .contact
            .as_ref()
            .is_some_and(|c| c.len() > 256 || c.chars().any(char::is_control))
        {
            bail!("federation.contact must be at most 256 bytes long, on one line");
        }
        if self.key_days == 0 || self.key_days > 3650 {
            bail!("federation.key_days must be between 1 and 3650");
        }
        if self.key_overlap_days == 0 || self.key_overlap_days > 30 {
            bail!("federation.key_overlap_days must be between 1 and 30");
        }
        self.limits.check()?;
        let peers = std::mem::take(&mut self.test_peers);
        for (peer, base) in peers {
            let peer = federation_domain(&peer)
                .map_err(|e| anyhow::anyhow!("federation.test_peers: {e}"))?;
            if !is_test_domain(&peer) {
                bail!(
                    "federation.test_peers: {peer} is not a test name (under .test or .localhost)"
                );
            }
            if url::Url::parse(&base).is_err() {
                bail!("federation.test_peers: {base} is not a URL");
            }
            self.test_peers.insert(peer, base);
        }
        if self.enabled {
            federation_domain(domain).map_err(|e| {
                anyhow::anyhow!("federation.enabled: this server's domain cannot federate: {e}")
            })?;
        }
        Ok(())
    }
}

/// How much of conversations' history the server keeps, at most: sealed
/// text and voice messages it cannot open. Conversations and people
/// can only lower it. Zero keeps none: the server is live only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HistorySection {
    pub text_days: u32,
    pub text_per_conversation: u32,
    pub voice_hours: u32,
    pub voice_per_conversation: u32,
    /// Megabytes all stored voice may take; the oldest voice messages go first.
    pub voice_total_mb: u64,
    /// Megabytes all stored text messages may take; the oldest go first.
    pub text_total_mb: u64,
}

impl Default for HistorySection {
    fn default() -> Self {
        HistorySection {
            text_days: 30,
            text_per_conversation: 10_000,
            voice_hours: 24,
            voice_per_conversation: 50,
            voice_total_mb: 1024,
            text_total_mb: 1024,
        }
    }
}

impl HistorySection {
    pub fn retention(&self) -> hermod_proto::Retention {
        hermod_proto::Retention {
            text_days: self.text_days,
            text_count: self.text_per_conversation,
            voice_hours: self.voice_hours,
            voice_count: self.voice_per_conversation,
        }
    }
}

/// Announcements from the server's admins to every user.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AnnouncementsSection {
    /// Days an announcement waits for those who were not logged in.
    pub keep_days: u32,
}

/// When the server asks the members of conversations for changes to
/// their encryption that no signature calls for: fresh keys, and taking
/// out devices that stayed away. The members' devices make the changes,
/// and check them against what they saw themselves.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct KeysSection {
    /// Hours between fresh keys for a conversation where anything was
    /// said since the last; at least
    /// [`hermod_proto::due::REFRESH_FLOOR_SECONDS`] in hours.
    pub refresh_hours: u32,
    /// Days a device may stay away before the members' devices take it
    /// out of the conversations it is in; at least
    /// [`hermod_proto::due::LEAST_IDLE_DAYS`].
    pub idle_days: u32,
}

impl Default for KeysSection {
    fn default() -> Self {
        KeysSection {
            refresh_hours: 24,
            idle_days: 90,
        }
    }
}

impl KeysSection {
    fn check(&self) -> anyhow::Result<()> {
        use hermod_proto::due::{
            LEAST_IDLE_DAYS, LEAST_REFRESH_HOURS, MOST_IDLE_DAYS, MOST_REFRESH_HOURS,
        };
        if !(LEAST_REFRESH_HOURS..=MOST_REFRESH_HOURS).contains(&self.refresh_hours) {
            bail!("keys.refresh_hours must be from {LEAST_REFRESH_HOURS} to {MOST_REFRESH_HOURS}");
        }
        if !(LEAST_IDLE_DAYS..=MOST_IDLE_DAYS).contains(&self.idle_days) {
            bail!("keys.idle_days must be from {LEAST_IDLE_DAYS} to {MOST_IDLE_DAYS}");
        }
        Ok(())
    }
}

impl Default for AnnouncementsSection {
    fn default() -> Self {
        AnnouncementsSection { keep_days: 7 }
    }
}

/// Server invitations: codes that let someone sign up from the apps even
/// when sign-ups are closed or need approval. Admins may always make them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct InvitesSection {
    /// Let every account, not only admins, invite people: one person per
    /// invitation.
    pub members: bool,
    /// Days an invitation lasts unless its maker says otherwise; the most
    /// a member's may last.
    pub days: u32,
    /// Invitations one member (not an admin) may have waiting at once.
    pub per_member: u32,
}

impl Default for InvitesSection {
    fn default() -> Self {
        InvitesSection {
            members: false,
            days: 7,
            per_member: 5,
        }
    }
}

/// Reports to the server's admins: how long they are kept, and how
/// many one account may send.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReportsSection {
    /// Days a resolved report's note, items and recordings are kept
    /// after it is resolved.
    pub keep_days: u32,
    /// Days an open report waits. After that it is resolved as no
    /// action and what it held is deleted.
    pub open_days: u32,
    /// Days a report's summary is kept after it is resolved or
    /// withdrawn: who reported whom, the category, the dates and the
    /// outcome.
    pub summary_days: u32,
    /// Days the record of what the staff did with reports is kept.
    pub audit_days: u32,
    /// Reports one account may send an hour, and a day.
    pub per_hour: u32,
    pub per_day: u32,
    /// The largest report the server takes, in bytes, recordings
    /// included.
    pub max_bytes: usize,
}

/// The largest report a server can take: it leaves room in a frame for
/// the report as it is passed on to another server.
pub const MOST_REPORT_BYTES: usize = 1_000_000;

impl Default for ReportsSection {
    fn default() -> Self {
        ReportsSection {
            keep_days: 90,
            open_days: 180,
            summary_days: 365,
            audit_days: 730,
            per_hour: 5,
            per_day: 20,
            max_bytes: MOST_REPORT_BYTES,
        }
    }
}

impl ReportsSection {
    fn check(&self) -> anyhow::Result<()> {
        let within = |name: &str, value: u32, least: u32, most: u32| {
            if value < least || value > most {
                bail!("reports.{name} must be between {least} and {most}");
            }
            Ok(())
        };
        within("keep_days", self.keep_days, 0, 3650)?;
        within("open_days", self.open_days, 1, 3650)?;
        within("summary_days", self.summary_days, 1, 3650)?;
        within("audit_days", self.audit_days, 1, 3650)?;
        within("per_hour", self.per_hour, 1, 1000)?;
        within("per_day", self.per_day, 1, 10_000)?;
        if self.max_bytes < 10_000 || self.max_bytes > MOST_REPORT_BYTES {
            bail!("reports.max_bytes must be between 10000 and {MOST_REPORT_BYTES}");
        }
        Ok(())
    }

    /// How long reports are kept.
    pub fn times(&self) -> crate::db::ReportTimes {
        crate::db::ReportTimes {
            keep_days: self.keep_days,
            open_days: self.open_days,
            summary_days: self.summary_days,
            audit_days: self.audit_days,
        }
    }
}

/// Channels: who may make them, how many and how big, and which everyone
/// joins. The first values of what the owners change from the apps.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChannelsSection {
    /// Who may make public channels: "staff" (to start with),
    /// "everyone", "admins" or "nobody".
    pub public: hermod_proto::ChannelMakers,
    /// Who may make invite-only channels: "everyone" to start with.
    pub private: hermod_proto::ChannelMakers,
    /// Most public channels one account may have made and still have;
    /// 0 for no limit. Server staff are not limited.
    pub per_account: u32,
    /// Most invite-only channels one account may have made and still
    /// have: 25 to start with, 0 for no limit. Server staff are not
    /// limited.
    pub private_per_account: u32,
    /// Most members one invite-only channel may have: 100 to start
    /// with, 0 for no limit. The server's admins can give one channel
    /// its own number.
    pub private_members: u32,
    /// Most members one public channel may have: 1,000 to start with, 0
    /// for no limit.
    pub public_members: u32,
    /// Public channels everyone joins once. None by default.
    pub auto_join: Vec<String>,
}

impl Default for ChannelsSection {
    fn default() -> Self {
        let rules = hermod_proto::ChannelRules::default();
        ChannelsSection {
            public: rules.public,
            private: rules.private,
            per_account: rules.per_account,
            private_per_account: rules.private_per_account,
            private_members: rules.private_members,
            public_members: rules.public_members,
            auto_join: rules.auto_join,
        }
    }
}

impl ChannelsSection {
    pub fn rules(&self) -> hermod_proto::ChannelRules {
        hermod_proto::ChannelRules {
            public: self.public,
            private: self.private,
            per_account: self.per_account,
            private_per_account: self.private_per_account,
            private_members: self.private_members,
            public_members: self.public_members,
            auto_join: self.auto_join.clone(),
        }
    }
}

/// The web pages: sign-up, log-in, the account and admin pages, and the
/// OAuth endpoints apps use to log in through the browser.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WebSection {
    /// Serve them. Off, accounts are made from the apps or with
    /// `hermod-server user add`, and apps cannot log in through the
    /// browser. A server built without the web pages ignores this.
    pub enabled: Option<bool>,
    /// Serve them on this address of their own instead of beside the
    /// WebSocket on `server.bind`. `/ws` and `/.well-known/hermod` stay
    /// on `server.bind`.
    pub bind: Option<SocketAddr>,
}

impl WebSection {
    /// Whether the web pages are wanted: unless turned off, they are.
    pub fn enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
}

/// What depends on the server's size. The defaults leave room for about
/// 1,000 people on 2 cores and 2 GB, untested yet at that size; see "What a
/// server needs" in docs/operating.md.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsSection {
    /// Connections one account may have at once (its devices and apps).
    pub connections_per_account: usize,
    /// Conversations one connection may have open at once.
    pub rooms_per_connection: usize,
    /// Megabytes that may wait to go out to one slow client before it is
    /// disconnected.
    pub send_queue_mb: usize,
    /// Megabytes that may wait to go out to all clients together. Keep it
    /// well under the memory the server may use (MemoryMax in the systemd
    /// unit).
    pub total_send_queue_mb: usize,
    /// Database connections. SQLite writes one at a time anyway, but reads
    /// go in parallel.
    pub database_connections: u32,
    /// QUIC connections waiting to log in, in all and from one address.
    pub quic_waiting: usize,
    pub quic_waiting_per_address: usize,
    /// Push notifications being sent at once.
    pub pushes_at_once: usize,
    /// Push notifications a second to one push service (such as one
    /// UnifiedPush or Firebase host), after a burst of `push_burst`.
    pub pushes_per_second_per_service: u32,
    pub push_burst: u32,
}

impl Default for LimitsSection {
    fn default() -> Self {
        LimitsSection {
            connections_per_account: crate::MAX_CONNECTIONS,
            rooms_per_connection: crate::rooms::MAX_OPEN_ROOMS,
            send_queue_mb: crate::SEND_BUDGET >> 20,
            total_send_queue_mb: crate::TOTAL_SEND_BUDGET >> 20,
            database_connections: crate::db::DATABASE_CONNECTIONS,
            quic_waiting: crate::quic::PRE_LOGIN_TOTAL,
            quic_waiting_per_address: crate::quic::PRE_LOGIN_PER_ADDRESS,
            pushes_at_once: crate::push::CONCURRENT,
            pushes_per_second_per_service: crate::push::PER_HOST_PER_SECOND,
            push_burst: crate::push::PER_HOST_BURST,
        }
    }
}

impl LimitsSection {
    fn check(&self) -> anyhow::Result<()> {
        let within = |name: &str, value: usize, max: usize| {
            if value == 0 || value > max {
                bail!("limits.{name} must be between 1 and {max}");
            }
            Ok(())
        };
        within(
            "connections_per_account",
            self.connections_per_account,
            1000,
        )?;
        within("rooms_per_connection", self.rooms_per_connection, 100_000)?;
        within("send_queue_mb", self.send_queue_mb, 1024)?;
        within("total_send_queue_mb", self.total_send_queue_mb, 1 << 20)?;
        within(
            "database_connections",
            self.database_connections as usize,
            256,
        )?;
        within("quic_waiting", self.quic_waiting, 1 << 20)?;
        within(
            "quic_waiting_per_address",
            self.quic_waiting_per_address,
            1 << 20,
        )?;
        within("pushes_at_once", self.pushes_at_once, 100_000)?;
        within(
            "pushes_per_second_per_service",
            self.pushes_per_second_per_service as usize,
            1_000_000,
        )?;
        within("push_burst", self.push_burst as usize, 1_000_000)?;
        if self.send_queue_mb > self.total_send_queue_mb {
            bail!("limits.send_queue_mb cannot be more than limits.total_send_queue_mb");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// The domain users are addressed under, as in `kim@example.org`. Pick
    /// it once: it is part of every address and every public channel's
    /// room.
    pub domain: String,
    /// Where to listen. Keep it on 127.0.0.1 behind nginx.
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// The address clients connect to, published at
    /// `https://DOMAIN/.well-known/hermod`. Needed when the server is on
    /// another host than the domain: `wss://hermod.example.org/ws` for
    /// users addressed as `kim@example.org`.
    #[serde(default)]
    pub websocket_url: Option<String>,
    /// The message of the day, sent at login: what the server is for, its
    /// rules, who runs it. Admins can change it while the server runs,
    /// which overrides this until `hermod-server motd --reset`.
    #[serde(default)]
    pub motd: Option<String>,
    /// The message of the day from a file, for one over several lines.
    /// Relative to the config file. At most as long as `motd`.
    #[serde(default)]
    pub motd_file: Option<PathBuf>,
    /// How long until the server is back after a restart, in seconds, as
    /// it tells the apps when it stops. They wait that long before they
    /// connect again.
    #[serde(default = "default_restart_seconds")]
    pub restart_seconds: u32,
    /// Reverse proxies whose header names the client ([`Self::proxy_header`]):
    /// their addresses or networks, such as `127.0.0.1` for nginx on the
    /// same machine. From any other peer the header is ignored. None by
    /// default.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Which header the proxies in `trusted_proxies` name the client in.
    /// Only that one is read: a proxy passes on the others as the client
    /// sent them, made up or not.
    #[serde(default)]
    pub proxy_header: ProxyHeader,
}

/// The header a reverse proxy names the client in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyHeader {
    /// One address, as nginx's sample config sets it.
    #[default]
    XRealIp,
    /// A list, each proxy adding the address it heard from on the right.
    XForwardedFor,
    /// The standard one (RFC 7239), a list like `X-Forwarded-For`.
    Forwarded,
}

impl ProxyHeader {
    pub fn name(self) -> &'static str {
        match self {
            ProxyHeader::XRealIp => "x-real-ip",
            ProxyHeader::XForwardedFor => "x-forwarded-for",
            ProxyHeader::Forwarded => "forwarded",
        }
    }
}

/// An address (`127.0.0.1`) or a network (`10.0.0.0/8`).
pub(crate) fn parse_net(text: &str) -> Option<ipnet::IpNet> {
    let text = text.trim();
    text.parse()
        .ok()
        .or_else(|| text.parse::<std::net::IpAddr>().ok().map(Into::into))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSection {
    /// SQLite file. Relative paths are relative to the config file.
    #[serde(default = "default_db_path")]
    pub path: PathBuf,
    /// Copy the database to `PATH.before-VERSION` before a new version of
    /// the server changes its layout, keeping the last three copies.
    #[serde(default = "yes")]
    pub backup_before_migrate: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TalkSection {
    /// The talk time limit, in seconds.
    #[serde(default = "default_max_seconds")]
    pub max_seconds: u64,
    /// The highest voice quality, by name.
    #[serde(default = "default_quality")]
    pub quality: String,
    /// The shortest packets of voice, in ms: 10, 20 or 40.
    #[serde(default = "default_packet_ms")]
    pub packet_ms: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushSection {
    /// Send push notifications (UnifiedPush / Web Push) to devices that
    /// asked for them.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// How push services can reach the admin, sent with every push
    /// (RFC 8292): a `mailto:` or `https:` URL. Defaults to
    /// `https://DOMAIN`.
    #[serde(default)]
    pub contact: Option<String>,
}

impl Default for PushSection {
    fn default() -> Self {
        PushSection {
            enabled: true,
            contact: None,
        }
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicSection {
    /// Take QUIC connections, the clients' first choice. Off, they use the
    /// WebSocket.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// UDP address to listen on, `[::]:7373` by default: every address,
    /// IPv6 and IPv4. QUIC does not go through nginx: open this port in
    /// the firewall.
    #[serde(default = "default_quic_bind")]
    pub bind: SocketAddr,
    /// The host clients reach QUIC at, when not the WebSocket's host.
    #[serde(default)]
    pub host: Option<String>,
    /// Certificate chain and key, PEM, such as Let's Encrypt's
    /// fullchain.pem and privkey.pem. Without them the server makes its
    /// own, which clients trust through the discovery document.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<PathBuf>,
}

impl Default for QuicSection {
    fn default() -> Self {
        QuicSection {
            enabled: true,
            bind: default_quic_bind(),
            host: None,
            cert: None,
            key: None,
        }
    }
}

/// Every address, IPv6 and IPv4 (IPv4 alone where IPv6 is off).
fn default_quic_bind() -> SocketAddr {
    SocketAddr::from(([0u16; 8], hermod_proto::DEFAULT_PORT))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// Which log lines carry the client's IP address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogAddresses {
    /// Every login, sign-up and failed login.
    All,
    /// Only failed logins, for tools such as fail2ban.
    #[default]
    Failures,
    /// None at all.
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingSection {
    /// A level (`info`, `debug`, ...) or a full filter such as
    /// `info,hermod_server=debug`. `RUST_LOG` overrides it.
    #[serde(default = "default_level")]
    pub level: String,
    /// Also write logs to files in this directory, one per day, keeping
    /// the last 14. Logs always go to standard error too, which systemd
    /// sends to the journal.
    #[serde(default)]
    pub directory: Option<PathBuf>,
    #[serde(default)]
    pub format: LogFormat,
    #[serde(default)]
    pub addresses: LogAddresses,
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], hermod_proto::DEFAULT_PORT))
}
fn default_db_path() -> PathBuf {
    PathBuf::from("hermod.db")
}
fn default_restart_seconds() -> u32 {
    crate::RESTART_SECONDS
}
fn default_max_seconds() -> u64 {
    hermod_proto::DEFAULT_TALK_SECONDS
}
fn default_quality() -> String {
    VoiceQuality::High.name().into()
}
fn default_packet_ms() -> u32 {
    PacketLength::default().ms()
}
fn default_level() -> String {
    "info".into()
}

impl Default for DatabaseSection {
    fn default() -> Self {
        DatabaseSection {
            path: default_db_path(),
            backup_before_migrate: true,
        }
    }
}
impl Default for TalkSection {
    fn default() -> Self {
        TalkSection {
            max_seconds: default_max_seconds(),
            quality: default_quality(),
            packet_ms: default_packet_ms(),
        }
    }
}
impl Default for LoggingSection {
    fn default() -> Self {
        LoggingSection {
            level: default_level(),
            directory: None,
            format: LogFormat::Text,
            addresses: LogAddresses::Failures,
        }
    }
}

impl FileConfig {
    /// Reads, parses and checks a config file. Relative paths inside it are
    /// made relative to the file's own folder.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "reading config file {}. Create one with: hermod-server --config {} config init --domain YOUR.DOMAIN",
                path.display(),
                path.display()
            )
        })?;
        let mut config =
            Self::parse(&text).with_context(|| format!("in config file {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        // Relative to the config file's folder.
        let placed = |path: &Path| base.join(path);
        for path in [&mut config.quic.cert, &mut config.quic.key]
            .into_iter()
            .flatten()
        {
            *path = placed(path);
        }
        if let Some(file) = &config.server.motd_file {
            let file = placed(file);
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading server.motd_file {}", file.display()))?;
            let text = text.trim();
            // As server.motd, checked in parse, which cannot see the file.
            if text.chars().count() > hermod_proto::MAX_ANNOUNCEMENT_CHARS {
                bail!(
                    "server.motd_file {} is longer than {} characters",
                    file.display(),
                    hermod_proto::MAX_ANNOUNCEMENT_CHARS
                );
            }
            config.server.motd = Some(text.to_string());
            config.server.motd_file = Some(file);
        }
        if config.database.path.is_relative() {
            config.database.path = base.join(&config.database.path);
        }
        if let Some(file) = &config.federation.block_file {
            config.federation.block_file = Some(placed(file));
        }
        if let Some(dir) = &config.logging.directory
            && dir.is_relative()
        {
            config.logging.directory = Some(base.join(dir));
        }
        Ok(config)
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut config: FileConfig = toml::from_str(text)?;
        config.server.domain = hermod_proto::validate_domain(&config.server.domain)
            .map_err(|e| anyhow::anyhow!("server.domain: {e}"))?;
        if let Some(url) = &config.server.websocket_url
            && !(url.starts_with("wss://") || url.starts_with("ws://"))
        {
            bail!(
                "server.websocket_url must start with wss:// (or ws:// for testing), like wss://hermod.example.org/ws"
            );
        }
        if let Some(bad) = config
            .server
            .trusted_proxies
            .iter()
            .find(|p| parse_net(p).is_none())
        {
            bail!("server.trusted_proxies: {bad} is not an address or a network");
        }
        if config.quic.cert.is_some() != config.quic.key.is_some() {
            bail!("quic.cert and quic.key go together: set both, or neither");
        }
        if let Some(contact) = &config.push.contact
            && !(contact.starts_with("mailto:") || contact.starts_with("https://"))
        {
            bail!("push.contact must be a mailto: or https:// URL");
        }
        if config.talk.max_seconds == 0 || config.talk.max_seconds > hermod_proto::MOST_TALK_SECONDS
        {
            bail!(
                "talk.max_seconds must be between 1 and {}",
                hermod_proto::MOST_TALK_SECONDS
            );
        }
        if VoiceQuality::named(&config.talk.quality).is_none() {
            bail!(
                "talk.quality must be one of {}",
                VoiceQuality::ALL.map(VoiceQuality::name).join(", ")
            );
        }
        if PacketLength::of_ms(config.talk.packet_ms).is_none() {
            bail!("talk.packet_ms must be 10, 20 or 40");
        }
        tracing_subscriber::EnvFilter::try_new(&config.logging.level)
            .map_err(|e| anyhow::anyhow!("logging.level: {e}"))?;
        config.limits.check()?;
        config.keys.check()?;
        let domain = config.server.domain.clone();
        config.federation.check(&domain)?;
        if config.server.motd.is_some() && config.server.motd_file.is_some() {
            bail!("server.motd and server.motd_file: set one or the other");
        }
        if let Some(motd) = &config.server.motd
            && motd.chars().count() > hermod_proto::MAX_ANNOUNCEMENT_CHARS
        {
            bail!(
                "server.motd is longer than {} characters",
                hermod_proto::MAX_ANNOUNCEMENT_CHARS
            );
        }
        if config.announcements.keep_days == 0 || config.announcements.keep_days > 365 {
            bail!("announcements.keep_days must be between 1 and 365");
        }
        if config.invites.days == 0 || config.invites.days > hermod_proto::MAX_INVITE_DAYS {
            bail!(
                "invites.days must be between 1 and {}",
                hermod_proto::MAX_INVITE_DAYS
            );
        }
        if config.invites.per_member > 1000 {
            bail!("invites.per_member can be at most 1000");
        }
        config.reports.check()?;
        crate::settings::from_config(&config.runtime())
            .check()
            .map_err(|problem| anyhow::anyhow!("{problem}"))?;
        if config.web.bind == Some(config.server.bind) {
            bail!(
                "web.bind is the same as server.bind: leave web.bind out to serve the web pages there"
            );
        }
        Ok(config)
    }

    /// The settings the running server needs.
    pub fn runtime(&self) -> crate::Config {
        crate::Config {
            domain: self.server.domain.clone(),
            max_talk: Duration::from_secs(self.talk.max_seconds),
            voice_quality: VoiceQuality::named(&self.talk.quality).unwrap_or(VoiceQuality::High),
            voice_packet_ms: PacketLength::of_ms(self.talk.packet_ms).unwrap_or_default(),
            websocket_url: self.server.websocket_url.clone(),
            push_enabled: self.push.enabled,
            push_contact: self.push.contact.clone(),
            push_allow_local: false,
            log_addresses: self.logging.addresses,
            quic: self.quic.enabled.then(|| crate::QuicConfig {
                bind: self.quic.bind,
                host: self.quic.host.clone(),
                cert: self.quic.cert.clone(),
                key: self.quic.key.clone(),
            }),
            send_budget: self.limits.send_queue_mb << 20,
            total_send_budget: self.limits.total_send_queue_mb << 20,
            write_timeout: crate::WRITE_TIMEOUT,
            session_check: crate::SESSION_CHECK,
            limits: self.limits.clone(),
            history: self.history.retention(),
            voice_total: self.history.voice_total_mb.saturating_mul(1 << 20),
            text_total: self.history.text_total_mb.saturating_mul(1 << 20),
            announcement_days: self.announcements.keep_days,
            keys: self.keys.clone(),
            invites: self.invites.clone(),
            reports: self.reports.clone(),
            channels: self.channels.rules(),
            motd: self.server.motd.clone().filter(|m| !m.trim().is_empty()),
            restart_seconds: self.server.restart_seconds,
            trusted_proxies: self
                .server
                .trusted_proxies
                .iter()
                .filter_map(|p| parse_net(p))
                .collect(),
            proxy_header: self.server.proxy_header,
            federation: self.federation.clone(),
        }
    }
}

/// A commented starting config.
///
/// `federation`: whether it talks to other servers.
pub fn sample(domain: &str, federation: bool) -> String {
    format!(
        r#"# Hermod server configuration.

[server]
# The domain users are addressed under, as in kim@{domain}.
# Choose it once: it is part of every address and every public channel's
# room.
domain = "{domain}"

# Where to listen. Keep 127.0.0.1 and let nginx handle TLS in front.
bind = "127.0.0.1:{port}"

# Where clients connect. Clients find it at https://{domain}/.well-known/hermod,
# so users only type their address. Set it when the server runs on another
# host than the domain, for example users as kim@{domain} but the server on
# hermod.{domain}. Left out, it is wss:// plus whichever host answered.
# websocket_url = "wss://hermod.{domain}/ws"

# The message of the day, sent at login: what the server is for, its
# rules, who runs it; at most 2,000 characters. Or motd_file, for one over
# several lines. Admins can change it from the web admin page while the
# server runs.
# motd = "Welcome to {domain}. Be kind."
# motd_file = "motd.txt"

# When the server is stopped (a restart, an update), it tells the apps it
# will be back in about this many seconds. They keep their sessions, wait
# that long, then connect again by themselves.
restart_seconds = {restart}

# nginx in front passes each client's address in X-Real-IP. It is only
# believed from these peers; without nginx on this machine, leave it out.
trusted_proxies = ["127.0.0.1", "::1"]
# The header those proxies name the client in: "x-real-ip" (nginx's
# sample config), "x-forwarded-for", or "forwarded" (RFC 7239). Most
# other proxies send "x-forwarded-for". Only this one header is read.
proxy_header = "x-real-ip"

[database]
# SQLite file. A relative path is relative to this config file.
path = "hermod.db"
# Before a new version of the server changes the database's layout, it
# copies the database to PATH.before-VERSION beside it and keeps the last
# three copies. Turn it off if you make your own backups.
backup_before_migrate = true

# The server's Owners change these from the apps (Admin, Server
# settings): its name, who can sign up, the talk time limit, history,
# invites, how long announcements are kept and the channel rules. What they set is kept in
# the database and wins; until they set one, it is as here.

[talk]
# Talk time limit: how long one person can talk at a time, in seconds, at most 600.
max_seconds = {max}
# The highest voice quality anyone talks at in the conversations this server
# hosts: minimal, ultra-low, very-low, low, medium, standard or high. A
# lower one takes less of the server's network, but for medium, which
# takes more than standard in 40 ms packets.
quality = "high"
# The shortest packets of voice, in ms: 10, 20 or 40.
# With 10, voice is heard 10 ms sooner and takes about 43 kbit/s more for
# the talker and for each person listening.
packet_ms = 10

[push]
# Push notifications (UnifiedPush / Web Push) for phones that are not
# connected: someone talking in their channels, a missed call, a contact
# request. Payloads are encrypted to each device.
enabled = true
# How push services can contact you, sent with each push.
# contact = "mailto:admin@{domain}"

[history]
# Text and voice messages the server keeps for people who were offline.
# They are sealed on the devices: the server keeps the bytes for a while
# but cannot read or play them. These are the most it keeps; channels and
# people can choose less. Zero keeps none: the server is live only.
text_days = 30
text_per_conversation = 10000
voice_hours = 24
voice_per_conversation = 50
# Megabytes all stored voice may take; the oldest voice messages go first.
voice_total_mb = 1024
# Megabytes all stored text messages may take; the oldest go first.
text_total_mb = 1024

[reports]
# Reports are what people choose to show your Admins: plain text and
# plain recordings that they copied out of a conversation. The server
# keeps them readable, for the Admins.
# Days a resolved report's note, items and recordings are kept.
# keep_days = {report_keep}
# Days an open report waits before it ends as no action.
# open_days = {report_open}
# Days a report's summary is kept after that: who reported whom, the
# category, the dates and the outcome.
# summary_days = {report_summary}
# Days the record of what the staff did with reports is kept.
# audit_days = {report_audit}
# Reports one account may send an hour, and a day.
# per_hour = {report_hour}
# per_day = {report_day}
# The largest report, in bytes, recordings included.
# max_bytes = {report_bytes}

[invites]
# Server invites let someone sign up from the apps even when sign-ups
# are closed or need approval. Admins can always create them; with
# members = true every account can, one person per invite.
members = false
# Days an invite lasts unless its creator says otherwise.
days = 7
# Unused invites one member can have at once.
per_member = 5

[announcements]
# Days an announcement from the Admins is kept for people who are offline.
keep_days = 7

[keys]
# Hours between fresh keys for each conversation where anything was said
# since the last, at least 4. The members' devices make them.
refresh_hours = 24
# Days a device may stay away before the members of its conversations
# take it out of their encryption, at least 30. Each member's device
# checks that it saw nothing from that device for as long itself.
idle_days = 90

[channels]
# Who may make public channels, and invite-only ones: "everyone", "staff"
# (the server's Moderators, Admins and Owners), "admins" (its Admins and
# Owners, not its Moderators) or "nobody". Public channels are the
# staff's to make unless you open that up.
public = "staff"
private = "everyone"
# Most public channels, and most invite-only channels, that one account
# may have made and still have; 0 for no limit. The two are counted
# apart, deleting a channel frees its slot, and the server's staff may
# have any number.
per_account = 0
private_per_account = 25
# Most members one invite-only channel may have, and one public channel
# (accounts that opened it in the last 30 days, of this server or
# another); 0 for no limit. The server's staff count as members.
private_members = 100
public_members = 1000
# Public channels everyone joins once, such as ["Lobby"]. None by default.
auto_join = []

[web]
# The web pages: sign-up, log-in, the account and admin pages, and the
# OAuth endpoints the apps use to log in through the browser. Turned off,
# accounts are made from the apps or with `hermod-server user add`, and
# the apps cannot log in through the browser.
enabled = true
# Serve them on an address of their own instead of beside the WebSocket.
# /ws and /.well-known/hermod stay on server.bind; point nginx at both.
# bind = "127.0.0.1:{web_port}"

[logging]
# A level (error, warn, info, debug, trace) or a filter such as
# "info,hermod_server=debug". The RUST_LOG environment variable wins.
level = "info"
# Logs always go to standard error (the journal under systemd). Set a
# directory to also keep daily log files there (the last 14 days).
# directory = "/var/log/hermod"
# "text" or "json".
format = "text"
# Which lines carry the client's IP address: "all" (logins, sign-ups and
# failures), "failures" (failed logins only, for fail2ban) or "none".
# Conversations are never logged.
addresses = "failures"

[quic]
# QUIC (UDP) is what the apps try first: lost audio is skipped instead of
# holding up the rest, and phones keep their connection when switching
# networks. They fall back to the WebSocket when UDP is blocked.
# With federation on, voice between servers goes over this port and
# nothing else: with QUIC off, nobody talks across servers with this one.
enabled = true
# It does not go through nginx: open this UDP port in the firewall.
# "[::]" is every address, IPv6 and IPv4 (IPv4 only where IPv6 is off).
bind = "[::]:{port}"
# The host the apps reach it at, if not the WebSocket's host.
# host = "hermod.{domain}"
# A certificate, such as Let's Encrypt's. Renewals are picked up by
# themselves. The files must be readable by the hermod user (see the
# README). Without these, the server makes its own certificate and the
# apps trust it through the discovery document.
# cert = "/etc/hermod/tls/fullchain.pem"
# key = "/etc/hermod/tls/privkey.pem"

[limits]
# Untested yet with many people, the defaults leave room for about 1,000.
# Raise one if the log says it was reached: see "What a server needs" in
# docs/operating.md.
# connections_per_account = {connections}
# rooms_per_connection = {rooms}
# Megabytes waiting to go out to one slow client, and to all of them.
# Keep the total well under the server's memory limit (MemoryMax).
# send_queue_mb = {send}
# total_send_queue_mb = {total}
# database_connections = {db}
# QUIC connections waiting to log in, in all and from one address.
# quic_waiting = {waiting}
# quic_waiting_per_address = {waiting_one}
# Push notifications at once, and per second to one push service.
# pushes_at_once = {pushes}
# pushes_per_second_per_service = {push_rate}
# push_burst = {push_burst}

[federation]
# Talking to the servers of other domains, so that people here can add
# contacts and join channels there, and people there here. Off unless
# you turn it on. On, the other servers learn which of your accounts are
# in conversations with theirs, and when they talk and write, never what
# they say. See "Federation" in the docs before turning it on.
enabled = {federation}
# "open": talk to every server that is not blocked. "allowlist": only to
# those in allow.
mode = "open"
# allow = ["example.net"]
# block = ["bad.example"]
# A file of more domains to block, one on each line. Read again when it
# changes.
# block_file = "blocked-servers.txt"
# Where other servers reach this one, if not /s2s/1 on the host of
# websocket_url (or on the domain).
# endpoint = "https://hermod.{domain}/s2s/1"
# Where other servers' operators can write to you, such as about abuse.
# contact = "mailto:admin@{domain}"
# Days a signing key signs before a new one replaces it, and days the
# old one stays published after.
# key_days = {key_days}
# key_overlap_days = {key_overlap}
# How a new account starts: "federated" (other servers can find it and
# it can reach them) or "local" (local to this server: other servers get
# the answer for an account that does not exist, and it reaches none).
# The person can change it in their app unless an Admin set it with
# `hermod-server user local NAME`.
# new_accounts = "federated"

[federation.limits]
# What one other server may ask of this one. A server this one has not
# talked to before gets new_peer_percent of each for its first day.
# Requests a second, after a burst of ten seconds' worth.
# requests_per_second = {fed_requests}
# Accounts and channels it may look up a minute.
# lookups_per_minute = {fed_lookups}
# Notes, such as invitations, it may leave in inboxes a minute, in all
# and from one of its accounts.
# notes_per_minute = {fed_notes}
# notes_per_sender_per_minute = {fed_sender_notes}
# Over its link, for conversations this server hosts: requests a second
# and kilobytes a second, each after a burst of ten seconds' worth, and
# its people's devices connected at once.
# link_requests_per_second = {fed_link_requests}
# link_kilobytes_per_second = {fed_link_kilobytes}
# link_connections = {fed_link_connections}
# Reports its Admins may pass on to this server's an hour.
# reports_per_hour = {fed_reports}
# Megabytes of encrypted messages held for it while it cannot be reached.
# queue_megabytes = {fed_queue}
# And for all servers together: past it, the server most is held for
# loses its oldest.
# queue_total_megabytes = {fed_queue_total}
# new_peer_percent = {fed_new}
# What a server that hosts conversations for this server's people may
# send here: room events a second and kilobytes a second over its link,
# each after a burst of ten seconds' worth, and stored messages it may
# deliver a minute.
# hub_events_per_second = {fed_hub_events}
# hub_kilobytes_per_second = {fed_hub_kilobytes}
# hub_deliveries_per_minute = {fed_hub_deliveries}
# Kilobytes a second of encrypted groups' ratchet trees over a link,
# either way, after a burst of ten seconds' worth, apart from the
# limits above: a large group's tree for one device that joins.
# tree_kilobytes_per_second = {fed_tree_kilobytes}
"#,
        port = hermod_proto::DEFAULT_PORT,
        restart = crate::RESTART_SECONDS,
        web_port = hermod_proto::DEFAULT_PORT + 1,
        max = hermod_proto::DEFAULT_TALK_SECONDS,
        connections = crate::MAX_CONNECTIONS,
        rooms = crate::rooms::MAX_OPEN_ROOMS,
        send = crate::SEND_BUDGET >> 20,
        total = crate::TOTAL_SEND_BUDGET >> 20,
        db = crate::db::DATABASE_CONNECTIONS,
        waiting = crate::quic::PRE_LOGIN_TOTAL,
        waiting_one = crate::quic::PRE_LOGIN_PER_ADDRESS,
        pushes = crate::push::CONCURRENT,
        push_rate = crate::push::PER_HOST_PER_SECOND,
        push_burst = crate::push::PER_HOST_BURST,
        key_days = FederationSection::default().key_days,
        key_overlap = FederationSection::default().key_overlap_days,
        fed_requests = FederationLimits::default().requests_per_second,
        fed_new = FederationLimits::default().new_peer_percent,
        fed_lookups = FederationLimits::default().lookups_per_minute,
        fed_notes = FederationLimits::default().notes_per_minute,
        fed_sender_notes = FederationLimits::default().notes_per_sender_per_minute,
        fed_link_requests = FederationLimits::default().link_requests_per_second,
        fed_link_kilobytes = FederationLimits::default().link_kilobytes_per_second,
        fed_link_connections = FederationLimits::default().link_connections,
        fed_reports = FederationLimits::default().reports_per_hour,
        report_keep = ReportsSection::default().keep_days,
        report_open = ReportsSection::default().open_days,
        report_summary = ReportsSection::default().summary_days,
        report_audit = ReportsSection::default().audit_days,
        report_hour = ReportsSection::default().per_hour,
        report_day = ReportsSection::default().per_day,
        report_bytes = ReportsSection::default().max_bytes,
        fed_queue = FederationLimits::default().queue_megabytes,
        fed_queue_total = FederationLimits::default().queue_total_megabytes,
        fed_hub_events = FederationLimits::default().hub_events_per_second,
        fed_hub_kilobytes = FederationLimits::default().hub_kilobytes_per_second,
        fed_tree_kilobytes = FederationLimits::default().tree_kilobytes_per_second,
        fed_hub_deliveries = FederationLimits::default().hub_deliveries_per_minute,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarts_and_database_copies_have_defaults_and_can_be_set() {
        let c = FileConfig::parse(&sample("example.org", false)).unwrap();
        assert_eq!(c.server.restart_seconds, crate::RESTART_SECONDS);
        assert_eq!(c.runtime().restart_seconds, 10);
        assert!(c.database.backup_before_migrate);
        let c = FileConfig::parse("[server]\ndomain = \"example.org\"\n").unwrap();
        assert_eq!(c.server.restart_seconds, 10);
        assert!(c.database.backup_before_migrate);
        let c = FileConfig::parse(
            "[server]\ndomain = \"example.org\"\nrestart_seconds = 45\n\
             [database]\nbackup_before_migrate = false\n",
        )
        .unwrap();
        assert_eq!(c.runtime().restart_seconds, 45);
        assert!(!c.database.backup_before_migrate);
    }

    #[test]
    fn key_refreshes_and_idle_devices_have_defaults_and_floors() {
        let c = FileConfig::parse(&sample("example.org", false)).unwrap();
        assert_eq!(c.keys, KeysSection::default());
        assert_eq!(c.runtime().keys.refresh_hours, 24);
        assert_eq!(c.runtime().keys.idle_days, 90);
        let with = |keys: &str| {
            FileConfig::parse(&format!(
                "[server]\ndomain = \"example.org\"\n[keys]\n{keys}\n"
            ))
        };
        let c = with("refresh_hours = 4\nidle_days = 30").unwrap();
        assert_eq!((c.keys.refresh_hours, c.keys.idle_days), (4, 30));
        let e = with("refresh_hours = 3").unwrap_err().to_string();
        assert!(
            e.contains("keys.refresh_hours must be from 4 to 168"),
            "{e}"
        );
        let e = with("idle_days = 29").unwrap_err().to_string();
        assert!(e.contains("keys.idle_days must be from 30 to 365"), "{e}");
        let e = with("idle_days = 0").unwrap_err().to_string();
        assert!(e.contains("keys.idle_days must be from 30 to 365"), "{e}");
        let e = with("idle_days = 366").unwrap_err().to_string();
        assert!(e.contains("keys.idle_days must be from 30 to 365"), "{e}");
        let e = with("refresh_hours = 169").unwrap_err().to_string();
        assert!(
            e.contains("keys.refresh_hours must be from 4 to 168"),
            "{e}"
        );
    }

    #[test]
    fn limits_can_be_raised_and_are_checked() {
        let c = FileConfig::parse(&sample("example.org", false)).unwrap();
        assert_eq!(c.limits, LimitsSection::default());
        assert_eq!(c.runtime().send_budget, crate::SEND_BUDGET);
        let c = FileConfig::parse(
            "[server]
domain = \"example.org\"
[limits]
total_send_queue_mb = 2048
database_connections = 16
",
        )
        .unwrap();
        assert_eq!(c.runtime().total_send_budget, 2048 << 20);
        // Channels: the staff make the public ones and each account has
        // 25 invite-only ones, unless the file says otherwise. A file
        // that names `public` keeps what it says.
        use hermod_proto::ChannelMakers;
        assert_eq!(c.channels.public, ChannelMakers::Staff);
        assert_eq!(c.channels.private, ChannelMakers::Everyone);
        assert_eq!(
            (c.channels.per_account, c.channels.private_per_account),
            (0, 25)
        );
        assert_eq!(c.runtime().channels, hermod_proto::ChannelRules::default());
        let named = FileConfig::parse(
            "[server]
domain = \"example.org\"
[channels]
public = \"everyone\"
private_per_account = 0
",
        )
        .unwrap();
        assert_eq!(named.channels.public, ChannelMakers::Everyone);
        assert_eq!(named.runtime().channels.private_per_account, 0);
        // Members: 100 in an invite-only channel and 1,000 in a public
        // one.
        assert_eq!(
            (c.channels.private_members, c.channels.public_members),
            (100, 1000)
        );
        let capped = FileConfig::parse(
            "[server]
domain = \"example.org\"
[channels]
private_members = 0
public_members = 50
",
        )
        .unwrap();
        let rules = capped.runtime().channels;
        assert_eq!((rules.members(true), rules.members(false)), (0, 50));
        assert_eq!(c.limits.database_connections, 16);
        assert_eq!(c.limits.connections_per_account, crate::MAX_CONNECTIONS);
        for bad in [
            "database_connections = 0",
            "send_queue_mb = 512
total_send_queue_mb = 256",
            "sizes = 1",
        ] {
            let text = format!(
                "[server]
domain = \"example.org\"
[limits]
{bad}
"
            );
            assert!(FileConfig::parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn federation_is_off_unless_turned_on_and_its_lists_are_checked() {
        let c = FileConfig::parse("[server]\ndomain = \"example.org\"\n").unwrap();
        assert!(!c.federation.enabled);
        assert_eq!(c.federation, FederationSection::default());
        // The sample says what was asked for, and nothing else is set.
        assert!(
            !FileConfig::parse(&sample("example.org", false))
                .unwrap()
                .federation
                .enabled
        );
        let on = FileConfig::parse(&sample("example.org", true))
            .unwrap()
            .federation;
        assert!(on.enabled);
        assert_eq!(
            FederationSection {
                enabled: false,
                ..on
            },
            FederationSection::default()
        );
        let parse = |section: &str| {
            FileConfig::parse(&format!(
                "[server]\ndomain = \"example.org\"\n[federation]\n{section}\n"
            ))
        };
        let c = parse(
            "enabled = true\nmode = \"allowlist\"\nallow = [\"Example.NET\"]\nblock = [\"bad.example\"]",
        )
        .unwrap();
        assert_eq!(c.federation.mode, FederationMode::Allowlist);
        assert_eq!(c.federation.allow, ["example.net"]);
        // New accounts can reach other servers unless the file says they
        // start local, with federation on or off.
        assert_eq!(c.federation.new_accounts, NewAccounts::Federated);
        assert_eq!(
            parse("new_accounts = \"local\"")
                .unwrap()
                .runtime()
                .federation
                .new_accounts,
            NewAccounts::Local
        );
        assert_eq!(
            parse("enabled = true\nnew_accounts = \"federated\"")
                .unwrap()
                .federation
                .new_accounts,
            NewAccounts::Federated
        );
        assert_eq!(c.runtime().federation.block, ["bad.example"]);
        for bad in [
            "mode = \"closed\"",
            "allow = [\"not a domain\"]",
            "block = [\"192.0.2.1\"]",
            "endpoint = \"http://hermod.example.org/s2s/1\"",
            "endpoint = \"hermod.example.org\"",
            "endpoint = \"https://hermod.example.org/federation\"",
            "contact = \"admin@example.org\"",
            "key_days = 0",
            "key_overlap_days = 90",
            "new_accounts = \"private\"",
            "new_accounts = true",
            "test_peers = { \"example.net\" = \"http://127.0.0.1:7474\" }",
            "peers = []",
            "[federation.limits]\nrequests_per_second = 0",
            "[federation.limits]\nnew_peer_percent = 101",
            "[federation.limits]\nlookups_per_minute = 0",
            "[federation.limits]\nnotes_per_minute = 0",
            "[federation.limits]\nnotes_per_sender_per_minute = 0",
            "[federation.limits]\nhub_events_per_second = 0",
            "[federation.limits]\nhub_kilobytes_per_second = 100001",
            "[federation.limits]\nhub_deliveries_per_minute = 0",
            "[federation.limits]\ntree_kilobytes_per_second = 0",
            "[federation.limits]\ntree_kilobytes_per_second = 1000001",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        // A contact line longer than other servers take.
        let long = format!("contact = \"mailto:{}@example.org\"", "a".repeat(250));
        assert!(parse(&long).is_err());
        // Test names may be given a place, and a test server plain HTTP.
        let c = parse("test_peers = { \"example.net.hermod.test\" = \"http://127.0.0.1:7474\" }")
            .unwrap();
        assert_eq!(c.federation.test_peers.len(), 1);
        assert!(
            FileConfig::parse(
                "[server]\ndomain = \"example.org.hermod.test\"\n[federation]\nendpoint = \"http://127.0.0.1:7373/s2s/1\"\n"
            )
            .is_ok()
        );
        // A domain with a port only federates as a test server.
        assert!(
            FileConfig::parse(
                "[server]\ndomain = \"example.org:8443\"\n[federation]\nenabled = true\n"
            )
            .is_err()
        );
    }

    #[test]
    fn sample_parses() {
        let c = FileConfig::parse(&sample("PTT.example.org", false)).unwrap();
        assert_eq!(c.server.domain, "ptt.example.org");
        assert_eq!(c.server.bind, default_bind());
        assert_eq!(c.talk.max_seconds, 60);
        assert_eq!(c.runtime().voice_quality, VoiceQuality::High);
        let low = sample("ptt.example.org", false)
            .replace("quality = \"high\"", "quality = \"Very low\"");
        assert_eq!(
            FileConfig::parse(&low).unwrap().runtime().voice_quality,
            VoiceQuality::VeryLow
        );
        let none =
            sample("ptt.example.org", false).replace("quality = \"high\"", "quality = \"best\"");
        let refused = FileConfig::parse(&none).unwrap_err().to_string();
        assert!(
            refused.contains("talk.quality must be one of minimal, ultra-low"),
            "{refused}"
        );
        assert_eq!(c.runtime().voice_packet_ms, PacketLength::Ms10);
        let long = sample("ptt.example.org", false).replace("packet_ms = 10", "packet_ms = 20");
        assert_eq!(
            FileConfig::parse(&long).unwrap().runtime().voice_packet_ms,
            PacketLength::Ms20
        );
        let longest = sample("ptt.example.org", false).replace("packet_ms = 10", "packet_ms = 40");
        assert_eq!(
            FileConfig::parse(&longest)
                .unwrap()
                .runtime()
                .voice_packet_ms,
            PacketLength::Ms40
        );
        // Nothing is 60 ms by choice.
        let sixty = sample("ptt.example.org", false).replace("packet_ms = 10", "packet_ms = 60");
        assert!(FileConfig::parse(&sixty).is_err());
        let none = sample("ptt.example.org", false).replace("packet_ms = 10", "packet_ms = 15");
        let refused = FileConfig::parse(&none).unwrap_err().to_string();
        assert!(
            refused.contains("talk.packet_ms must be 10, 20 or 40"),
            "{refused}"
        );
        assert_eq!(c.logging.format, LogFormat::Text);
        assert_eq!(c.runtime().domain, "ptt.example.org");
        assert_eq!(c.quic.bind, default_quic_bind());
        assert_eq!(c.quic.bind.to_string(), "[::]:7373");
    }

    #[test]
    fn websocket_url() {
        let c = FileConfig::parse(
            "[server]
domain = \"example.net\"
websocket_url = \"wss://hermod.example.net/ws\"
",
        )
        .unwrap();
        assert_eq!(
            c.runtime().websocket_url.as_deref(),
            Some("wss://hermod.example.net/ws")
        );
        assert!(
            FileConfig::parse(
                "[server]
domain = \"a.example\"
websocket_url = \"https://a.example/ws\"
"
            )
            .is_err()
        );
    }

    #[test]
    fn minimal_config_uses_defaults() {
        let c = FileConfig::parse("[server]\ndomain = \"example.org\"\n").unwrap();
        assert_eq!(c.database.path, PathBuf::from("hermod.db"));
        assert_eq!(c.logging.level, "info");
        assert!(c.logging.directory.is_none());
    }

    #[test]
    fn mistakes_are_caught() {
        // Missing domain.
        assert!(FileConfig::parse("[server]\n").is_err());
        // Typo in a key.
        assert!(
            FileConfig::parse("[server]\ndomain = \"a.example\"\n[talk]\nmax_secnds = 5\n")
                .is_err()
        );
        // Bad values.
        assert!(FileConfig::parse("[server]\ndomain = \"not a domain\"\n").is_err());
        assert!(
            FileConfig::parse("[server]\ndomain = \"a.example\"\n[talk]\nmax_seconds = 0\n")
                .is_err()
        );
        assert!(
            FileConfig::parse("[server]\ndomain = \"a.example\"\n[logging]\nformat = \"xml\"\n")
                .is_err()
        );
    }

    #[test]
    fn web_pages_are_on_unless_turned_off() {
        let c = FileConfig::parse(&sample("example.org", false)).unwrap();
        assert!(c.web.enabled());
        assert_eq!(c.web.bind, None);
        let c = FileConfig::parse("[server]\ndomain = \"example.org\"\n").unwrap();
        assert!(c.web.enabled());
        assert_eq!(c.web.enabled, None, "not set, so not asked for");
        let c = FileConfig::parse(
            "[server]\ndomain = \"example.org\"\n[web]\nenabled = false\nbind = \"127.0.0.1:7374\"\n",
        )
        .unwrap();
        assert!(!c.web.enabled());
        assert_eq!(c.web.bind, Some("127.0.0.1:7374".parse().unwrap()));
        // Their own address cannot be the main one.
        assert!(
            FileConfig::parse(
                "[server]\ndomain = \"a.example\"\nbind = \"127.0.0.1:7373\"\n[web]\nbind = \"127.0.0.1:7373\"\n"
            )
            .is_err()
        );
        assert!(FileConfig::parse("[server]\ndomain = \"a.example\"\n[web]\nport = 1\n").is_err());
    }

    #[test]
    fn relative_paths_follow_the_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hermod.toml");
        std::fs::write(
            &path,
            "[server]\ndomain = \"a.example\"\n[logging]\ndirectory = \"logs\"\n",
        )
        .unwrap();
        let c = FileConfig::load(&path).unwrap();
        assert_eq!(c.database.path, dir.path().join("hermod.db"));
        assert_eq!(c.logging.directory, Some(dir.path().join("logs")));
    }

    #[test]
    fn the_message_of_the_day_file_has_the_same_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hermod.toml");
        std::fs::write(
            &path,
            "[server]\ndomain = \"example.org\"\nmotd_file = \"motd.txt\"\n",
        )
        .unwrap();
        let most = hermod_proto::MAX_ANNOUNCEMENT_CHARS;
        // Spaces and line ends at the ends do not count.
        let text = format!("\n{}\n\n", "é".repeat(most));
        std::fs::write(dir.path().join("motd.txt"), &text).unwrap();
        let c = FileConfig::load(&path).unwrap();
        assert_eq!(c.server.motd.unwrap().chars().count(), most);
        // One more is refused, as in server.motd.
        std::fs::write(dir.path().join("motd.txt"), "é".repeat(most + 1)).unwrap();
        let e = FileConfig::load(&path).unwrap_err().to_string();
        assert!(e.starts_with("server.motd_file "), "{e}");
        assert!(
            e.ends_with(&format!(" is longer than {most} characters")),
            "{e}"
        );
        let inline = format!(
            "[server]\ndomain = \"example.org\"\nmotd = \"{}\"\n",
            "é".repeat(most + 1)
        );
        let e = FileConfig::parse(&inline).unwrap_err().to_string();
        assert_eq!(e, format!("server.motd is longer than {most} characters"));
    }
}
