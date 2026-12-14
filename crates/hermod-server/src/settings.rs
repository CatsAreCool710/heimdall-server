//! What a server's owners change from the apps
//! ([`hermod_proto::ServerSettings`]), kept in the database's settings,
//! one key each. A key not set there follows the config file, so the
//! config gives the first values and changing it still counts until an
//! owner sets that one. What could break or expose the server (its
//! domain, addresses, certificates, storage, limits, logging, push) is
//! set only in the config file, on the server itself.

use hermod_proto::{
    ChannelMakers, ChannelRules, InviteRules, Retention, ServerSettings, SettingsChange,
};

use crate::{Config, Db};
use hermod_proto::moderation::{PacketLength, VoiceQuality};

const NAME: &str = "server_name";
const TALK: &str = "talk_seconds";
const VOICE_QUALITY: &str = "voice_quality";
const VOICE_PACKET_MS: &str = "voice_packet_ms";
const HISTORY: &str = "history";
const INVITES: &str = "invites";
const ANNOUNCEMENT_DAYS: &str = "announcement_days";
const CHANNELS: &str = "channel_rules";
const REFRESH_HOURS: &str = "refresh_hours";
const IDLE_DAYS: &str = "idle_days";
// Who may sign up keeps the key the command line also sets
// (`Db::signup_mode`).

/// The settings as the config file gives them.
pub fn from_config(config: &Config) -> ServerSettings {
    ServerSettings {
        name: None,
        signups: Default::default(),
        talk_seconds: config.max_talk.as_secs() as u32,
        voice_quality: config.voice_quality,
        voice_packet_ms: config.voice_packet_ms,
        history: config.history,
        invites: InviteRules {
            members: config.invites.members,
            days: config.invites.days,
            per_member: config.invites.per_member,
        },
        announcement_days: config.announcement_days,
        channels: config.channels.clone(),
        refresh_hours: config.keys.refresh_hours,
        idle_days: config.keys.idle_days,
    }
}

/// The settings now: the database's where owners set them, the config's
/// otherwise. One set by hand out of bounds is the config's again.
pub async fn load(db: &Db, config: &Config) -> anyhow::Result<ServerSettings> {
    let first = from_config(config);
    let mut s = first.clone();
    s.signups = db.signup_mode().await?;
    if let Some(v) = db.setting(NAME).await? {
        s.name = hermod_proto::server_name(&v).ok().flatten();
    }
    if let Some(v) = db.setting(TALK).await?.and_then(|v| v.parse().ok()) {
        s.talk_seconds = v;
    }
    if let Some(v) = db.setting(VOICE_QUALITY).await? {
        s.voice_quality = VoiceQuality::named(&v).unwrap_or(first.voice_quality);
    }
    if let Some(v) = db.setting(VOICE_PACKET_MS).await? {
        s.voice_packet_ms = v
            .parse()
            .ok()
            .and_then(PacketLength::of_ms)
            .unwrap_or(first.voice_packet_ms);
    }
    if let Some(v) = db.setting(HISTORY).await? {
        s.history = serde_json::from_str::<Retention>(&v).unwrap_or(first.history);
    }
    if let Some(v) = db.setting(INVITES).await? {
        s.invites = serde_json::from_str::<InviteRules>(&v).unwrap_or(first.invites);
    }
    if let Some(v) = db
        .setting(ANNOUNCEMENT_DAYS)
        .await?
        .and_then(|v| v.parse().ok())
    {
        s.announcement_days = v;
    }
    if let Some(v) = db.setting(CHANNELS).await? {
        s.channels = stored_channels(&v, &first.channels);
    }
    if let Some(v) = db
        .setting(REFRESH_HOURS)
        .await?
        .and_then(|v| v.parse().ok())
    {
        s.refresh_hours = v;
    }
    if let Some(v) = db.setting(IDLE_DAYS).await?.and_then(|v| v.parse().ok()) {
        s.idle_days = v;
    }
    if let Err(problem) = s.check() {
        tracing::warn!(
            "a server setting in the database is out of bounds ({problem}): the config's are used"
        );
        return Ok(ServerSettings {
            name: s.name,
            signups: s.signups,
            ..first
        });
    }
    Ok(s)
}

/// The channel rules the owners stored, laid over the configuration's:
/// what the stored rules do not name is the configuration's, since a
/// setting they do not name was not the owners' choice.
///
/// The list of channels everyone joins is left out of what is stored
/// when it is empty, so stored rules without one mean none.
///
/// By hand: serde's own defaults are constants, and these depend on
/// the configuration that is loaded.
fn stored_channels(stored: &str, config: &ChannelRules) -> ChannelRules {
    use serde_json::Value;
    let (Ok(Value::Object(stored)), Ok(Value::Object(mut rules))) = (
        serde_json::from_str::<Value>(stored),
        serde_json::to_value(config),
    ) else {
        return config.clone();
    };
    rules.remove("auto_join");
    rules.extend(stored);
    serde_json::from_value(Value::Object(rules)).unwrap_or_else(|_| config.clone())
}

/// Stores what `change` changed, as `next` has it.
pub async fn save(db: &Db, change: &SettingsChange, next: &ServerSettings) -> anyhow::Result<()> {
    if change.name.is_some() {
        match &next.name {
            Some(name) => db.set_setting(NAME, name).await?,
            None => db.delete_setting(NAME).await?,
        }
    }
    if change.signups.is_some() {
        db.set_signup_mode(next.signups).await?;
    }
    if change.talk_seconds.is_some() {
        db.set_setting(TALK, &next.talk_seconds.to_string()).await?;
    }
    if change.voice_quality.is_some() {
        db.set_setting(VOICE_QUALITY, next.voice_quality.name())
            .await?;
    }
    if change.voice_packet_ms.is_some() {
        db.set_setting(VOICE_PACKET_MS, &next.voice_packet_ms.ms().to_string())
            .await?;
    }
    if change.history() {
        db.set_setting(HISTORY, &serde_json::to_string(&next.history)?)
            .await?;
    }
    if change.invites() {
        db.set_setting(INVITES, &serde_json::to_string(&next.invites)?)
            .await?;
    }
    if change.announcement_days.is_some() {
        db.set_setting(ANNOUNCEMENT_DAYS, &next.announcement_days.to_string())
            .await?;
    }
    if change.channels() {
        db.set_setting(CHANNELS, &serde_json::to_string(&next.channels)?)
            .await?;
    }
    if change.refresh_hours.is_some() {
        db.set_setting(REFRESH_HOURS, &next.refresh_hours.to_string())
            .await?;
    }
    if change.idle_days.is_some() {
        db.set_setting(IDLE_DAYS, &next.idle_days.to_string())
            .await?;
    }
    Ok(())
}

/// What changed from `before` to `after`, in words for the owner.
pub fn describe(before: &ServerSettings, after: &ServerSettings) -> String {
    let mut said = Vec::new();
    if before.name != after.name {
        said.push(match &after.name {
            Some(name) => format!("The server is now called {name}."),
            None => "The server no longer has a name.".to_string(),
        });
    }
    if before.signups != after.signups {
        said.push(format!(
            "Sign-ups are now {}.",
            crate::admin::describe(after.signups)
        ));
    }
    if before.talk_seconds != after.talk_seconds {
        said.push(format!(
            "Talk time limit is now {}.",
            hermod_proto::duration_words(after.talk_seconds)
        ));
    }
    if before.voice_quality != after.voice_quality {
        said.push(format!(
            "Highest voice quality is now {}.",
            after.voice_quality.name().replace('-', " ")
        ));
    }
    if before.voice_packet_ms != after.voice_packet_ms {
        said.push(format!(
            "Shortest voice packets are now {} ms.",
            after.voice_packet_ms.ms()
        ));
    }
    if before.history != after.history {
        let h = after.history;
        said.push(format!(
            "History: text kept {} days, up to {} messages per conversation; voice kept {} hours, up to {} voice messages per conversation.",
            h.text_days, h.text_count, h.voice_hours, h.voice_count
        ));
    }
    if before.invites != after.invites {
        let i = after.invites;
        said.push(format!(
            "Invites: {}; they last {} days{}.",
            if i.members {
                "any member can create them"
            } else {
                "only Admins can create them"
            },
            i.days,
            if i.members {
                format!(", up to {} unused per member", i.per_member)
            } else {
                String::new()
            }
        ));
    }
    if before.announcement_days != after.announcement_days {
        said.push(format!(
            "Announcements are now kept {} days for people who are offline.",
            after.announcement_days
        ));
    }
    if before.refresh_hours != after.refresh_hours {
        said.push(format!(
            "Keys of conversations where something was said are now refreshed every {} hours.",
            after.refresh_hours
        ));
    }
    if before.idle_days != after.idle_days {
        said.push(format!(
            "A device away for {} days is now taken out of the conversations it is in.",
            after.idle_days
        ));
    }
    said.extend(describe_channels(&before.channels, &after.channels));
    if said.is_empty() {
        "Nothing changed.".into()
    } else {
        said.join(" ")
    }
}

/// Who `makers` lets make a kind of channel, in words.
fn makers_words(makers: ChannelMakers) -> &'static str {
    match makers {
        ChannelMakers::Everyone => "everyone",
        ChannelMakers::Staff => "only the server's staff",
        ChannelMakers::Admins => "only the server's Admins and Owners",
        ChannelMakers::Nobody => "nobody",
    }
}

/// A limit in words: a number, or none.
fn limit_words(limit: u32) -> String {
    if limit == 0 {
        "no limit".into()
    } else {
        limit.to_string()
    }
}

/// What changed in the channel rules, a sentence each.
fn describe_channels(before: &ChannelRules, after: &ChannelRules) -> Vec<String> {
    let mut said = Vec::new();
    if before.public != after.public {
        said.push(format!(
            "Public channels can now be created by {}.",
            makers_words(after.public)
        ));
    }
    if before.private != after.private {
        said.push(format!(
            "Invite-only channels can now be created by {}.",
            makers_words(after.private)
        ));
    }
    if before.per_account != after.per_account {
        said.push(format!(
            "Public channels per account: {}.",
            limit_words(after.per_account)
        ));
    }
    if before.private_per_account != after.private_per_account {
        said.push(format!(
            "Invite-only channels per account: {}.",
            limit_words(after.private_per_account)
        ));
    }
    if before.private_members != after.private_members {
        said.push(format!(
            "Members per invite-only channel: {}.",
            limit_words(after.private_members)
        ));
    }
    if before.public_members != after.public_members {
        said.push(format!(
            "Members per public channel: {}.",
            limit_words(after.public_members)
        ));
    }
    if before.auto_join != after.auto_join {
        said.push(if after.auto_join.is_empty() {
            "Nobody is joined to any channel by the server now.".into()
        } else {
            format!(
                "Everyone joins these channels once: {}.",
                after.auto_join.join(", ")
            )
        });
    }
    said
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn owners_settings_outlast_the_config_and_fall_back_when_out_of_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("h.db")).await.unwrap();
        let config = Config::default();
        let first = load(&db, &config).await.unwrap();
        assert_eq!(first, from_config(&config));
        let change = SettingsChange {
            name: Some("Hilltop".into()),
            talk_seconds: Some(600),
            voice_quality: Some(VoiceQuality::VeryLow),
            voice_packet_ms: Some(PacketLength::Ms20),
            ..Default::default()
        };
        let next = first.changed(&change).unwrap();
        assert_eq!(first.voice_packet_ms, PacketLength::Ms10);
        save(&db, &change, &next).await.unwrap();
        assert_eq!(load(&db, &config).await.unwrap(), next);
        assert!(describe(&first, &next).contains("called Hilltop"));
        assert!(describe(&first, &next).contains("Highest voice quality is now very low."));
        assert!(describe(&first, &next).contains("Shortest voice packets are now 20 ms."));
        // A length set by hand that packets do not come in: the
        // config's.
        db.set_setting(VOICE_PACKET_MS, "15").await.unwrap();
        let back = load(&db, &config).await.unwrap();
        assert_eq!(back.voice_packet_ms, PacketLength::Ms10);
        db.set_setting(VOICE_PACKET_MS, "20").await.unwrap();
        // A quality set by hand that is none: the config's.
        db.set_setting(VOICE_QUALITY, "best").await.unwrap();
        let back = load(&db, &config).await.unwrap();
        assert_eq!(back.voice_quality, VoiceQuality::High);
        db.set_setting(VOICE_QUALITY, "very-low").await.unwrap();
        // Out of bounds, set by hand: the config's.
        db.set_setting(TALK, "100000").await.unwrap();
        let back = load(&db, &config).await.unwrap();
        assert_eq!(back.talk_seconds, first.talk_seconds);
        assert_eq!(back.name.as_deref(), Some("Hilltop"));
    }

    #[test]
    fn stored_rules_take_what_they_do_not_name_from_the_configuration() {
        let mut config = Config::default().channels;
        config.public = ChannelMakers::Everyone;
        config.private_per_account = 7;
        config.private_members = 40;
        config.public_members = 400;
        config.auto_join = vec!["Lobby".into()];
        // Stored rules that name only some of the settings.
        let some = r#"{"public":"staff","private":"staff","per_account":3}"#;
        let rules = stored_channels(some, &config);
        assert_eq!(rules.public, ChannelMakers::Staff);
        assert_eq!(rules.private, ChannelMakers::Staff);
        assert_eq!(rules.per_account, 3);
        // Never chosen by the owners: the configuration's, not the
        // numbers a server starts with.
        assert_eq!(rules.private_per_account, 7);
        assert_eq!(rules.private_members, 40);
        assert_eq!(rules.public_members, 400);
        // No list was stored, which is how an empty one is stored.
        assert!(rules.auto_join.is_empty());

        // What is stored holds over the configuration.
        let both = r#"{"private_members":0,"public_members":90,"auto_join":["Den"]}"#;
        let rules = stored_channels(both, &config);
        assert_eq!((rules.private_members, rules.public_members), (0, 90));
        assert_eq!(rules.auto_join, ["Den"]);
        assert_eq!(rules.public, ChannelMakers::Everyone);

        // What cannot be read at all is the configuration's.
        assert_eq!(stored_channels("not json", &config), config);
        assert_eq!(stored_channels(r#"{"public":7}"#, &config), config);
        // What this version stores is read back as it is.
        let stored = serde_json::to_string(&config).unwrap();
        assert_eq!(
            stored_channels(&stored, &Config::default().channels),
            config
        );
    }

    #[tokio::test]
    async fn channel_rules_are_kept_and_described() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("h.db")).await.unwrap();
        let config = Config::default();
        let first = load(&db, &config).await.unwrap();
        assert!(
            first.channels.auto_join.is_empty(),
            "none joined by default"
        );
        // As it starts, the staff make the public channels, and each
        // account has a pool of invite-only ones.
        assert_eq!(first.channels.public, ChannelMakers::Staff);
        assert_eq!(first.channels.private_per_account, 25);
        let change = SettingsChange {
            public_channels: Some(ChannelMakers::Everyone),
            private_channels_per_account: Some(3),
            private_members_per_channel: Some(50),
            public_members_per_channel: Some(0),
            auto_join: Some(vec!["Lobby".into()]),
            ..Default::default()
        };
        let next = first.changed(&change).unwrap();
        save(&db, &change, &next).await.unwrap();
        assert_eq!(load(&db, &config).await.unwrap().channels, next.channels);
        let said = describe(&first, &next);
        assert!(
            said.contains("Public channels can now be created by everyone."),
            "{said}"
        );
        assert!(
            said.contains("Invite-only channels per account: 3."),
            "{said}"
        );
        assert!(
            said.contains("Members per invite-only channel: 50."),
            "{said}"
        );
        assert!(
            said.contains("Members per public channel: no limit."),
            "{said}"
        );
        assert!(
            said.contains("Everyone joins these channels once: Lobby."),
            "{said}"
        );
    }
}
