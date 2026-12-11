//! What a server's owners change from the apps
//! ([`heimdall_proto::ServerSettings`]), kept in the database's settings,
//! one key each. A key not set there follows the config file, so the
//! config gives the first values and changing it still counts until an
//! owner sets that one. What could break or expose the server (its
//! domain, addresses, certificates, storage, limits, logging, push) is
//! set only in the config file, on the server itself.

use heimdall_proto::{InviteRules, Retention, ServerSettings, SettingsChange};

use crate::{Config, Db};

const NAME: &str = "server_name";
const TALK: &str = "talk_seconds";
const HISTORY: &str = "history";
const INVITES: &str = "invites";
const ANNOUNCEMENT_DAYS: &str = "announcement_days";
// Who may sign up keeps the key the command line also sets
// (`Db::signup_mode`).

/// The settings as the config file gives them.
pub fn from_config(config: &Config) -> ServerSettings {
    ServerSettings {
        name: None,
        signups: Default::default(),
        talk_seconds: config.max_talk.as_secs() as u32,
        history: config.history,
        invites: InviteRules {
            members: config.invites.members,
            days: config.invites.days,
            per_member: config.invites.per_member,
        },
        announcement_days: config.announcement_days,
    }
}

/// The settings now: the database's where owners set them, the config's
/// otherwise. One set by hand out of bounds is the config's again.
pub async fn load(db: &Db, config: &Config) -> anyhow::Result<ServerSettings> {
    let first = from_config(config);
    let mut s = first.clone();
    s.signups = db.signup_mode().await?;
    if let Some(v) = db.setting(NAME).await? {
        s.name = heimdall_proto::server_name(&v).ok().flatten();
    }
    if let Some(v) = db.setting(TALK).await?.and_then(|v| v.parse().ok()) {
        s.talk_seconds = v;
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
            "Turns anywhere on the server can now be up to {}.",
            heimdall_proto::duration_words(after.talk_seconds)
        ));
    }
    if before.history != after.history {
        let h = after.history;
        said.push(format!(
            "History kept: text {} days, at most {} messages a conversation; voice {} hours, at most {} turns a conversation.",
            h.text_days, h.text_count, h.voice_hours, h.voice_count
        ));
    }
    if before.invites != after.invites {
        let i = after.invites;
        said.push(format!(
            "Invitations: {}, lasting {} days{}.",
            if i.members {
                "every member may invite"
            } else {
                "only admins invite"
            },
            i.days,
            if i.members {
                format!(", at most {} waiting per member", i.per_member)
            } else {
                String::new()
            }
        ));
    }
    if before.announcement_days != after.announcement_days {
        said.push(format!(
            "Announcements now wait {} days for those away.",
            after.announcement_days
        ));
    }
    if said.is_empty() {
        "Nothing changed.".into()
    } else {
        said.join(" ")
    }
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
            ..Default::default()
        };
        let next = first.changed(&change).unwrap();
        save(&db, &change, &next).await.unwrap();
        assert_eq!(load(&db, &config).await.unwrap(), next);
        assert!(describe(&first, &next).contains("called Hilltop"));
        // Out of bounds, set by hand: the config's.
        db.set_setting(TALK, "100000").await.unwrap();
        let back = load(&db, &config).await.unwrap();
        assert_eq!(back.talk_seconds, first.talk_seconds);
        assert_eq!(back.name.as_deref(), Some("Hilltop"));
    }
}
