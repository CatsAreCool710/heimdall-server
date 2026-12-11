//! Restarts planned ahead, so people hear in time to finish what they are
//! saying.
//!
//! An admin plans one from the apps ([`AdminRequest::PlanRestart`]) or the
//! command line (`heimdall-server server restart`). The plan is kept in
//! the database, so the command line can make it while the server runs,
//! and so it outlives a server that stops for another reason. Every
//! connection is told ([`ServerMessage::RestartPlanned`]) when it is
//! planned, ten minutes, one minute and ten seconds before, and at login.
//! When the time comes, [`watch`] asks the server to stop, which it does
//! as for any stop; the program then ends with [`PLANNED_RESTART_EXIT`],
//! which the systemd unit starts again.
//!
//! [`AdminRequest::PlanRestart`]: heimdall_proto::AdminRequest::PlanRestart

use std::time::Duration;

use heimdall_proto::{MAX_RESTART_PLAN_SECONDS, MAX_RESTART_REASON_CHARS, ServerMessage};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::db::Db;
use crate::history::{now, send_all};

/// The status the program ends with after a planned restart: `EX_TEMPFAIL`,
/// "try again", which the systemd unit restarts on
/// (`RestartForceExitStatus=75`) and does not count as a failure.
pub const PLANNED_RESTART_EXIT: i32 = 75;

/// Where the plan is kept, in the settings table.
const KEY: &str = "planned_restart";

/// How often the database is read for a plan made on the command line.
const CHECK_EVERY: Duration = Duration::from_secs(15);

/// How long before the restart everyone is told again, in seconds.
const REMIND_AT: [i64; 3] = [600, 60, 10];

/// Least time a restart can be planned ahead, in seconds.
pub const MIN_SECONDS: u32 = 10;

/// A restart planned for `at` (Unix time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planned {
    pub at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Planned {
    /// What the apps are told, `now` being the time.
    pub fn message(&self, now: i64) -> ServerMessage {
        ServerMessage::RestartPlanned {
            seconds: u32::try_from((self.at - now).max(0)).unwrap_or(u32::MAX),
            reason: self.reason.clone(),
        }
    }
}

/// Checks a plan: `seconds` from now, with an optional reason. Gives the
/// reason trimmed, empty taken as none.
pub fn check(seconds: u32, reason: Option<&str>) -> Result<Option<String>, String> {
    if !(MIN_SECONDS..=MAX_RESTART_PLAN_SECONDS).contains(&seconds) {
        return Err(format!(
            "A restart can be scheduled from {MIN_SECONDS} seconds to {} days ahead.",
            MAX_RESTART_PLAN_SECONDS / 86_400
        ));
    }
    let reason = reason.map(str::trim).filter(|r| !r.is_empty());
    if reason.is_some_and(|r| r.chars().count() > MAX_RESTART_REASON_CHARS) {
        return Err(format!(
            "The reason is longer than {MAX_RESTART_REASON_CHARS} characters."
        ));
    }
    Ok(reason.map(str::to_string))
}

/// Plans a restart `seconds` from now, replacing one already planned. A
/// running server tells everyone within [`CHECK_EVERY`]; [`plan_now`]
/// tells them at once.
pub async fn plan(db: &Db, seconds: u32, reason: Option<&str>) -> Result<Planned, String> {
    let reason = check(seconds, reason)?;
    let planned = Planned {
        at: now() + i64::from(seconds),
        reason,
    };
    let json = serde_json::to_string(&planned).map_err(|e| e.to_string())?;
    db.set_setting(KEY, &json).await.map_err(|e| {
        tracing::error!("keeping a planned restart: {e:#}");
        "server error".to_string()
    })?;
    Ok(planned)
}

/// Calls off the planned restart. Gives whether there was one.
pub async fn cancel(db: &Db) -> anyhow::Result<bool> {
    let had = planned(db).await?.is_some();
    db.delete_setting(KEY).await?;
    Ok(had)
}

/// The restart planned, if any. One whose time has passed is still given:
/// [`watch`] drops it at start.
pub async fn planned(db: &Db) -> anyhow::Result<Option<Planned>> {
    Ok(match db.setting(KEY).await? {
        Some(json) => match serde_json::from_str(&json) {
            Ok(planned) => Some(planned),
            Err(e) => {
                tracing::warn!("a planned restart that cannot be read is dropped: {e}");
                db.delete_setting(KEY).await?;
                None
            }
        },
        None => None,
    })
}

/// [`plan`], from the apps: tells everyone at once.
pub(crate) async fn plan_now(
    state: &AppState,
    seconds: u32,
    reason: Option<&str>,
) -> Result<Planned, String> {
    let planned = plan(&state.db, seconds, reason).await?;
    state.restart_now.notify_one();
    Ok(planned)
}

/// [`cancel`], from the apps: tells everyone at once.
pub(crate) async fn cancel_now(state: &AppState) -> Result<bool, String> {
    let had = cancel(&state.db).await.map_err(|e| {
        tracing::error!("calling off a planned restart: {e:#}");
        "server error".to_string()
    })?;
    state.restart_now.notify_one();
    Ok(had)
}

/// What a login is told while a restart is planned.
pub(crate) fn at_login(state: &AppState) -> Option<ServerMessage> {
    let planned = state.restart.lock().clone()?;
    Some(planned.message(now()))
}

/// Watches the plan for as long as the server runs: tells everyone when
/// one is made, changed or called off, and as its time comes closer, and
/// asks the server to stop when it is due. A plan whose time passed while
/// the server was not running is the restart it asked for, so it is
/// dropped.
pub(crate) async fn watch(state: AppState) {
    match planned(&state.db).await {
        Ok(Some(p)) if p.at <= now() => {
            if let Err(e) = state.db.delete_setting(KEY).await {
                tracing::error!("dropping a planned restart already past: {e:#}");
            }
        }
        Ok(_) => {}
        Err(e) => tracing::error!("reading a planned restart: {e:#}"),
    }
    // What everyone was last told: the plan, and how many seconds were
    // left then.
    let mut told: Option<(Planned, i64)> = None;
    loop {
        let current = match planned(&state.db).await {
            Ok(current) => current,
            Err(e) => {
                tracing::error!("reading a planned restart: {e:#}");
                told.as_ref().map(|(p, _)| p.clone())
            }
        };
        *state.restart.lock() = current.clone();
        let now = now();
        match (&current, &told) {
            (None, Some(_)) => {
                tracing::info!("the planned restart was called off");
                send_all(&state, &ServerMessage::RestartCancelled);
                told = None;
            }
            (Some(p), _) if told.as_ref().is_none_or(|(t, _)| t != p) => {
                tracing::info!(seconds = p.at - now, "a restart is planned");
                send_all(&state, &p.message(now));
                told = Some((p.clone(), p.at - now));
            }
            (Some(p), Some((_, left_then))) => {
                let left = p.at - now;
                if REMIND_AT.iter().any(|&r| left <= r && r < *left_then) && left > 0 {
                    send_all(&state, &p.message(now));
                    told = Some((p.clone(), left));
                }
            }
            _ => {}
        }
        if let Some(p) = &current
            && p.at <= now
        {
            if let Err(e) = state.db.delete_setting(KEY).await {
                tracing::error!("dropping the planned restart as it starts: {e:#}");
            }
            tracing::info!("restarting as planned");
            state.stop.planned.cancel();
            return;
        }
        let wait = current
            .as_ref()
            .map(|p| next_wake(p.at - now))
            .unwrap_or(CHECK_EVERY);
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = state.restart_now.notified() => {}
        }
    }
}

/// How long to sleep with `left` seconds to go: until the next reminder or
/// the restart itself, and no longer than [`CHECK_EVERY`].
fn next_wake(left: i64) -> Duration {
    let next = REMIND_AT
        .iter()
        .filter(|&&r| r < left)
        .map(|&r| left - r)
        .chain([left])
        .min()
        .unwrap_or(0)
        .max(0);
    Duration::from_secs(u64::try_from(next).unwrap_or(0)).min(CHECK_EVERY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_the_time_and_reason() {
        assert!(check(9, None).is_err());
        assert!(check(MAX_RESTART_PLAN_SECONDS + 1, None).is_err());
        assert_eq!(check(300, Some("  ")), Ok(None));
        assert_eq!(check(300, Some(" updating ")), Ok(Some("updating".into())));
        let long = "x".repeat(MAX_RESTART_REASON_CHARS + 1);
        assert!(check(300, Some(&long)).is_err());
    }

    #[test]
    fn wakes_for_each_reminder_and_the_restart() {
        assert_eq!(next_wake(605), Duration::from_secs(5));
        assert_eq!(next_wake(65), Duration::from_secs(5));
        assert_eq!(next_wake(12), Duration::from_secs(2));
        assert_eq!(next_wake(4), Duration::from_secs(4));
        assert_eq!(next_wake(3600), CHECK_EVERY);
        assert_eq!(next_wake(-3), Duration::ZERO);
    }

    #[test]
    fn tells_the_seconds_left() {
        let p = Planned {
            at: 1_000,
            reason: Some("updating".into()),
        };
        assert_eq!(
            p.message(700),
            ServerMessage::RestartPlanned {
                seconds: 300,
                reason: Some("updating".into())
            }
        );
        assert_eq!(
            p.message(2_000),
            ServerMessage::RestartPlanned {
                seconds: 0,
                reason: Some("updating".into())
            }
        );
    }
}
