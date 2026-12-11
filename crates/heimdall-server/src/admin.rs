//! Server administration, shared by the admin web page and the app.
//!
//! Admins manage accounts: which sign-up requests get in, which accounts
//! are bots, which are disabled, and what everyone is told. Owners, admins
//! too, also run the server itself: its settings (`crate::settings`), its
//! admins and restarts. That is all, by design. Nothing here, or
//! anywhere else in the server, lets an admin read someone's lists or hear
//! what anyone said: the server never has that to give (see
//! `docs/privacy.md`). The only
//! account data admins see is the name, whether it is an admin, and whether
//! it is disabled, plus the note a person wrote with their sign-up request.

use heimdall_proto::{AdminRequest, ServerMessage, SignupMode};

use crate::AppState;
use crate::db::Account;

/// Carries out an admin request for `actor_id`. Returns a line for the
/// admin on success (none for a plain `State` request), or an error to
/// show them. After a change, call [`broadcast_state`].
pub(crate) async fn apply(
    state: &AppState,
    actor_id: i64,
    request: AdminRequest,
) -> Result<Option<String>, String> {
    // Look the actor up again every time: admin rights may have been taken
    // away since they logged in.
    let actor = match state.db.account_by_id(actor_id).await {
        Ok(Some(a)) if a.admin && !a.disabled => a,
        Ok(_) => return Err("only admins can do that".into()),
        Err(e) => {
            tracing::error!("admin check: {e:#}");
            return Err("server error".into());
        }
    };
    if request.owner_only() && !actor.owner {
        return Err("only the server's owners can do that".into());
    }
    let result = run(state, &actor, request).await;
    match &result {
        // What was done names accounts, so it is said at debug only:
        // info lines name nobody.
        Ok(Some(done)) => {
            tracing::info!("an admin request was carried out");
            tracing::debug!(admin = %actor.username, "{done}");
        }
        Ok(None) => {}
        Err(problem) => {
            tracing::info!("an admin request was refused");
            tracing::debug!(admin = %actor.username, "admin request refused: {problem}");
        }
    }
    result
}

async fn run(
    state: &AppState,
    actor: &Account,
    request: AdminRequest,
) -> Result<Option<String>, String> {
    let db = &state.db;
    let internal = |e: anyhow::Error| {
        tracing::error!("admin request: {e:#}");
        "server error".to_string()
    };
    Ok(Some(match request {
        AdminRequest::State => return Ok(None),
        AdminRequest::Approve { name } => {
            if !db.approve_signup(&name).await.map_err(internal)? {
                return Err(format!("no sign-up from {name} is waiting"));
            }
            format!("Approved {name}.")
        }
        AdminRequest::Reject { name } => {
            if !db.reject_signup(&name).await.map_err(internal)? {
                return Err(format!("no sign-up from {name} is waiting"));
            }
            format!("Turned {name} away.")
        }
        AdminRequest::ApproveBot { name } => {
            let id = db
                .approve_bot(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("{name} has not asked to be a bot"))?;
            tell_bot_state(state, id).await;
            format!("{name} is marked as a bot.")
        }
        AdminRequest::RejectBot { name } => {
            let id = db
                .reject_bot(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("{name} is not a bot and has not asked to be"))?;
            tell_bot_state(state, id).await;
            format!("{name} is not marked as a bot.")
        }
        AdminRequest::Disable { name } => {
            let account = db
                .find_user(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("there is no account called {name}"))?;
            if account.id == actor.id {
                return Err("you cannot disable your own account".into());
            }
            if account.owner {
                return Err(format!(
                    "{name} owns the server; an owner is disabled only on the server itself"
                ));
            }
            db.set_disabled(&account.username, true)
                .await
                .map_err(internal)?;
            db.revoke_all_tokens(account.id).await.map_err(internal)?;
            // Its devices are logged out, and vanish from the directory,
            // so the others in its conversations take them out.
            state
                .hub
                .lock()
                .kick(&account.username, "An admin disabled your account.");
            format!("Disabled {}.", account.username)
        }
        AdminRequest::Enable { name } => {
            let account = db
                .find_user(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("there is no account called {name}"))?;
            db.set_disabled(&account.username, false)
                .await
                .map_err(internal)?;
            format!("Enabled {}.", account.username)
        }
        AdminRequest::Announce { text } => {
            crate::history::announce(state, &text).await?;
            "Announcement sent.".to_string()
        }
        AdminRequest::SetMotd { motd } => {
            let cleared = motd.as_deref().is_none_or(|m| m.trim().is_empty());
            crate::history::set_motd(state, motd.as_deref()).await?;
            if cleared {
                "The message of the day is cleared.".to_string()
            } else {
                "The message of the day is set.".to_string()
            }
        }
        AdminRequest::PlanRestart { seconds, reason } => {
            crate::restart::plan_now(state, seconds, reason.as_deref()).await?;
            format!(
                "The server restarts in {}. Everyone is told now and as it comes closer.",
                heimdall_proto::duration_words(seconds)
            )
        }
        AdminRequest::SetSettings { change } => {
            let before = state.reload_settings().await.map_err(internal)?;
            let after = before.changed(&change)?;
            crate::settings::save(db, &change, &after)
                .await
                .map_err(internal)?;
            *state.settings.write() = after.clone();
            if before.name != after.name {
                crate::history::send_all(
                    state,
                    &ServerMessage::ServerName {
                        name: after.name.clone(),
                    },
                );
            }
            crate::settings::describe(&before, &after)
        }
        AdminRequest::SetAdmin { name, admin } => {
            let account = db
                .find_user(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("there is no account called {name}"))?;
            if account.owner {
                return Err(format!(
                    "{name} owns the server, and stays an admin while they do"
                ));
            }
            db.set_admin(&account.username, admin)
                .await
                .map_err(internal)?;
            // Their connections hear at once, not at the next check.
            state.hub.lock().set_admin_account(account.id, admin, false);
            if admin {
                format!("{} is now an admin.", account.username)
            } else {
                format!("{} is no longer an admin.", account.username)
            }
        }
        AdminRequest::CancelRestart => {
            if crate::restart::cancel_now(state).await? {
                "The planned restart is called off.".to_string()
            } else {
                return Err("no restart is planned".into());
            }
        }
    }))
}

pub fn describe(mode: SignupMode) -> &'static str {
    match mode {
        SignupMode::Closed => "closed: only admins make accounts",
        SignupMode::Approval => "by approval: anyone may ask, an admin lets them in",
        SignupMode::Open => "open: anyone may sign up",
    }
}

/// The state admins see.
pub(crate) async fn admin_state(state: &AppState) -> anyhow::Result<ServerMessage> {
    let (settings, pending, accounts, bots) = tokio::try_join!(
        state.reload_settings(),
        state.db.pending_signups(),
        state.db.account_list(),
        state.db.pending_bots()
    )?;
    Ok(ServerMessage::AdminState {
        pending,
        accounts,
        bots,
        settings,
    })
}

/// Sends the current state to every admin who is online.
pub(crate) async fn broadcast_state(state: &AppState) {
    match admin_state(state).await {
        Ok(msg) => {
            let mut hub = state.hub.lock();
            for conn in hub.admin_conns() {
                hub.send(conn, &msg);
            }
        }
        Err(e) => tracing::error!("admin state: {e:#}"),
    }
}

/// Tells an account's devices whether it is marked as a bot.
pub(crate) async fn tell_bot_state(state: &AppState, user_id: i64) {
    match state.db.bot_state(user_id).await {
        Ok((bot, pending)) => {
            state
                .hub
                .lock()
                .send_account(user_id, None, &ServerMessage::BotState { bot, pending })
        }
        Err(e) => tracing::error!("bot state: {e:#}"),
    }
}

/// Tells online admins that an account asked to be marked as a bot.
pub(crate) fn announce_bot_request(state: &AppState, name: &str) {
    let mut hub = state.hub.lock();
    let notice = ServerMessage::Notice {
        message: format!("{name} asked to be marked as a bot."),
    };
    for conn in hub.admin_conns() {
        hub.send(conn, &notice);
    }
}

/// Tells online admins that someone asked for an account.
pub(crate) async fn announce_signup(state: &AppState, name: &str) {
    {
        let mut hub = state.hub.lock();
        let notice = ServerMessage::Notice {
            message: format!("{name} asked for an account."),
        };
        for conn in hub.admin_conns() {
            hub.send(conn, &notice);
        }
    }
    broadcast_state(state).await;
}
