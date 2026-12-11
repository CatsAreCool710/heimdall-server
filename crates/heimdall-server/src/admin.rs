//! Server administration, shared by the admin web page and the app.
//!
//! The server's staff each have a role ([`ServerRole`]), and each role may
//! do what the roles below it may ([`AdminRequest::needs`]). Moderators
//! handle reports, close channels and keep someone out of one. Admins
//! manage accounts too: which sign-up requests get in, which accounts are
//! bots, which are disabled, which channel names are blocked, and what
//! everyone is told. Owners also run the server itself: its settings
//! (`crate::settings`), its staff and restarts. That is all, by design.
//! Nothing here, or anywhere else in the server, lets staff read someone's
//! lists or hear what anyone said: the server never has that to give (see
//! `docs/privacy.md`). The only account data staff see is the name, its
//! role, and whether it is disabled, plus the note a person wrote with
//! their sign-up request, and what a reporter chose to copy into a report.

use heimdall_proto::{AdminRequest, ServerChannel, ServerMessage, ServerRole, SignupMode};

use crate::AppState;
use crate::db::Account;

/// What an admin request gave.
pub(crate) enum Answer {
    /// Nothing changed: the state is the answer.
    State,
    /// Done: a line for the one who asked.
    Done(String),
    /// The server's channels.
    Channels(Vec<ServerChannel>),
}

/// What someone without the role a request needs is told.
fn needs_words(role: ServerRole) -> &'static str {
    match role {
        ServerRole::Owner => "only the server's owners can do that",
        ServerRole::Admin => "only the server's admins and owners can do that",
        ServerRole::Moderator => "only the server's staff can do that",
    }
}

/// Carries out an admin request for `actor_id`. Returns what to answer the
/// one who asked, or an error to show them. After a change, call
/// [`broadcast_state`].
pub(crate) async fn apply(
    state: &AppState,
    actor_id: i64,
    request: AdminRequest,
) -> Result<Answer, String> {
    // Look the actor up again every time: their role may have changed
    // since they logged in.
    let actor = match state.db.account_by_id(actor_id).await {
        Ok(Some(a)) if a.role.is_some() && !a.disabled => a,
        Ok(_) => return Err(needs_words(ServerRole::Moderator).into()),
        Err(e) => {
            tracing::error!("admin check: {e:#}");
            return Err("server error".into());
        }
    };
    let needs = request.needs();
    if actor.role < Some(needs) {
        return Err(needs_words(needs).into());
    }
    let result = run(state, &actor, request).await;
    match &result {
        // What was done names accounts, so it is said at debug only:
        // info lines name nobody.
        Ok(Answer::Done(done)) => {
            tracing::info!("an admin request was carried out");
            tracing::debug!(admin = %actor.username, "{done}");
        }
        Ok(_) => {}
        Err(problem) => {
            tracing::info!("an admin request was refused");
            tracing::debug!(admin = %actor.username, "admin request refused: {problem}");
        }
    }
    result
}

async fn run(state: &AppState, actor: &Account, request: AdminRequest) -> Result<Answer, String> {
    let db = &state.db;
    let internal = |e: anyhow::Error| {
        tracing::error!("admin request: {e:#}");
        "server error".to_string()
    };
    let find = |name: String| async move {
        db.find_user(&name)
            .await
            .map_err(internal)?
            .ok_or_else(|| format!("there is no account called {name}"))
    };
    let channel = |room: String| async move {
        match db.channel_by_room(&room).await.map_err(internal)? {
            Some(_) => Ok(room),
            None => Err("there is no channel in that room".to_string()),
        }
    };
    Ok(Answer::Done(match request {
        AdminRequest::State => return Ok(Answer::State),
        AdminRequest::Channels => {
            let channels = db
                .server_channels(|room| state.rooms.lock().online(room))
                .await
                .map_err(internal)?;
            return Ok(Answer::Channels(channels));
        }
        AdminRequest::CloseChannel { room } => {
            if !crate::rooms::close_channel(state, &room)
                .await
                .map_err(internal)?
            {
                return Err("there is no channel in that room".into());
            }
            "The channel is closed: its room, history and rules are deleted.".to_string()
        }
        AdminRequest::RemoveFromChannel { room, name } => {
            let room = channel(room).await?;
            let account = find(name).await?;
            if account.id == actor.id {
                return Err("you cannot keep yourself out of a channel".into());
            }
            if !db
                .remove_from_channel(&room, account.id)
                .await
                .map_err(internal)?
            {
                return Err(format!(
                    "{} is kept out of that channel already",
                    account.username
                ));
            }
            let watches = state.rooms.lock().put_out(&room, account.id);
            for watch in watches {
                db.unwatch(&room, &watch).await.map_err(internal)?;
            }
            format!(
                "{} is kept out of that channel until allowed in again.",
                account.username
            )
        }
        AdminRequest::AllowInChannel { room, name } => {
            let account = find(name).await?;
            if !db
                .allow_in_channel(&room, account.id)
                .await
                .map_err(internal)?
            {
                return Err(format!(
                    "{} is not kept out of that channel",
                    account.username
                ));
            }
            format!("{} may open that channel again.", account.username)
        }
        AdminRequest::BlockName { name } => match db.block_name(&name).await.map_err(internal)? {
            Ok(true) => format!("Nobody can make a channel called {} now.", name.trim()),
            Ok(false) => return Err(format!("{} is blocked already", name.trim())),
            Err(problem) => return Err(problem),
        },
        AdminRequest::UnblockName { name } => {
            if !db.unblock_name(&name).await.map_err(internal)? {
                return Err(format!("{} is not blocked", name.trim()));
            }
            format!("A channel called {} can be made again.", name.trim())
        }
        AdminRequest::DismissReport { id } => {
            if !db.dismiss_report(id).await.map_err(internal)? {
                return Err("that report is gone already".into());
            }
            "The report is dismissed.".to_string()
        }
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
            if account.is_owner() {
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
        AdminRequest::SetRole { name, role } => {
            if role == Some(ServerRole::Owner) {
                return Err("owners are made on the server itself".into());
            }
            let account = find(name).await?;
            if account.is_owner() {
                return Err(format!(
                    "{} owns the server; an owner's role is changed only on the server itself",
                    account.username
                ));
            }
            if !db
                .set_role(&account.username, role)
                .await
                .map_err(internal)?
            {
                return Err(format!("there is no account called {}", account.username));
            }
            // Their connections hear at once, not at the next check.
            state.hub.lock().set_role_account(account.id, role);
            match role {
                Some(role) => format!(
                    "{} is now one of the server's {}s.",
                    account.username,
                    role.name()
                ),
                None => format!("{} is no longer on the server's staff.", account.username),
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

/// The state staff with `role` see: moderators get the settings, reports
/// and blocked names, admins and owners the accounts, sign-ups and bot
/// requests too.
pub(crate) async fn admin_state(
    state: &AppState,
    role: ServerRole,
) -> anyhow::Result<ServerMessage> {
    let (settings, reports, blocked_names) = tokio::try_join!(
        state.reload_settings(),
        state.db.reports(),
        state.db.blocked_names()
    )?;
    let (pending, accounts, bots) = if role >= ServerRole::Admin {
        tokio::try_join!(
            state.db.pending_signups(),
            state.db.account_list(),
            state.db.pending_bots()
        )?
    } else {
        Default::default()
    };
    Ok(ServerMessage::AdminState {
        pending,
        accounts,
        bots,
        settings,
        reports,
        blocked_names,
    })
}

/// Sends every member of staff who is online the state for their role.
pub(crate) async fn broadcast_state(state: &AppState) {
    let conns = state.hub.lock().staff_conns(ServerRole::Moderator);
    if conns.is_empty() {
        return;
    }
    let mut made: Vec<(bool, ServerMessage)> = Vec::new();
    for full in [false, true] {
        if !conns.iter().any(|(_, r)| (*r >= ServerRole::Admin) == full) {
            continue;
        }
        let role = if full {
            ServerRole::Admin
        } else {
            ServerRole::Moderator
        };
        match admin_state(state, role).await {
            Ok(msg) => made.push((full, msg)),
            Err(e) => {
                tracing::error!("admin state: {e:#}");
                return;
            }
        }
    }
    let mut hub = state.hub.lock();
    for (conn, role) in conns {
        if let Some((_, msg)) = made.iter().find(|(f, _)| *f == (role >= ServerRole::Admin)) {
            hub.send(conn, msg);
        }
    }
}

/// Tells online staff with at least role `least` something.
pub(crate) fn tell_staff(state: &AppState, least: ServerRole, message: String) {
    let mut hub = state.hub.lock();
    let notice = ServerMessage::Notice { message };
    for (conn, _) in hub.staff_conns(least) {
        hub.send(conn, &notice);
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
    tell_staff(
        state,
        ServerRole::Admin,
        format!("{name} asked to be marked as a bot."),
    );
}

/// Tells online admins that someone asked for an account.
pub(crate) async fn announce_signup(state: &AppState, name: &str) {
    tell_staff(
        state,
        ServerRole::Admin,
        format!("{name} asked for an account."),
    );
    broadcast_state(state).await;
}
