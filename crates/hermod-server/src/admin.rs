//! Server administration, shared by the admin web page and the app.
//!
//! The server's staff each have a role ([`ServerRole`]), and each role may
//! do what the roles below it may ([`AdminRequest::needs`]). Moderators
//! handle reports and act on public channels or a reported channel. Admins
//! manage accounts too: which sign-up requests get in, which accounts are
//! bots, which are disabled, which channel names are blocked, and what
//! everyone is told. Owners also run the server itself: its settings
//! (`crate::settings`), its staff and restarts. That is all, by design.
//! Nothing here, or anywhere else in the server, lets staff read someone's
//! lists or hear what anyone said: the server never has that to give (see
//! `docs/privacy.md`). The only account data staff see is the name, its
//! role, and whether it is disabled, plus the note a person wrote with
//! their sign-up request, and what a reporter chose to copy into a report.

use hermod_proto::{AdminRequest, ServerChannel, ServerMessage, ServerRole, SignupMode};

use crate::AppState;
use crate::db::Account;

/// What an admin request gave.
pub(crate) enum Answer {
    /// Nothing changed: the state is the answer.
    State,
    /// Done: a line for the one who asked.
    Done(String),
    Review(Box<ServerMessage>),
    Deleted(String, Box<ServerMessage>),
    Detail(Box<hermod_proto::CaseDetail>),
    /// Hosted public channels.
    Channels(Vec<ServerChannel>),
    /// The server took a pairing ticket by its hash.
    PairTicket {
        hash: Vec<u8>,
        expires_at: u64,
    },
}

/// What someone without the role a request needs is told.
fn needs_words(role: ServerRole) -> &'static str {
    match role {
        ServerRole::Owner => "Only server Owners can do that.",
        ServerRole::Admin => "Only server Admins and Owners can do that.",
        ServerRole::Moderator => "Only server staff can do that.",
    }
}

/// Carries out an admin request for `actor_id`. Returns what to answer the
/// one who asked, or an error to show them. After a change, call
/// [`broadcast_state`].
pub(crate) async fn apply(
    state: &AppState,
    actor_id: i64,
    request: AdminRequest,
    login: Option<hermod_proto::binding::Id>,
) -> Result<Answer, String> {
    // Look the actor up again every time: their role may have changed
    // since they logged in, or they may be suspended.
    let now = crate::history::now();
    let actor = match state.db.account_by_id(actor_id).await {
        Ok(Some(a)) if a.role.is_some() && !a.disabled && a.suspension(now).is_none() => a,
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
    let result = run(state, &actor, request, login).await;
    match &result {
        Ok(Answer::Done(_)) => tracing::info!("an admin request was carried out"),
        Ok(_) => {}
        Err(_) => tracing::info!("an admin request was refused"),
    }
    result
}

/// Refuses staff member `actor` a report that is not theirs to resolve,
/// delete or pass on ([`crate::reports::may_handle`]). A report that
/// does not exist is left to the caller to say.
async fn may_handle(state: &AppState, actor: &Account, id: &str) -> Result<(), String> {
    let failed = |e: anyhow::Error| {
        tracing::error!("admin request: {e:#}");
        "server error".to_string()
    };
    let Some(kept) = state.db.report(id).await.map_err(failed)? else {
        return Ok(());
    };
    crate::reports::check_case(&state.db, actor, &kept, &state.config.domain)
        .await
        .map_err(failed)?
}

async fn run(
    state: &AppState,
    actor: &Account,
    request: AdminRequest,
    login: Option<hermod_proto::binding::Id>,
) -> Result<Answer, String> {
    let db = &state.db;
    let internal = |e: anyhow::Error| {
        tracing::error!("admin request: {e:#}");
        "server error".to_string()
    };
    let find = |name: String| async move {
        db.find_user(&name)
            .await
            .map_err(internal)?
            .ok_or_else(|| format!("No account named {name}."))
    };
    let by = || crate::actions::By {
        actor: Some(actor),
        domain: &state.config.domain,
    };
    Ok(Answer::Done(match request {
        AdminRequest::ReviewClosure { .. } | AdminRequest::FinalClosure { .. } => {
            let Some(login) = login else {
                return Err("Review the account before closing it.".into());
            };
            let _publishing = state.account_changes.lock().await;
            return db
                .staff_closure(state, actor, login, &request)
                .await
                .map_err(|_| "The closure could not be verified. Nothing changed.".to_string())?
                .ok_or_else(|| {
                    "That account closure is unavailable. Review the account again.".into()
                });
        }
        AdminRequest::State => return Ok(Answer::State),
        AdminRequest::PublicChannels => {
            let channels = db
                .server_channels(|room| state.rooms.lock().online(room))
                .await
                .map_err(internal)?;
            return Ok(Answer::Channels(channels));
        }
        AdminRequest::CaseDetail { id } => {
            let Some(kept) = db.report(&id).await.map_err(internal)? else {
                return Err("That report is unavailable.".into());
            };
            let domain = &state.config.domain;
            crate::reports::check_case(db, actor, &kept, domain)
                .await
                .map_err(internal)??;
            let who = format!("{}@{}", actor.username, domain);
            let controls = db.case_controls(&id, &who).await.map_err(internal)?;
            let mut detail = kept.report.detail(domain, controls.as_ref().map(|v| v.0));
            if let Some((_, holds)) = controls {
                detail.suspensions = holds;
            }
            db.audit(
                &who,
                crate::reports::did::READ,
                kept.report.about.name(),
                Some(&id),
                "",
            )
            .await
            .map_err(internal)?;
            return Ok(Answer::Detail(Box::new(detail)));
        }
        AdminRequest::PublicChannelAction { .. }
        | AdminRequest::ReportChannelAction { .. }
        | AdminRequest::SetChannelMembers { .. } => {
            let message = db
                .control_channel(state, actor, &request)
                .await
                .map_err(internal)??;
            if let AdminRequest::PublicChannelAction {
                operation,
                change: hermod_proto::ChannelAction::Delete { .. },
                ..
            } = &request
                && let Some(receipt) = db
                    .deletion_receipt(
                        operation,
                        &format!("{}@{}", actor.username, state.config.domain),
                    )
                    .await
                    .map_err(internal)?
            {
                return Ok(Answer::Deleted(message, Box::new(receipt)));
            }
            message
        }
        AdminRequest::BlockName { .. } | AdminRequest::UnblockName { .. } => db
            .name_control(actor, &state.config.domain, &request)
            .await
            .map_err(internal)??,
        AdminRequest::ResolveReport { id, outcome } => {
            may_handle(state, actor, &id).await?;
            let by = format!("{}@{}", actor.username, state.config.domain);
            crate::reports::resolve(state, &by, &id, outcome)
                .await
                .map_err(internal)??
        }
        AdminRequest::DeleteReport { id } => {
            let Some(kept) = db.report(&id).await.map_err(internal)? else {
                return Err(format!("There is no report {id}."));
            };
            may_handle(state, actor, &id).await?;
            db.delete_report(&id).await.map_err(internal)?;
            let by = format!("{}@{}", actor.username, state.config.domain);
            db.audit(
                &by,
                crate::reports::did::DELETED,
                kept.report.about.name(),
                Some(&id),
                "",
            )
            .await
            .map_err(internal)?;
            format!("Report {id} is deleted.")
        }
        AdminRequest::ForwardReport { id } => {
            let Some(federation) = &state.federation else {
                return Err(
                    "Federation is off on this server, so a report cannot be passed on.".into(),
                );
            };
            may_handle(state, actor, &id).await?;
            let by = format!("{}@{}", actor.username, state.config.domain);
            federation
                .forward_report(&id, &by)
                .await
                .map_err(internal)??
        }
        AdminRequest::Warn { name, text, report } => {
            let done = crate::actions::warn(db, by(), &name, &text, report.as_deref())
                .await
                .map_err(internal)??;
            crate::actions::tell_warnings(state).await;
            done
        }
        AdminRequest::Suspend {
            name,
            seconds,
            reason,
            report,
        } => {
            let done = crate::actions::suspend(
                db,
                &state.config,
                by(),
                &name,
                seconds,
                &reason,
                report.as_deref(),
            )
            .await
            .map_err(internal)??;
            crate::actions::enforce(state).await.map_err(internal)?;
            done
        }
        AdminRequest::Unsuspend { name } => {
            crate::actions::unsuspend(db, &state.config, by(), &name)
                .await
                .map_err(internal)??
        }
        AdminRequest::Restrict {
            name,
            reason,
            report,
        } => {
            let done = crate::actions::restrict(db, by(), &name, &reason, report.as_deref())
                .await
                .map_err(internal)??;
            crate::actions::enforce(state).await.map_err(internal)?;
            done
        }
        AdminRequest::Unrestrict { name } => crate::actions::unrestrict(db, by(), &name)
            .await
            .map_err(internal)??,
        AdminRequest::SetLocalAccount { name, local } => {
            let done = crate::actions::set_local(db, by(), &name, local)
                .await
                .map_err(internal)??;
            // Its devices are told, and its rooms that other servers
            // reach are closed.
            crate::actions::enforce(state).await.map_err(internal)?;
            done
        }
        AdminRequest::PairTicket { hash, expires_in } => {
            if state.federation.is_none() {
                return Err(
                    "Federation is off on this server, so it cannot be paired with another server."
                        .into(),
                );
            }
            let by = format!("{}@{}", actor.username, state.config.domain);
            let (_, expires_at) =
                crate::federation::keep_ticket(db, &state.config.domain, &by, &hash, expires_in)
                    .await
                    .map_err(internal)??;
            return Ok(Answer::PairTicket {
                hash,
                expires_at: u64::try_from(expires_at).unwrap_or(0),
            });
        }
        AdminRequest::SetPrivateChannels { name, most } => {
            crate::actions::set_private_channels(db, by(), &name, most)
                .await
                .map_err(internal)??
        }
        AdminRequest::Approve { name } => {
            if !db.approve_signup(&name).await.map_err(internal)? {
                return Err(format!("No sign-up request from {name}."));
            }
            format!("Approved {name}.")
        }
        AdminRequest::Reject { name } => {
            if !db.reject_signup(&name).await.map_err(internal)? {
                return Err(format!("No sign-up request from {name}."));
            }
            format!("Rejected {name}.")
        }
        AdminRequest::ApproveBot { name } => {
            let id = db
                .approve_bot(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("{name} has not asked for the bot label."))?;
            tell_bot_state(state, id).await;
            format!("{name} now has the bot label.")
        }
        AdminRequest::RejectBot { name } => {
            let id = db
                .reject_bot(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| {
                    format!("{name} does not have the bot label and has not asked for it.")
                })?;
            tell_bot_state(state, id).await;
            format!("{name} does not have the bot label.")
        }
        AdminRequest::Disable { name } => {
            let _publishing = state.account_changes.lock().await;
            let account = db
                .find_user(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("No account named {name}."))?;
            if account.id == actor.id {
                return Err("You cannot disable your own account.".into());
            }
            if account.is_owner() {
                return Err(format!(
                    "{name} is a server Owner. Owners can only be disabled from the server's command line."
                ));
            }
            crate::actions::below(actor, &account)?;
            let admin = format!("{}@{}", actor.username, state.config.domain);
            db.set_disabled(
                crate::db::RestrictionBy {
                    config: &state.config,
                    actor: &admin,
                    report: None,
                },
                &account.username,
                true,
            )
            .await
            .map_err(internal)?;
            crate::actions::empty_suspended(state)
                .await
                .map_err(internal)?;
            db.revoke_all_tokens(account.id).await.map_err(internal)?;
            state
                .hub
                .lock()
                .kick(&account.username, "An Admin disabled your account.");
            format!("Disabled {}.", account.username)
        }
        AdminRequest::Enable { name } => {
            let _publishing = state.account_changes.lock().await;
            let account = db
                .find_user(&name)
                .await
                .map_err(internal)?
                .ok_or_else(|| format!("No account named {name}."))?;
            if account.id == actor.id {
                return Err("You cannot enable your own account.".into());
            }
            if account.is_owner() {
                return Err(format!(
                    "{name} is a server Owner. Owners can only be enabled from the server's command line."
                ));
            }
            crate::actions::below(actor, &account)?;
            let admin = format!("{}@{}", actor.username, state.config.domain);
            db.set_disabled(
                crate::db::RestrictionBy {
                    config: &state.config,
                    actor: &admin,
                    report: None,
                },
                &account.username,
                false,
            )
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
                "Message of the day cleared.".to_string()
            } else {
                "Message of the day set.".to_string()
            }
        }
        AdminRequest::PlanRestart { seconds, reason } => {
            crate::restart::plan_now(state, seconds, reason.as_deref()).await?;
            format!(
                "Restart scheduled in {}. Everyone is warned now and again as it gets closer.",
                hermod_proto::duration_words(seconds)
            )
        }
        AdminRequest::SetSettings { change } => {
            let before = state.reload_settings().await.map_err(internal)?;
            let after = before.changed(&change)?;
            crate::settings::save(db, &change, &after)
                .await
                .map_err(internal)?;
            *state.settings.write() = after.clone();
            if (
                before.talk_seconds,
                before.voice_quality,
                before.voice_packet_ms,
            ) != (
                after.talk_seconds,
                after.voice_quality,
                after.voice_packet_ms,
            ) {
                state.rooms.lock().limits_changed(
                    state.max_talk(),
                    after.voice_quality,
                    after.voice_packet_ms,
                );
            }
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
                return Err("Owners can only be made from the server's command line.".into());
            }
            let account = find(name).await?;
            if account.is_owner() {
                return Err(format!(
                    "{} is a server Owner. An Owner's role can only be changed from the server's command line.",
                    account.username
                ));
            }
            if !db
                .set_role(&account.username, role)
                .await
                .map_err(internal)?
            {
                return Err(format!("No account named {}.", account.username));
            }
            // Their connections hear at once, not at the next check.
            state.hub.lock().set_role_account(account.id, role);
            match role {
                Some(role) => format!(
                    "{} is now one of the server's {}s.",
                    account.username,
                    crate::db::role_word(role)
                ),
                None => format!("{} no longer has a server role.", account.username),
            }
        }
        AdminRequest::CancelRestart => {
            if crate::restart::cancel_now(state).await? {
                "Planned restart canceled.".to_string()
            } else {
                return Err("No restart is scheduled.".into());
            }
        }
    }))
}

pub fn describe(mode: SignupMode) -> &'static str {
    match mode {
        SignupMode::Closed => "closed: only Admins create accounts, or people with an invite",
        SignupMode::Approval => "by approval: anyone can ask, and an Admin approves",
        SignupMode::Open => "open: anyone can sign up",
    }
}

/// The state staff with `role` see: moderators get the settings, reports
/// and blocked names, admins and owners the accounts, sign-ups and bot
/// requests too. `viewer` is the name of the account it is for, which
/// is not sent the reports about itself: a report names its reporter.
/// An empty name leaves none out.
pub(crate) async fn admin_state(
    state: &AppState,
    role: ServerRole,
    viewer: &str,
) -> anyhow::Result<ServerMessage> {
    let (settings, open, blocked_names) = tokio::try_join!(
        state.reload_settings(),
        state.db.reports(false),
        state.db.blocked_names()
    )?;
    let domain = &state.config.domain;
    let Some(actor) = state.db.find_user(viewer).await? else {
        anyhow::bail!("staff account unavailable")
    };
    anyhow::ensure!(
        actor.role == Some(role)
            && !actor.disabled
            && actor.suspension(crate::history::now()).is_none(),
        "staff account unavailable"
    );
    let mut summaries = Vec::new();
    for kept in open {
        if crate::reports::check_case(&state.db, &actor, &kept, domain)
            .await?
            .is_ok()
        {
            summaries.push(kept.report.summary());
        }
    }
    let (reports, more_reports) = that_fit(summaries.into_iter());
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
        more_reports,
        blocked_names,
    })
}

/// The bytes of reports one `admin_state` carries: well under a frame,
/// with room for the accounts and sign-ups beside them.
const REPORTS_BUDGET: usize = 256 * 1024;

/// The open reports that fit in one message, oldest first, and how
/// many are left out. One too large to fit is left out, and the ones
/// after it still go.
fn that_fit(
    open: impl Iterator<Item = hermod_proto::CaseSummary>,
) -> (Vec<hermod_proto::CaseSummary>, u32) {
    let mut left = REPORTS_BUDGET;
    let mut fit = Vec::new();
    let mut more = 0u32;
    for report in open {
        let size = serde_json::to_vec(&report).map_or(usize::MAX, |json| json.len());
        if size <= left {
            left -= size;
            fit.push(report);
        } else {
            more += 1;
        }
    }
    (fit, more)
}

/// Sends every member of staff who is online the state for their role.
pub(crate) async fn broadcast_state(state: &AppState) {
    let conns = state.hub.lock().staff_conns(ServerRole::Moderator);
    for (conn, role) in conns {
        let Some(name) = state.hub.lock().name_of(conn) else {
            continue;
        };
        if let Ok(message) = admin_state(state, role, &name).await {
            let mut hub = state.hub.lock();
            if hub.name_of(conn).as_ref() == Some(&name)
                && hub.staff_conns(role).contains(&(conn, role))
            {
                hub.send(conn, &message);
            }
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

/// Even a notice that a case exists goes only to eligible reviewers.
pub(crate) async fn tell_staff_of_report(state: &AppState, id: &str, message: String) {
    let Ok(Some(kept)) = state.db.report(id).await else {
        return;
    };
    let conns = state.hub.lock().staff_conns(ServerRole::Moderator);
    let notice = ServerMessage::Notice { message };
    for (conn, role) in conns {
        let Some(name) = state.hub.lock().name_of(conn) else {
            continue;
        };
        let Ok(Some(actor)) = state.db.find_user(&name).await else {
            continue;
        };
        if matches!(
            crate::reports::check_case(&state.db, &actor, &kept, &state.config.domain).await,
            Ok(Ok(()))
        ) {
            let mut hub = state.hub.lock();
            if hub.name_of(conn).as_ref() == Some(&name)
                && hub.staff_conns(role).contains(&(conn, role))
            {
                hub.send(conn, &notice);
            }
        }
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
