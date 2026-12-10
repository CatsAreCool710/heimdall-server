//! What people do with their own account: sign up, change the password,
//! see and log out their devices, and invite others with server
//! invitations. The apps do it over their connection, and the web pages
//! call the same functions, so both follow one set of rules.

use heimdall_proto::{
    DeviceInfo, InviteLink, InviteRequest, MAX_INVITE_DAYS, MAX_INVITE_USES, ServerMessage,
    SignupMode,
};

use crate::db::{Account, AuthError, Db, NewAccount};
use crate::hub::ConnId;
use crate::{AppState, Config, admin};

/// A sign-up that went through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signed {
    /// The account is ready to log in with.
    Active(Account),
    /// It waits for an admin to approve it.
    Pending(Account),
}

/// Which part of a sign-up a problem is with, for a form to point at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignupField {
    Username,
    Password,
    Invite,
}

/// Why a sign-up did not go through.
#[derive(Debug, thiserror::Error)]
pub enum SignupError {
    #[error("sign-ups are closed on this server; ask an admin for an account or an invitation")]
    Closed,
    #[error("too many attempts; wait a minute and try again")]
    TooMany,
    /// What the person typed will not do; `field` says where, if anywhere.
    #[error("{message}")]
    Problem {
        field: Option<SignupField>,
        message: String,
    },
    #[error("server error")]
    Internal(anyhow::Error),
}

/// What someone signing up gives.
pub struct Signup<'a> {
    pub username: &'a str,
    pub password: &'a str,
    /// For the admins who approve sign-ups.
    pub note: &'a str,
    /// A server invitation's code: lets the account in at once whatever
    /// the sign-up setting.
    pub invite: Option<&'a str>,
}

/// Makes an account as the server's sign-up setting allows, or as a
/// server invitation does. `addr` is the client's address, counted toward
/// the same limit as logins. Admins hear of a sign-up that waits for them.
pub async fn signup(state: &AppState, addr: &str, s: &Signup<'_>) -> Result<Signed, SignupError> {
    if !state.limits.allow(addr) {
        return Err(SignupError::TooMany);
    }
    let mode = state
        .db
        .signup_mode()
        .await
        .map_err(SignupError::Internal)?;
    let invite = s.invite.map(str::trim).filter(|c| !c.is_empty());
    if mode == SignupMode::Closed && invite.is_none() {
        return Err(SignupError::Closed);
    }
    let problem = |field, message: String| SignupError::Problem {
        field,
        message: capitalize(&message),
    };
    let name = state
        .config
        .local_name(s.username)
        .map_err(|e| problem(Some(SignupField::Username), e))?;
    if invite.is_some_and(|c| !heimdall_proto::valid_invite_code(c)) {
        return Err(problem(
            Some(SignupField::Invite),
            AuthError::BadInvite.to_string(),
        ));
    }
    let kind = if invite.is_none() && mode == SignupMode::Approval {
        NewAccount::Pending {
            note: s.note.trim().to_string(),
        }
    } else {
        NewAccount::Active { admin: false }
    };
    let pending = matches!(kind, NewAccount::Pending { .. });
    let account = match state
        .db
        .create_account_invited(&name, s.password, kind, invite)
        .await
    {
        Ok(account) => account,
        Err(AuthError::Internal(e)) => return Err(SignupError::Internal(e)),
        Err(e) => {
            // The database only says "invalid"; its password rules all
            // start "passwords".
            let text = e.to_string();
            let field = match &e {
                AuthError::Invalid(_) if text.starts_with("passwords") => {
                    Some(SignupField::Password)
                }
                AuthError::Invalid(_) | AuthError::Taken(_) => Some(SignupField::Username),
                AuthError::BadInvite => Some(SignupField::Invite),
                _ => None,
            };
            return Err(problem(field, text));
        }
    };
    let logged = state.config.log_addr(addr, false);
    if pending {
        tracing::info!(user = %account.username, addr = logged, "sign-up request");
        admin::announce_signup(state, &account.username).await;
        Ok(Signed::Pending(account))
    } else {
        tracing::info!(user = %account.username, addr = logged, invited = invite.is_some(), "new account");
        Ok(Signed::Active(account))
    }
}

/// "the name is taken" as a sentence: "The name is taken."
pub fn capitalize(text: &str) -> String {
    let text = text.trim().trim_end_matches('.');
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect::<String>() + ".",
        None => String::new(),
    }
}

/// Why a password was not changed.
#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("too many attempts; wait a minute and try again")]
    TooMany,
    #[error("Your current password is not right.")]
    WrongCurrent,
    /// The new password will not do, or the account cannot log in.
    #[error("{0}")]
    Problem(String),
    #[error("server error")]
    Internal(anyhow::Error),
}

/// The connection a password change comes from, which stays logged in.
#[derive(Debug, Clone, Copy)]
pub struct ThisConnection {
    pub conn: ConnId,
    /// Its device token, which is kept with a new value.
    pub device_token: Option<i64>,
}

/// Changes an account's password after checking the current one, with
/// the limits a login has. Every other login of the account ends: its
/// browsers and devices are logged out and their connections closed. The
/// connection `this` stays, with its device token given a new value,
/// which is returned for the device to keep.
pub async fn change_password(
    state: &AppState,
    addr: &str,
    account: &Account,
    this: Option<ThisConnection>,
    current: &str,
    new: &str,
) -> Result<Option<String>, PasswordError> {
    if !state.limits.allow(addr) {
        return Err(PasswordError::TooMany);
    }
    let name = &account.username;
    if state.throttle.login_locked(name) {
        return Err(PasswordError::Problem(capitalize(
            &AuthError::Locked.to_string(),
        )));
    }
    match state.db.verify(name, current).await {
        Ok(_) => {}
        Err(AuthError::Internal(e)) => return Err(PasswordError::Internal(e)),
        Err(AuthError::BadCredentials) => {
            state.throttle.login_failed(name);
            tracing::warn!(addr = state.config.log_addr(addr, true), user = %name, "wrong current password");
            return Err(PasswordError::WrongCurrent);
        }
        Err(e) => return Err(PasswordError::Problem(capitalize(&e.to_string()))),
    }
    let keep = this.and_then(|t| t.device_token);
    let (generation, token) = match state.db.change_password(account.id, new, keep).await {
        Ok(done) => done,
        Err(AuthError::Internal(e)) => return Err(PasswordError::Internal(e)),
        Err(e) => return Err(PasswordError::Problem(capitalize(&e.to_string()))),
    };
    tracing::info!(user = %name, "changed password");
    let mut hub = state.hub.lock();
    let message = "Your password was changed. Log in again with the new one.";
    match this {
        Some(t) => {
            hub.set_auth_generation(t.conn, generation);
            hub.kick_others(account.id, t.conn, message);
        }
        None => hub.kick(name, message),
    }
    Ok(token)
}

/// An account's devices that stay logged in, newest first; `this` is the
/// device token of the one asking.
pub async fn devices(db: &Db, user_id: i64, this: Option<i64>) -> anyhow::Result<Vec<DeviceInfo>> {
    Ok(db
        .devices(user_id)
        .await?
        .into_iter()
        .map(|d| DeviceInfo {
            id: d.id,
            name: d.label,
            created_at: d.created_at,
            last_seen: d.last_used_at,
            this_device: Some(d.id) == this,
        })
        .collect())
}

/// Logs one of an account's devices out: its token, and with it its
/// certificate, go, and its connections end with `message`. False if it
/// was not one of the account's devices (or was logged out already).
pub async fn forget_device(
    state: &AppState,
    user_id: i64,
    device: i64,
    message: &str,
) -> anyhow::Result<bool> {
    let gone = state.db.revoke_device(user_id, device).await?;
    if gone {
        state.hub.lock().kick_device(user_id, device, message);
    }
    Ok(gone)
}

/// The link an invitation's code goes out in.
pub fn invite_link(config: &Config, code: &str) -> String {
    InviteLink {
        domain: config.domain.clone(),
        server: config.websocket_url.clone(),
        code: code.to_string(),
    }
    .to_string()
}

/// Who asks about invitations.
#[derive(Debug, Clone, Copy)]
pub struct Inviter {
    pub user_id: i64,
    /// A server admin, with admin rights on this login.
    pub admin: bool,
}

/// Answers an invitation request from an account: admins may make any
/// and see and withdraw all; others, if the config lets them, make
/// single-use ones up to a number, and see and withdraw their own. The
/// answer, or what to tell them.
pub async fn invite(
    state: &AppState,
    who: Inviter,
    request: InviteRequest,
) -> anyhow::Result<Result<ServerMessage, String>> {
    let rules = &state.config.invites;
    if !who.admin && !rules.members {
        return Ok(Err(
            "only this server's admins may invite people to it".into()
        ));
    }
    let mine = (!who.admin).then_some(who.user_id);
    match request {
        InviteRequest::Create { uses, days } => {
            let uses = uses.unwrap_or(1);
            let days = days.unwrap_or(rules.days);
            if !who.admin {
                if uses != 1 {
                    return Ok(Err("each invitation you make is for one person".into()));
                }
                if days > rules.days {
                    return Ok(Err(format!(
                        "your invitations can last at most {} days",
                        rules.days
                    )));
                }
                let waiting = state.db.invites(mine).await?.len();
                if waiting >= rules.per_member as usize {
                    return Ok(Err(format!(
                        "you already have {waiting} invitations waiting; withdraw one first"
                    )));
                }
            }
            if let Err(e) = check_invite(uses, days) {
                return Ok(Err(e));
            }
            let made = state
                .db
                .create_invite(Some(who.user_id), uses, days)
                .await?;
            Ok(Ok(ServerMessage::InviteCreated {
                link: invite_link(&state.config, &made.code),
                invite: made.info,
                code: made.code,
            }))
        }
        InviteRequest::List => Ok(Ok(ServerMessage::Invites {
            invites: state.db.invites(mine).await?,
        })),
        InviteRequest::Revoke { id } => {
            if !state.db.revoke_invite(id, mine).await? {
                return Ok(Err(format!("there is no invitation {id} to withdraw")));
            }
            Ok(Ok(ServerMessage::Invites {
                invites: state.db.invites(mine).await?,
            }))
        }
    }
}

fn check_invite(uses: u32, days: u32) -> Result<(), String> {
    if !(1..=MAX_INVITE_USES).contains(&uses) {
        return Err(format!(
            "an invitation is for 1 to {MAX_INVITE_USES} people"
        ));
    }
    if !(1..=MAX_INVITE_DAYS).contains(&days) {
        return Err(format!("an invitation lasts 1 to {MAX_INVITE_DAYS} days"));
    }
    Ok(())
}

/// A time as the command line shows it.
fn when(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

/// `heimdall-server invite create|list|revoke`: does it as the server
/// itself (an invitation from the command line has no maker) and returns
/// what to print. `config` gives the domain and default days.
pub async fn invite_command(
    db: &Db,
    config: &Config,
    request: InviteRequest,
) -> anyhow::Result<String> {
    match request {
        InviteRequest::Create { uses, days } => {
            let (uses, days) = (uses.unwrap_or(1), days.unwrap_or(config.invites.days));
            check_invite(uses, days).map_err(anyhow::Error::msg)?;
            let made = db.create_invite(None, uses, days).await?;
            let people = if uses == 1 {
                "one person".to_string()
            } else {
                format!("{uses} people")
            };
            Ok(format!(
                "Invitation {id} lets {people} sign up until {until}, whatever the sign-up setting. It is shown only now.\nCode: {code}\nLink: {link}",
                id = made.info.id,
                until = when(made.info.expires_at),
                code = made.code,
                link = invite_link(config, &made.code),
            ))
        }
        InviteRequest::List => {
            let invites = db.invites(None).await?;
            if invites.is_empty() {
                return Ok("No invitations are waiting.".into());
            }
            Ok(invites
                .iter()
                .map(|i| {
                    format!(
                        "Invitation {}: {} left, used {}, until {}, made by {}.",
                        i.id,
                        i.uses_left,
                        i.used,
                        when(i.expires_at),
                        i.by.as_deref().unwrap_or("the command line")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        InviteRequest::Revoke { id } => {
            if db.revoke_invite(id, None).await? {
                Ok(format!("Invitation {id} is withdrawn."))
            } else {
                anyhow::bail!("there is no invitation {id}")
            }
        }
    }
}
