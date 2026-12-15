//! What people do with their own account: sign up, change the password
//! (both with OPAQUE: the password stays on their device), manage second
//! factors, see and log out their devices, and invite others with server
//! invitations. The apps do it over their connection, and the web pages
//! call the same functions, so both follow one set of rules.

use hermod_proto::{
    DeviceInfo, InviteLink, InviteRequest, MAX_INVITE_DAYS, MAX_INVITE_USES, SecurityEvent,
    SecurityRequest, ServerMessage, SignupMode,
};

use crate::auth::Step;
use crate::db::{Account, AuthError, Db, NewAccount};
use crate::hub::ConnId;
use crate::{AppState, Config, admin};

/// What sign-up says of a name that looks like an account's: not
/// which account.
const LOOKS_LIKE_ANOTHER: &str = "That name looks too much like the name of an account that already exists. Choose another name.";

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
    Invite,
}

/// Why a sign-up did not go through.
#[derive(Debug, thiserror::Error)]
pub enum SignupError {
    #[error("sign-ups are closed on this server; ask an Admin for an account or an invite")]
    Closed,
    #[error("Too many attempts. Wait a minute and try again.")]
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

/// What someone signing up gives, besides the OPAQUE messages that set
/// the password.
pub struct Signup<'a> {
    pub username: &'a str,
    /// For the admins who approve sign-ups.
    pub note: &'a str,
    /// A server invitation's code: lets the account in at once whatever
    /// the sign-up setting.
    pub invite: Option<&'a str>,
}

/// The first step of a sign-up, as the server's sign-up setting allows or
/// as a server invitation does: everything is checked (the name is free,
/// the invitation good) before the person's app spends time on the
/// password. `request` is the app's OPAQUE registration request. The
/// server's answer, and the id to finish with. `addr` is the client's
/// address, counted toward the same limit as logins.
pub async fn signup_start(
    state: &AppState,
    addr: &str,
    s: &Signup<'_>,
    request: &[u8],
) -> Result<(String, Vec<u8>), SignupError> {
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
    let name = crate::db::check_username(&name)
        .map_err(|e| problem(Some(SignupField::Username), e.to_string()))?;
    // The invitation before the name: where sign-up is closed, only
    // someone with a good invitation is told whether a name is taken.
    if let Some(code) = invite
        && (!hermod_proto::valid_invite_code(code)
            || !state
                .db
                .invite_valid(code)
                .await
                .map_err(SignupError::Internal)?)
    {
        return Err(problem(
            Some(SignupField::Invite),
            AuthError::BadInvite.to_string(),
        ));
    }
    if state
        .db
        .name_taken(&name)
        .await
        .map_err(SignupError::Internal)?
    {
        return Err(problem(
            Some(SignupField::Username),
            AuthError::Taken(name).to_string(),
        ));
    }
    // Or one that looks like it: Kirn for Kim, a Cyrillic letter for
    // a Latin one.
    if state
        .db
        .account_looks_like(&name)
        .await
        .map_err(SignupError::Internal)?
        .is_some()
    {
        return Err(problem(
            Some(SignupField::Username),
            LOOKS_LIKE_ANOTHER.to_string(),
        ));
    }
    let kind = if invite.is_none() && mode == SignupMode::Approval {
        NewAccount::Pending {
            note: s.note.trim().to_string(),
        }
    } else {
        NewAccount::Active { admin: false }
    };
    let response = hermod_opaque::registration_response(
        &state.auth.key,
        request,
        &crate::db::opaque_credential(&name),
    )
    .map_err(|_| problem(None, "Sign-up failed. Try again.".into()))?;
    let id = state
        .auth
        .put(Step::Signup {
            name,
            kind,
            invite: invite.map(str::to_string),
        })
        .map_err(|e| problem(None, e.to_string()))?;
    Ok((id, response))
}

/// The last step of a sign-up: the app's OPAQUE record for the password.
/// Makes the account; admins hear of a sign-up that waits for them.
pub async fn signup_finish(
    state: &AppState,
    addr: &str,
    id: &str,
    upload: &[u8],
) -> Result<Signed, SignupError> {
    let problem = |field, message: String| SignupError::Problem {
        field,
        message: capitalize(&message),
    };
    let Some(Step::Signup { name, kind, invite }) = state.auth.take(id) else {
        return Err(problem(None, AuthError::Expired.to_string()));
    };
    let record = hermod_opaque::registration_record(upload)
        .map_err(|_| problem(None, "Sign-up failed. Try again.".into()))?;
    let pending = matches!(kind, NewAccount::Pending { .. });
    let account = match state
        .db
        .create_account_with_record(
            &name,
            &record,
            kind,
            invite.as_deref(),
            // How the operator starts new accounts.
            state.config.federation.new_accounts == crate::config::NewAccounts::Local,
        )
        .await
    {
        Ok(account) => account,
        Err(AuthError::Internal(e)) => return Err(SignupError::Internal(e)),
        Err(e) => {
            let field = match &e {
                AuthError::Invalid(_) | AuthError::Taken(_) | AuthError::LooksLike(_) => {
                    Some(SignupField::Username)
                }
                AuthError::BadInvite => Some(SignupField::Invite),
                _ => None,
            };
            // Whoever signs up is not told which account the name looks
            // like: that would spell out an account's name, also one
            // that waits for approval or is local to this server.
            let text = match e {
                AuthError::LooksLike(_) => LOOKS_LIKE_ANOTHER.to_string(),
                e => e.to_string(),
            };
            return Err(problem(field, text));
        }
    };
    let logged = state.config.log_addr(addr, false);
    if pending {
        tracing::info!(
            user = crate::who!(&account.username),
            addr = logged,
            "sign-up request"
        );
        admin::announce_signup(state, &account.username).await;
        Ok(Signed::Pending(account))
    } else {
        tracing::info!(
            user = crate::who!(&account.username),
            addr = logged,
            invited = invite.is_some(),
            "new account"
        );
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
    #[error("Too many attempts. Wait a minute and try again.")]
    TooMany,
    #[error("Current password is wrong.")]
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

/// The first step of changing an account's password, with the limits a
/// login has: `login` is an OPAQUE login request with the current
/// password, `registration` a registration request for the new one. The
/// server's answers to both. The step waits under `key` (the caller's own,
/// such as one per connection), or under a new id, which is returned.
pub async fn change_password_start(
    state: &AppState,
    addr: &str,
    account: &Account,
    key: Option<&str>,
    login: &[u8],
    registration: &[u8],
) -> Result<(String, Vec<u8>, Vec<u8>), PasswordError> {
    if !state.limits.allow(addr) {
        return Err(PasswordError::TooMany);
    }
    let name = &account.username;
    if let Err(e) = state.throttle.login_try(name, addr) {
        return Err(PasswordError::Problem(capitalize(&e.to_string())));
    }
    let found = state
        .db
        .login_record(name)
        .await
        .map_err(PasswordError::Internal)?;
    let record = found.map(|f| f.record);
    let credential = crate::db::opaque_credential(name);
    // Counted now, as a login is, and taken back if the password is right.
    state.throttle.login_failed(name, addr);
    let invalid = |_| PasswordError::Problem("Password change failed. Try again.".into());
    let (server_login, login_response) =
        hermod_opaque::login_response(&state.auth.key, record.as_deref(), login, &credential)
            .map_err(invalid)?;
    let registration_response =
        hermod_opaque::registration_response(&state.auth.key, registration, &credential)
            .map_err(invalid)?;
    let step = Step::ChangePassword {
        user_id: account.id,
        login: server_login,
    };
    let id = match key {
        Some(key) => {
            state
                .auth
                .put_as(key, step)
                .map_err(|e| PasswordError::Problem(capitalize(&e.to_string())))?;
            key.to_string()
        }
        None => state
            .auth
            .put(step)
            .map_err(|e| PasswordError::Problem(capitalize(&e.to_string())))?,
    };
    Ok((id, login_response, registration_response))
}

/// The last step of changing an account's password: the login's last
/// message (proving the current password) and the new password's record.
/// Every other login of the account ends: its browsers and devices are
/// logged out and their connections closed. The connection `this` stays,
/// with its device token given a new value, which is returned for the
/// device to keep.
pub async fn change_password_finish(
    state: &AppState,
    addr: &str,
    account: &Account,
    this: Option<ThisConnection>,
    id: &str,
    finalization: &[u8],
    upload: &[u8],
) -> Result<Option<String>, PasswordError> {
    let name = &account.username;
    let Some(Step::ChangePassword { user_id, login }) = state.auth.take(id) else {
        return Err(PasswordError::Problem(capitalize(
            &AuthError::Expired.to_string(),
        )));
    };
    if user_id != account.id {
        return Err(PasswordError::Problem(capitalize(
            &AuthError::Expired.to_string(),
        )));
    }
    if login.finish(finalization).is_err() {
        tracing::warn!(
            user = crate::who!(&name),
            addr = state.config.log_addr(addr, true),
            "wrong current password"
        );
        return Err(PasswordError::WrongCurrent);
    }
    state.throttle.login_succeeded(name, addr);
    let record = hermod_opaque::registration_record(upload)
        .map_err(|_| PasswordError::Problem("Password change failed. Try again.".into()))?;
    let keep = this.and_then(|t| t.device_token);
    let (generation, token) = match state.db.change_password(account.id, &record, keep).await {
        Ok(done) => done,
        Err(AuthError::Internal(e)) => return Err(PasswordError::Internal(e)),
        Err(e) => return Err(PasswordError::Problem(capitalize(&e.to_string()))),
    };
    tracing::info!(user = crate::who!(&name), "changed password");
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

/// Answers a [`SecurityRequest`] from one of the account's own apps: the
/// events to send back, or what to tell them.
pub async fn security(
    state: &AppState,
    addr: &str,
    account: &Account,
    request: SecurityRequest,
) -> anyhow::Result<Result<Vec<SecurityEvent>, String>> {
    let status = |state: &AppState| {
        let id = account.id;
        let db = state.db.clone();
        async move {
            anyhow::Ok(SecurityEvent::Status {
                status: db.security_status(id).await?,
            })
        }
    };
    Ok(Ok(match request {
        SecurityRequest::Status => vec![status(state).await?],
        SecurityRequest::TotpStart => match state.totp_start(account).await {
            Ok(setup) => vec![SecurityEvent::TotpSetup {
                secret: setup.secret,
                uri: setup.uri,
            }],
            Err(e) if e.to_string().contains("already") => return Ok(Err(e.to_string())),
            Err(e) => return Err(e),
        },
        SecurityRequest::TotpConfirm { code } => match state.totp_confirm(account, &code).await? {
            Ok(codes) => {
                let mut events: Vec<SecurityEvent> = codes
                    .map(|codes| SecurityEvent::BackupCodes { codes })
                    .into_iter()
                    .collect();
                events.push(status(state).await?);
                events
            }
            Err(problem) => return Ok(Err(problem)),
        },
        SecurityRequest::TotpOff { code } => match state.totp_off(account, &code).await? {
            Ok(()) => vec![status(state).await?],
            Err(problem) => return Ok(Err(problem)),
        },
        SecurityRequest::NewBackupCodes { code } => {
            match state.new_backup_codes(account, &code).await? {
                Ok(codes) => vec![SecurityEvent::BackupCodes { codes }, status(state).await?],
                Err(problem) => return Ok(Err(problem)),
            }
        }
        SecurityRequest::RemovePasskey { id } => {
            if !state.db.remove_passkey(account.id, id).await? {
                return Ok(Err("That passkey was already removed.".into()));
            }
            tracing::info!(user = crate::who!(&account.username), "removed a passkey");
            vec![status(state).await?]
        }
        SecurityRequest::ApproveBrowser { code } => {
            match state.approve_browser(addr, account.id, &code).await {
                Ok(true) => {
                    tracing::info!(
                        user = crate::who!(&account.username),
                        "approved a browser login"
                    );
                    vec![SecurityEvent::BrowserApproved]
                }
                Ok(false) => {
                    return Ok(Err(
                        "No browser is waiting with that code. Check it, or start again on the login page.".into(),
                    ));
                }
                Err(AuthError::Internal(e)) => return Err(e),
                Err(e) => return Ok(Err(e.to_string())),
            }
        }
    }))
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
            key_device: d.key_device,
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
    let rules = state.settings().invites;
    if !who.admin && !rules.members {
        return Ok(Err("Only Admins can create invites on this server.".into()));
    }
    let mine = (!who.admin).then_some(who.user_id);
    match request {
        InviteRequest::Create { uses, days } => {
            let uses = uses.unwrap_or(1);
            let days = days.unwrap_or(rules.days);
            if !who.admin {
                if uses != 1 {
                    return Ok(Err("Each invite you create is for one person.".into()));
                }
                if days > rules.days {
                    return Ok(Err(format!(
                        "Your invites can last at most {} days.",
                        rules.days
                    )));
                }
                let waiting = state.db.invites(mine).await?.len();
                if waiting >= rules.per_member as usize {
                    return Ok(Err(format!(
                        "You already have {waiting} unused invites. Revoke one first."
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
                return Ok(Err(format!("There is no invite {id}.")));
            }
            Ok(Ok(ServerMessage::Invites {
                invites: state.db.invites(mine).await?,
            }))
        }
    }
}

fn check_invite(uses: u32, days: u32) -> Result<(), String> {
    if !(1..=MAX_INVITE_USES).contains(&uses) {
        return Err(format!("An invite is for 1 to {MAX_INVITE_USES} people."));
    }
    if !(1..=MAX_INVITE_DAYS).contains(&days) {
        return Err(format!("An invite lasts 1 to {MAX_INVITE_DAYS} days."));
    }
    Ok(())
}

pub use crate::clock::when;

/// `hermod-server invite create|list|revoke`: does it as the server
/// itself (an invitation from the command line has no maker) and returns
/// what to print. `config` gives the domain and default days.
pub async fn invite_command(
    db: &Db,
    config: &Config,
    request: InviteRequest,
) -> anyhow::Result<String> {
    match request {
        InviteRequest::Create { uses, days } => {
            let first = crate::settings::load(db, config).await?.invites.days;
            let (uses, days) = (uses.unwrap_or(1), days.unwrap_or(first));
            check_invite(uses, days).map_err(anyhow::Error::msg)?;
            let made = db.create_invite(None, uses, days).await?;
            let people = if uses == 1 {
                "one person".to_string()
            } else {
                format!("{uses} people")
            };
            Ok(format!(
                "Invite {id}: {people} can sign up until {until}, even if sign-ups are closed. Save it now; it is not shown again.\nCode: {code}\nLink: {link}",
                id = made.info.id,
                until = when(made.info.expires_at),
                code = made.code,
                link = invite_link(config, &made.code),
            ))
        }
        InviteRequest::List => {
            let invites = db.invites(None).await?;
            if invites.is_empty() {
                return Ok("No unused invites.".into());
            }
            Ok(invites
                .iter()
                .map(|i| {
                    format!(
                        "Invite {}: {} uses left, {} used, expires {}, created by {}.",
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
                Ok(format!("Invite {id} revoked."))
            } else {
                anyhow::bail!("There is no invite {id}.")
            }
        }
    }
}
