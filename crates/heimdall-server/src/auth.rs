//! Logging in: OPAQUE password logins (RFC 9807, through heimdall-opaque),
//! second factors (authenticator apps and backup codes here; passkeys on
//! the web pages), and the steps in between. Connections (WebSocket and
//! QUIC) and the web pages use the same functions, so both follow one set
//! of rules: the same limits, lockouts and made-up answers for accounts
//! that do not exist.
//!
//! A login takes more than one message, so what the server must remember
//! between them waits here, under a random id, for a few minutes at most.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use heimdall_opaque::{ServerKey, ServerLogin};
use heimdall_proto::{ClientMessage, ServerMessage};
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::db::{Account, AuthError, LoginRecord, NewAccount};
use crate::hub::{OutTx, Outbound};
use crate::{AppState, Inbound, LOGIN_FAILURE_DELAY, accounts};

/// How long a login may take between its steps. Typing an authenticator
/// code, or finding a passkey, can take a while.
const STEP_SECONDS: u64 = 5 * 60;
/// Most logins waiting between steps at once, so a flood of half-done
/// logins cannot fill memory. Each address is limited too
/// ([`crate::login_limits`]).
const MAX_WAITING: usize = 50_000;
/// Wrong second-factor codes one login may send before it must start
/// again (each also counts toward the name's lockout).
const CODE_TRIES: u32 = 3;
/// Seconds in an authenticator code's time step (RFC 6238).
const TOTP_STEP: u64 = 30;

/// What a login remembers between its steps.
pub(crate) enum Step {
    /// The password's OPAQUE login, waiting for the client's last message.
    Password {
        name: String,
        found: Option<LoginRecord>,
        login: ServerLogin,
    },
    /// The password was right; a second factor is needed.
    Code {
        account: Account,
        totp: bool,
        tries: u32,
    },
    /// A sign-up, waiting for its OPAQUE record.
    Signup {
        name: String,
        kind: NewAccount,
        invite: Option<String>,
    },
    /// A password change: the login with the current password, waiting
    /// for its last message (with the new record).
    ChangePassword { user_id: i64, login: ServerLogin },
}

/// The server's OPAQUE key and the logins between steps.
pub(crate) struct Auth {
    pub(crate) key: Arc<ServerKey>,
    waiting: Mutex<HashMap<String, (Instant, Step)>>,
}

impl Auth {
    pub(crate) fn new(key: ServerKey) -> Self {
        Auth {
            key: Arc::new(key),
            waiting: Mutex::default(),
        }
    }

    /// Keeps `step` for its next message: the id to come back with.
    pub(crate) fn put(&self, step: Step) -> Result<String, AuthError> {
        let mut waiting = self.waiting.lock();
        let limit = Duration::from_secs(STEP_SECONDS);
        if waiting.len() >= MAX_WAITING / 2 {
            waiting.retain(|_, (at, _)| at.elapsed() < limit);
        }
        if waiting.len() >= MAX_WAITING {
            return Err(AuthError::Busy);
        }
        let id = crate::db::new_secret();
        waiting.insert(id.clone(), (Instant::now(), step));
        Ok(id)
    }

    /// Keeps `step` under a key of the caller's own (such as one per
    /// connection), replacing any step there.
    pub(crate) fn put_as(&self, key: &str, step: Step) -> Result<(), AuthError> {
        let mut waiting = self.waiting.lock();
        if waiting.len() >= MAX_WAITING {
            let limit = Duration::from_secs(STEP_SECONDS);
            waiting.retain(|_, (at, _)| at.elapsed() < limit);
            if waiting.len() >= MAX_WAITING {
                return Err(AuthError::Busy);
            }
        }
        waiting.insert(key.to_string(), (Instant::now(), step));
        Ok(())
    }

    /// Takes the step waiting under `id`, if it has not expired.
    pub(crate) fn take(&self, id: &str) -> Option<Step> {
        let (at, step) = self.waiting.lock().remove(id)?;
        (at.elapsed() < Duration::from_secs(STEP_SECONDS)).then_some(step)
    }

    /// Puts a step back under the same id, as it was.
    fn put_back(&self, id: &str, step: Step) {
        self.waiting
            .lock()
            .insert(id.to_string(), (Instant::now(), step));
    }

    /// The account a login waiting for its second factor is for.
    fn code_account(&self, id: &str) -> Option<Account> {
        let waiting = self.waiting.lock();
        match waiting.get(id) {
            Some((at, Step::Code { account, .. }))
                if at.elapsed() < Duration::from_secs(STEP_SECONDS) =>
            {
                Some(account.clone())
            }
            _ => None,
        }
    }

    /// Forgets steps that have expired.
    pub(crate) fn tidy(&self) {
        let limit = Duration::from_secs(STEP_SECONDS);
        self.waiting
            .lock()
            .retain(|_, (at, _)| at.elapsed() < limit);
    }
}

/// Where a password login stands after its last OPAQUE message.
#[derive(Debug)]
pub enum LoginStep {
    /// Logged in.
    Done(Account),
    /// The password was right, and a second factor is needed: send a code
    /// (or, on the web, use a passkey) with this id.
    SecondFactor {
        id: String,
        /// The account has an authenticator app.
        totp: bool,
        /// The account has passkeys.
        passkeys: bool,
    },
}

/// Why a second-factor code did not log in.
#[derive(Debug)]
pub enum CodeError {
    /// Not right: try again with the same id.
    Wrong(String),
    /// The login is over: start again (or wait, if locked).
    Failed(AuthError),
}

/// The account's authenticator app as totp-rs sees it.
fn totp(secret: &[u8], account: &str, domain: &str) -> anyhow::Result<totp_rs::Totp> {
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(TOTP_STEP)
        .with_secret(secret.to_vec())
        .with_issuer(Some(format!("Heimdall {domain}")))
        .with_account_name(format!("{account}@{domain}"))
        .build()
        .map_err(|e| anyhow::anyhow!("authenticator app secret: {e}"))
}

/// What to show to set up an authenticator app with `secret`.
fn totp_setup(secret: &[u8], account: &Account, domain: &str) -> anyhow::Result<TotpSetup> {
    let app = totp(secret, &account.username, domain)?;
    let base32 = app.secret().to_base32();
    let grouped = base32
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    Ok(TotpSetup {
        secret: grouped,
        uri: app
            .to_url()
            .map_err(|e| anyhow::anyhow!("authenticator link: {e}"))?,
    })
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What to show for setting up an authenticator app.
#[derive(Clone)]
pub struct TotpSetup {
    /// The secret as base32, in groups of four, to type in.
    pub secret: String,
    /// The `otpauth://` link, for a QR code.
    pub uri: String,
}

impl AppState {
    /// The first step of a password login from client address `addr`:
    /// the OPAQUE answer, and the id to finish with. An account that does
    /// not exist, or has no password set, gets a made-up answer that looks
    /// the same; its login fails at the next step, as a wrong password
    /// does.
    pub async fn password_login_start(
        &self,
        addr: &str,
        username: &str,
        request: &[u8],
    ) -> Result<(String, Vec<u8>), AuthError> {
        let name = self
            .config
            .local_name(username)
            .map_err(AuthError::Invalid)?;
        // No account has a longer name; one is not kept as a key below.
        if name.chars().count() > heimdall_proto::MAX_NAME_CHARS {
            return Err(AuthError::Invalid("that name is too long".into()));
        }
        // The same limit as the web login form, per address.
        if !self.limits.allow(addr) {
            tracing::warn!(addr = self.config.log_addr(addr, true), "too many logins");
            return Err(AuthError::TooMany);
        }
        // Guesses at one name: from this address, and from many.
        if let Err(e) = self.throttle.login_try(&name, addr) {
            tracing::warn!(
                user = crate::who!(name.trim()),
                addr = self.config.log_addr(addr, true),
                "too many logins for one name"
            );
            return Err(e);
        }
        let found = self.db.login_record(&name).await?;
        let record = found.as_ref().and_then(|f| f.record.clone());
        // Each start lets the client try one password, whether or not it
        // finishes (it learns a wrong one without asking again): counted
        // now, and taken back if it turns out right.
        self.throttle.login_failed(&name, addr);
        let (login, response) = heimdall_opaque::login_response(
            &self.auth.key,
            record.as_deref(),
            request,
            &crate::db::opaque_credential(&name),
        )
        .map_err(|_| AuthError::Invalid("that login message is not valid".into()))?;
        let id = self.auth.put(Step::Password { name, found, login })?;
        Ok((id, response))
    }

    /// The last step of a password login: the client's last OPAQUE
    /// message. A wrong password counts toward the name's lockout.
    pub async fn password_login_finish(
        &self,
        addr: &str,
        id: &str,
        finalization: &[u8],
    ) -> Result<LoginStep, AuthError> {
        let Some(Step::Password { name, found, login }) = self.auth.take(id) else {
            return Err(AuthError::Expired);
        };
        let proved = login.finish(finalization).is_ok();
        let found = match found {
            Some(found) if proved => {
                self.throttle.login_succeeded(&name, addr);
                found
            }
            _ => {
                tracing::warn!(
                    user = crate::who!(name.trim()),
                    addr = self.config.log_addr(addr, true),
                    "failed login"
                );
                return Err(AuthError::BadCredentials);
            }
        };
        if found.pending {
            return Err(AuthError::Pending);
        }
        if found.account.disabled {
            return Err(AuthError::Disabled);
        }
        // Begun with the password from before a change, or before the
        // account was logged out everywhere: start again.
        if self.ended_since(&found.account).await? {
            return Err(AuthError::Expired);
        }
        let status = self.db.security_status(found.account.id).await?;
        if !status.second_factor() {
            self.db.record_login(found.account.id).await?;
            return Ok(LoginStep::Done(found.account));
        }
        let id = self.auth.put(Step::Code {
            account: found.account,
            totp: status.totp,
            tries: 0,
        })?;
        Ok(LoginStep::SecondFactor {
            id,
            totp: status.totp,
            passkeys: !status.passkeys.is_empty(),
        })
    }

    /// A second-factor code for the login waiting under `id`: one from the
    /// authenticator app, or a backup code. A wrong one counts toward the
    /// name's lockout; a few wrong ones end the login.
    pub async fn login_code(&self, addr: &str, id: &str, code: &str) -> Result<Account, CodeError> {
        let Some(Step::Code {
            account,
            totp,
            tries,
        }) = self.auth.take(id)
        else {
            return Err(CodeError::Failed(AuthError::Expired));
        };
        if let Err(e) = self.throttle.login_try(&account.username, addr) {
            return Err(CodeError::Failed(e));
        }
        match self.ended_since(&account).await {
            Ok(false) => {}
            Ok(true) => return Err(CodeError::Failed(AuthError::Expired)),
            Err(e) => return Err(CodeError::Failed(AuthError::Internal(e))),
        }
        match self.check_code(&account, code).await {
            Ok(true) => {
                self.db
                    .record_login(account.id)
                    .await
                    .map_err(|e| CodeError::Failed(e.into()))?;
                Ok(account)
            }
            Ok(false) => {
                self.throttle.login_failed(&account.username, addr);
                tracing::warn!(
                    user = crate::who!(&account.username),
                    addr = self.config.log_addr(addr, true),
                    "wrong second-factor code"
                );
                if tries + 1 >= CODE_TRIES {
                    return Err(CodeError::Failed(AuthError::Invalid(
                        "that code was not right either; log in again".into(),
                    )));
                }
                self.auth.put_back(
                    id,
                    Step::Code {
                        account,
                        totp,
                        tries: tries + 1,
                    },
                );
                Err(CodeError::Wrong(if totp {
                    "That code is not right. Type the 6-digit code your authenticator app shows now, or a backup code.".into()
                } else {
                    "That code is not right. Type one of your backup codes.".into()
                }))
            }
            Err(e) => Err(CodeError::Failed(AuthError::Internal(e))),
        }
    }

    /// The account a login waiting for its second factor (under `id`) is
    /// for, so the web pages can check a passkey against it.
    pub fn second_factor_account(&self, id: &str) -> Option<Account> {
        self.auth.code_account(id)
    }

    /// Whether `account`'s logins were ended since it was read: its
    /// password changed, it was logged out everywhere or disabled (its
    /// auth generation moved on), or it is gone. A login begun before
    /// must start again.
    async fn ended_since(&self, account: &Account) -> anyhow::Result<bool> {
        Ok(self
            .db
            .account_by_id(account.id)
            .await?
            .is_none_or(|now| now.auth_generation != account.auth_generation))
    }

    /// Whether `code` is a good second-factor code for the account: the
    /// authenticator app's for now (or a step either side, for a slow
    /// clock), not used before, or one of its backup codes, which is used
    /// up.
    pub async fn check_code(&self, account: &Account, code: &str) -> anyhow::Result<bool> {
        let code = code.trim();
        let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit()) {
            let Some(secret) = self.db.totp(account.id).await? else {
                return Ok(false);
            };
            if !secret.enabled {
                return Ok(false);
            }
            let app = totp(&secret.secret, &account.username, &self.config.domain)?;
            return match app.check(&digits, now()) {
                Some(step) => self.db.take_totp_step(account.id, step as i64).await,
                None => Ok(false),
            };
        }
        self.db.use_backup_code(account.id, code).await
    }

    /// Starts setting up an authenticator app: a new secret, not on until
    /// [`AppState::totp_confirm`].
    pub async fn totp_start(&self, account: &Account) -> anyhow::Result<TotpSetup> {
        if self.db.totp(account.id).await?.is_some_and(|t| t.enabled) {
            anyhow::bail!("an authenticator app is on already; turn it off first");
        }
        // 160 bits, as RFC 4226 recommends.
        let mut secret = [0u8; 20];
        getrandom::fill(&mut secret)?;
        self.db.set_totp_pending(account.id, &secret).await?;
        totp_setup(&secret, account, &self.config.domain)
    }

    /// The authenticator app being set up, if one is (started, not yet
    /// confirmed), to show again.
    pub async fn totp_pending(&self, account: &Account) -> anyhow::Result<Option<TotpSetup>> {
        match self.db.totp(account.id).await? {
            Some(secret) if !secret.enabled => Ok(Some(totp_setup(
                &secret.secret,
                account,
                &self.config.domain,
            )?)),
            _ => Ok(None),
        }
    }

    /// Turns the authenticator app being set up on, with a code it shows.
    /// The new backup codes, if the account had none, to show once; or why
    /// not.
    pub async fn totp_confirm(
        &self,
        account: &Account,
        code: &str,
    ) -> anyhow::Result<Result<Option<Vec<String>>, String>> {
        let Some(secret) = self.db.totp(account.id).await? else {
            return Ok(Err(
                "set up the authenticator app first, then type a code it shows".into(),
            ));
        };
        if secret.enabled {
            return Ok(Err("the authenticator app is on already".into()));
        }
        let app = totp(&secret.secret, &account.username, &self.config.domain)?;
        let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let Some(step) = app.check(&digits, now()) else {
            return Ok(Err(
                "that code is not right; check the app was set up with this secret, and type the code it shows now".into(),
            ));
        };
        self.db.enable_totp(account.id, step as i64).await?;
        tracing::info!(
            user = crate::who!(&account.username),
            "turned on an authenticator app"
        );
        let codes = if self.db.has_backup_codes(account.id).await? {
            None
        } else {
            Some(self.db.new_backup_codes(account.id).await?)
        };
        Ok(Ok(codes))
    }

    /// Turns the authenticator app off, with a code from it or a backup
    /// code. Why not, if not.
    pub async fn totp_off(
        &self,
        account: &Account,
        code: &str,
    ) -> anyhow::Result<Result<(), String>> {
        if !self.check_code(account, code).await? {
            self.throttle.code_failed(&account.username);
            return Ok(Err("that code is not right".into()));
        }
        self.db.disable_totp(account.id).await?;
        tracing::info!(
            user = crate::who!(&account.username),
            "turned off the authenticator app"
        );
        Ok(Ok(()))
    }

    /// New backup codes, with a code from the authenticator app or a
    /// backup code; or why not.
    pub async fn new_backup_codes(
        &self,
        account: &Account,
        code: &str,
    ) -> anyhow::Result<Result<Vec<String>, String>> {
        if !self.db.security_status(account.id).await?.second_factor() {
            return Ok(Err(
                "backup codes are for when a second factor is on; turn one on first".into(),
            ));
        }
        if !self.check_code(account, code).await? {
            self.throttle.code_failed(&account.username);
            return Ok(Err("that code is not right".into()));
        }
        Ok(Ok(self.db.new_backup_codes(account.id).await?))
    }

    /// Lets in the browser showing `code` on its "log in with the app"
    /// page, as account `user_id`. False if no browser waits with it.
    pub async fn approve_browser(
        &self,
        addr: &str,
        user_id: i64,
        code: &str,
    ) -> Result<bool, AuthError> {
        if !self.limits.allow(addr) {
            return Err(AuthError::TooMany);
        }
        let Some(grant) = self
            .db
            .grant_by_code(crate::db::GrantKind::Browser, code)
            .await?
        else {
            return Ok(false);
        };
        Ok(self.db.decide_grant(grant.id, user_id, true, None).await?)
    }

    /// Forgets login steps that have expired.
    pub(crate) fn tidy_logins(&self) {
        self.auth.tidy();
    }
}

// --- logins on a connection ------------------------------------------------

/// How long a client may take to finish its OPAQUE login (it runs Argon2,
/// which a slow phone takes a while over).
const FINISH_WAIT: Duration = Duration::from_secs(60);

/// Sends a message to a connection that is logging in.
fn send(tx: &OutTx, message: ServerMessage) {
    let _ = tx.send(Outbound::Text(message.to_json()));
}

/// Tells a connection why its login failed, after a pause for failures
/// that guessing would cause, so guesses come slowly.
async fn refuse(tx: &OutTx, e: AuthError) {
    match &e {
        AuthError::Internal(inner) => tracing::error!("login error: {inner:#}"),
        AuthError::BadCredentials | AuthError::TooMany | AuthError::Locked => {
            tokio::time::sleep(LOGIN_FAILURE_DELAY).await
        }
        _ => {}
    }
    send(
        tx,
        ServerMessage::Error {
            message: e.to_string(),
        },
    );
}

/// The next message of a login, within `wait`; `None` (after telling the
/// client) if none comes, or it is not one.
async fn next_message(
    tx: &OutTx,
    inbound: &mut mpsc::Receiver<Inbound>,
    wait: Duration,
) -> Option<ClientMessage> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(deadline, inbound.recv()).await {
            Ok(Some(Inbound::Alive)) => continue,
            Ok(Some(Inbound::Text(text))) => match ClientMessage::from_json(&text) {
                Ok(msg) => return Some(msg),
                Err(e) => {
                    send(
                        tx,
                        ServerMessage::Error {
                            message: e.to_string(),
                        },
                    );
                    return None;
                }
            },
            Ok(_) => return None,
            Err(_) => {
                send(
                    tx,
                    ServerMessage::Error {
                        message: "timed out waiting for login".into(),
                    },
                );
                return None;
            }
        }
    }
}

/// A password login on a connection, from its `LoginStart`: the OPAQUE
/// exchange, then a second-factor code if the account has one on. The
/// account, or `None` once the client has been told why not.
pub(crate) async fn connection_login(
    state: &AppState,
    tx: &OutTx,
    addr: &str,
    inbound: &mut mpsc::Receiver<Inbound>,
    username: &str,
    request: &[u8],
) -> Option<Account> {
    let (id, response) = match state.password_login_start(addr, username, request).await {
        Ok(started) => started,
        Err(e) => {
            refuse(tx, e).await;
            return None;
        }
    };
    send(tx, ServerMessage::LoginChallenge { response });
    let finalization = match next_message(tx, inbound, FINISH_WAIT).await? {
        ClientMessage::LoginFinish { finalization } => finalization,
        _ => {
            refuse(
                tx,
                AuthError::Invalid("expected the login's last step".into()),
            )
            .await;
            return None;
        }
    };
    let (id, totp) = match state.password_login_finish(addr, &id, &finalization).await {
        Ok(LoginStep::Done(account)) => return Some(account),
        Ok(LoginStep::SecondFactor { id, totp, .. }) => (id, totp),
        Err(e) => {
            refuse(tx, e).await;
            return None;
        }
    };
    send(
        tx,
        ServerMessage::SecondFactorNeeded {
            totp,
            problem: None,
        },
    );
    loop {
        let code = match next_message(tx, inbound, Duration::from_secs(STEP_SECONDS)).await? {
            ClientMessage::LoginCode { code } => code,
            _ => {
                refuse(tx, AuthError::Invalid("expected a code".into())).await;
                return None;
            }
        };
        match state.login_code(addr, &id, &code).await {
            Ok(account) => return Some(account),
            Err(CodeError::Wrong(problem)) => {
                tokio::time::sleep(LOGIN_FAILURE_DELAY).await;
                send(
                    tx,
                    ServerMessage::SecondFactorNeeded {
                        totp,
                        problem: Some(problem),
                    },
                );
            }
            Err(CodeError::Failed(e)) => {
                refuse(tx, e).await;
                return None;
            }
        }
    }
}

/// A sign-up on a connection, from its `SignupStart`: the OPAQUE
/// registration, then the account. The account if it is ready to log in;
/// `None` once the client has been told why not, or that it waits for
/// approval.
pub(crate) async fn connection_signup(
    state: &AppState,
    tx: &OutTx,
    addr: &str,
    inbound: &mut mpsc::Receiver<Inbound>,
    asked: &accounts::Signup<'_>,
    request: &[u8],
) -> Option<Account> {
    let failed = |e: accounts::SignupError| async move {
        match &e {
            accounts::SignupError::Internal(inner) => tracing::error!("sign-up error: {inner:#}"),
            accounts::SignupError::TooMany => {
                tracing::warn!(
                    addr = state.config.log_addr(addr, true),
                    "too many sign-ups"
                );
                tokio::time::sleep(LOGIN_FAILURE_DELAY).await;
            }
            _ => {}
        }
        send(
            tx,
            ServerMessage::Error {
                message: e.to_string(),
            },
        );
    };
    let (id, response) = match accounts::signup_start(state, addr, asked, request).await {
        Ok(started) => started,
        Err(e) => {
            failed(e).await;
            return None;
        }
    };
    send(tx, ServerMessage::SignupChallenge { response });
    let record = match next_message(tx, inbound, FINISH_WAIT).await? {
        ClientMessage::SignupFinish { record } => record,
        _ => {
            refuse(
                tx,
                AuthError::Invalid("expected the sign-up's last step".into()),
            )
            .await;
            return None;
        }
    };
    match accounts::signup_finish(state, addr, &id, &record).await {
        Ok(accounts::Signed::Active(account)) => Some(account),
        Ok(accounts::Signed::Pending(account)) => {
            let address = format!("{}@{}", account.username, state.config.domain);
            send(tx, ServerMessage::SignupPending { address });
            None
        }
        Err(e) => {
            failed(e).await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_expire_and_are_taken_once() {
        let auth = Auth::new(ServerKey::generate());
        let id = auth
            .put(Step::Signup {
                name: "kim".into(),
                kind: NewAccount::Active { admin: false },
                invite: None,
            })
            .unwrap();
        assert!(auth.take(&id).is_some());
        assert!(auth.take(&id).is_none(), "only once");
        assert!(auth.take("made up").is_none());
    }

    #[test]
    fn authenticator_codes() {
        let secret = [7u8; 20];
        let app = totp(&secret, "kim", "example.org").unwrap();
        let t = 1_700_000_000;
        let code = app.generate(t).to_string();
        assert!(app.check(&code, t).is_some());
        // A step either side is taken, for slow or fast clocks.
        assert!(app.check(&code, t + TOTP_STEP).is_some());
        assert!(app.check(&code, t - TOTP_STEP).is_some());
        assert!(app.check(&code, t + 3 * TOTP_STEP).is_none());
        let uri = app.to_url().unwrap();
        assert!(uri.starts_with("otpauth://totp/"), "{uri}");
        assert!(uri.contains("kim%40example.org"), "{uri}");
    }
}
