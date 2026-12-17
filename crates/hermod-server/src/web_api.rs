//! What the web pages may use of the running server.
//!
//! The pages and the OAuth endpoints live in their own crate,
//! `hermod-web`, so a server can be built without them. That crate
//! depends on this one and reaches the server only through what is here
//! (and the public [`crate::db`] and [`crate::Config`]). Keep it small:
//! anything added here is something the web pages can do to the server.

use axum::Router;
use hermod_proto::{AdminRequest, ServerMessage, binding::Id, record::Digest};
use tokio::net::TcpListener;

use crate::db::Db;
use crate::{AppState, Config, admin, history};

pub use crate::admin::describe as describe_signups;
pub use crate::{web_base, websocket_url};

/// The web pages to serve alongside the relay, for [`crate::serve_with`].
pub struct WebPages {
    /// Builds the pages' routes, given the server's state.
    pub routes: fn(&AppState) -> Router<AppState>,
    /// A listener of their own; `None` serves them on the main listener,
    /// beside `/ws`.
    pub listener: Option<TcpListener>,
}

/// Shown only to the staff member who requested the review.
pub enum Closure {
    Review {
        name: String,
        operation: Id,
        subject: Digest,
    },
    Completed(String),
}

impl AppState {
    /// The longest turn anywhere on the server now.
    pub fn max_talk(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.settings.read().talk_seconds.into())
    }

    /// What owners set from the apps, as last read.
    pub fn settings(&self) -> hermod_proto::ServerSettings {
        self.settings.read().clone()
    }

    /// Reads the settings again: the command line may have changed some
    /// (who may sign up) while the server runs.
    pub async fn reload_settings(&self) -> anyhow::Result<hermod_proto::ServerSettings> {
        let now = crate::settings::load(&self.db, &self.config).await?;
        *self.settings.write() = now.clone();
        Ok(now)
    }

    /// The database.
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// The server's settings.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The client's address: the peer's, or the one a trusted proxy
    /// passes in `X-Real-IP` (see `server.trusted_proxies`).
    pub fn client_addr(
        &self,
        peer: std::net::SocketAddr,
        headers: &axum::http::HeaderMap,
    ) -> String {
        crate::client_addr(
            peer,
            headers,
            &self.config.trusted_proxies,
            self.config.proxy_header,
        )
    }

    /// Counts one log-in or sign-up attempt from client address `addr`;
    /// false when that address is trying too often.
    pub fn allow_attempt(&self, addr: &str) -> bool {
        self.limits.allow(addr)
    }

    /// Ends the connections of one device of this account, telling it why.
    pub fn kick_device(&self, user_id: i64, device: i64, message: &str) {
        self.hub.lock().kick_device(user_id, device, message);
    }

    /// Carries out an admin request for account `actor_id`, as the app's
    /// admin screen does. Returns a line for the admin on success, or an
    /// error to show them. After a change, call
    /// [`AppState::broadcast_admin_state`].
    pub async fn admin_apply(
        &self,
        actor_id: i64,
        request: AdminRequest,
    ) -> Result<Option<String>, String> {
        Ok(match admin::apply(self, actor_id, request, None).await? {
            admin::Answer::Done(said) | admin::Answer::Deleted(said, _) => Some(said),
            admin::Answer::State
            | admin::Answer::Review(_)
            | admin::Answer::Detail(_)
            | admin::Answer::Channels(_)
            | admin::Answer::PairTicket { .. } => None,
        })
    }

    /// Bind both form submissions to the same checked browser session.
    pub async fn staff_closure(
        &self,
        session: &crate::db::TokenUse,
        request: AdminRequest,
    ) -> Result<Closure, String> {
        if session.app
            || session.csrf.is_empty()
            || !matches!(
                request,
                AdminRequest::ReviewClosure { .. } | AdminRequest::FinalClosure { .. }
            )
        {
            return Err("Review the account before closing it.".into());
        }
        let login = Digest::of(
            "staff web login",
            &[&session.token_id.to_be_bytes(), session.csrf.as_bytes()],
        );
        let login = Id(login.0[..16].try_into().expect("half a digest"));
        match admin::apply(self, session.account.id, request, Some(login)).await? {
            admin::Answer::Review(answer) => {
                if let ServerMessage::ClosureReview {
                    name,
                    operation,
                    subject,
                } = *answer
                {
                    return Ok(Closure::Review {
                        name,
                        operation,
                        subject,
                    });
                }
            }
            admin::Answer::Done(message) => {
                self.broadcast_admin_state().await;
                return Ok(Closure::Completed(message));
            }
            _ => {}
        }
        Err("Review the account again.".into())
    }

    /// Sends every member of staff who is online the state for their role.
    pub async fn broadcast_admin_state(&self) {
        admin::broadcast_state(self).await;
    }

    /// Tells online admins that someone asked for an account.
    pub async fn announce_signup(&self, name: &str) {
        admin::announce_signup(self, name).await;
    }

    /// The message of the day now in force.
    pub async fn current_motd(&self) -> anyhow::Result<Option<String>> {
        history::current_motd(self).await
    }
}

/// A distinct operation for each staff form, including forms for the same case.
pub fn staff_operation() -> String {
    uuid::Uuid::now_v7().to_string()
}
