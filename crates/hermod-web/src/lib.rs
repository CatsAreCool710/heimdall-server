//! Heimdall's web pages: sign-up, log-in, the account and admin pages, and
//! the OAuth endpoints apps use to log in through the browser.
//!
//! They are a separate crate so a server can be built without them
//! (`hermod-server-bin` without its `web` feature). This crate depends
//! on the server's library and uses only what its
//! [`hermod_server::web_api`] module offers.

mod oauth;
mod passkeys;
mod password;
mod reports;
mod security;
mod web;

use axum::Router;
use hermod_server::{AppState, WebPages};
use tokio::net::TcpListener;

/// The pages' routes, for [`WebPages::routes`].
pub fn routes(state: &AppState) -> Router<AppState> {
    web::routes()
        .merge(oauth::routes())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            web::with_domain,
        ))
}

/// The web pages for [`hermod_server::serve_with`]: on `listener` if
/// given, otherwise beside `/ws` on the server's main listener.
pub fn pages(listener: Option<TcpListener>) -> WebPages {
    WebPages { routes, listener }
}
