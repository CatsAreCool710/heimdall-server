//! Reports across servers. Someone reports to the staff of their own
//! server. Those staff may pass the report on to the staff of the server
//! the person it is about is on, or of the one that hosts the
//! conversation, if the reporter allowed it. What crosses is plain text:
//! never a signed message, and not the reporter's address unless they
//! chose to be named. What a report says is never logged.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use heimdall_proto::federation::{ForwardedReport, refusal};
use heimdall_proto::{MAX_REPORT_TEXT, ServerRole, split_address};

use super::Federation;
use super::routes::{Signed, bad_request, failed};
use crate::AppState;
use crate::db::NewReport;

/// The longest address a report may name.
const MAX_ADDRESS: usize = 320;

impl Federation {
    /// Passes report `id` on to the staff of the other server it
    /// concerns ([`heimdall_proto::Report::other_server`]). `Ok` says
    /// what was done, `Err` why nothing was.
    pub async fn forward_report(&self, id: i64) -> anyhow::Result<Result<String, String>> {
        let Some(report) = self.db.report(id).await? else {
            return Ok(Err(format!("There is no report {id}.")));
        };
        if let Some(by) = &report.forwarded_by {
            return Ok(Err(format!(
                "Report {id} was passed on to this server by {by}. It is not passed on again."
            )));
        }
        if let Some(to) = &report.passed_to {
            return Ok(Err(format!("Report {id} was already passed on to {to}.")));
        }
        let Some(to) = report.other_server(&self.domain) else {
            return Ok(Err(format!(
                "Report {id} is about nobody and no conversation on another server."
            )));
        };
        if !report.forward {
            return Ok(Err(format!(
                "The reporter did not allow report {id} to be passed on to {to}."
            )));
        }
        let with_name = report.forward_with_name;
        let body = ForwardedReport {
            about: report.about.clone(),
            from: with_name.then(|| report.from.clone()),
            // A room is named only to the server that hosts it, and a
            // channel only if this server hosts it and it is public.
            room: report
                .room
                .clone()
                .filter(|_| report.hub.as_deref() == Some(to.as_str())),
            channel: report
                .channel
                .as_ref()
                .filter(|_| report.hub.is_none())
                .map(|name| format!("{name}@{}", self.domain)),
            reason: report.reason.clone(),
            quoted: report.quoted.clone(),
            at: report.at,
        };
        match self
            .post::<_, serde_json::Value>(&to, "/report", &body)
            .await
        {
            Ok(_) => {
                self.db.report_passed(id, &to).await?;
                tracing::info!(peer = %to, "a report was passed on to another server");
                Ok(Ok(format!(
                    "Passed report {id} on to {to}, {} the reporter's name.",
                    if with_name { "with" } else { "without" }
                )))
            }
            Err(e) => Ok(Err(format!("Report {id} was not passed on: {e}."))),
        }
    }
}

/// `POST /s2s/1/report`: another server's staff pass a report on to this
/// server's.
pub(crate) async fn report(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<serde_json::Value>, Response> {
    let report: ForwardedReport = signed.json()?;
    let Some(federation) = &state.federation else {
        return Err(http::StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_report(&signed.origin, signed.new)
        .map_err(IntoResponse::into_response)?;
    let about = report.about.trim();
    let (who, domain) = split_address(about);
    let Some(domain) = domain.filter(|d| heimdall_proto::validate_domain(d).is_ok()) else {
        return Err(bad_request("the report names no address"));
    };
    if who.is_empty() || about.len() > MAX_ADDRESS {
        return Err(bad_request("the report names no address"));
    }
    let reason = report.reason.trim();
    let quoted = report
        .quoted
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty());
    if reason.is_empty()
        || reason.chars().count() > MAX_REPORT_TEXT
        || quoted.is_some_and(|q| q.chars().count() > MAX_REPORT_TEXT)
    {
        return Err(bad_request(
            "a report says what happened, in at most 2000 characters",
        ));
    }
    // A server speaks only for its own accounts and its own channels.
    let of_sender = |address: &str| {
        let (name, domain) = split_address(address);
        !name.is_empty()
            && address.len() <= MAX_ADDRESS
            && domain.is_some_and(|d| d.eq_ignore_ascii_case(&signed.origin))
    };
    if report.from.as_deref().is_some_and(|from| !of_sender(from)) {
        return Err(bad_request("the reporter is not an account of yours"));
    }
    if report.channel.as_deref().is_some_and(|c| !of_sender(c)) {
        return Err(bad_request("the channel is not one of yours"));
    }
    if report
        .room
        .as_deref()
        .is_some_and(|room| !heimdall_proto::valid_room(room))
    {
        return Err(bad_request("the conversation's id could not be read"));
    }
    let failed = |e: anyhow::Error| failed("a report from another server", &e);
    // What it is about: one of this server's accounts, or a room it
    // hosts.
    let hosted = match &report.room {
        Some(room) if state.db.room(room).await.map_err(failed)?.is_some() => {
            // Its name, if it is a public channel.
            let name = state
                .db
                .channel_by_room(room)
                .await
                .map_err(failed)?
                .and_then(|(name, _)| name);
            Some((room.as_str(), name))
        }
        _ => None,
    };
    let own = domain.eq_ignore_ascii_case(&state.config.domain);
    if !own && hosted.is_none() {
        return Err(bad_request(refusal::NOT_ABOUT_HERE));
    }
    let done = axum::Json(serde_json::json!({}));
    // About an account this server does not have, and no room of its
    // own: dropped, and answered like one that was kept.
    if hosted.is_none() && state.db.find_user(who).await.map_err(failed)?.is_none() {
        return Ok(done);
    }
    let (room, channel) = match &hosted {
        Some((room, name)) => (Some(*room), name.as_deref()),
        None => (None, report.channel.as_deref()),
    };
    state
        .db
        .add_report(&NewReport {
            from: report.from.as_deref().unwrap_or_default(),
            about,
            room,
            channel,
            reason,
            quoted,
            hub: None,
            forward: false,
            forward_with_name: false,
            forwarded_by: Some(&signed.origin),
            at: report.at.clamp(0, crate::history::now()),
        })
        .await
        .map_err(failed)?;
    // Nobody named, and nothing it says.
    tracing::info!(peer = %signed.origin, "another server passed on a report");
    crate::admin::tell_staff(
        &state,
        ServerRole::Moderator,
        format!("A new report is waiting, passed on by {}.", signed.origin),
    );
    crate::admin::broadcast_state(&state).await;
    Ok(done)
}
