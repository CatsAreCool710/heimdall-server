//! Reports across servers. Someone reports to the staff of their own
//! server. Those staff may pass the report on to the staff of the server
//! the person or channel it is about is on, or of the one that hosts the
//! conversation, if the reporter allowed it. What crosses is plain text
//! and plain audio that the reporter chose: never a signed message, not
//! the reporter's address or note unless they chose so, and nobody
//! else's address but the reported person's
//! ([`hermod_proto::Report::to_forward`]). What a report says is never
//! logged.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use hermod_proto::federation::{ForwardedReport, WithdrawnReport, refusal};
use hermod_proto::{ReportAbout, ReportState, split_address};

use super::Federation;
use super::routes::{Signed, bad_request, failed};
use crate::AppState;
use crate::db::NewReportRow;
use crate::reports::{MAX_ADDRESS, check_about, check_speakers, with_sane_times};
use hermod_proto::{
    control::settlement::{CaseSubmission, ControlReceipt, Delivery, Purpose},
    record::Signed as Statement,
};

impl Federation {
    /// Passes report `id` on to the staff of the other server it
    /// concerns ([`hermod_proto::Report::other_server`]), for the
    /// staff member or operator `by`. `Ok` says what was done, `Err`
    /// why nothing was.
    pub async fn forward_report(
        &self,
        id: &str,
        by: &str,
    ) -> anyhow::Result<Result<String, String>> {
        let Some(kept) = self.db.report_with_audio(id).await? else {
            return Ok(Err(format!("There is no report {id}.")));
        };
        let mut report = kept.report;
        // An account that is local to this server is not named to
        // another, whatever it allowed when it sent the report.
        if let Some(reporter) = kept.reporter
            && self.db.is_local_account(reporter).await?
        {
            if matches!(report.about, ReportAbout::PrivateChannel { .. }) {
                return Ok(Err("That report stays on this server.".into()));
            }
            report.forward_with_name = false;
        }
        if let Some(from) = &report.forwarded_by {
            return Ok(Err(format!(
                "Report {id} was passed on to this server by {from}. It is not passed on again."
            )));
        }
        if let Some(to) = &report.passed_to {
            return Ok(Err(format!("Report {id} was already passed on to {to}.")));
        }
        if report.state != ReportState::Open {
            return Ok(Err(format!(
                "Report {id} is not open, so it is not passed on."
            )));
        }
        let Some(to) = report.other_server(&self.domain) else {
            return Ok(Err(format!(
                "Report {id} is about nobody and no conversation on another server."
            )));
        };
        if matches!(report.about, ReportAbout::PrivateChannel { .. }) {
            if !self.allows(&to) || !report.forward {
                return Ok(Err("That report stays on this server.".into()));
            }
            let Some(seq) = self
                .db
                .queue_private_report(&self.domain, &self.section, &report, &to, by)
                .await?
            else {
                return Ok(Err("That report is unavailable for forwarding.".into()));
            };
            return Ok(Ok(
                if self.send_case(seq, &to, false).await.unwrap_or(false) {
                    format!("Passed report {id} on to {to}.")
                } else {
                    format!("Report {id} was queued for {to}.")
                },
            ));
        }
        let Some(mut body) = report.to_forward(&to) else {
            return Ok(Err(format!(
                "The reporter did not allow report {id} to be passed on to {to}."
            )));
        };
        // Each server numbers what it keeps of a room itself. The items
        // go to the room's own server with the numbers that server
        // gave them, and without one where this server knows none: its
        // own number would name another item there, or none.
        if let (Some(room), Some(hub)) = (&body.room, &report.hub) {
            let key = crate::db::hub_key(room, hub);
            for item in &mut body.items {
                if let Some(seq) = item.seq {
                    item.seq = self.db.hub_seq_of(&key, seq).await?;
                }
            }
        }
        // A public channel this server hosts is named. A conversation
        // that neither server hosts is not.
        body.channel = report.channel.clone().filter(|channel| {
            report.hub.is_none()
                && hermod_proto::split_channel(channel)
                    .is_some_and(|(_, domain)| hermod_proto::same_domain(domain, &self.domain))
        });
        match self
            .post::<_, serde_json::Value>(&to, "/report", &body)
            .await
        {
            Ok(_) => {
                let passed = self.db.report_passed(id, &to).await?;
                self.db
                    .audit(
                        by,
                        crate::reports::did::PASSED_ON,
                        report.about.name(),
                        Some(id),
                        &to,
                    )
                    .await?;
                tracing::info!(peer = %to, "a report was passed on to another server");
                // Its reporter took it back, or it was deleted, while
                // it was on its way: the other server's copy goes too.
                match passed {
                    crate::db::Passed::Noted => {}
                    crate::db::Passed::Withdrawn => {
                        self.send_withdrawals().await;
                        return Ok(Err(format!(
                            "Report {id} was taken back by its reporter while it was passed on. {to} is told to withdraw its copy."
                        )));
                    }
                    crate::db::Passed::Gone => {
                        // Nothing is kept to try again from: once, now.
                        let body = WithdrawnReport { id: id.to_string() };
                        let told = self
                            .post::<_, serde_json::Value>(&to, "/report/withdraw", &body)
                            .await
                            .is_ok();
                        return Ok(Err(format!(
                            "Report {id} was deleted while it was passed on. {to} {} to withdraw its copy.",
                            if told { "is told" } else { "could not be told" }
                        )));
                    }
                }
                Ok(Ok(format!(
                    "Passed report {id} on to {to}, {} the reporter's name and {} their note.",
                    if body.from.is_some() {
                        "with"
                    } else {
                        "without"
                    },
                    if body.note.is_some() {
                        "with"
                    } else {
                        "without"
                    }
                )))
            }
            Err(e) => Ok(Err(format!("Report {id} was not passed on: {e}."))),
        }
    }
}

/// The most withdrawals sent in one go.
const WITHDRAWALS_AT_ONCE: u32 = 100;

impl Federation {
    async fn send_case(&self, seq: i64, to: &str, withdrawal: bool) -> anyhow::Result<bool> {
        if !self.allows(to) || !self.db.schedule_control(seq, to).await? {
            return Ok(false);
        }
        let keys = self.verified_history(to).await?;
        // The read after discovery is the dispatch point. Revocation
        // removes this row and queues the exact cancellation atomically.
        let Some((header, body)) = self.db.read_control(seq, to).await? else {
            return Ok(false);
        };
        let route = if withdrawal {
            "/report/withdraw"
        } else {
            "/report"
        };
        let request = Envelope {
            header,
            body: serde_json::from_slice(&body)?,
        };
        let Ok(receipt) = self
            .post::<_, Statement<ControlReceipt>>(to, route, &request)
            .await
        else {
            return Ok(false);
        };
        if !keys.iter().any(|k| {
            receipt
                .open(&k.key)
                .is_some_and(|r| r.request == request.header.digest())
        }) {
            return Ok(false);
        }
        self.db
            .confirm_control(&self.domain, to, &keys, &receipt)
            .await
    }

    /// Tells each server that a report was passed on to, and that its
    /// reporter took back since, to withdraw its copy. One that does
    /// not answer is told the next time: this runs when a report is
    /// withdrawn and every few minutes.
    pub(crate) async fn send_withdrawals(&self) {
        match self.db.pending_cases(&self.domain, &self.section).await {
            Ok(batch) => {
                for (seq, host, withdrawal) in batch {
                    if self.send_case(seq, &host, withdrawal).await.is_err() {
                        tracing::warn!("a private case delivery is waiting for a receipt");
                    }
                }
            }
            Err(_) => tracing::error!("could not read pending case deliveries"),
        }
        let owed = match self.db.withdrawals_owed(WITHDRAWALS_AT_ONCE).await {
            Ok(owed) => owed,
            Err(e) => return tracing::error!("reading the withdrawals still to be sent: {e:#}"),
        };
        for (id, to) in owed {
            let body = WithdrawnReport { id: id.clone() };
            match self
                .post::<_, serde_json::Value>(&to, "/report/withdraw", &body)
                .await
            {
                Ok(_) => {
                    if let Err(e) = self.db.withdrawal_told(&id).await {
                        tracing::error!("noting that a withdrawal was sent: {e:#}");
                    }
                    tracing::info!(peer = %to, "told another server that a report was withdrawn");
                }
                Err(e) => {
                    tracing::debug!(peer = %to, "could not tell a server that a report was withdrawn: {e}");
                }
            }
        }
    }
}

/// A report another server passed on, or the withdrawal of one, for
/// [`work`]. Written down as JSON until it is worked through.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "job", rename_all = "snake_case")]
pub(crate) enum Job {
    Private {
        origin: String,
        submission: Box<CaseSubmission>,
    },
    Keep {
        origin: String,
        report: Box<ForwardedReport>,
        /// This server hosts the room the report names.
        hosted: bool,
    },
    Withdraw {
        origin: String,
        id: String,
    },
}

/// The most reports and withdrawals that wait for [`work`]. A server
/// that sends more while these wait is told to try again.
pub(crate) const JOBS_WAITING: u32 = 256;

/// The most of them that wait from any one other server: a quarter,
/// as for a channel's requests to join, so that no one server fills
/// the line and keeps the others' reports out.
pub(crate) const JOBS_WAITING_OF_SERVER: u32 = JOBS_WAITING / 4;

/// How many written-down jobs [`work`] reads at a time.
const JOBS_READ: u32 = 32;

/// Keeps the reports other servers pass on, and withdraws the ones
/// they take back, one after the other in the order they came, for as
/// long as the server runs. Those that waited when the server stopped
/// are worked through first.
///
/// Each was written down before the server that sent it was answered
/// ([`queue`]), so an answer means the report is kept, also through a
/// restart. How long that answer takes says nothing of whether the
/// account or the channel a report is about is there: keeping a report
/// writes it down and tells the staff, and dropping one does neither,
/// and both happen after the answer. One line for both kinds keeps
/// their order: a withdrawal that comes right behind its report finds
/// the report kept. What cannot be done is in this server's log, and
/// the sender is not told.
pub(crate) async fn work(state: AppState, federation: std::sync::Arc<Federation>) {
    let stopping = state.stop.stopping.clone();
    loop {
        let jobs = match state.db.report_jobs(JOBS_READ).await {
            Ok(jobs) => jobs,
            Err(e) => {
                tracing::error!("reading the reports other servers passed on: {e:#}");
                Vec::new()
            }
        };
        if jobs.is_empty() {
            // A notice that came since the last look is kept for this.
            // What still waits when the server stops is worked through
            // when it starts again.
            tokio::select! {
                _ = federation.report_jobs.notified() => continue,
                _ = stopping.cancelled() => return,
            }
        }
        for (id, job) in jobs {
            let done = match serde_json::from_str::<Job>(&job) {
                Ok(Job::Private { origin, submission }) => {
                    match state.db.keep_private_case(id, &origin, *submission).await {
                        Ok(Some(report)) => {
                            crate::admin::tell_staff_of_report(
                                &state,
                                &report,
                                format!("A new report is waiting, passed on by {origin}."),
                            )
                            .await;
                            crate::admin::broadcast_state(&state).await;
                        }
                        Ok(None) => {}
                        Err(_) => {
                            // A signed receipt promises storage. Leave this job
                            // for recovery if the write rolled back.
                            tracing::error!("could not store a private report");
                            tokio::select! {
                                _=tokio::time::sleep(std::time::Duration::from_secs(1))=>{},
                                _=stopping.cancelled()=>return,
                            }
                        }
                    }
                    continue;
                }
                Ok(Job::Keep {
                    origin,
                    report,
                    hosted,
                }) => keep(&state, &origin, *report, hosted).await,
                Ok(Job::Withdraw { origin, id }) => withdrawn(&state, &origin, &id).await,
                Err(e) => Err(e.into()),
            };
            if let Err(e) = done {
                tracing::error!("a report from another server: {e:#}");
            }
            // Once, whether or not it worked: one that cannot be done
            // would otherwise hold up every one behind it. A report
            // that was kept before a restart and is worked through
            // again is kept once ([`Db::has_passed_on_report`]).
            //
            // [`Db::has_passed_on_report`]: crate::db::Db::has_passed_on_report
            if let Err(e) = state.db.report_job_done(id).await {
                tracing::error!("a report from another server: {e:#}");
            }
        }
    }
}

/// Writes `job` down for [`work`] before the sender is answered, or
/// says why it is not taken: the line is full, or full for that server.
async fn queue(state: &AppState, federation: &Federation, job: Job) -> Result<(), Response> {
    let origin = match &job {
        Job::Private { origin, .. } | Job::Keep { origin, .. } | Job::Withdraw { origin, .. } => {
            origin.clone()
        }
    };
    let text = serde_json::to_string(&job)
        .map_err(|e| failed("a report from another server", &e.into()))?;
    let taken = state
        .db
        .queue_report_job(&origin, &text, JOBS_WAITING, JOBS_WAITING_OF_SERVER)
        .await
        .map_err(|e| failed("a report from another server", &e))?;
    if !taken {
        return Err(http::StatusCode::SERVICE_UNAVAILABLE.into_response());
    }
    federation.report_jobs.notify_one();
    Ok(())
}

// Preserve the signed JSON bytes, including whitespace, across HTTP.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    header: Statement<Delivery>,
    body: Box<serde_json::value::RawValue>,
}

async fn receive_private(
    state: &AppState,
    federation: &Federation,
    signed: &Signed,
    request: Envelope,
    purpose: Purpose,
) -> Result<axum::Json<serde_json::Value>, Response> {
    let body = request.body.get().as_bytes();
    if purpose == Purpose::Case && body.len() > state.config.reports.max_bytes {
        return Err(bad_request("the report is too large"));
    }
    let unavailable = || http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    let keys = federation
        .verified_history(&signed.origin)
        .await
        .map_err(|_| unavailable())?;
    let stored = state
        .db
        .accept_delivery(
            &state.config,
            &signed.origin,
            &keys,
            &request.header,
            body,
            Some(purpose),
        )
        .await
        .map_err(|_| unavailable())?;
    if purpose == Purpose::Case {
        federation.report_jobs.notify_one();
    } else {
        crate::admin::broadcast_state(state).await;
    }
    Ok(axum::Json(
        serde_json::to_value(stored.receipt).map_err(|_| unavailable())?,
    ))
}

/// `POST /s2s/1/report/withdraw`: the reporter took back a report that
/// the sending server's staff passed on to this server's. What this
/// server's copy held is deleted, if the copy is still open. The answer
/// is the same whether or not there is such a report, and is given
/// before the copy is looked for.
pub(crate) async fn withdraw(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<serde_json::Value>, Response> {
    let Some(federation) = &state.federation else {
        return Err(http::StatusCode::NOT_FOUND.into_response());
    };
    if let Ok(request) = serde_json::from_slice::<Envelope>(&signed.body) {
        federation
            .may_report(&signed.origin, signed.new)
            .map_err(IntoResponse::into_response)?;
        return receive_private(&state, federation, &signed, request, Purpose::Withdrawal).await;
    }
    let body: WithdrawnReport = signed.json()?;
    if !hermod_proto::report::valid_report_id(&body.id) {
        return Err(bad_request("the report has no valid id"));
    }
    queue(
        &state,
        federation,
        Job::Withdraw {
            origin: signed.origin.clone(),
            id: body.id,
        },
    )
    .await?;
    Ok(axum::Json(serde_json::json!({})))
}

/// Withdraws this server's copy of the report that the server `origin`
/// passed on under its id `id`. By the server that signed: it
/// withdraws only what it passed on.
async fn withdrawn(state: &AppState, origin: &str, id: &str) -> anyhow::Result<()> {
    if state
        .db
        .withdraw_passed_on(origin, id, crate::history::now())
        .await?
    {
        tracing::info!(peer = %origin, "another server withdrew a report it passed on");
        crate::admin::broadcast_state(state).await;
    }
    Ok(())
}

/// `POST /s2s/1/report`: another server's staff pass a report on to this
/// server's.
pub(crate) async fn report(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<serde_json::Value>, Response> {
    let Some(federation) = &state.federation else {
        return Err(http::StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_report(&signed.origin, signed.new)
        .map_err(IntoResponse::into_response)?;
    if let Ok(request) = serde_json::from_slice::<Envelope>(&signed.body) {
        return receive_private(&state, federation, &signed, request, Purpose::Case).await;
    }
    let report: ForwardedReport = signed.json()?;
    if matches!(report.about, ReportAbout::PrivateChannel { .. }) {
        return Err(bad_request(refusal::NOT_ABOUT_HERE));
    }
    if !hermod_proto::report::valid_report_id(&report.id) {
        return Err(bad_request("the report has no valid id"));
    }
    if check_about(&report.about).is_err() {
        return Err(bad_request(
            "the report does not say whom or what it is about",
        ));
    }
    let note = report.note.as_deref().map(str::trim).unwrap_or_default();
    // No larger than one of this server's own people may send.
    if signed.body.len() > state.config.reports.max_bytes
        || hermod_proto::report::check_report(note, &report.items).is_err()
        || check_speakers(&report.items).is_err()
    {
        return Err(bad_request(
            "the report is too large, or an item in it could not be read",
        ));
    }
    // A server speaks only for its own accounts and its own channels.
    let of_sender =
        |address: &str| hermod_proto::account_of_server(address, &signed.origin).is_some();
    if report.from.as_deref().is_some_and(|from| !of_sender(from)) {
        return Err(bad_request("the reporter is not an account of yours"));
    }
    let channel_of_sender = |address: &str| {
        address.len() <= MAX_ADDRESS
            && hermod_proto::split_channel(address)
                .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(&signed.origin))
    };
    if report
        .channel
        .as_deref()
        .is_some_and(|c| !channel_of_sender(c))
    {
        return Err(bad_request("the channel is not one of yours"));
    }
    if report
        .room
        .as_deref()
        .is_some_and(|room| !hermod_proto::valid_room(room))
    {
        return Err(bad_request("the conversation's id could not be read"));
    }
    let failed = |e: anyhow::Error| failed("a report from another server", &e);
    // A channel that lives on this server only is, to another server,
    // not there: its room is answered like one this server does not
    // have. Both are looked up whatever the first says, so the answer
    // takes as long for the one as for the other.
    let hosts = async |room: &str| -> Result<bool, Response> {
        let kept = state.db.room_epoch(room).await.map_err(failed)?.is_some();
        let local = state.db.room_is_local(room).await.map_err(failed)?;
        Ok(kept && !local)
    };
    // The conversation it happened in, if this server hosts it.
    let hosted = match &report.room {
        Some(room) => hosts(room).await?,
        None => false,
    };
    // What it is about: an account or a channel with this server's
    // domain, or something in a room this server hosts. Whether there
    // is such an account or channel is not looked up here: the sender
    // is answered first, and the same for one that is there and one
    // that is not.
    let ours = |address: &str| {
        split_address(address)
            .1
            .is_some_and(|d| hermod_proto::same_domain(d, &state.config.domain))
    };
    let about_here = match &report.about {
        ReportAbout::Person { address } | ReportAbout::Channel { address } if ours(address) => true,
        _ => hosted,
    };
    if !about_here {
        return Err(bad_request(refusal::NOT_ABOUT_HERE));
    }
    // Written down before the answer, and kept after it ([`work`]).
    queue(
        &state,
        federation,
        Job::Keep {
            origin: signed.origin.clone(),
            report: Box::new(report),
            hosted,
        },
    )
    .await?;
    Ok(axum::Json(serde_json::json!({})))
}

/// Keeps a report that the server `origin` passed on, for this
/// server's staff. One about an account or a channel this server does
/// not have, in no room it hosts, is dropped. `hosted` says this server
/// hosts the room the report names.
async fn keep(
    state: &AppState,
    origin: &str,
    report: ForwardedReport,
    hosted: bool,
) -> anyhow::Result<()> {
    let known = match &report.about {
        // One that other servers can reach: an account that is local
        // to this server is, to another, not there.
        ReportAbout::Person { address } => {
            match state.db.find_user(split_address(address).0).await? {
                Some(account) => !state.db.is_local_account(account.id).await?,
                None => false,
            }
        }
        ReportAbout::Channel { address } => {
            let name = hermod_proto::split_channel(address).map_or("", |(name, _)| name);
            // One that other servers can reach: a channel that lives
            // on this server only is, to another, not there.
            state
                .db
                .find_channel(
                    name,
                    &state.config.domain,
                    Some(hermod_proto::Reach::Federated),
                )
                .await?
                .is_some()
        }
        // In a room this server hosts, or the handler had refused it.
        _ => true,
    };
    if !known && !hosted {
        return Ok(());
    }
    // One sent twice is kept once.
    if state.db.has_passed_on_report(origin, &report.id).await? {
        return Ok(());
    }
    // The conversation it happened in, with its name if it is a public
    // channel.
    let name = match &report.room {
        Some(room) if hosted => state
            .db
            .channel_by_room(room)
            .await?
            .and_then(|(name, _)| name),
        _ => None,
    };
    let (room, channel) = if hosted {
        (report.room.as_deref(), name.as_deref())
    } else {
        (None, report.channel.as_deref())
    };
    let note = report.note.as_deref().map(str::trim).unwrap_or_default();
    let now = crate::history::now();
    let items = with_sane_times(report.items, now);
    // Its id here is this server's own: the sender chose the other.
    let id = uuid::Uuid::now_v7().as_hyphenated().to_string();
    state
        .db
        .add_report(&NewReportRow {
            id: &id,
            reporter: None,
            from: report.from.as_deref().unwrap_or_default(),
            about: &report.about,
            category: report.category,
            note,
            items: &items,
            room,
            channel,
            hub: None,
            forward: false,
            forward_with_name: false,
            forward_note: false,
            forwarded_by: Some(origin),
            origin_id: Some(&report.id),
            at: report.at.clamp(0, now),
        })
        .await?;
    // Nobody named, and nothing it says.
    tracing::info!(peer = %origin, "another server passed on a report");
    crate::admin::tell_staff_of_report(
        state,
        &id,
        format!("A new report is waiting, passed on by {origin}."),
    )
    .await;
    crate::admin::broadcast_state(state).await;
    Ok(())
}
