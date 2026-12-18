//! Reports from this server's own people to its admins.
//!
//! A report holds what its reporter chose to copy out of a
//! conversation, as plain text and plain audio. The server keeps it as
//! it came: it cannot check any of it against what was said, and the
//! staff see those items and nothing else of the conversation. What a
//! report says is never logged.

use hermod_proto::{
    NewReport, ReportAbout, ReportOutcome, ReportedItem, SentReport, ServerMessage, ServerRole,
    split_address,
};

use crate::db::{NewReportRow, Withdrawn};
use crate::{AppState, admin, history};

/// The longest address a report may name.
pub(crate) use hermod_proto::MAX_ADDRESS;

/// How old an account is before it may send more than one report a
/// day: seconds.
const NEW_ACCOUNT: i64 = 86_400;

/// Who does something from the server's command line, in the record of
/// what the staff did.
pub const OPERATOR: &str = "operator";

/// What the staff did, as the record of it says: each reads on into
/// whom or what it concerns.
pub mod did {
    pub const READ: &str = "read a report about";
    pub const SAVED: &str = "saved the recordings of a report about";
    pub const DOWNLOADED: &str = "downloaded a recording of a report about";
    pub const RESOLVED: &str = "resolved a report about";
    pub const DELETED: &str = "deleted a report about";
    pub const PASSED_ON: &str = "passed on a report about";
    pub const NO_REPORTS: &str = "stopped taking reports from";
    pub const REPORTS_OK: &str = "took reports again from";
}

const NO_VALID_ID: &str = "That report has no valid id.";

/// What a member of the staff is told who tries to resolve, delete or
/// pass on a report about their own account.
pub const ABOUT_YOU: &str =
    "That report is about your own account. Someone else on the staff handles it.";

/// The name of the account of this server, `domain`, that a report
/// about a person names, if the person is on this server.
fn local_person<'a>(about: &'a ReportAbout, domain: &str) -> Option<&'a str> {
    let (name, at) = split_address(about.person()?);
    hermod_proto::is_own_domain(at, domain).then_some(name)
}

/// Whether a report about `about` is about the account named `name`
/// on this server, `domain`. Such a report is not shown to that
/// account, whatever its place on the staff: it names its reporter.
pub fn is_about(about: &ReportAbout, name: &str, domain: &str) -> bool {
    local_person(about, domain)
        .is_some_and(|person| hermod_proto::user_key(person) == hermod_proto::user_key(name))
}

/// Whether staff member `actor` may resolve, delete or pass on a
/// report about `about`, and why not otherwise. Nobody handles a
/// report about themselves. A report about one of the staff is for
/// the staff above them, as acting on their account is
/// ([`crate::actions::below`]); one about an Owner is for the other
/// Owners, and for the operator on the command line.
pub async fn may_handle(
    db: &crate::Db,
    actor: &crate::db::Account,
    about: &ReportAbout,
    domain: &str,
) -> anyhow::Result<Result<(), String>> {
    let Some(name) = local_person(about, domain) else {
        return Ok(Ok(()));
    };
    if is_about(about, &actor.username, domain) {
        return Ok(Err(ABOUT_YOU.into()));
    }
    let Some(account) = db.find_user(name).await? else {
        return Ok(Ok(()));
    };
    if account.role.is_none() || actor.role == Some(ServerRole::Owner) {
        return Ok(Ok(()));
    }
    Ok(crate::actions::below(actor, &account))
}

/// Only a current, unconflicted staff member may see a case, including
/// its queue entry, a recording, or an action based on it.
pub async fn check_case(
    db: &crate::Db,
    actor: &crate::db::Account,
    kept: &crate::db::KeptReport,
    domain: &str,
) -> anyhow::Result<Result<(), String>> {
    let r = &kept.report;
    let address = format!("{}@{}", actor.username, domain);
    if actor.role.is_none()
        || actor.disabled
        || actor.suspension(history::now()).is_some()
        || kept.reporter == Some(actor.id)
        || hermod_proto::same_address(&address, &r.from)
    {
        return Ok(Err("That report is unavailable.".into()));
    }
    let channel = match &r.about {
        ReportAbout::PrivateChannel { room } if r.hub.is_none() => db.channel_by_room(room).await?,
        ReportAbout::Channel { address }
            if hermod_proto::split_channel(address)
                .is_some_and(|(_, d)| d.eq_ignore_ascii_case(domain)) =>
        {
            match &r.room {
                Some(room) => db.channel_by_room(room).await?,
                None => None,
            }
        }
        _ => None,
    };
    if channel
        .and_then(|(_, c)| c)
        .and_then(|c| c.admins(None))
        .is_some_and(|a| a.roster.level_of(&address).is_some())
    {
        return Ok(Err("That report is unavailable.".into()));
    }
    may_handle(db, actor, &r.about, domain).await
}

/// Whether `address` is a full address, `name@domain`.
pub(crate) fn full_address(address: &str) -> bool {
    let (name, domain) = split_address(address);
    !name.is_empty()
        && address.len() <= MAX_ADDRESS
        && domain.is_some_and(|d| hermod_proto::validate_domain(d).is_ok())
}

/// Whether `address` is a channel's whole address, `#Name@domain`.
pub(crate) fn channel_address(address: &str) -> bool {
    address.len() <= MAX_ADDRESS
        && hermod_proto::split_channel(address)
            .is_some_and(|(_, domain)| hermod_proto::validate_domain(domain).is_ok())
}

/// What is wrong with whom or what a report is about, if anything.
pub(crate) fn check_about(about: &ReportAbout) -> Result<(), &'static str> {
    match about {
        ReportAbout::Person { address } if !full_address(address) => {
            Err("Give the full address of the person you are reporting, as name@domain.")
        }
        ReportAbout::Channel { address } if !channel_address(address) => {
            Err("Give the channel you are reporting with its server, as #Name@domain.")
        }
        ReportAbout::PrivateChannel { room } if !hermod_proto::valid_room(room) => {
            Err("Invalid conversation ID.")
        }
        _ => Ok(()),
    }
}

/// What is wrong with who a report's items say spoke, if anything. A
/// report made here names addresses; one another server passed on may
/// say `The reporter` or `Another member` instead.
pub(crate) fn check_speakers(items: &[ReportedItem]) -> Result<(), &'static str> {
    if items
        .iter()
        .any(|i| i.from.trim().is_empty() || i.from.len() > MAX_ADDRESS)
    {
        return Err("An item in the report does not say who it is from.");
    }
    Ok(())
}

/// The items with their times held to what can be: none before 1970,
/// none after now.
pub(crate) fn with_sane_times(mut items: Vec<ReportedItem>, now: i64) -> Vec<ReportedItem> {
    for item in &mut items {
        item.at = item.at.clamp(0, now);
    }
    items
}

/// How long after a report its reporter's next one about the same
/// person or channel is added to it, in seconds: a day.
pub const ADD_WITHIN: i64 = 86_400;

/// Keeps a report from account `user_id` for the server's staff and
/// tells those online. `Ok` is its id and, if what it held was added to
/// an open report the account sent about the same person or channel
/// within the last day, that report's id. `Err` is what is wrong with
/// it.
pub(crate) async fn make(
    state: &AppState,
    user_id: i64,
    name: &str,
    report: NewReport,
) -> anyhow::Result<Result<(String, Option<String>), String>> {
    if let Err(problem) = report
        .check()
        .and_then(|()| check_about(&report.about))
        .and_then(|()| check_speakers(&report.items))
    {
        return Ok(Err(problem.into()));
    }
    if serde_json::to_vec(&report)?.len() > state.config.reports.max_bytes {
        return Ok(Err(
            "That report is too large for this server. Leave a recording out and send it again."
                .into(),
        ));
    }
    if report
        .room
        .as_deref()
        .is_some_and(|r| !hermod_proto::valid_room(r))
    {
        return Ok(Err("Invalid conversation ID.".into()));
    }
    // A conversation another server hosts: one this server's people
    // opened there, or it is not named at all.
    let hub = match (&report.room, &report.hub) {
        (Some(room), Some(hub)) => {
            let known = match hermod_proto::federation::federation_domain(hub) {
                Ok(hub) if state.federation.is_some() && hub != state.config.domain => {
                    state.db.is_hub_room(room, &hub, 0).await?.then_some(hub)
                }
                _ => None,
            };
            if known.is_none() {
                return Ok(Err("Invalid conversation ID.".into()));
            }
            known
        }
        _ => None,
    };
    let Some((takes, made)) = state.db.reporter_state(user_id).await? else {
        return Ok(Err("server error".into()));
    };
    if !takes {
        return Ok(Err(
            "Your server does not take reports from your account.".into()
        ));
    }
    // One sent twice is kept once, and counts once.
    match state.db.report_reporter(&report.id).await? {
        Some(Some(reporter)) if reporter == user_id => return Ok(Ok((report.id, None))),
        Some(_) => return Ok(Err(NO_VALID_ID.into())),
        None => {}
    }
    let now = history::now();
    if !state.throttle.report(user_id, now - made < NEW_ACCOUNT) {
        return Ok(Err(
            "You have sent many reports recently. Try again later.".into()
        ));
    }
    // The channel as it is shown: `&General` for one on this server
    // only, which is never named to another server, and
    // `#General@example.org` for one that other servers can reach.
    let named = match &report.room {
        Some(room) if hub.is_none() => state
            .db
            .channel_by_room(room)
            .await?
            .and_then(|(n, _)| n)
            .map(|name| (room, name)),
        _ => None,
    };
    let channel = match named {
        Some((room, name)) => Some(
            state
                .db
                .shown_address(room, &name, &state.config.domain)
                .await?,
        ),
        None => None,
    };
    let from = format!("{name}@{}", state.config.domain);
    let items = with_sane_times(report.items, now);
    // A second report about the same person or channel within a day
    // adds to the first: one person reporting another many times stays
    // one report for the staff to weigh.
    let earlier = state
        .db
        .add_to_open_report(
            &crate::db::MoreReport {
                reporter: user_id,
                about: &report.about,
                note: report.note.trim(),
                items: &items,
                room: report.room.as_deref(),
                hub: hub.as_deref(),
                forward: report.forward,
                forward_with_name: report.forward && report.forward_with_name,
                forward_note: report.forward && report.forward_note,
                max_bytes: state.config.reports.max_bytes,
            },
            now - ADD_WITHIN,
        )
        .await?;
    if let Some(first) = earlier {
        tracing::info!("a report was added to an earlier one");
        admin::broadcast_state(state).await;
        return Ok(Ok((report.id, Some(first))));
    }
    let added = state
        .db
        .file_report(
            &NewReportRow {
                id: &report.id,
                reporter: Some(user_id),
                from: &from,
                about: &report.about,
                category: report.category,
                note: report.note.trim(),
                items: &items,
                room: report.room.as_deref(),
                channel: channel.as_deref(),
                hub: hub.as_deref(),
                forward: report.forward,
                forward_with_name: report.forward && report.forward_with_name,
                forward_note: report.forward && report.forward_note,
                forwarded_by: None,
                origin_id: None,
                at: now,
            },
            report.route,
        )
        .await?;
    if !added {
        // Someone else's got that id in between.
        return Ok(Err(NO_VALID_ID.into()));
    }
    // Nobody named, and nothing it says.
    tracing::info!("a report was made");
    admin::tell_staff_of_report(state, &report.id, "A new report is waiting.".into()).await;
    admin::broadcast_state(state).await;
    Ok(Ok((report.id, None)))
}

/// Takes back a report account `user_id` made, while it is open.
pub(crate) async fn withdraw(
    state: &AppState,
    user_id: i64,
    id: &str,
) -> anyhow::Result<Result<(), String>> {
    if !hermod_proto::report::valid_report_id(id) {
        return Ok(Err(NO_VALID_ID.into()));
    }
    Ok(
        match state
            .db
            .withdraw_report(id, user_id, history::now())
            .await?
        {
            Withdrawn::Done => {
                tracing::info!("a report was withdrawn");
                admin::broadcast_state(state).await;
                // If the staff passed it on, the other server withdraws
                // its copy too.
                if let Some(federation) = &state.federation {
                    let federation = federation.clone();
                    tokio::spawn(async move { federation.send_withdrawals().await });
                }
                Ok(())
            }
            Withdrawn::NotOpen => {
                Err("That report is no longer open, so it cannot be taken back.".into())
            }
            Withdrawn::Unknown => Err("You have no report with that id.".into()),
        },
    )
}

/// The reports account `user_id` made that the server still knows of.
pub(crate) async fn sent(state: &AppState, user_id: i64) -> anyhow::Result<Vec<SentReport>> {
    state.db.sent_reports(user_id).await
}

/// Resolves an open report for the staff member or operator `by`, and
/// tells its reporter, if they are online, that the staff looked at
/// it. `Err` says why nothing was done.
pub async fn resolve(
    state: &AppState,
    by: &str,
    id: &str,
    outcome: ReportOutcome,
) -> anyhow::Result<Result<String, String>> {
    let Some(kept) = state.db.report(id).await? else {
        return Ok(Err(format!("There is no report {id}.")));
    };
    if !state
        .db
        .resolve_report(id, outcome, by, history::now())
        .await?
    {
        return Ok(Err(format!("Report {id} is not open.")));
    }
    state
        .db
        .audit(
            by,
            did::RESOLVED,
            kept.report.about.name(),
            Some(id),
            outcome.name(),
        )
        .await?;
    tell_reviewed(state).await;
    Ok(Ok(format!(
        "Report {id} is resolved: {}.",
        outcome_words(outcome)
    )))
}

/// How an outcome reads in a sentence.
pub fn outcome_words(outcome: ReportOutcome) -> &'static str {
    match outcome {
        ReportOutcome::Acted => "acted on",
        ReportOutcome::NoAction => "no action",
        ReportOutcome::False => "found false",
    }
}

/// Tells the reporters who are online, on one of their own apps, that
/// the staff looked at their resolved reports: once for each report,
/// and never what the staff did.
pub(crate) async fn tell_reviewed(state: &AppState) {
    let untold = match state.db.reviewed_untold(None).await {
        Ok(untold) => untold,
        Err(e) => {
            tracing::error!("reading resolved reports: {e:#}");
            return;
        }
    };
    for (id, reporter, about) in untold {
        let told = {
            let mut hub = state.hub.lock();
            let conns: Vec<_> = hub
                .sessions()
                .into_iter()
                .filter(|s| s.user_id == reporter && s.first_party)
                .map(|s| s.conn)
                .collect();
            let msg = ServerMessage::ReportReviewed {
                id: id.clone(),
                about,
            };
            for conn in &conns {
                hub.send(*conn, &msg);
            }
            !conns.is_empty()
        };
        if told && let Err(e) = state.db.report_told(&id).await {
            tracing::error!("noting a reporter was told: {e:#}");
        }
    }
}

/// What an account that logs in is told about its resolved reports,
/// with the ids to note as told once it has them.
pub(crate) async fn at_login(state: &AppState, user_id: i64) -> (Vec<String>, Vec<ServerMessage>) {
    match state.db.reviewed_untold(Some(user_id)).await {
        Ok(untold) => untold
            .into_iter()
            .map(|(id, _, about)| (id.clone(), ServerMessage::ReportReviewed { id, about }))
            .unzip(),
        Err(e) => {
            tracing::error!("reading resolved reports: {e:#}");
            Default::default()
        }
    }
}
