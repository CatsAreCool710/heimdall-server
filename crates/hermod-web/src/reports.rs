//! `/admin/reports` and `/admin/accounts/NAME`: the reports people
//! sent to this server's staff, and what the staff do about an account.
//!
//! The pages show what `hermod-server report list` and `report show`
//! print, and do what the apps' Admin menu does, through the same
//! requests, so the server checks who may do what and writes the same
//! record. Plain forms: no script runs here.
//!
//! A report holds what its reporter chose to copy out of a conversation
//! and nothing else of it, as plain text and plain audio. The pages show
//! that and no more. Reading a report and downloading a recording are
//! written to the record of what the staff did.

use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use hermod_proto::{
    AdminRequest, MAX_REASON_CHARS, MAX_SUSPEND_SECONDS, MAX_WARNING_CHARS, MIN_SUSPEND_SECONDS,
    ReportAbout, ReportOutcome, ReportState, ReportedKind, ServerRole, split_address,
};
use hermod_server::AppState;
use hermod_server::db::{KeptReport, TokenUse};
use hermod_server::report_words::{
    NOT_PROOF, about_words, audit_line, case_line, count, plain, shown, when,
};
use hermod_server::reports::did;
use maud::{Markup, html};
use serde::Deserialize;

use crate::web::{
    Flash, capitalize, checked, csrf_field, flash, internal, page, session, status_page,
};

/// The longest id or account name a page looks up.
const MAX_NAMED: usize = 320;

/// The staff member's address, for the record of what the staff did.
fn by(state: &AppState, s: &TokenUse) -> String {
    format!("{}@{}", s.account.username, state.config().domain)
}

fn not_staff(s: &TokenUse) -> Response {
    (
        StatusCode::FORBIDDEN,
        page(
            "Staff only",
            Some(s),
            html! { p role="alert" { "Only this server's Owners, Admins and Moderators can open this page." } },
        ),
    )
        .into_response()
}

fn no_report() -> Response {
    status_page(
        StatusCode::NOT_FOUND,
        "No such report",
        "The server holds no report with this id. It may have been deleted.",
    )
}

/// The logged-in staff member, or the answer for anyone else.
async fn staff(state: &AppState, jar: &CookieJar) -> Result<TokenUse, Response> {
    match session(state, jar).await {
        Some(s) if s.account.role.is_some() => Ok(s),
        Some(s) => Err(not_staff(&s)),
        None => Err(axum::response::Redirect::to("/login").into_response()),
    }
}

#[derive(Deserialize)]
pub(crate) struct ListQuery {
    /// Present: also the reports that are resolved or withdrawn.
    #[serde(default)]
    all: Option<String>,
}

/// `GET /admin/reports`: the reports the caller can review.
pub(crate) async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ListQuery>,
) -> Response {
    let s = match staff(&state, &jar).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    list_view(&state, &s, query.all.is_some(), Flash::None).await
}

async fn permitted(state: &AppState, s: &TokenUse, kept: &KeptReport) -> bool {
    matches!(
        hermod_server::reports::check_case(state.db(), &s.account, kept, &state.config().domain)
            .await,
        Ok(Ok(()))
    )
}

async fn list_view(state: &AppState, s: &TokenUse, all: bool, f: Flash) -> Response {
    let found = match state.db().reports(all).await {
        Ok(reports) => reports,
        Err(e) => return internal(e),
    };
    let mut reports = Vec::new();
    for kept in found {
        if permitted(state, s, &kept).await {
            reports.push(kept)
        }
    }
    let open = reports
        .iter()
        .filter(|k| k.report.state == ReportState::Open)
        .count();
    page(
        "Reports",
        Some(s),
        html! {
            (flash(&f))
            p { "What people chose to show this server's staff. You see what each reporter copied and nothing else of any conversation. " (NOT_PROOF) }
            p {
                (count(open, "open report", "open reports")) ". "
                @if all {
                    a href="/admin/reports" { "Show only the open reports" }
                } @else {
                    a href="/admin/reports?all=1" { "Also show the reports that are resolved or withdrawn" }
                }
            }
            ul class="rows" {
                @for kept in &reports {
                    li {
                        (plain(&about_words(&kept.report.about))) " "
                        a href={ "/admin/reports/" (kept.report.id) } { (plain(&case_line(&kept.report.summary()))) }
                    }
                }
            }
        },
    )
    .into_response()
}

/// `GET /admin/reports/ID`: one report in full, and what can be done
/// with it. Opening it is written to the record.
pub(crate) async fn show(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(id): Path<String>,
) -> Response {
    let s = match staff(&state, &jar).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    show_view(&state, &s, &id, Flash::None, true).await
}

/// The account a report about a person names, as the staff's requests
/// take it: its name if it is on this server, else its full address.
/// The second value says whether it is on this server.
fn account_of(about: &ReportAbout, domain: &str) -> Option<(String, bool)> {
    let ReportAbout::Person { address } = about else {
        return None;
    };
    match split_address(address) {
        (name, at) if hermod_proto::is_own_domain(at, domain) => Some((name.to_string(), true)),
        _ => Some((address.clone(), false)),
    }
}

async fn show_view(state: &AppState, s: &TokenUse, id: &str, f: Flash, opened: bool) -> Response {
    if id.len() > MAX_NAMED {
        return no_report();
    }
    let db = state.db();
    let kept = match db.report(id).await {
        Ok(Some(kept)) if permitted(state, s, &kept).await => kept,
        Ok(_) => return no_report(),
        Err(e) => return internal(e),
    };
    let domain = state.config().domain.clone();
    let lines = match shown(db, &domain, &kept).await {
        Ok(lines) => lines,
        Err(e) => return internal(e),
    };
    if opened
        && let Err(e) = db
            .audit(
                &by(state, s),
                did::READ,
                kept.report.about.name(),
                Some(id),
                "",
            )
            .await
    {
        return internal(e);
    }
    let r = &kept.report;
    let controls = match db.case_controls(id, &by(state, s)).await {
        Ok(value) => value,
        Err(e) => return internal(e),
    };
    let action = format!("/admin/reports/{}", r.id);
    let recordings: Vec<(usize, usize)> = r
        .items
        .iter()
        .enumerate()
        .filter_map(|(n, item)| match &item.kind {
            ReportedKind::Voice { kept_audio, .. } if *kept_audio > 0 => {
                Some((n + 1, *kept_audio as usize))
            }
            _ => None,
        })
        .collect();
    // What a report names is shown without the characters that change
    // how a line reads: an address can hold them.
    let other = (r.forward && r.passed_to.is_none())
        .then(|| r.other_server(&domain))
        .flatten()
        .map(|other| plain(&other));
    page(
        &format!("Report about {}", plain(&about_words(&r.about))),
        Some(s),
        html! {
            (flash(&f))
            p { a href="/admin/reports" { "All reports" } }
            section class="card" {
                h2 { "The report" }
                @for line in &lines {
                    p { (plain(line)) }
                }
                @if !recordings.is_empty() {
                    h3 { "Recordings" }
                    p { "Each is an Ogg Opus file, to play in another program. Downloading one is written to the record of what the staff did." }
                    ul {
                        @for (n, bytes) in &recordings {
                            li {
                                a href={ (action) "/recording/" (n) } download {
                                    "Download the recording of item " (n) ", " (count(bytes.div_ceil(1024), "kilobyte", "kilobytes"))
                                }
                            }
                        }
                    }
                }
            }
            @if let Some((revision,holds))=controls {
                section class="card" {
                    h2 { "Reported channel" }
                    form method="post" action=(action) {
                        (csrf_field(s))
                        input type="hidden" name="revision" value=(revision);
                        input type="hidden" name="operation" value=(hermod_server::web_api::staff_operation());
                        @if r.state == ReportState::Open {
                            button type="submit" name="action" value="channel-suspend" { "Suspend the reported channel" }
                            label { input type="checkbox" name="sure" value="yes"; " Permanently delete the channel and its stored history for everyone" }
                            button type="submit" class="danger" name="action" value="channel-delete" { "Delete the reported channel" }
                        }
                    }
                    @for (i,hold) in holds.iter().enumerate() {
                        form method="post" action=(action) {
                            (csrf_field(s))
                            input type="hidden" name="revision" value=(revision);
                            input type="hidden" name="operation" value=(hermod_server::web_api::staff_operation());
                            input type="hidden" name="hold" value=(hermod_proto::to_b64(&hold.hold.0));
                            button type="submit" name="action" value="channel-lift" {
                                "Lift " @if hold.inherited { "inherited " } "suspension " (i+1)
                            }
                        }
                    }
                }
            }
            @if r.state == ReportState::Open {
                section class="card" {
                    h2 { "Resolve" }
                    p { "Say what came of it. The reporter is told that the staff looked at the report, and not what they did." }
                    form method="post" action=(action) {
                        (csrf_field(s))
                        input type="hidden" name="action" value="resolve";
                        fieldset {
                            legend { "What came of it" }
                            @for (outcome, label) in [
                                (ReportOutcome::Acted, "The staff acted on it"),
                                (ReportOutcome::NoAction, "No action is needed"),
                                (ReportOutcome::False, "The report is false: this counts against its reporter"),
                            ] {
                                div class="choice" {
                                    input type="radio" id={ "outcome-" (outcome.name()) } name="outcome" value=(outcome.name()) required;
                                    label for={ "outcome-" (outcome.name()) } { (label) }
                                }
                            }
                        }
                        button type="submit" class="primary" { "Resolve the report" }
                    }
                }
            }
            @if let Some(other) = &other {
                section class="card" {
                    h2 { "Pass on" }
                    p { "The reporter allows passing this report on to the staff of " (other) ". Their name and their note go with it only if they chose that. A report is passed on once." }
                    form method="post" action=(action) {
                        (csrf_field(s))
                        input type="hidden" name="action" value="forward";
                        button type="submit" { "Pass the report on to " (other) }
                    }
                }
            }
            @if let Some((name, here)) = account_of(&r.about, &domain) {
                section class="card" {
                    h2 { "Act on " (plain(&about_words(&r.about))) }
                    (account_forms(s, &action, &name, here))
                }
            }
            section class="card" {
                h2 { "Delete" }
                p { "Deletes the report and what the server remembers of it, at once. This cannot be undone." }
                form method="post" action=(action) {
                    (csrf_field(s))
                    input type="hidden" name="action" value="delete";
                    div class="choice" {
                        input type="checkbox" id="sure" name="sure" value="yes" required;
                        label for="sure" { "Delete this report" }
                    }
                    button type="submit" class="danger" { "Delete the report" }
                }
            }
        },
    )
    .into_response()
}

/// The forms that warn or suspend an account, keep it out of public
/// channels, or undo that. `here` says whether the account is on this
/// server: one on another server can only be kept out of the public
/// channels this server hosts. Suspending is for admins and owners.
fn account_forms(s: &TokenUse, action: &str, name: &str, here: bool) -> Markup {
    // In labels and on buttons the name is shown as plain text.
    let name = &plain(name);
    let admin = s.account.role >= Some(ServerRole::Admin);
    let hidden = |what: &'static str| {
        html! {
            (csrf_field(s))
            input type="hidden" name="action" value=(what);
        }
    };
    html! {
        @if here {
            form method="post" action=(action) {
                (hidden("warn"))
                div class="field" {
                    label for="warn-text" { "Warning for " (name) }
                    p class="hint" id="warn-hint" { "They read it from this server's Admins the next time they are logged in. At most " (MAX_WARNING_CHARS) " characters." }
                    textarea id="warn-text" name="text" rows="3" maxlength=(MAX_WARNING_CHARS) required aria-describedby="warn-hint" {}
                }
                button type="submit" { "Send the warning" }
            }
            @if admin {
                form method="post" action=(action) {
                    (hidden("suspend"))
                    fieldset {
                        legend { "Suspend " (name) }
                        p class="hint" { "They cannot log in until the time is over, and are logged out now. It lifts by itself. From 1 minute to 5 years." }
                        div class="field" {
                            label for="suspend-amount" { "For how long" }
                            input type="number" id="suspend-amount" name="amount" min="1" max="100000" value="7" required;
                        }
                        div class="field" {
                            label for="suspend-unit" { "Unit" }
                            select id="suspend-unit" name="unit" {
                                option value="minutes" { "Minutes" }
                                option value="hours" { "Hours" }
                                option value="days" selected { "Days" }
                            }
                        }
                        div class="field" {
                            label for="suspend-reason" { "Reason, told to them (optional)" }
                            input type="text" id="suspend-reason" name="text" maxlength=(MAX_REASON_CHARS);
                        }
                    }
                    button type="submit" class="danger" { "Suspend " (name) }
                }
                form class="inline" method="post" action=(action) {
                    (hidden("unsuspend"))
                    button type="submit" { "Lift the suspension of " (name) }
                }
            } @else {
                p { "Only Admins and Owners can suspend an account." }
            }
        } @else {
            p { (name) " is on another server. This server cannot warn or suspend that account. It can keep it out of the public channels that this server hosts." }
        }
        form method="post" action=(action) {
            (hidden("restrict"))
            div class="field" {
                label for="restrict-reason" { "Reason for keeping " (name) " out of public channels, for the record (optional)" }
                input type="text" id="restrict-reason" name="text" maxlength=(MAX_REASON_CHARS);
            }
            button type="submit" class="danger" { "Keep " (name) " out of public channels" }
        }
        form class="inline" method="post" action=(action) {
            (hidden("unrestrict"))
            button type="submit" { "Let " (name) " into public channels again" }
        }
        @if here && admin {
            form method="post" action=(action) {
                (hidden("local"))
                p class="hint" id="local-hint" { "A local account is not found from other servers and takes nothing from them. It cannot add contacts on other servers, accept their invitations, or be in a channel that other servers can reach. The person cannot change this once an Admin sets it." }
                button type="submit" class="danger" aria-describedby="local-hint" { "Make " (name) " local to this server" }
            }
            form class="inline" method="post" action=(action) {
                (hidden("federated"))
                button type="submit" { "Let " (name) " reach other servers again" }
            }
            form method="post" action=(action) {
                (hidden("private-channels"))
                div class="field" {
                    label for="pool-amount" { "Invite-only channels " (name) " can have" }
                    p class="hint" id="pool-hint" { "The most invite-only channels this account can have made and still have. 0 is no limit. Leave it empty to follow the server's number." }
                    input type="number" id="pool-amount" name="amount" min="0" max=(hermod_proto::MOST_CHANNEL_LIMIT) aria-describedby="pool-hint";
                }
                button type="submit" { "Set the number of invite-only channels" }
            }
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct ActForm {
    csrf: String,
    action: String,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    amount: String,
    #[serde(default)]
    unit: String,
    #[serde(default)]
    sure: String,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    operation: String,
    #[serde(default)]
    hold: String,
}

/// The request a form about account `name` asks for, or what is wrong
/// with the form. `report` is the report it answers, if any.
fn account_request(
    form: &ActForm,
    name: &str,
    report: Option<&str>,
) -> Option<Result<AdminRequest, String>> {
    let name = name.to_string();
    let report = report.map(str::to_string);
    Some(Ok(match form.action.as_str() {
        "warn" => AdminRequest::Warn {
            name,
            text: form.text.clone(),
            report,
        },
        "suspend" => {
            let each: u64 = match form.unit.as_str() {
                "minutes" => 60,
                "hours" => 3600,
                "days" => 86_400,
                _ => return Some(Err("Choose minutes, hours or days.".into())),
            };
            let seconds = form
                .amount
                .trim()
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(each))
                .filter(|s| (MIN_SUSPEND_SECONDS..=MAX_SUSPEND_SECONDS).contains(s));
            let Some(seconds) = seconds else {
                return Some(Err(
                    "Say for how long, as a number: from 1 minute to 5 years.".into(),
                ));
            };
            AdminRequest::Suspend {
                name,
                seconds,
                reason: form.text.trim().to_string(),
                report,
            }
        }
        "unsuspend" => AdminRequest::Unsuspend { name },
        "restrict" => AdminRequest::Restrict {
            name,
            reason: form.text.trim().to_string(),
            report,
        },
        "unrestrict" => AdminRequest::Unrestrict { name },
        "local" => AdminRequest::SetLocalAccount { name, local: true },
        "federated" => AdminRequest::SetLocalAccount { name, local: false },
        "private-channels" => {
            let typed = form.amount.trim();
            let most = match typed.parse::<u32>() {
                _ if typed.is_empty() => None,
                Ok(most) if most <= hermod_proto::MOST_CHANNEL_LIMIT => Some(most),
                _ => {
                    return Some(Err(
                        "Give a number of invite-only channels, 0 for no limit, or leave the field empty for the server's number.".into(),
                    ));
                }
            };
            AdminRequest::SetPrivateChannels { name, most }
        }
        _ => return None,
    }))
}

/// The configured limit, without any measure of current use.
fn pool_words(own: Option<u32>, server: u32, staff: bool) -> String {
    let most = match (staff, own, server) {
        (true, _, _) => "The server's staff can have any number.".to_string(),
        (_, Some(0), _) => "An Admin gave it no limit.".to_string(),
        (_, Some(own), _) => format!("An Admin set the most it can have to {own}."),
        (_, None, 0) => "The server sets no limit.".to_string(),
        (_, None, server) => format!("The most it can have is {server}, the server's number."),
    };
    format!("Invite-only channel limit. {most}")
}

const TRY_AGAIN: &str = "Something went wrong. Reload the page and try again.";

/// `POST /admin/reports/ID`: resolves, passes on or deletes the report,
/// or acts on the account it is about.
pub(crate) async fn act(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(id): Path<String>,
    Form(form): Form<ActForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if s.account.role.is_none() {
        return not_staff(&s);
    }
    if id.len() > MAX_NAMED {
        return no_report();
    }
    let kept: KeptReport = match state.db().report(&id).await {
        Ok(Some(kept)) if permitted(&state, &s, &kept).await => kept,
        Ok(_) => return no_report(),
        Err(e) => return internal(e),
    };
    let id = kept.report.id.clone();
    let problem = |text: &str| Flash::Problem(text.to_string());
    let request = match form.action.as_str() {
        "channel-suspend" | "channel-lift" | "channel-delete" => {
            use hermod_proto::ChannelAction;
            let change = match form.action.as_str() {
                "channel-suspend" => ChannelAction::Suspend {
                    reason: String::new(),
                },
                "channel-lift" => {
                    let Some(hold) =
                        hermod_proto::from_b64(&form.hold).and_then(|b| b.try_into().ok())
                    else {
                        return show_view(
                            &state,
                            &s,
                            &id,
                            problem("That channel action is unavailable."),
                            false,
                        )
                        .await;
                    };
                    ChannelAction::Lift {
                        hold: hermod_proto::binding::Id(hold),
                    }
                }
                _ if form.sure == "yes" => ChannelAction::Delete { confirmed: true },
                _ => {
                    return show_view(
                        &state,
                        &s,
                        &id,
                        problem("Confirm permanent deletion of the channel and its history."),
                        false,
                    )
                    .await;
                }
            };
            AdminRequest::ReportChannelAction {
                id: id.clone(),
                revision: form.revision,
                operation: form.operation,
                change,
            }
        }
        "resolve" => match ReportOutcome::ALL
            .into_iter()
            .find(|o| o.name() == form.outcome)
        {
            Some(outcome) => AdminRequest::ResolveReport {
                id: id.clone(),
                outcome,
            },
            None => {
                return show_view(&state, &s, &id, problem("Choose what came of it."), false).await;
            }
        },
        "forward" => AdminRequest::ForwardReport { id: id.clone() },
        "delete" if form.sure == "yes" => AdminRequest::DeleteReport { id: id.clone() },
        "delete" => {
            let f = problem("Tick the box to delete the report.");
            return show_view(&state, &s, &id, f, false).await;
        }
        _ => {
            let about = account_of(&kept.report.about, &state.config().domain);
            match about.and_then(|(name, _)| account_request(&form, &name, Some(&id))) {
                Some(Ok(request)) => request,
                Some(Err(text)) => {
                    return show_view(&state, &s, &id, Flash::Problem(text), false).await;
                }
                None => return show_view(&state, &s, &id, problem(TRY_AGAIN), false).await,
            }
        }
    };
    let deleted = matches!(request, AdminRequest::DeleteReport { .. });
    let f = match state.admin_apply(s.account.id, request).await {
        Ok(Some(done)) => {
            state.broadcast_admin_state().await;
            Flash::Ok(done)
        }
        Ok(None) => Flash::None,
        Err(problem) => Flash::Problem(capitalize(&problem)),
    };
    if deleted && matches!(f, Flash::Ok(_)) {
        return list_view(&state, &s, false, f).await;
    }
    show_view(&state, &s, &id, f, false).await
}

/// `GET /admin/reports/ID/recording/N`: the recording of item N, as an
/// Ogg Opus file to save. Written to the record.
pub(crate) async fn recording(
    State(state): State<AppState>,
    jar: CookieJar,
    Path((id, item)): Path<(String, usize)>,
) -> Response {
    let s = match staff(&state, &jar).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if id.len() > MAX_NAMED {
        return no_report();
    }
    let kept = match state.db().report_with_audio(&id).await {
        Ok(Some(kept)) if permitted(&state, &s, &kept).await => kept,
        Ok(_) => return no_report(),
        Err(e) => return internal(e),
    };
    let audio = item
        .checked_sub(1)
        .and_then(|i| kept.report.items.get(i))
        .and_then(|i| match &i.kind {
            ReportedKind::Voice {
                audio: Some(audio), ..
            } => Some(audio.clone()),
            _ => None,
        });
    let Some(audio) = audio else {
        return status_page(
            StatusCode::NOT_FOUND,
            "No such recording",
            "This item of the report holds no recording.",
        );
    };
    if let Err(e) = state
        .db()
        .audit(
            &by(&state, &s),
            did::DOWNLOADED,
            kept.report.about.name(),
            Some(&kept.report.id),
            &format!("item {item}"),
        )
        .await
    {
        return internal(e);
    }
    // The name is made of the id's letters, digits and dashes only.
    let safe: String = kept
        .report
        .id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    (
        [
            (header::CONTENT_TYPE, "audio/ogg".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"report-{safe}-item-{item}.ogg\""),
            ),
        ],
        audio,
    )
        .into_response()
}

fn no_account() -> Response {
    status_page(
        StatusCode::NOT_FOUND,
        "No such account",
        "This server has no account with this name.",
    )
}

/// `GET /admin/accounts/NAME`: how an account of this server stands,
/// what the staff did about it before, and the forms to act on it.
pub(crate) async fn account(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(name): Path<String>,
) -> Response {
    let s = match staff(&state, &jar).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    account_view(&state, &s, &name, Flash::None).await
}

async fn account_view(state: &AppState, s: &TokenUse, name: &str, f: Flash) -> Response {
    if name.len() > MAX_NAMED {
        return no_account();
    }
    let db = state.db();
    let account = match db.find_user(name).await {
        Ok(Some(account)) => account,
        Ok(None) => return no_account(),
        Err(e) => return internal(e),
    };
    let address = format!("{}@{}", account.username, state.config().domain);
    let (restricted, mut earlier) =
        match tokio::try_join!(db.is_restricted(account.id), db.audit_about(&address, 50)) {
            Ok(both) => both,
            Err(e) => return internal(e),
        };
    // A report about the viewer is not shown to them, and so not what
    // the staff did with it either: that there was one, and who
    // handled it.
    if hermod_proto::user_key(&s.account.username) == hermod_proto::user_key(&account.username) {
        earlier.retain(|entry| entry.report.is_none());
    }
    let now = hermod_server::history::now();
    let pool = match db.private_channels_most(account.id).await {
        Ok(own) => pool_words(
            own,
            state.settings().channels.private_per_account,
            account.role.is_some(),
        ),
        Err(e) => return internal(e),
    };
    let action = account_path(&account.username);
    page(
        &format!("Account {}", plain(&account.username)),
        Some(s),
        html! {
            (flash(&f))
            p { a href="/admin/reports" { "All reports" } }
            section class="card" {
                h2 { "How it stands" }
                ul {
                    li {
                        @match account.role {
                            Some(role) => { "It is one of this server's staff: " (hermod_server::db::role_word(role)) "." },
                            None => "It is not on this server's staff.",
                        }
                    }
                    @if account.disabled { li { "It is disabled." } }
                    li {
                        @if account.suspended_until > now {
                            "It is suspended until " (when(account.suspended_until)) "."
                        } @else {
                            "It is not suspended."
                        }
                    }
                    li {
                        @if restricted { "It is kept out of public channels." } @else { "It is not kept out of public channels." }
                    }
                    li {
                        @if account.local_locked {
                            "It is local to this server, set by the Admins. Other servers are told nothing of it, and it reaches none. The person cannot change this."
                        } @else if account.local {
                            "It is local to this server, set by the person. Other servers are told nothing of it, and it reaches none."
                        } @else {
                            "It is not local to this server: other servers can find it, and it can reach them, if this server talks to other servers."
                        }
                    }
                    li { (pool) }
                }
            }
            section class="card" {
                h2 { "What the staff did before" }
                @if earlier.is_empty() {
                    p { "Nothing is on record about " (address) "." }
                } @else {
                    ul {
                        @for entry in &earlier {
                            li { (plain(&audit_line(entry))) }
                        }
                    }
                }
            }
            section class="card" {
                h2 { "Act on " (address) }
                p { "Staff act on nobody at their own role or above, and not on themselves. The server refuses what your role does not allow, and says why." }
                (account_forms(s, &action, &account.username, true))
            }
        },
    )
    .into_response()
}

/// The path of the page about account `name`: the name as one path
/// segment, whatever is in it. An account's name may hold `?`, `#`, `/`
/// and `%`, which mean something in a path when written as they are,
/// so `url` writes the segment.
pub(crate) fn account_path(name: &str) -> String {
    let mut url = url::Url::parse("http://x/admin/accounts").expect("a valid URL");
    url.path_segments_mut()
        .expect("an http URL has path segments")
        .push(name);
    url.path().to_string()
}

/// `POST /admin/accounts/NAME`: warns or suspends the account, keeps it
/// out of public channels, or undoes that.
pub(crate) async fn account_act(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(name): Path<String>,
    Form(form): Form<ActForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if s.account.role.is_none() {
        return not_staff(&s);
    }
    if name.len() > MAX_NAMED {
        return no_account();
    }
    let account = match state.db().find_user(&name).await {
        Ok(Some(account)) => account,
        Ok(None) => return no_account(),
        Err(e) => return internal(e),
    };
    let f = match account_request(&form, &account.username, None) {
        Some(Ok(request)) => match state.admin_apply(s.account.id, request).await {
            Ok(Some(done)) => {
                state.broadcast_admin_state().await;
                Flash::Ok(done)
            }
            Ok(None) => Flash::None,
            Err(problem) => Flash::Problem(capitalize(&problem)),
        },
        Some(Err(text)) => Flash::Problem(text),
        None => Flash::Problem(TRY_AGAIN.into()),
    };
    account_view(&state, &s, &account.username, f).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(action: &str, amount: &str, unit: &str) -> ActForm {
        ActForm {
            csrf: String::new(),
            action: action.into(),
            outcome: String::new(),
            text: " spam ".into(),
            amount: amount.into(),
            unit: unit.into(),
            sure: String::new(),
            revision: 0,
            operation: String::new(),
            hold: String::new(),
        }
    }

    #[test]
    fn the_number_of_invite_only_channels_is_a_number_or_left_empty() {
        let asked = |amount: &str| {
            account_request(&form("private-channels", amount, ""), "kim", None).unwrap()
        };
        let set = |most| {
            Ok(AdminRequest::SetPrivateChannels {
                name: "kim".into(),
                most,
            })
        };
        assert_eq!(asked("40"), set(Some(40)));
        assert_eq!(asked(" 0 "), set(Some(0)));
        // Left empty, the account follows the server's number again.
        assert_eq!(asked(""), set(None));
        for bad in ["-1", "many", "1.5", "100001", "18446744073709551615"] {
            assert!(asked(bad).is_err(), "{bad}");
        }
        assert_eq!(
            pool_words(None, 25, false),
            "Invite-only channel limit. The most it can have is 25, the server's number."
        );
        assert_eq!(
            pool_words(Some(40), 25, false),
            "Invite-only channel limit. An Admin set the most it can have to 40."
        );
        assert!(pool_words(Some(0), 25, false).ends_with("An Admin gave it no limit."));
        assert!(pool_words(None, 0, false).ends_with("The server sets no limit."));
        assert!(pool_words(Some(3), 25, true).ends_with("The server's staff can have any number."));
    }

    #[test]
    fn a_suspension_is_a_number_of_minutes_hours_or_days_within_the_limits() {
        let asked = |amount: &str, unit: &str| {
            account_request(&form("suspend", amount, unit), "kim", Some("r1")).unwrap()
        };
        assert_eq!(
            asked("7", "days"),
            Ok(AdminRequest::Suspend {
                name: "kim".into(),
                seconds: 7 * 86_400,
                reason: "spam".into(),
                report: Some("r1".into()),
            })
        );
        assert!(matches!(
            asked(" 90 ", "minutes"),
            Ok(AdminRequest::Suspend { seconds: 5400, .. })
        ));
        // None, too long, not a number, a number that overflows, or a
        // unit the form does not offer.
        for (amount, unit) in [
            ("0", "days"),
            ("", "days"),
            ("-1", "hours"),
            ("1.5", "hours"),
            ("2000", "days"),
            ("18446744073709551615", "days"),
            ("7", "weeks"),
            ("7", ""),
        ] {
            assert!(asked(amount, unit).is_err(), "{amount} {unit}");
        }
        // Anything else is not an account's form.
        assert!(account_request(&form("resolve", "", ""), "kim", None).is_none());
        assert_eq!(
            account_request(&form("unrestrict", "", ""), "kim", None).unwrap(),
            Ok(AdminRequest::Unrestrict { name: "kim".into() })
        );
        // Local to this server, and able to reach other servers again.
        for (action, local) in [("local", true), ("federated", false)] {
            assert_eq!(
                account_request(&form(action, "", ""), "kim", None).unwrap(),
                Ok(AdminRequest::SetLocalAccount {
                    name: "kim".into(),
                    local
                })
            );
        }
    }

    #[test]
    fn a_report_names_an_account_here_or_elsewhere() {
        let person = |address: &str| ReportAbout::Person {
            address: address.into(),
        };
        assert_eq!(
            account_of(&person("Kim@Example.org"), "example.org"),
            Some(("Kim".into(), true))
        );
        assert_eq!(
            account_of(&person("kim@example.net"), "example.org"),
            Some(("kim@example.net".into(), false))
        );
        assert_eq!(
            account_of(
                &ReportAbout::Channel {
                    address: "#lobby@example.org".into()
                },
                "example.org"
            ),
            None
        );
    }
}
