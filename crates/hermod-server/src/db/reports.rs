//! Reports: what people chose to show the server's admins, where
//! each stands, and what the staff did with them.
//!
//! A report's contents are its note, its items and its recordings:
//! plain text and plain audio its reporter copied out, never a signed
//! message. They go some time after the report is resolved and at once
//! when it is withdrawn. Its summary stays longer: who reported whom or
//! what, the category, the dates and the outcome.

use hermod_proto::{
    Report, ReportAbout, ReportCategory, ReportOutcome, ReportState, ReportedItem, ReportedKind,
    SentReport,
};
use sqlx::Row;

use super::Db;

/// Most reports kept with their contents. Past it, the oldest that are
/// no longer open go, then the oldest open ones that other servers
/// passed on, and only then the oldest that were made here.
pub const MAX_REPORTS: i64 = 1000;

/// Most reports kept with their contents that one other server passed
/// on. Past it, the oldest that server passed on go, so that no one
/// server can push out what others reported.
pub const MAX_REPORTS_PASSED_ON: i64 = 100;

/// Most of an account's own reports listed for it.
const MAX_SENT_LISTED: i64 = 200;

/// A report as it comes in, for [`Db::add_report`].
pub struct NewReportRow<'a> {
    /// The id it is kept under: the reporter's app's, or one this
    /// server made for a report another server passed on.
    pub id: &'a str,
    /// The account that made it, if it was made here.
    pub reporter: Option<i64>,
    /// The reporter's address, or empty.
    pub from: &'a str,
    pub about: &'a ReportAbout,
    pub category: ReportCategory,
    pub note: &'a str,
    pub items: &'a [ReportedItem],
    pub room: Option<&'a str>,
    pub channel: Option<&'a str>,
    /// The server that hosts `room`, if it is another.
    pub hub: Option<&'a str>,
    /// The reporter lets the staff pass it on to another server's, with
    /// their address, and with their note.
    pub forward: bool,
    pub forward_with_name: bool,
    pub forward_note: bool,
    /// The server that passed it on to this one, and the id it gave it.
    pub forwarded_by: Option<&'a str>,
    pub origin_id: Option<&'a str>,
    /// When it was made: Unix time.
    pub at: i64,
}

/// A report as the server keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptReport {
    pub report: Report,
    /// The account that made it, if it was made here and still exists.
    pub reporter: Option<i64>,
    /// Whether its note, items and recordings are still kept.
    pub contents: bool,
    pub resolved_at: Option<i64>,
    /// A staff member's address, or `operator` for the command line.
    pub resolved_by: Option<String>,
}

/// What came of the reports one account, or one server, made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Standing {
    pub sent: u32,
    pub open: u32,
    pub acted: u32,
    pub no_action: u32,
    pub found_false: u32,
    pub withdrawn: u32,
}

/// How a report stood when it was noted as passed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passed {
    /// It is open, or the staff resolved it meanwhile.
    Noted,
    /// Its reporter took it back while it was on its way: the other
    /// server is owed a withdrawal ([`Db::withdrawals_owed`]).
    Withdrawn,
    /// It was deleted while it was on its way, so nothing is kept that
    /// could be owed.
    Gone,
}

/// What became of a request to take a report back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawn {
    Done,
    /// It was resolved or withdrawn already.
    NotOpen,
    /// This account has no report with that id.
    Unknown,
}

/// How long reports are kept: `[reports]` in the configuration, in
/// days.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportTimes {
    pub keep_days: u32,
    pub open_days: u32,
    pub summary_days: u32,
    pub audit_days: u32,
}

/// What a reporter's next report about the same person or channel
/// holds, to add to their open one ([`Db::add_to_open_report`]).
pub struct MoreReport<'a> {
    pub reporter: i64,
    pub about: &'a ReportAbout,
    pub note: &'a str,
    pub items: &'a [ReportedItem],
    pub room: Option<&'a str>,
    pub hub: Option<&'a str>,
    pub forward: bool,
    pub forward_with_name: bool,
    pub forward_note: bool,
    /// The most bytes this server takes in one report
    /// (`reports.max_bytes`): the two together stay within it too.
    pub max_bytes: usize,
}

/// One line of what the staff did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub at: i64,
    /// A staff member's address, or `operator` for the command line.
    pub admin: String,
    pub action: String,
    pub about: String,
    pub report: Option<String>,
    pub detail: String,
}

const REPORT_COLUMNS: &str = "id, reporter, from_address, about_kind, about, category, note, items, room, channel, hub, at, state, outcome, resolved_at, resolved_by, forward, forward_with_name, forward_note, forwarded_by, passed_to, contents";

// Older actions can have a private routing id in either field. Keep the
// original rows under their existing retention and project safe values on read.
fn audit_subject(subject: &str) -> &str {
    if hermod_proto::valid_room(subject) {
        "Invite-only channel"
    } else {
        subject
    }
}

fn audit_detail<'a>(action: &str, detail: &'a str) -> &'a str {
    use crate::federation::pair_did;
    let numbered = |prefix: &str| {
        detail
            .strip_prefix(prefix)
            .is_some_and(|n| n.parse::<u64>().is_ok())
    };
    match action {
        crate::reports::did::DOWNLOADED if numbered("item ") => detail,
        pair_did::TICKET_MADE | pair_did::TICKET_REVOKED if numbered("number ") => detail,
        pair_did::PAIRED
            if numbered("with pairing ticket number ")
                || detail == "with a pairing ticket that server made" =>
        {
            detail
        }
        crate::reports::did::RESOLVED if hermod_proto::ReportOutcome::named(detail).is_some() => {
            detail
        }
        crate::reports::did::PASSED_ON
            if hermod_proto::validate_domain(detail).is_ok()
                && !hermod_proto::valid_room(detail) =>
        {
            detail
        }
        crate::actions::did::PRIVATE_CHANNELS | crate::actions::did::CHANNEL_MEMBERS
            if matches!(detail, "no limit" | "the server's number")
                || detail.parse::<u32>().is_ok() =>
        {
            detail
        }
        _ => "",
    }
}

fn about_parts(about: &ReportAbout) -> (&'static str, &str) {
    match about {
        ReportAbout::Person { address } => ("person", address),
        ReportAbout::Channel { address } => ("channel", address),
        ReportAbout::PrivateChannel { room } => ("private_channel", room),
    }
}

fn about_from(kind: &str, name: String) -> ReportAbout {
    match kind {
        "channel" => ReportAbout::Channel { address: name },
        "private_channel" => ReportAbout::PrivateChannel { room: name },
        _ => ReportAbout::Person { address: name },
    }
}

/// The item as it is kept beside its recording: without the audio, and
/// saying how many bytes of it there are.
fn without_audio(item: &ReportedItem) -> ReportedItem {
    let kind = match &item.kind {
        ReportedKind::Voice { millis, audio, .. } => ReportedKind::Voice {
            millis: *millis,
            audio: None,
            kept_audio: audio.as_ref().map_or(0, |a| a.len() as u32),
        },
        other => other.clone(),
    };
    ReportedItem {
        seq: item.seq,
        from: item.from.clone(),
        at: item.at,
        kind,
    }
}

fn report_from(r: &sqlx::sqlite::SqliteRow) -> KeptReport {
    let items: String = r.get("items");
    let state: String = r.get("state");
    let outcome: Option<String> = r.get("outcome");
    let category: String = r.get("category");
    KeptReport {
        report: Report {
            id: r.get("id"),
            from: r.get("from_address"),
            about: about_from(r.get("about_kind"), r.get("about")),
            category: ReportCategory::named(&category).unwrap_or(ReportCategory::Other),
            note: r.get("note"),
            items: serde_json::from_str(&items).unwrap_or_default(),
            room: r.get("room"),
            channel: r.get("channel"),
            at: r.get("at"),
            state: ReportState::named(&state).unwrap_or_default(),
            outcome: outcome.as_deref().and_then(ReportOutcome::named),
            forward: r.get("forward"),
            forward_with_name: r.get("forward_with_name"),
            forward_note: r.get("forward_note"),
            hub: r.get("hub"),
            forwarded_by: r.get("forwarded_by"),
            passed_to: r.get("passed_to"),
        },
        reporter: r.get("reporter"),
        contents: r.get("contents"),
        resolved_at: r.get("resolved_at"),
        resolved_by: r.get("resolved_by"),
    }
}

/// Counts of reports by where they stand and what came of them.
fn standing_from(rows: &[sqlx::sqlite::SqliteRow]) -> Standing {
    let mut standing = Standing::default();
    for row in rows {
        let n = row.get::<i64, _>("n") as u32;
        let state: String = row.get("state");
        let outcome: Option<String> = row.get("outcome");
        standing.sent += n;
        match (state.as_str(), outcome.as_deref()) {
            ("open", _) => standing.open += n,
            ("withdrawn", _) => standing.withdrawn += n,
            (_, Some("acted")) => standing.acted += n,
            (_, Some("false")) => standing.found_false += n,
            _ => standing.no_action += n,
        }
    }
    standing
}

const DAY: i64 = 86_400;

pub(super) async fn insert(
    conn: &mut sqlx::SqliteConnection,
    report: &NewReportRow<'_>,
) -> anyhow::Result<bool> {
    let (kind, about) = about_parts(report.about);
    let items: Vec<ReportedItem> = report.items.iter().map(without_audio).collect();
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM channel_controls WHERE suspension_case=?)",
    )
    .bind(report.id)
    .fetch_one(&mut *conn)
    .await?
    {
        return Ok(false);
    }
    let added = sqlx::query(
        "INSERT OR IGNORE INTO reports
                 (id, reporter, from_address, about_kind, about, category, note, items, room,
                  channel, hub, at, forward, forward_with_name, forward_note, forwarded_by,
                  origin_id)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(report.id)
    .bind(report.reporter)
    .bind(report.from)
    .bind(kind)
    .bind(about)
    .bind(report.category.name())
    .bind(report.note)
    .bind(serde_json::to_string(&items)?)
    .bind(report.room)
    .bind(report.channel)
    .bind(report.hub)
    .bind(report.at)
    .bind(report.forward)
    .bind(report.forward_with_name)
    .bind(report.forward_note)
    .bind(report.forwarded_by)
    .bind(report.origin_id)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        > 0;
    if !added {
        return Ok(false);
    }
    super::channel_control::bind_case(conn, report).await?;
    for (n, item) in report.items.iter().enumerate() {
        if let ReportedKind::Voice {
            audio: Some(audio), ..
        } = &item.kind
        {
            sqlx::query("INSERT INTO report_audio (report, item, audio) VALUES (?, ?, ?)")
                .bind(report.id)
                .bind(n as i64)
                .bind(audio.as_slice())
                .execute(&mut *conn)
                .await?;
        }
    }
    if let Some(server) = report.forwarded_by {
        sqlx::query(
            "DELETE FROM reports WHERE contents = 1 AND forwarded_by = ?1 AND id NOT IN
                     (SELECT id FROM reports WHERE contents = 1 AND forwarded_by = ?1
                       ORDER BY rowid DESC LIMIT ?2)",
        )
        .bind(server)
        .bind(MAX_REPORTS_PASSED_ON)
        .execute(&mut *conn)
        .await?;
    }
    // Those the staff are done with before any they have not seen.
    sqlx::query(
        "DELETE FROM reports WHERE id IN
                 (SELECT id FROM reports WHERE contents = 1 AND state != 'open' ORDER BY rowid
                   LIMIT MAX(0, (SELECT COUNT(*) FROM reports WHERE contents = 1) - ?))",
    )
    .bind(MAX_REPORTS)
    .execute(&mut *conn)
    .await?;
    // Then open ones: what other servers passed on before what
    // this server's own people reported, and of those the oldest
    // of the server that has the most kept here. Many servers
    // together fill the whole, and by age alone each new report
    // would put out one of whichever server sent the least lately.
    sqlx::query(
        "DELETE FROM reports WHERE id IN
                 (SELECT id FROM reports AS r WHERE contents = 1
                   ORDER BY forwarded_by IS NULL,
                            (SELECT COUNT(*) FROM reports AS o
                              WHERE o.contents = 1 AND o.forwarded_by = r.forwarded_by) DESC,
                            rowid
                   LIMIT MAX(0, (SELECT COUNT(*) FROM reports WHERE contents = 1) - ?))",
    )
    .bind(MAX_REPORTS)
    .execute(&mut *conn)
    .await?;

    Ok(true)
}

pub(super) async fn queue(
    conn: &mut sqlx::SqliteConnection,
    origin: &str,
    job: &str,
    most: u32,
    of_origin: u32,
) -> anyhow::Result<Option<i64>> {
    let done = sqlx::query(
        "INSERT INTO federation_report_jobs (origin, job)
             SELECT ?1, ?2
              WHERE (SELECT COUNT(*) FROM federation_report_jobs) < ?3
                AND (SELECT COUNT(*) FROM federation_report_jobs WHERE origin = ?1) < ?4",
    )
    .bind(origin)
    .bind(job)
    .bind(i64::from(most))
    .bind(i64::from(of_origin))
    .execute(conn)
    .await?;

    Ok((done.rows_affected() == 1).then(|| done.last_insert_rowid()))
}

pub(super) async fn withdraw_copy(
    conn: &mut sqlx::SqliteConnection,
    origin: &str,
    id: &str,
    now: i64,
) -> anyhow::Result<()> {
    let done = sqlx::query(
        "UPDATE reports SET state = 'withdrawn', resolved_at = ?, contents = 0, note = '',
                                items = '[]', told = 1
             WHERE id = ? AND state = 'open' AND forwarded_by = ?",
    )
    .bind(now)
    .bind(id)
    .bind(origin)
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() == 0 {
        return Ok(());
    }
    sqlx::query("DELETE FROM report_audio WHERE report = ?")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    // What is left of a report is kept for a year, and a server
    // that passes reports on and takes them back makes one such
    // row each time: of those too, only so many of one server's
    // are kept.
    sqlx::query(
        "DELETE FROM reports WHERE contents = 0 AND forwarded_by = ?1 AND id NOT IN
                 (SELECT id FROM reports WHERE contents = 0 AND forwarded_by = ?1
                   ORDER BY rowid DESC LIMIT ?2)",
    )
    .bind(origin)
    .bind(MAX_REPORTS_PASSED_ON)
    .execute(&mut *conn)
    .await?;

    Ok(())
}

impl Db {
    /// Keeps a report, with its recordings beside it, dropping the
    /// oldest past [`MAX_REPORTS`]. False if it is kept already: one
    /// with that id, or one that server passed on under that id.
    pub async fn add_report(&self, report: &NewReportRow<'_>) -> anyhow::Result<bool> {
        self.file_report(report, None).await
    }

    pub(crate) async fn file_report(
        &self,
        report: &NewReportRow<'_>,
        route: Option<hermod_proto::control::settlement::CaseRoute>,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        if !insert(&mut tx, report).await? {
            return Ok(false);
        }
        super::private_reports::reserve(&mut tx, report, route).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Adds what a new report holds to the open report its reporter
    /// sent about the same person or channel since `since`, if there is
    /// one it fits in: the same conversation and the same leave to pass
    /// it on, not passed on yet, and room left for the items, the note
    /// and the recordings, within what this server takes in one report. Items it has already are not added twice.
    /// Returns that report's id, or `None` if there is none: the new
    /// report is then kept by itself.
    pub async fn add_to_open_report(
        &self,
        more: &MoreReport<'_>,
        since: i64,
    ) -> anyhow::Result<Option<String>> {
        let (kind, about) = about_parts(more.about);
        let mut tx = self.begin_write().await?;
        let row = sqlx::query(
            "SELECT id, note, items FROM reports
              WHERE reporter = ? AND about_kind = ? AND about = ? COLLATE NOCASE
                AND state = 'open' AND contents = 1 AND passed_to IS NULL
                AND forwarded_by IS NULL AND at >= ?
                AND NOT EXISTS(SELECT 1 FROM case_forwarding WHERE report=reports.id)
                AND room IS ? AND hub IS ?
                AND forward = ? AND forward_with_name = ? AND forward_note = ?
              ORDER BY at DESC, rowid DESC LIMIT 1",
        )
        .bind(more.reporter)
        .bind(kind)
        .bind(about)
        .bind(since)
        .bind(more.room)
        .bind(more.hub)
        .bind(more.forward)
        .bind(more.forward_with_name)
        .bind(more.forward_note)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let id: String = row.get("id");
        let note: String = row.get("note");
        let mut items: Vec<ReportedItem> =
            serde_json::from_str(&row.get::<String, _>("items")).unwrap_or_default();
        // The same words from the same person at the same time are the
        // same item, with or without its recording.
        let same = |a: &ReportedItem, b: &ReportedItem| {
            a.at == b.at
                && hermod_proto::same_address(&a.from, &b.from)
                && match (&a.kind, &b.kind) {
                    (ReportedKind::Text { text: a }, ReportedKind::Text { text: b })
                    | (ReportedKind::Welcome { text: a }, ReportedKind::Welcome { text: b }) => {
                        a == b
                    }
                    (
                        ReportedKind::Voice { millis: a, .. },
                        ReportedKind::Voice { millis: b, .. },
                    ) => a == b,
                    _ => false,
                }
        };
        let new: Vec<&ReportedItem> = more
            .items
            .iter()
            .filter(|item| !items.iter().any(|kept| same(kept, item)))
            .collect();
        let note = match (note.as_str(), more.note) {
            (_, "") => note.clone(),
            ("", added) => added.to_string(),
            (kept, added) if kept.contains(added) => note.clone(),
            (kept, added) => format!("{kept}\n{added}"),
        };
        let kept_audio: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(LENGTH(audio)), 0) FROM report_audio WHERE report = ?",
        )
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;
        let new_audio: usize = new.iter().map(|i| i.audio_len()).sum();
        // As large as the two would be if they had come as one report:
        // the items as they are written, the note, and the recordings
        // as base64 writes them, four bytes for three.
        let written: usize = items
            .iter()
            .chain(new.iter().copied())
            .map(|item| serde_json::to_vec(&without_audio(item)).map_or(0, |json| json.len()))
            .sum();
        let together = written + note.len() + (kept_audio as usize + new_audio).div_ceil(3) * 4;
        if items.len() + new.len() > hermod_proto::MAX_REPORT_ITEMS
            || note.chars().count() > hermod_proto::MAX_REPORT_NOTE
            || kept_audio as usize + new_audio > hermod_proto::report::MAX_REPORT_AUDIO
            || together > more.max_bytes
        {
            return Ok(None);
        }
        for item in new {
            if let ReportedKind::Voice {
                audio: Some(audio), ..
            } = &item.kind
            {
                sqlx::query("INSERT INTO report_audio (report, item, audio) VALUES (?, ?, ?)")
                    .bind(&id)
                    .bind(items.len() as i64)
                    .bind(audio.as_slice())
                    .execute(&mut *tx)
                    .await?;
            }
            items.push(without_audio(item));
        }
        sqlx::query("UPDATE reports SET note = ?, items = ? WHERE id = ?")
            .bind(&note)
            .bind(serde_json::to_string(&items)?)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    /// The account that made the report with this id, if it is kept:
    /// `Some(None)` for one that no account here made.
    pub async fn report_reporter(&self, id: &str) -> anyhow::Result<Option<Option<i64>>> {
        Ok(sqlx::query("SELECT reporter FROM reports WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| r.get("reporter")))
    }

    /// Writes down `job`, a report the server `origin` passed on or its
    /// withdrawal of one, to be worked through after the answer. Not
    /// written, and false, when `most` wait already, or `of_origin` from
    /// that server: one statement counts and writes, so two at once do
    /// not both take the last place.
    pub async fn queue_report_job(
        &self,
        origin: &str,
        job: &str,
        most: u32,
        of_origin: u32,
    ) -> anyhow::Result<bool> {
        let mut conn = self.pool.acquire().await?;
        Ok(queue(&mut conn, origin, job, most, of_origin)
            .await?
            .is_some())
    }

    /// The first `limit` reports and withdrawals from other servers that
    /// wait to be worked through, in the order they came: each with its
    /// number, for [`Db::report_job_done`], and its JSON.
    pub async fn report_jobs(&self, limit: u32) -> anyhow::Result<Vec<(i64, String)>> {
        Ok(
            sqlx::query_as("SELECT id, job FROM federation_report_jobs ORDER BY id LIMIT ?")
                .bind(i64::from(limit))
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// The report or withdrawal numbered `id` was worked through.
    pub async fn report_job_done(&self, id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM federation_report_jobs WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Whether the server of `domain` passed on a report under `id`
    /// that is still known here.
    pub async fn has_passed_on_report(&self, domain: &str, id: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM reports WHERE forwarded_by = ? AND origin_id = ?)",
        )
        .bind(domain)
        .bind(id)
        .fetch_one(&self.pool)
        .await?)
    }

    /// The reports kept, oldest first, without their recordings: the
    /// open ones, or with `all` every one the server still knows of.
    pub async fn reports(&self, all: bool) -> anyhow::Result<Vec<KeptReport>> {
        let sql = format!(
            "SELECT {REPORT_COLUMNS} FROM reports {} ORDER BY rowid",
            if all { "" } else { "WHERE state = 'open'" }
        );
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(report_from).collect())
    }

    /// One report, without its recordings.
    pub async fn report(&self, id: &str) -> anyhow::Result<Option<KeptReport>> {
        let sql = format!("SELECT {REPORT_COLUMNS} FROM reports WHERE id = ?");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(report_from))
    }

    /// One report with its recordings put back in its items: to pass it
    /// on, or to save the recordings.
    pub async fn report_with_audio(&self, id: &str) -> anyhow::Result<Option<KeptReport>> {
        let mut tx = self.pool.begin().await?;
        let kept = Self::with_audio(&mut tx, id).await?;
        tx.commit().await?;
        Ok(kept)
    }

    pub(super) async fn with_audio(
        conn: &mut sqlx::SqliteConnection,
        id: &str,
    ) -> anyhow::Result<Option<KeptReport>> {
        let sql = format!("SELECT {REPORT_COLUMNS} FROM reports WHERE id=?");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
        let Some(mut kept) = row.as_ref().map(report_from) else {
            return Ok(None);
        };
        let rows = sqlx::query("SELECT item, audio FROM report_audio WHERE report = ?")
            .bind(id)
            .fetch_all(conn)
            .await?;
        for row in rows {
            let n: i64 = row.get("item");
            if let Some(ReportedItem {
                kind:
                    ReportedKind::Voice {
                        audio, kept_audio, ..
                    },
                ..
            }) = kept.report.items.get_mut(n as usize)
            {
                *audio = Some(row.get("audio"));
                *kept_audio = 0;
            }
        }
        Ok(Some(kept))
    }

    /// Resolves an open report. False if there is none with that id, or
    /// it is not open.
    pub async fn resolve_report(
        &self,
        id: &str,
        outcome: ReportOutcome,
        by: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE reports SET state = 'resolved', outcome = ?, resolved_at = ?, resolved_by = ?
             WHERE id = ? AND state = 'open'",
        )
        .bind(outcome.name())
        .bind(now)
        .bind(by)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Takes back an open report that account `reporter` made: what it
    /// held is deleted at once, and its summary says only that it was
    /// withdrawn.
    pub async fn withdraw_report(
        &self,
        id: &str,
        reporter: i64,
        now: i64,
    ) -> anyhow::Result<Withdrawn> {
        let mut tx = self.begin_write().await?;
        let state: Option<String> =
            sqlx::query_scalar("SELECT state FROM reports WHERE id = ? AND reporter = ?")
                .bind(id)
                .bind(reporter)
                .fetch_optional(&mut *tx)
                .await?;
        match state.as_deref() {
            None => return Ok(Withdrawn::Unknown),
            Some("open") => {}
            Some(_) => return Ok(Withdrawn::NotOpen),
        }
        // The server it was passed on to is still to be told.
        sqlx::query(
            "UPDATE reports SET state = 'withdrawn', resolved_at = ?, contents = 0, note = '',
                                items = '[]', told = 1,
                                withdraw_owed = (passed_to IS NOT NULL)
             WHERE id = ?",
        )
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM report_audio WHERE report = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Withdrawn::Done)
    }

    /// The withdrawn reports whose other server is still to be told to
    /// withdraw its copy: each one's id and that server's domain, the
    /// oldest first, at most `most`.
    pub async fn withdrawals_owed(&self, most: u32) -> anyhow::Result<Vec<(String, String)>> {
        Ok(sqlx::query(
            "SELECT id, passed_to FROM reports
              WHERE withdraw_owed = 1 AND passed_to IS NOT NULL
              ORDER BY resolved_at, rowid LIMIT ?",
        )
        .bind(most)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| (r.get("id"), r.get("passed_to")))
        .collect())
    }

    /// The server report `id` was passed on to was told it is withdrawn.
    pub async fn withdrawal_told(&self, id: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE reports SET withdraw_owed = 0 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The reporter took back the report that the server `origin`
    /// passed on under its id `origin_id`: if this server's copy is
    /// open, what it held is deleted at once and its summary says only
    /// that it was withdrawn. False if there is no open copy.
    pub async fn withdraw_passed_on(
        &self,
        origin: &str,
        origin_id: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM reports WHERE forwarded_by = ? AND origin_id = ? AND state = 'open'",
        )
        .bind(origin)
        .bind(origin_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(id) = id else {
            return Ok(false);
        };
        withdraw_copy(&mut tx, origin, &id, now).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Deletes a report, its recordings and its summary. False if there
    /// is none with that id.
    pub async fn delete_report(&self, id: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM reports WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Notes that a report was passed on to the server of `domain`.
    /// Sending it takes a while, and its reporter may have taken it
    /// back meanwhile, when there was no other server to tell yet: the
    /// withdrawal is owed from now.
    pub async fn report_passed(&self, id: &str, domain: &str) -> anyhow::Result<Passed> {
        let state: Option<String> = sqlx::query_scalar(
            "UPDATE reports
                SET passed_to = ?1,
                    withdraw_owed = CASE WHEN state = 'withdrawn' THEN 1 ELSE withdraw_owed END
              WHERE id = ?2 RETURNING state",
        )
        .bind(domain)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(match state.as_deref() {
            None => Passed::Gone,
            Some("withdrawn") => Passed::Withdrawn,
            Some(_) => Passed::Noted,
        })
    }

    /// The reports account `reporter` made that the server still knows
    /// of, newest first: what each was about and where it stands.
    pub async fn sent_reports(&self, reporter: i64) -> anyhow::Result<Vec<SentReport>> {
        let rows = sqlx::query(
            "SELECT id, about_kind, about, category, at, state FROM reports
             WHERE reporter = ? ORDER BY rowid DESC LIMIT ?",
        )
        .bind(reporter)
        .bind(MAX_SENT_LISTED)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let category: String = r.get("category");
                let state: String = r.get("state");
                SentReport {
                    id: r.get("id"),
                    about: about_from(r.get("about_kind"), r.get("about")),
                    category: ReportCategory::named(&category).unwrap_or(ReportCategory::Other),
                    at: r.get("at"),
                    state: ReportState::named(&state).unwrap_or_default(),
                }
            })
            .collect())
    }

    /// Resolved reports whose reporters were not told yet that the
    /// staff looked at them: each report's id, its reporter's account
    /// and what it was about. Of one account, or of every account.
    pub async fn reviewed_untold(
        &self,
        reporter: Option<i64>,
    ) -> anyhow::Result<Vec<(String, i64, ReportAbout)>> {
        let rows = sqlx::query(
            "SELECT id, reporter, about_kind, about FROM reports
             WHERE state = 'resolved' AND told = 0 AND reporter IS NOT NULL
               AND (?1 IS NULL OR reporter = ?1)
             ORDER BY rowid",
        )
        .bind(reporter)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                (
                    r.get("id"),
                    r.get("reporter"),
                    about_from(r.get("about_kind"), r.get("about")),
                )
            })
            .collect())
    }

    /// Notes that a report's reporter was told the staff looked at it.
    pub async fn report_told(&self, id: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE reports SET told = 1 WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// What came of the reports account `reporter` made.
    pub async fn reporter_standing(&self, reporter: i64) -> anyhow::Result<Standing> {
        let rows = sqlx::query(
            "SELECT state, outcome, COUNT(*) AS n FROM reports WHERE reporter = ?
             GROUP BY state, outcome",
        )
        .bind(reporter)
        .fetch_all(&self.pool)
        .await?;
        Ok(standing_from(&rows))
    }

    /// What came of the reports the server of `domain` passed on.
    pub async fn server_standing(&self, domain: &str) -> anyhow::Result<Standing> {
        let rows = sqlx::query(
            "SELECT state, outcome, COUNT(*) AS n FROM reports WHERE forwarded_by = ?
             GROUP BY state, outcome",
        )
        .bind(domain)
        .fetch_all(&self.pool)
        .await?;
        Ok(standing_from(&rows))
    }

    /// Deletes what reports held once their time is up, then their
    /// summaries, then what the staff did:
    ///
    /// * an open report nobody resolved in `open_days` is resolved as no
    ///   action, and its reporter is not told anyone looked at it;
    /// * a resolved report's note, items and recordings go `keep_days`
    ///   after it was resolved;
    /// * its summary goes `summary_days` after it was resolved or
    ///   withdrawn;
    /// * the staff's actions go after `audit_days`.
    pub async fn sweep_reports(&self, times: ReportTimes, now: i64) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "UPDATE reports SET state = 'resolved', outcome = 'no-action', resolved_at = ?1,
                                resolved_by = 'the server', told = 1
             WHERE state = 'open' AND at < ?2",
        )
        .bind(now)
        .bind(now - i64::from(times.open_days) * DAY)
        .execute(&mut *tx)
        .await?;
        let before = now - i64::from(times.keep_days) * DAY;
        sqlx::query(
            "DELETE FROM report_audio WHERE report IN
                 (SELECT id FROM reports WHERE state = 'resolved' AND contents = 1
                                           AND (resolved_at < ?1 OR resolved_by = 'the server'))",
        )
        .bind(before)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE reports SET contents = 0, note = '', items = '[]'
             WHERE state = 'resolved' AND contents = 1
               AND (resolved_at < ?1 OR resolved_by = 'the server')",
        )
        .bind(before)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM reports WHERE state != 'open' AND resolved_at < ?")
            .bind(now - i64::from(times.summary_days) * DAY)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM admin_actions WHERE at < ?")
            .bind(now - i64::from(times.audit_days) * DAY)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Stops taking reports from an account, or takes them again. False
    /// if there is no such account.
    pub async fn set_no_reports(&self, username: &str, no_reports: bool) -> anyhow::Result<bool> {
        let done =
            sqlx::query("UPDATE users SET no_reports = ? WHERE name_key = ? AND pending = 0")
                .bind(no_reports)
                .bind(hermod_proto::user_key(username))
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Whether the server takes reports from account `user_id`, and
    /// when the account was made: Unix time.
    pub async fn reporter_state(&self, user_id: i64) -> anyhow::Result<Option<(bool, i64)>> {
        Ok(
            sqlx::query("SELECT no_reports, created_at FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .map(|r| (!r.get::<bool, _>("no_reports"), r.get("created_at"))),
        )
    }

    /// Says when an account was made: Unix time. For tests, since an
    /// account made in the last day sends one report a day.
    pub async fn set_account_made(&self, username: &str, at: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET created_at = ? WHERE name_key = ?")
            .bind(at)
            .bind(hermod_proto::user_key(username))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Says when a report came: Unix time. For tests, since a report
    /// takes what its reporter sends about the same person for a day.
    pub async fn set_report_time(&self, id: &str, at: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE reports SET at = ? WHERE id = ?")
            .bind(at)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Before an account is deleted: its open reports go, and its name
    /// goes out of the summaries of the others. An open report that
    /// was passed on to another server is withdrawn in place of
    /// deleted, as if its reporter had taken it back: what it held
    /// goes, and the other server is still to be told to withdraw its
    /// copy ([`Db::withdrawals_owed`]).
    pub(super) async fn forget_reporter(
        tx: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
        user_id: i64,
    ) -> anyhow::Result<()> {
        const PASSED_ON: &str = "reporter = ? AND state = 'open' AND passed_to IS NOT NULL";
        sqlx::query(&format!(
            "DELETE FROM report_audio WHERE report IN (SELECT id FROM reports WHERE {PASSED_ON})"
        ))
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
        sqlx::query(&format!(
            "UPDATE reports SET state = 'withdrawn', resolved_at = ?, contents = 0, note = '',
                                items = '[]', told = 1, withdraw_owed = 1
              WHERE {PASSED_ON}"
        ))
        .bind(crate::history::now())
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
        sqlx::query("DELETE FROM reports WHERE reporter = ? AND state = 'open'")
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
        sqlx::query("UPDATE reports SET from_address = '', reporter = NULL WHERE reporter = ?")
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    // --- what the staff did ------------------------------------------------

    /// Notes something the staff did: who (`admin`, an address or
    /// `operator`), what, about whom or what, and for which report.
    pub async fn audit(
        &self,
        admin: &str,
        action: &str,
        about: &str,
        report: Option<&str>,
        detail: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO admin_actions (at, admin, action, about, report, detail)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(crate::history::now())
        .bind(admin)
        .bind(action)
        .bind(audit_subject(about))
        .bind(report)
        .bind(audit_detail(action, detail))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// What the staff did since `since`, oldest first.
    pub async fn audit_list(&self, since: i64) -> anyhow::Result<Vec<AuditEntry>> {
        let rows = sqlx::query(
            "SELECT id, at, admin, action, about, report, detail FROM admin_actions
             WHERE at >= ? ORDER BY id",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| AuditEntry {
                id: r.get("id"),
                at: r.get("at"),
                admin: r.get("admin"),
                action: r.get("action"),
                about: audit_subject(r.get("about")).into(),
                report: r.get("report"),
                detail: audit_detail(r.get("action"), r.get("detail")).into(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "019b0f5e-7c3a-7abc-8def-0123456789ab";

    #[test]
    fn legacy_channel_audit_fields_are_not_routing_handles() {
        let room = "x".repeat(43);
        assert_eq!(audit_subject(&room), "Invite-only channel");
        assert_eq!(
            audit_detail("suspended the channel", &format!("about {room}")),
            ""
        );
        assert_eq!(
            audit_detail(crate::reports::did::DOWNLOADED, &format!("item {room}")),
            ""
        );
    }

    fn id(n: i64) -> String {
        format!("019b0f5e-7c3a-7abc-8def-{n:012x}")
    }

    fn items() -> Vec<ReportedItem> {
        vec![
            ReportedItem {
                seq: Some(4),
                from: "sam@example.org".into(),
                at: 90,
                kind: ReportedKind::Text {
                    text: "get lost".into(),
                },
            },
            ReportedItem {
                seq: None,
                from: "sam@example.org".into(),
                at: 95,
                kind: ReportedKind::Voice {
                    millis: 8000,
                    audio: Some(b"OggS recording".to_vec()),
                    kept_audio: 0,
                },
            },
        ]
    }

    fn row<'a>(
        id: &'a str,
        reporter: Option<i64>,
        about: &'a ReportAbout,
        items: &'a [ReportedItem],
    ) -> NewReportRow<'a> {
        NewReportRow {
            id,
            reporter,
            from: "kim@example.org",
            about,
            category: ReportCategory::Harassment,
            note: "a week of this",
            items,
            room: None,
            channel: None,
            hub: None,
            forward: true,
            forward_with_name: false,
            forward_note: false,
            forwarded_by: None,
            origin_id: None,
            at: 100,
        }
    }

    fn sam() -> ReportAbout {
        ReportAbout::Person {
            address: "sam@example.org".into(),
        }
    }

    /// A second report is added to the first only while the two
    /// together stay within what this server takes in one report.
    /// Otherwise it is kept by itself: adding is no way around the
    /// limit.
    #[tokio::test]
    async fn two_reports_become_one_only_within_the_size_of_one() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let (about, first) = (sam(), items());
        db.add_report(&row(ID, Some(kim), &about, &first))
            .await
            .unwrap();
        let second = vec![ReportedItem {
            seq: None,
            from: "sam@example.org".into(),
            at: 97,
            kind: ReportedKind::Voice {
                millis: 9000,
                audio: Some(vec![7; 3000]),
                kept_audio: 0,
            },
        }];
        let more = |max_bytes| MoreReport {
            reporter: kim,
            about: &about,
            note: "and again",
            items: &second,
            room: None,
            hub: None,
            forward: true,
            forward_with_name: false,
            forward_note: false,
            max_bytes,
        };
        // The recording alone is 4,000 bytes as it is written.
        assert_eq!(db.add_to_open_report(&more(4000), 0).await.unwrap(), None);
        let kept = db.report_with_audio(ID).await.unwrap().unwrap();
        assert_eq!(kept.report.items.len(), 2);
        assert_eq!(kept.report.note, "a week of this");
        assert_eq!(
            db.add_to_open_report(&more(8000), 0)
                .await
                .unwrap()
                .as_deref(),
            Some(ID)
        );
        let kept = db.report_with_audio(ID).await.unwrap().unwrap();
        assert_eq!(kept.report.items.len(), 3);
    }

    #[tokio::test]
    async fn a_report_is_kept_once_with_its_recordings_beside_it() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let (about, items) = (sam(), items());
        assert!(
            db.add_report(&row(ID, Some(kim), &about, &items))
                .await
                .unwrap()
        );
        assert!(
            !db.add_report(&row(ID, Some(kim), &about, &items))
                .await
                .unwrap(),
            "one sent twice is kept once"
        );
        assert_eq!(db.report_reporter(ID).await.unwrap(), Some(Some(kim)));
        assert_eq!(db.report_reporter(&id(9)).await.unwrap(), None);

        // The staff's view has no recording, only its size.
        let kept = db.reports(false).await.unwrap();
        assert_eq!(kept.len(), 1);
        let report = &kept[0].report;
        assert_eq!(report.about, about);
        assert_eq!(report.category, ReportCategory::Harassment);
        assert_eq!(report.note, "a week of this");
        assert_eq!(report.items[0], items[0]);
        assert_eq!(report.items[1], items[1].clone().without_audio());
        assert_eq!(report.items[1].audio_len(), 0);
        assert!(report.forward && !report.forward_with_name && !report.forward_note);
        assert_eq!(report.state, ReportState::Open);

        // To pass it on or save it, the recording comes back.
        let full = db.report_with_audio(ID).await.unwrap().unwrap();
        assert_eq!(full.report.items, items);

        // One another server passed on is kept once by that server's id.
        let second = id(2);
        let mut passed = row(&second, None, &about, &[]);
        passed.forwarded_by = Some("example.net");
        passed.origin_id = Some(ID);
        let twice = id(3);
        let mut again = row(&twice, None, &about, &[]);
        again.forwarded_by = Some("example.net");
        again.origin_id = Some(ID);
        assert!(db.add_report(&passed).await.unwrap());
        assert!(!db.add_report(&again).await.unwrap());
        assert!(db.has_passed_on_report("example.net", ID).await.unwrap());
        assert!(!db.has_passed_on_report("example.com", ID).await.unwrap());
        assert_eq!(db.reports(false).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn reports_are_kept_up_to_the_most() {
        let db = Db::open_in_memory().await.unwrap();
        let about = sam();
        for i in 0..MAX_REPORTS + 2 {
            let id = id(i);
            let mut report = row(&id, None, &about, &[]);
            report.at = i;
            assert!(db.add_report(&report).await.unwrap());
        }
        let kept = db.reports(false).await.unwrap();
        assert_eq!(kept.len() as i64, MAX_REPORTS);
        assert_eq!(kept[0].report.at, 2, "the oldest went");
    }

    #[tokio::test]
    async fn a_flood_of_reports_pushes_out_its_own_and_those_done_with_first() {
        let db = Db::open_in_memory().await.unwrap();
        let about = sam();
        let add = |n: i64, server: Option<&'static str>| {
            let (db, about) = (&db, &about);
            async move {
                let (id, origin) = (id(n), id(1_000_000 + n));
                let mut report = row(&id, None, about, &[]);
                report.at = n;
                report.forwarded_by = server;
                report.origin_id = server.map(|_| origin.as_str());
                assert!(db.add_report(&report).await.unwrap());
            }
        };
        // Two reports made here: one the staff are done with, one open.
        add(0, None).await;
        add(1, None).await;
        assert!(
            db.resolve_report(&id(0), ReportOutcome::NoAction, "operator", 50)
                .await
                .unwrap()
        );
        // Another server passes on far more than it may have kept: its
        // own oldest go, and nothing anyone else reported.
        for n in 0..MAX_REPORTS_PASSED_ON + 20 {
            add(100 + n, Some("example.net")).await;
        }
        let kept = db.reports(true).await.unwrap();
        let passed_on = |server: &str| {
            kept.iter()
                .filter(|k| k.report.forwarded_by.as_deref() == Some(server))
                .count() as i64
        };
        assert_eq!(passed_on("example.net"), MAX_REPORTS_PASSED_ON);
        assert_eq!(kept[0].report.at, 0);
        assert_eq!(kept[1].report.at, 1);
        assert_eq!(kept[2].report.at, 120, "its own oldest went");
        // A server that passes on one report only.
        add(9_000, Some("few.test")).await;
        // Many servers together fill the whole: the one the staff are
        // done with goes before the open one.
        let servers: Vec<&'static str> = (0..MAX_REPORTS / MAX_REPORTS_PASSED_ON)
            .map(|n| &*Box::leak(format!("example{n}.test").into_boxed_str()))
            .collect();
        let mut n = 10_000;
        for server in &servers {
            for _ in 0..MAX_REPORTS_PASSED_ON {
                add(n, Some(server)).await;
                n += 1;
            }
        }
        let kept = db.reports(true).await.unwrap();
        assert_eq!(kept.len() as i64, MAX_REPORTS);
        assert!(
            kept.iter().all(|k| k.report.at != 0),
            "the resolved one went"
        );
        assert!(
            kept.iter().any(|k| k.report.at == 1),
            "the open one made here stayed"
        );
        // The servers with the most kept here lost their oldest. The
        // server with a single report kept it, though it was older
        // than all of theirs.
        assert!(
            kept.iter()
                .any(|k| k.report.forwarded_by.as_deref() == Some("few.test")),
            "the one report of a server with one went"
        );
    }

    #[tokio::test]
    async fn a_withdrawn_report_that_was_passed_on_is_owed_to_the_other_server() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let (about, items) = (sam(), items());
        let (kept_here, passed, open) = (id(1), id(2), id(3));
        for id in [&kept_here, &passed, &open] {
            db.add_report(&row(id, Some(kim), &about, &items))
                .await
                .unwrap();
        }
        for id in [&passed, &open] {
            assert_eq!(
                db.report_passed(id, "example.net").await.unwrap(),
                Passed::Noted
            );
        }
        assert!(db.withdrawals_owed(10).await.unwrap().is_empty());
        // One that was taken back, or deleted, while it was on its way
        // to the other server: the first is owed from when it arrived.
        let (raced, deleted) = (id(4), id(5));
        for id in [&raced, &deleted] {
            db.add_report(&row(id, Some(kim), &about, &items))
                .await
                .unwrap();
        }
        assert_eq!(
            db.withdraw_report(&raced, kim, 150).await.unwrap(),
            Withdrawn::Done
        );
        assert!(db.withdrawals_owed(10).await.unwrap().is_empty());
        assert_eq!(
            db.report_passed(&raced, "example.com").await.unwrap(),
            Passed::Withdrawn
        );
        assert_eq!(
            db.withdrawals_owed(10).await.unwrap(),
            [(raced.clone(), "example.com".to_string())]
        );
        db.withdrawal_told(&raced).await.unwrap();
        assert!(db.delete_report(&deleted).await.unwrap());
        assert_eq!(
            db.report_passed(&deleted, "example.com").await.unwrap(),
            Passed::Gone
        );
        // Only one that was passed on, and only once it is withdrawn.
        for id in [&kept_here, &passed] {
            assert_eq!(
                db.withdraw_report(id, kim, 200).await.unwrap(),
                Withdrawn::Done
            );
        }
        assert_eq!(
            db.withdrawals_owed(10).await.unwrap(),
            [(passed.clone(), "example.net".to_string())]
        );
        // Until the other server answered.
        db.withdrawal_told(&passed).await.unwrap();
        assert!(db.withdrawals_owed(10).await.unwrap().is_empty());
        // A copy from another server is withdrawn by that server and
        // its id there, while it is open, and by nobody else.
        let mut copy = row(ID, None, &about, &items);
        copy.forwarded_by = Some("example.net");
        let theirs = id(77);
        copy.origin_id = Some(&theirs);
        db.add_report(&copy).await.unwrap();
        assert!(
            !db.withdraw_passed_on("example.com", &theirs, 300)
                .await
                .unwrap()
        );
        assert!(!db.withdraw_passed_on("example.net", ID, 300).await.unwrap());
        assert!(db.report_with_audio(ID).await.unwrap().unwrap().contents);
        assert!(
            db.withdraw_passed_on("example.net", &theirs, 300)
                .await
                .unwrap()
        );
        assert!(
            !db.withdraw_passed_on("example.net", &theirs, 300)
                .await
                .unwrap()
        );
        let gone = db.report_with_audio(ID).await.unwrap().unwrap();
        assert_eq!(gone.report.state, ReportState::Withdrawn);
        assert!(!gone.contents && gone.report.items.is_empty());
        // It is nothing this server owes anyone.
        assert!(db.withdrawals_owed(10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_withdrawn_report_keeps_nothing_it_held() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let ana = db.create_user("Ana", "correct horse").await.unwrap().id;
        let (about, items) = (sam(), items());
        db.add_report(&row(ID, Some(kim), &about, &items))
            .await
            .unwrap();
        // Only its reporter takes it back.
        assert_eq!(
            db.withdraw_report(ID, ana, 200).await.unwrap(),
            Withdrawn::Unknown
        );
        assert_eq!(
            db.withdraw_report(ID, kim, 200).await.unwrap(),
            Withdrawn::Done
        );
        assert_eq!(
            db.withdraw_report(ID, kim, 200).await.unwrap(),
            Withdrawn::NotOpen
        );
        assert!(db.reports(false).await.unwrap().is_empty());
        let kept = db.report_with_audio(ID).await.unwrap().unwrap();
        assert!(!kept.contents);
        assert_eq!(kept.report.state, ReportState::Withdrawn);
        assert!(kept.report.note.is_empty() && kept.report.items.is_empty());
        let audio: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM report_audio")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(audio, 0);
        // Its reporter still sees that they made it, and nobody is told
        // that the staff looked at it.
        let sent = db.sent_reports(kim).await.unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].state, ReportState::Withdrawn);
        assert!(db.reviewed_untold(None).await.unwrap().is_empty());
        assert!(db.sent_reports(ana).await.unwrap().is_empty());
    }

    /// A server that passes reports on and takes each back leaves a
    /// row behind each time, kept for a year. Only so many of one
    /// server's are kept, and no other server's go for them.
    #[tokio::test]
    async fn what_is_left_of_reports_taken_back_by_another_server_is_kept_up_to_the_most() {
        let db = Db::open_in_memory().await.unwrap();
        let about = sam();
        let left = |server: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM reports WHERE contents = 0 AND forwarded_by = ?",
                )
                .bind(server)
                .fetch_one(&db.pool)
                .await
                .unwrap()
            }
        };
        let pass_and_take_back = |n: i64, server: &'static str| {
            let (db, about) = (db.clone(), about.clone());
            async move {
                let (id, theirs) = (id(n), id(100_000 + n));
                let mut report = row(&id, None, &about, &[]);
                report.forwarded_by = Some(server);
                report.origin_id = Some(&theirs);
                assert!(db.add_report(&report).await.unwrap());
                assert!(db.withdraw_passed_on(server, &theirs, 200).await.unwrap());
            }
        };
        pass_and_take_back(1, "example.com").await;
        for n in 0..MAX_REPORTS_PASSED_ON + 20 {
            pass_and_take_back(10 + n, "example.net").await;
        }
        assert_eq!(left("example.net").await, MAX_REPORTS_PASSED_ON);
        assert_eq!(left("example.com").await, 1);
    }

    #[tokio::test]
    async fn a_resolved_report_is_told_once_and_counts_in_its_reporters_standing() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let about = sam();
        for (n, outcome) in [
            (1, Some(ReportOutcome::Acted)),
            (2, Some(ReportOutcome::False)),
            (3, Some(ReportOutcome::NoAction)),
            (4, None),
        ] {
            let id = id(n);
            db.add_report(&row(&id, Some(kim), &about, &[]))
                .await
                .unwrap();
            if let Some(outcome) = outcome {
                assert!(
                    db.resolve_report(&id, outcome, "operator", 150)
                        .await
                        .unwrap()
                );
                assert!(
                    !db.resolve_report(&id, outcome, "operator", 150)
                        .await
                        .unwrap(),
                    "a report is resolved once"
                );
            }
        }
        assert_eq!(
            db.reporter_standing(kim).await.unwrap(),
            Standing {
                sent: 4,
                open: 1,
                acted: 1,
                no_action: 1,
                found_false: 1,
                withdrawn: 0
            }
        );
        let untold = db.reviewed_untold(Some(kim)).await.unwrap();
        assert_eq!(untold.len(), 3);
        assert_eq!(untold[0], (id(1), kim, about.clone()));
        for (id, _, _) in &untold {
            db.report_told(id).await.unwrap();
        }
        assert!(db.reviewed_untold(None).await.unwrap().is_empty());
        let kept = db.report(&id(2)).await.unwrap().unwrap();
        assert_eq!(kept.report.outcome, Some(ReportOutcome::False));
        assert_eq!(kept.resolved_by.as_deref(), Some("operator"));
        assert_eq!(kept.resolved_at, Some(150));
    }

    #[tokio::test]
    async fn reports_lose_what_they_held_and_then_their_summaries_on_time() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let (about, items) = (sam(), items());
        let times = ReportTimes {
            keep_days: 90,
            open_days: 180,
            summary_days: 365,
            audit_days: 730,
        };
        let (resolved, open) = (id(1), id(2));
        db.add_report(&row(&resolved, Some(kim), &about, &items))
            .await
            .unwrap();
        db.add_report(&row(&open, Some(kim), &about, &items))
            .await
            .unwrap();
        db.resolve_report(&resolved, ReportOutcome::Acted, "operator", 100)
            .await
            .unwrap();
        db.audit(
            "operator",
            "resolved a report about",
            "sam@example.org",
            Some(&resolved),
            "",
        )
        .await
        .unwrap();

        // Nothing goes before its time.
        db.sweep_reports(times, 100 + 89 * DAY).await.unwrap();
        let kept = db.report_with_audio(&resolved).await.unwrap().unwrap();
        assert!(kept.contents);
        assert_eq!(kept.report.items, items);

        // What a resolved report held goes after `keep_days`.
        db.sweep_reports(times, 101 + 90 * DAY).await.unwrap();
        let kept = db.report_with_audio(&resolved).await.unwrap().unwrap();
        assert!(!kept.contents);
        assert!(kept.report.note.is_empty() && kept.report.items.is_empty());
        assert_eq!(kept.report.outcome, Some(ReportOutcome::Acted));
        let still = db.report_with_audio(&open).await.unwrap().unwrap();
        assert_eq!(
            still.report.items, items,
            "an open report keeps what it holds"
        );

        // An open report nobody resolved ends as no action, and its
        // reporter is not told that anyone looked at it.
        db.sweep_reports(times, 101 + 180 * DAY).await.unwrap();
        let ended = db.report_with_audio(&open).await.unwrap().unwrap();
        assert_eq!(ended.report.state, ReportState::Resolved);
        assert_eq!(ended.report.outcome, Some(ReportOutcome::NoAction));
        assert!(!ended.contents && ended.report.items.is_empty());
        let untold = db.reviewed_untold(None).await.unwrap();
        assert_eq!(untold.len(), 1);
        assert_eq!(untold[0].0, resolved);
        let audio: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM report_audio")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(audio, 0);

        // Summaries go `summary_days` after they were resolved, and
        // what the staff did after `audit_days`.
        db.sweep_reports(times, 101 + 365 * DAY).await.unwrap();
        assert!(db.report(&resolved).await.unwrap().is_none());
        assert!(db.report(&open).await.unwrap().is_some());
        assert_eq!(db.audit_list(0).await.unwrap().len(), 1);
        let later = crate::history::now() + 731 * DAY;
        db.sweep_reports(times, later).await.unwrap();
        assert!(db.report(&open).await.unwrap().is_none());
        assert!(db.audit_list(0).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn deleting_an_account_deletes_its_open_reports_and_unnames_the_rest() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let about = sam();
        let (open, resolved) = (id(1), id(2));
        db.add_report(&row(&open, Some(kim), &about, &[]))
            .await
            .unwrap();
        db.add_report(&row(&resolved, Some(kim), &about, &[]))
            .await
            .unwrap();
        db.resolve_report(&resolved, ReportOutcome::Acted, "operator", 150)
            .await
            .unwrap();
        // One more is open and was passed on to another server.
        let passed = id(3);
        let items = items();
        db.add_report(&row(&passed, Some(kim), &about, &items))
            .await
            .unwrap();
        assert_eq!(
            db.report_passed(&passed, "example.net").await.unwrap(),
            Passed::Noted
        );
        assert!(db.delete_user("Kim").await.unwrap());
        assert!(db.report(&open).await.unwrap().is_none());
        let kept = db.report(&resolved).await.unwrap().unwrap();
        assert_eq!(kept.reporter, None);
        assert_eq!(kept.report.from, "");
        assert!(db.reviewed_untold(None).await.unwrap().is_empty());
        // The one passed on is withdrawn, holds nothing and names
        // nobody, and the other server is still to be told.
        let gone = db.report(&passed).await.unwrap().unwrap();
        assert_eq!(gone.report.state, ReportState::Withdrawn);
        assert!(!gone.contents && gone.report.items.is_empty());
        assert_eq!((gone.reporter, gone.report.from.as_str()), (None, ""));
        assert_eq!(
            db.withdrawals_owed(10).await.unwrap(),
            [(passed.clone(), "example.net".to_string())]
        );
    }

    #[tokio::test]
    async fn an_account_can_be_stopped_from_reporting() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "correct horse").await.unwrap().id;
        let (takes, made) = db.reporter_state(kim).await.unwrap().unwrap();
        assert!(takes);
        assert!(made > 0);
        assert!(db.set_no_reports("kim", true).await.unwrap());
        assert!(!db.reporter_state(kim).await.unwrap().unwrap().0);
        assert!(db.set_no_reports("Kim", false).await.unwrap());
        assert!(db.reporter_state(kim).await.unwrap().unwrap().0);
        assert!(!db.set_no_reports("Nobody", true).await.unwrap());
    }
}
