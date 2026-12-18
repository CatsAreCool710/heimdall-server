//! Private evidence waits in the bounded report queue. The host signs
//! for its durable receipt before the worker tries to resolve any place.
use super::{Db, NewReportRow, places};
use crate::federation::reports::{JOBS_WAITING, JOBS_WAITING_OF_SERVER, Job};
use anyhow::ensure;
use hermod_proto::{
    ReportAbout,
    binding::{Account, Id},
    control::settlement::{CaseSubmission, WithdrawCase},
    report::CaseSubject,
};
use sqlx::{Row, SqliteConnection};

pub(super) const RETRY: i64 = 30 * 86400;

pub(super) async fn receive(
    conn: &mut SqliteConnection,
    home: &str,
    delivery: Id,
    submission: CaseSubmission,
    now: i64,
) -> anyhow::Result<()> {
    let e = &submission.evidence;
    ensure!(
        submission.valid()
            && matches!(e.subject, CaseSubject::PrivateChannel {})
            && e.from
                .as_deref()
                .is_none_or(|a| hermod_proto::account_of_server(a, home).is_some())
            && crate::reports::check_speakers(&e.items).is_ok(),
        "Invalid case evidence"
    );
    let case = submission.case;
    // A withdrawal can overtake the original request. A second attempt
    // cannot replace either that cancellation or the first reviewed copy.
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM case_inbox WHERE home=? AND external_case=?)",
    )
    .bind(home)
    .bind(case.0.as_slice())
    .fetch_one(&mut *conn)
    .await?
    {
        return Ok(());
    }
    let job = serde_json::to_string(&Job::Private {
        origin: home.into(),
        submission: Box::new(submission),
    })?;
    let queued =
        super::reports::queue(conn, home, &job, JOBS_WAITING, JOBS_WAITING_OF_SERVER).await?;
    ensure!(queued.is_some(), "Case queue full");
    sqlx::query(
        "INSERT INTO case_inbox(home,external_case,delivery,job,expires) VALUES(?,?,?,?,?)",
    )
    .bind(home)
    .bind(case.0.as_slice())
    .bind(delivery.0.as_slice())
    .bind(queued)
    .bind(now + RETRY)
    .execute(conn)
    .await?;
    Ok(())
}

pub(super) async fn cancel(
    conn: &mut SqliteConnection,
    home: &str,
    withdraw: &WithdrawCase,
    now: i64,
) -> anyhow::Result<()> {
    // Neither a guessed case nor an unrelated delivery can withdraw
    // someone else's copy. Both orders get the ordinary signed receipt.
    let row = sqlx::query(
        "INSERT INTO case_inbox(home,external_case,delivery,expires)
        VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
    )
    .bind(home)
    .bind(withdraw.case.0.as_slice())
    .bind(withdraw.delivery.0.as_slice())
    .bind(now + RETRY)
    .execute(&mut *conn)
    .await?;
    if row.rows_affected() != 0 {
        return Ok(());
    }
    let Some(row)=sqlx::query("UPDATE case_inbox SET expires=? WHERE home=? AND external_case=? AND delivery=? RETURNING job,report")
        .bind(now+RETRY).bind(home).bind(withdraw.case.0.as_slice()).bind(withdraw.delivery.0.as_slice())
        .fetch_optional(&mut *conn).await? else {return Ok(())};
    if let Some(job) = row.try_get::<Option<i64>, _>("job")? {
        sqlx::query("DELETE FROM federation_report_jobs WHERE id=?")
            .bind(job)
            .execute(&mut *conn)
            .await?;
    }
    if let Some(id) = row.try_get::<Option<&str>, _>("report")? {
        super::reports::withdraw_copy(conn, home, id, now).await?;
    }
    Ok(())
}

async fn target(
    conn: &mut SqliteConnection,
    home: &str,
    submission: &CaseSubmission,
    now: i64,
) -> anyhow::Result<Option<(i64, String)>> {
    let Some(binding) = submission.binding else {
        return Ok(None);
    };
    let Some(row)=sqlx::query("SELECT c.id,c.room_id,p.address,p.lifetime,p.identity FROM case_routes r
        JOIN channels c ON c.id=r.channel JOIN room_generations g ON g.room=c.room_id AND g.generation=r.generation
        JOIN account_places p ON p.channel=r.channel AND p.address=r.address
        WHERE r.home=? AND r.external_case=? AND r.binding=? AND r.expires>? AND c.name IS NULL AND NOT c.local")
        .bind(home).bind(submission.case.0.as_slice()).bind(binding.0.as_slice()).bind(now)
        .fetch_optional(&mut *conn).await? else {return Ok(None)};
    let account = Account {
        address: row.try_get("address")?,
        incarnation: Id(row.try_get::<&[u8], _>("lifetime")?.try_into()?),
        identity: row.try_get::<&[u8], _>("identity")?.try_into()?,
    };
    let channel = row.try_get("id")?;
    if !account.at_home(home)
        || submission
            .evidence
            .from
            .as_deref()
            .is_some_and(|from| !hermod_proto::same_address(from, &account.address))
        || !places::admitted(conn, channel, &account, true).await?
    {
        return Ok(None);
    }
    Ok(Some((channel, row.try_get("room_id")?)))
}

impl Db {
    pub(crate) async fn keep_private_case(
        &self,
        job: i64,
        home: &str,
        submission: CaseSubmission,
    ) -> anyhow::Result<Option<String>> {
        let mut tx = self.begin_write().await?;
        let now = crate::history::now();
        let case = submission.case;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM case_inbox WHERE home=? AND external_case=? AND job=?)",
        )
        .bind(home)
        .bind(case.0.as_slice())
        .bind(job)
        .fetch_one(&mut *tx)
        .await?
        {
            return Ok(None);
        }
        let target = target(&mut tx, home, &submission, now).await?;
        let about = ReportAbout::PrivateChannel {
            room: target.as_ref().map(|(_, r)| r.clone()).unwrap_or_default(),
        };
        let e = submission.evidence;
        let id = uuid::Uuid::now_v7().to_string();
        let items = crate::reports::with_sane_times(e.items, now);
        let row = NewReportRow {
            id: &id,
            reporter: None,
            from: e.from.as_deref().unwrap_or_default(),
            about: &about,
            category: e.category,
            note: e.note.as_deref().unwrap_or_default().trim(),
            items: &items,
            room: None,
            channel: None,
            hub: None,
            forward: false,
            forward_with_name: false,
            forward_note: false,
            forwarded_by: Some(home),
            origin_id: None,
            at: e.at.clamp(0, now),
        };
        ensure!(
            super::reports::insert(&mut tx, &row).await?,
            "Case could not be stored"
        );
        if let Some((channel, _)) = target {
            sqlx::query("INSERT INTO private_cases(report,channel) VALUES(?,?)")
                .bind(&id)
                .bind(channel)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("DELETE FROM case_routes WHERE home=? AND external_case=?")
            .bind(home)
            .bind(case.0.as_slice())
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE case_inbox SET report=? WHERE job=?")
            .bind(&id)
            .bind(job)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM federation_report_jobs WHERE id=?")
            .bind(job)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(id))
    }
}
