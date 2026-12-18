//! Private evidence waits in the bounded report queue. The host signs
//! for its durable receipt before the worker tries to resolve any place.
use super::{Db, NewReportRow, places};
use crate::federation::reports::{JOBS_WAITING, JOBS_WAITING_OF_SERVER, Job};
use anyhow::ensure;
use hermod_proto::{
    ReportAbout,
    binding::{Account, Id},
    control::settlement::{CaseRoute, CaseSubmission, WithdrawCase},
    report::CaseSubject,
    wire::Forwarded,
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

// Keep the forwarding route outside both evidence and staff projections.
pub(super) async fn reserve(
    conn: &mut SqliteConnection,
    report: &NewReportRow<'_>,
    route: Option<CaseRoute>,
) -> anyhow::Result<()> {
    let (ReportAbout::PrivateChannel { room }, Some(host)) = (report.about, report.hub) else {
        return Ok(());
    };
    if !report.forward || report.forwarded_by.is_some() || report.room != Some(room.as_str()) {
        return Ok(());
    }
    let (case, binding) = route.map_or_else(|| (Id::fresh(), None), |r| (r.case, Some(r.binding)));
    sqlx::query(
        "INSERT INTO case_forwarding(report,destination,external_case,binding)
        VALUES(?,?,?,?) ON CONFLICT(destination,external_case) DO NOTHING",
    )
    .bind(report.id)
    .bind(host)
    .bind(case.0.as_slice())
    .bind(binding.map(|id| id.0.to_vec()))
    .execute(conn)
    .await?;
    Ok(())
}

impl Db {
    // Re-read consent, contents, attribution and reach under the same
    // writer that freezes the exact bytes and records the staff action.
    pub(crate) async fn queue_private_report(
        &self,
        domain: &str,
        section: &crate::config::FederationSection,
        report: &hermod_proto::Report,
        host: &str,
        by: &str,
    ) -> anyhow::Result<Option<i64>> {
        let now = crate::history::now();
        let (id, signer) = crate::federation::keys::signing_key(self, section, now).await?;
        let issuer = super::standing::Issuer {
            domain,
            id: &id,
            signer: &signer,
            now,
        };
        let mut tx = self.begin_write().await?;
        let Some(kept) = Self::with_audio(&mut tx, &report.id).await? else {
            return Ok(None);
        };
        if !kept.contents || kept.report != *report {
            return Ok(None);
        }
        let Some(row)=sqlx::query("SELECT f.external_case,f.binding FROM case_forwarding f
            JOIN reports r ON r.id=f.report JOIN users u ON u.id=r.reporter
            JOIN hub_rooms h ON h.room=r.room AND h.hub=f.destination
            WHERE f.report=? AND f.destination=? AND f.delivery IS NULL
            AND r.about_kind='private_channel' AND r.about=r.room AND r.hub=f.destination
            AND NOT u.local_only AND NOT EXISTS(SELECT 1 FROM channels WHERE room_id=r.room AND local)
            AND NOT EXISTS(SELECT 1 FROM moved_rooms WHERE room=r.room AND local)")
            .bind(&report.id).bind(host).fetch_optional(&mut *tx).await? else{return Ok(None)};
        let case = Id(row.try_get::<&[u8], _>("external_case")?.try_into()?);
        let binding = row
            .try_get::<Option<&[u8]>, _>("binding")?
            .map(<[u8; 16]>::try_from)
            .transpose()?
            .map(Id);
        let Some(submission) = CaseSubmission::reviewed(report, case, domain, host, binding) else {
            return Ok(None);
        };
        if sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM control_outbox WHERE destination=? AND case_report IS NOT NULL",
        )
        .bind(host)
        .fetch_one(&mut *tx)
        .await?
            >= i64::from(JOBS_WAITING_OF_SERVER)
        {
            return Ok(None);
        }
        let seq =
            super::routes::enqueue(&mut tx, &issuer, host, &Forwarded::Case { submission }).await?;
        let delivery = sqlx::query_scalar::<_, Vec<u8>>(
            "UPDATE control_outbox SET case_report=?,expires=? WHERE sequence=? RETURNING delivery",
        )
        .bind(&report.id)
        .bind(now + RETRY)
        .bind(seq)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("UPDATE case_forwarding SET delivery=?,binding=NULL WHERE report=?")
            .bind(delivery)
            .bind(&report.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE reports SET passed_to=? WHERE id=?")
            .bind(host)
            .bind(&report.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO admin_actions(at,admin,action,about,report,detail)
            VALUES(?,?,?,'Invite-only channel',?,?)",
        )
        .bind(now)
        .bind(by)
        .bind(crate::reports::did::PASSED_ON)
        .bind(&report.id)
        .bind(host)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(seq))
    }

    pub(crate) async fn pending_cases(
        &self,
        domain: &str,
        section: &crate::config::FederationSection,
    ) -> anyhow::Result<Vec<(i64, String, bool)>> {
        let now = crate::history::now();
        let rows=sqlx::query("SELECT destination,external_case,delivery,expires FROM case_cancellations c
            WHERE sequence IS NULL AND expires>? AND (SELECT count(*) FROM control_outbox WHERE destination=c.destination)<1000
            ORDER BY expires LIMIT 32").bind(now).fetch_all(&self.pool).await?;
        if !rows.is_empty() {
            let (id, signer) = crate::federation::keys::signing_key(self, section, now).await?;
            let issuer = super::standing::Issuer {
                domain,
                id: &id,
                signer: &signer,
                now,
            };
            for row in rows {
                let mut tx = self.begin_write().await?;
                let host = row.try_get::<&str, _>("destination")?;
                let case = Id(row.try_get::<&[u8], _>("external_case")?.try_into()?);
                let delivery = Id(row.try_get::<&[u8], _>("delivery")?.try_into()?);
                if sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM control_outbox WHERE destination=?",
                )
                .bind(host)
                .fetch_one(&mut *tx)
                .await?
                    >= 1000
                {
                    continue;
                }
                let change = Forwarded::Withdrawal {
                    withdraw: WithdrawCase { case, delivery },
                };
                let seq = super::routes::enqueue(&mut tx, &issuer, host, &change).await?;
                let changed=sqlx::query("UPDATE case_cancellations SET sequence=? WHERE destination=? AND external_case=? AND delivery=? AND sequence IS NULL")
                    .bind(seq).bind(host).bind(case.0.as_slice()).bind(delivery.0.as_slice()).execute(&mut *tx).await?;
                if changed.rows_affected() == 1 {
                    sqlx::query(
                        "UPDATE control_outbox SET withdrawal=1,expires=? WHERE sequence=?",
                    )
                    .bind(row.try_get::<i64, _>("expires")?)
                    .bind(seq)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                }
            }
        }
        Ok(sqlx::query_as("SELECT sequence,destination,withdrawal FROM control_outbox WHERE
            (withdrawal OR case_report IS NOT NULL) AND retry_at<=unixepoch() AND expires>unixepoch()
            ORDER BY withdrawal DESC,retry_at,sequence LIMIT 32").fetch_all(&self.pool).await?)
    }
}
