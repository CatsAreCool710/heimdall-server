//! Staff operate on a public reference or one verified report. No caller
//! supplies a room. Resolve before locking, then check the same binding and
//! the actor again in the write transaction.

use hermod_proto::{
    AdminRequest, ChannelAction, JoinAccept, ReportAbout, TicketRecord, moderation::ChannelState,
};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqliteConnection};

use super::{ACCOUNT_COLUMNS, Account, Db, NewReportRow, account_from};
use crate::{actions::did, history::now};

pub(crate) const UNAVAILABLE: &str = "That channel action is unavailable.";

async fn on_roster(
    conn: &mut SqliteConnection,
    room: &str,
    json: Option<&str>,
    address: &str,
) -> anyhow::Result<Option<bool>> {
    let Some(state) = json.and_then(|s| serde_json::from_str::<ChannelState>(s).ok()) else {
        return Ok(None);
    };
    let state = super::succession::restore(conn, room, state).await?;
    Ok(state
        .admins(None)
        .map(|a| a.roster.level_of(address).is_some()))
}

// Written atomically with a new case. An old report cannot gain authority
// when the name, account or room is reused. A forwarded claim without a
// verified host admission is evidence only.
pub(super) async fn bind_case(
    conn: &mut SqliteConnection,
    report: &NewReportRow<'_>,
) -> anyhow::Result<()> {
    let (Some(user), ReportAbout::PrivateChannel { room }) = (report.reporter, report.about) else {
        return Ok(());
    };
    if report.hub.is_some() || report.forwarded_by.is_some() || report.room != Some(room.as_str()) {
        return Ok(());
    }
    let Some(row) = sqlx::query(
        "SELECT c.id, c.state, m.join_accept, m.join_ticket
           FROM channels c JOIN channel_members m ON m.room=c.room_id AND m.user_id=?2
          WHERE c.room_id=?1 AND c.name IS NULL AND (m.guest_until IS NULL OR m.guest_until>?3)",
    )
    .bind(room)
    .bind(user)
    .bind(now())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(());
    };
    let retained = || -> Option<bool> {
        let accept: JoinAccept =
            serde_json::from_str(row.get::<Option<&str>, _>("join_accept")?).ok()?;
        let ticket: TicketRecord =
            serde_json::from_str(row.get::<Option<&str>, _>("join_ticket")?).ok()?;
        Some(
            hermod_proto::same_address(&accept.address, report.from)
                && ticket.taken_with(room, &accept),
        )
    };
    if on_roster(conn, room, row.get("state"), report.from).await? == Some(true)
        || retained() == Some(true)
    {
        sqlx::query("INSERT INTO private_cases(report,channel) VALUES(?,?)")
            .bind(report.id)
            .bind(row.get::<i64, _>("id"))
            .execute(conn)
            .await?;
    }
    Ok(())
}

struct Target {
    room: String,
    revision: u64,
    channel: i64,
    about: String,
    case: Option<String>,
    public: Option<String>,
}

async fn private_target(
    conn: &mut SqliteConnection,
    id: &str,
    actor: &str,
    lift: bool,
) -> anyhow::Result<Option<Target>> {
    let row = sqlx::query(
        "SELECT c.id,c.room_id,c.state,c.suspended_at,x.revision,x.suspension_case,
                r.from_address,r.state AS status,p.channel
           FROM channel_controls x JOIN channels c ON c.id=x.channel
           LEFT JOIN reports r ON r.id=?1 AND r.about_kind='private_channel' AND r.about=c.room_id
           LEFT JOIN private_cases p ON p.report=r.id AND p.channel=c.id
          WHERE c.name IS NULL AND (x.suspension_case=?1 OR (p.channel IS NOT NULL AND r.state='open' AND r.contents=1))")
        .bind(id).fetch_optional(&mut *conn).await?;
    let Some(row) = row else { return Ok(None) };
    let continuing = row.get::<Option<&str>, _>("suspension_case") == Some(id);
    if continuing && !lift
        || row
            .get::<Option<&str>, _>("from_address")
            .is_some_and(|from| hermod_proto::same_address(from, actor))
        || on_roster(conn, row.get("room_id"), row.get("state"), actor).await? != Some(false)
    {
        return Ok(None);
    }
    Ok(Some(Target {
        room: row.get("room_id"),
        revision: row.get::<i64, _>("revision") as u64,
        channel: row.get("id"),
        about: "Invite-only channel".into(),
        case: Some(id.into()),
        public: None,
    }))
}

async fn target(
    conn: &mut SqliteConnection,
    request: &AdminRequest,
    actor: &str,
    domain: &str,
) -> anyhow::Result<Option<Target>> {
    let reference = match request {
        AdminRequest::PublicChannelAction { reference, .. }
        | AdminRequest::SetChannelMembers { reference, .. } => reference,
        AdminRequest::ReportChannelAction { id, change, .. } => {
            return private_target(
                conn,
                id,
                actor,
                matches!(change, ChannelAction::Lift { .. }),
            )
            .await;
        }
        _ => return Ok(None),
    };
    let row = sqlx::query(
        "SELECT c.room_id,c.id,c.name,c.local,c.suspended_at,x.revision
        FROM channels c JOIN channel_controls x ON x.channel=c.id
        WHERE c.name IS NOT NULL AND x.reference=?",
    )
    .bind(reference.0.as_slice())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|row| {
        let name = row.get::<&str, _>("name");
        let about = if row.get::<bool, _>("local") {
            hermod_proto::local_channel_address(name)
        } else {
            hermod_proto::channel_address(name, domain)
        };
        Target {
            room: row.get("room_id"),
            revision: row.get::<i64, _>("revision") as u64,
            channel: row.get("id"),
            about,
            case: None,
            public: Some(name.to_owned()),
        }
    }))
}

pub(super) async fn holds(
    conn: &mut SqliteConnection,
    channel: i64,
    case: Option<&str>,
) -> anyhow::Result<Vec<hermod_proto::Suspension>> {
    use hermod_proto::{Suspension, binding::Id, record::Digest};
    let rows = sqlx::query(
        "SELECT h.token,h.source IS NOT NULL AS inherited,h.until_at,x.reference
        FROM channel_holds h JOIN channel_controls x ON h.channel=x.channel
        WHERE h.channel=?1 AND (h.source IS NOT NULL OR h.report IS ?2) ORDER BY h.started,h.token",
    )
    .bind(channel)
    .bind(case)
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|r| {
            let digest = Digest::of(
                "channel suspension view",
                &[
                    r.try_get("token")?,
                    r.try_get("reference")?,
                    case.unwrap_or("").as_bytes(),
                ],
            );
            Ok(Suspension {
                hold: Id(digest.0[..16].try_into()?),
                inherited: r.try_get("inherited")?,
                until: r.try_get("until_at")?,
            })
        })
        .collect()
}

impl Db {
    pub(super) async fn locked(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM channels c JOIN channel_controls x
          ON c.id=x.channel WHERE c.room_id=? AND (x.locked OR EXISTS
          (SELECT 1 FROM admission_reviews h WHERE h.channel=c.id)))",
        )
        .bind(room)
        .fetch_one(conn)
        .await?)
    }

    #[cfg(test)]
    pub(crate) async fn hold_for_review(&self, room: &str) {
        sqlx::query("INSERT INTO channels(room_id) VALUES(?)")
            .bind(room)
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO admission_reviews SELECT id FROM channels WHERE room_id=?")
            .bind(room)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    pub async fn joins_locked(&self, room: &str) -> anyhow::Result<bool> {
        Self::locked(&mut *self.pool.acquire().await?, room).await
    }

    pub async fn case_controls(
        &self,
        id: &str,
        actor: &str,
    ) -> anyhow::Result<Option<(u64, Vec<hermod_proto::Suspension>)>> {
        let mut conn = self.pool.begin().await?;
        for lift in [false, true] {
            if let Some(found) = private_target(&mut conn, id, actor, lift).await? {
                return Ok(Some((
                    found.revision,
                    holds(&mut conn, found.channel, Some(id)).await?,
                )));
            }
        }
        Ok(None)
    }

    pub(crate) async fn control_channel(
        &self,
        state: &crate::AppState,
        who: &Account,
        request: &AdminRequest,
    ) -> anyhow::Result<Result<String, String>> {
        let domain = &state.config.domain;
        let actor = format!("{}@{}", who.username, domain);
        let denied = || Ok(Err(UNAVAILABLE.to_owned()));
        let (revision, op) = match request {
            AdminRequest::PublicChannelAction {
                revision,
                operation,
                ..
            }
            | AdminRequest::ReportChannelAction {
                revision,
                operation,
                ..
            }
            | AdminRequest::SetChannelMembers {
                revision,
                operation,
                ..
            } => (*revision, operation),
            _ => return denied(),
        };
        if !hermod_proto::report::valid_report_id(op) {
            return denied();
        }
        let digest =
            Sha256::digest(serde_json::to_vec(&(who.id, who.auth_generation, request))?).to_vec();
        let found = target(&mut *self.pool.acquire().await?, request, &actor, domain).await?;
        let _lock = match &found {
            Some(t) => Some(state.room_locks.lock(&t.room).await),
            None => None,
        };
        let mut tx = self.begin_write().await?;
        let Some(row) = sqlx::query(&format!(
            "SELECT {ACCOUNT_COLUMNS} FROM users WHERE id=? AND pending=0"
        ))
        .bind(who.id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return denied();
        };
        let current = account_from(&row);
        if current.username != who.username
            || current.auth_generation != who.auth_generation
            || current.disabled
            || current.suspension(now()).is_some()
            || current.role < Some(request.needs())
        {
            return denied();
        }
        let previous: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT request_digest FROM admin_actions WHERE operation=? AND admin=?",
        )
        .bind(op)
        .bind(&actor)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(previous) = previous {
            return if previous == digest {
                Ok(Ok("Channel action already applied.".into()))
            } else {
                denied()
            };
        }
        let Some(t) = target(&mut tx, request, &actor, domain).await? else {
            return denied();
        };
        if t.revision != revision
            || !found.is_some_and(|old| old.room == t.room && old.channel == t.channel)
        {
            return denied();
        }
        let visible = holds(&mut tx, t.channel, t.case.as_deref()).await?;
        let view = if t.case.is_some() {
            hermod_proto::StaffView::PrivateCase(&visible)
        } else {
            hermod_proto::StaffView::Public(&visible)
        };
        if let AdminRequest::PublicChannelAction { change, .. }
        | AdminRequest::ReportChannelAction { change, .. } = request
            && !change.permitted_in(view)
        {
            return denied();
        }
        use hermod_proto::control::settlement::MemberReason;
        let reason = match request {
            AdminRequest::PublicChannelAction { change, .. }
            | AdminRequest::ReportChannelAction { change, .. } => match change {
                ChannelAction::Suspend { .. } => MemberReason::Suspension,
                ChannelAction::Lift { .. } => MemberReason::Resumed,
                ChannelAction::LockJoins { .. } => MemberReason::JoinLimit,
                _ => MemberReason::Rules,
            },
            _ => MemberReason::Rules,
        };
        let before: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(sequence),0) FROM member_notices")
                .fetch_one(&mut *tx)
                .await?;
        let mut deleted = false;
        let mut gone = Vec::new();
        let (action, said) = match request {
            AdminRequest::SetChannelMembers { most, .. } => {
                if most.is_some_and(|n| n > hermod_proto::MOST_CHANNEL_LIMIT) {
                    return denied();
                }
                sqlx::query("UPDATE channels SET members_most=? WHERE id=? AND name IS NOT NULL")
                    .bind(most.map(i64::from))
                    .bind(t.channel)
                    .execute(&mut *tx)
                    .await?;
                (did::CHANNEL_MEMBERS, "Channel member limit updated.")
            }
            AdminRequest::PublicChannelAction { change, .. }
            | AdminRequest::ReportChannelAction { change, .. } => {
                match change {
                    ChannelAction::Delist { suppressed } => {
                        let changed=sqlx::query("UPDATE channel_controls SET delisted=?1 WHERE channel=?2 AND delisted!=?1")
                        .bind(suppressed).bind(t.channel).execute(&mut *tx).await?;
                        if changed.rows_affected() != 1 {
                            return denied();
                        }
                        if *suppressed {
                            (
                                "delisted the channel",
                                "The channel is hidden from discovery.",
                            )
                        } else {
                            (
                                "restored discovery for the channel",
                                "The channel can be listed again.",
                            )
                        }
                    }
                    ChannelAction::LockJoins { locked } => {
                        let changed = sqlx::query(
                            "UPDATE channel_controls SET locked=?1 WHERE channel=?2 AND locked!=?1",
                        )
                        .bind(locked)
                        .bind(t.channel)
                        .execute(&mut *tx)
                        .await?;
                        if changed.rows_affected() != 1 {
                            return denied();
                        }
                        if *locked {
                            (
                                "locked joins to the channel",
                                "New joins are locked. Existing links no longer work.",
                            )
                        } else {
                            (
                                "unlocked joins to the channel",
                                "New joins are allowed. Old links stay revoked.",
                            )
                        }
                    }
                    ChannelAction::Suspend { .. } => {
                        let changed=sqlx::query("INSERT OR IGNORE INTO channel_holds(channel,report,started) VALUES(?,?,?)")
                        .bind(t.channel).bind(&t.case).bind(now()).execute(&mut *tx).await?;
                        if changed.rows_affected() != 1 {
                            return denied();
                        }
                        sqlx::query(
                            "UPDATE channel_controls SET suspension_case=? WHERE channel=?",
                        )
                        .bind(&t.case)
                        .bind(t.channel)
                        .execute(&mut *tx)
                        .await?;
                        (
                            did::CHANNEL_SUSPENDED,
                            "Channel suspended. Nobody can open it until the suspension is lifted.",
                        )
                    }
                    ChannelAction::Lift { hold } => {
                        let Some(index) = visible.iter().position(|h| h.hold == *hold) else {
                            return denied();
                        };
                        let deleted=sqlx::query("DELETE FROM channel_holds WHERE token=(
                        SELECT token FROM channel_holds WHERE channel=?1 AND (source IS NOT NULL OR report IS ?2)
                        ORDER BY started,token LIMIT 1 OFFSET ?3)")
                        .bind(t.channel).bind(&t.case).bind(i64::try_from(index)?).execute(&mut *tx).await?;
                        if deleted.rows_affected() != 1 {
                            return denied();
                        }
                        if !visible[index].inherited {
                            sqlx::query(
                                "UPDATE channel_controls SET suspension_case=NULL WHERE channel=?",
                            )
                            .bind(t.channel)
                            .execute(&mut *tx)
                            .await?;
                        }
                        let others: bool = sqlx::query_scalar(
                            "SELECT EXISTS(SELECT 1 FROM channel_holds WHERE channel=?)",
                        )
                        .bind(t.channel)
                        .fetch_one(&mut *tx)
                        .await?;
                        (
                            did::CHANNEL_UNSUSPENDED,
                            if others {
                                "That suspension was lifted. Another suspension remains."
                            } else {
                                "The channel can be opened again."
                            },
                        )
                    }
                    ChannelAction::Delete { confirmed: true } => {
                        let Some(closed) = Self::close_in(&mut tx, &t.room).await? else {
                            return denied();
                        };
                        gone = closed;
                        deleted = true;
                        (
                            "deleted the channel",
                            "Channel deleted, with its history and rules.",
                        )
                    }
                    _ => return denied(),
                }
            }
            _ => return denied(),
        };
        if let Some(case) = &t.case {
            sqlx::query("UPDATE reports SET state='resolved',outcome='acted',resolved_at=?,resolved_by=? WHERE id=? AND state='open'")
                .bind(now()).bind(&actor).bind(case).execute(&mut *tx).await?;
        }
        let action_id=sqlx::query("INSERT INTO admin_actions(at,admin,action,about,report,operation,request_digest) VALUES(?,?,?,?,?,?,?)")
            .bind(now()).bind(&actor).bind(action).bind(t.about).bind(&t.case).bind(op).bind(digest).execute(&mut *tx).await?.last_insert_rowid();
        let effective = if deleted {
            self.permits.pause(&t.room);
            i64::try_from(revision)?
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("Control revision exhausted"))?
        } else {
            super::groups::channels::access_changed(&mut tx, &t.room, &self.permits).await?;
            super::notices::record(&mut tx, &t.room, Some(reason)).await?;
            sqlx::query_scalar::<_, i64>("SELECT revision FROM channel_controls WHERE channel=?")
                .bind(t.channel)
                .fetch_one(&mut *tx)
                .await?
        };
        let messages = super::notices::ready(&mut tx, before).await?;
        sqlx::query("INSERT INTO control_audit(action,basis,reason,revision,result) VALUES(?,?,?,?,'applied')")
            .bind(action_id).bind(if t.case.is_some(){"case"}else{"public"}).bind(if deleted{"ended".to_owned()}else{serde_json::to_string(&reason)?}).bind(effective)
            .execute(&mut *tx).await?;
        if deleted && let Some(name) = t.public {
            sqlx::query("INSERT INTO public_deletions(action,name,skeleton) VALUES(?,?,?)")
                .bind(action_id)
                .bind(&name)
                .bind(hermod_proto::channel_skeleton(&name))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        super::notices::deliver(state, messages);
        if action == did::CHANNEL_SUSPENDED {
            state.rooms.lock().suspended(&t.room, domain);
        }
        for room in gone {
            state.rooms.lock().closed(&room);
        }
        if t.case.is_some() {
            crate::reports::tell_reviewed(state).await;
        }
        Ok(Ok(said.into()))
    }
}
