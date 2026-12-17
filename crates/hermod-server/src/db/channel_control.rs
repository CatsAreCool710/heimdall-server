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

fn on_roster(json: Option<&str>, address: &str) -> Option<bool> {
    let state: ChannelState = serde_json::from_str(json?).ok()?;
    Some(state.admins(None)?.roster.level_of(address).is_some())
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
          WHERE c.room_id=?1 AND c.name IS NULL AND (m.guest_until IS NULL OR m.guest_until>?3)
            AND NOT EXISTS (SELECT 1 FROM channel_removals WHERE room=?1 AND user_id=?2)",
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
    if on_roster(row.get("state"), report.from) == Some(true) || retained() == Some(true) {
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
    held: bool,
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
        .bind(id).fetch_optional(conn).await?;
    let Some(row) = row else { return Ok(None) };
    let continuing = row.get::<Option<&str>, _>("suspension_case") == Some(id);
    if continuing && !lift
        || lift && !continuing && row.get::<Option<&str>, _>("suspension_case").is_some()
        || row
            .get::<Option<&str>, _>("from_address")
            .is_some_and(|from| hermod_proto::same_address(from, actor))
        || on_roster(row.get("state"), actor) != Some(false)
    {
        return Ok(None);
    }
    Ok(Some(Target {
        room: row.get("room_id"),
        revision: row.get::<i64, _>("revision") as u64,
        channel: row.get("id"),
        about: "Invite-only channel".into(),
        case: Some(id.into()),
        held: row.get::<i64, _>("suspended_at") != 0,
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
            return private_target(conn, id, actor, matches!(change, ChannelAction::Lift)).await;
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
            held: row.get::<i64, _>("suspended_at") != 0,
        }
    }))
}

impl Db {
    pub async fn case_revision(&self, id: &str, actor: &str) -> anyhow::Result<Option<u64>> {
        let mut conn = self.pool.acquire().await?;
        for lift in [false, true] {
            if let Some(found) = private_target(&mut conn, id, actor, lift).await? {
                return Ok(Some(found.revision));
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
            | AdminRequest::ReportChannelAction { change, .. } => match change {
                ChannelAction::Suspend { reason }
                    if !t.held
                        && reason.chars().count() <= hermod_proto::MAX_REASON_CHARS
                        && !reason.chars().any(char::is_control) =>
                {
                    sqlx::query("UPDATE channels SET suspended_at=? WHERE id=?")
                        .bind(now())
                        .bind(t.channel)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("UPDATE channel_controls SET suspension_case=? WHERE channel=?")
                        .bind(&t.case)
                        .bind(t.channel)
                        .execute(&mut *tx)
                        .await?;
                    (
                        did::CHANNEL_SUSPENDED,
                        "Channel suspended. Nobody can open it until the suspension is lifted.",
                    )
                }
                ChannelAction::Lift if t.held => {
                    sqlx::query("UPDATE channels SET suspended_at=0 WHERE id=?")
                        .bind(t.channel)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("UPDATE channel_controls SET suspension_case=NULL WHERE channel=?")
                        .bind(t.channel)
                        .execute(&mut *tx)
                        .await?;
                    (did::CHANNEL_UNSUSPENDED, "The channel can be opened again.")
                }
                ChannelAction::Delete { confirmed: true } => {
                    let Some(closed) = Self::close_in(&mut tx, &t.room).await? else {
                        return denied();
                    };
                    gone = closed;
                    (
                        "deleted the channel",
                        "Channel deleted, with its history and rules.",
                    )
                }
                _ => return denied(),
            },
            _ => return denied(),
        };
        if let Some(case) = &t.case {
            sqlx::query("UPDATE reports SET state='resolved',outcome='acted',resolved_at=?,resolved_by=? WHERE id=? AND state='open'")
                .bind(now()).bind(&actor).bind(case).execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO admin_actions(at,admin,action,about,report,operation,request_digest) VALUES(?,?,?,?,?,?,?)")
            .bind(now()).bind(&actor).bind(action).bind(t.about).bind(&t.case).bind(op).bind(digest).execute(&mut *tx).await?;
        tx.commit().await?;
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
