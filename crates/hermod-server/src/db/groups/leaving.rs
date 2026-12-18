//! A leave view is advisory. For a conditional deletion, read the
//! entire observation again under the same writer as the closure.
use super::*;
use hermod_proto::{
    control::leave::{Agreement, Cursor, LeaveInfo, Observation, PAGE},
    moderation::Level,
};
use std::collections::HashSet;

impl Db {
    pub(crate) async fn leave_info(
        &self,
        user: i64,
        session: &Session,
        at: &Position,
        cursor: Option<Cursor>,
    ) -> anyhow::Result<Option<Event>> {
        let mut tx = self.pool.begin().await?;
        let now = crate::history::now();
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(None);
        }
        let Some(page) = read(
            &mut tx,
            session,
            at,
            cursor,
            cursor.map_or(now, |c| c.checked_at),
            now,
        )
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(Event::LeaveInfo {
            page: Box::new(page),
        }))
    }
}

pub(in crate::db) async fn check_last(
    conn: &mut SqliteConnection,
    session: &Session,
    observed: &Observation,
    now: i64,
) -> anyhow::Result<Option<Observation>> {
    Ok(read(
        conn,
        session,
        &observed.position,
        None,
        observed.checked_at,
        now,
    )
    .await?
    .map(|p| p.observed)
    .filter(|o| o == observed && o.accounts == 1 && o.agreement == Agreement::Current))
}

async fn read(
    conn: &mut SqliteConnection,
    session: &Session,
    at: &Position,
    cursor: Option<Cursor>,
    checked_at: i64,
    now: i64,
) -> anyhow::Result<Option<LeaveInfo>> {
    let room = &session.binding().challenge.room;
    if *room != at.group.room {
        return Ok(None);
    }
    let Some(live) = live::Live::load(conn, room).await? else {
        return Ok(None);
    };
    let Some(viewer) = live.member(session) else {
        return Ok(None);
    };
    let mut scope = live.head.attempt.clone();
    scope.control_revision = live.at.control_revision;
    scope.operation = Operation::Renew;
    if live.at != *at || !access(conn, session, &live.head.channel, &scope).await? {
        return Ok(None);
    }
    let Some(rules) = channels::Rules::load(conn, &live).await? else {
        return Ok(None);
    };
    let host = &live.head.channel.host;
    let staff = rules
        .state
        .admins_at(None, host, rules.head.private)
        .context("Missing authority")?;
    let owner = staff
        .roster
        .admin(&viewer.account.identity)
        .is_some_and(|a| {
            a.level == Level::Owner
                && hermod_proto::same_address(&a.address, &viewer.account.address)
        });
    let row = sqlx::query(
        "SELECT x.channel,x.member_version,
        EXISTS(SELECT 1 FROM group_admissions WHERE room=?1 AND NOT confirmed)
        OR EXISTS(SELECT 1 FROM group_uploads WHERE room=?1 AND expires>?2) AS pending
        FROM channel_controls x JOIN channels c ON x.channel=c.id WHERE c.room_id=?1",
    )
    .bind(room)
    .bind(now)
    .fetch_one(&mut *conn)
    .await?;
    let id: i64 = row.try_get("channel")?;
    let accounts = live
        .places
        .iter()
        .map(|p| &p.account)
        .collect::<HashSet<_>>();
    let mut observed = Observation {
        viewer: viewer.clone(),
        position: at.clone(),
        checked_at,
        version: row.try_get::<i64, _>("member_version")?.try_into()?,
        leaves: live.places.len().try_into()?,
        accounts: accounts.len().try_into()?,
        agreement: Agreement::Current,
    };
    if !observed.fresh(now) {
        return Ok(None);
    }
    let mut candidates = Vec::new();
    if row.try_get::<bool, _>("pending")? || live.held(conn).await? {
        observed.agreement = Agreement::Pending;
    } else if !rows_agree(conn, room, id, &accounts).await? {
        observed.agreement = Agreement::Disputed;
    } else {
        let policy = rules.state.rules_for(room, None);
        for account in accounts {
            if (account.at_home(host)
                && authority::principal(conn, &account.address, host)
                    .await?
                    .as_ref()
                    != Some(account))
                || policy.as_ref().is_some_and(|p| !p.allows(&account.address))
                || !places::admitted(conn, id, account, true).await?
            {
                observed.agreement = Agreement::Disputed;
                candidates.clear();
                break;
            }
            if owner
                && account.at_home(host)
                && account.address != viewer.account.address
                && account.identity != viewer.account.identity
                && places::eligible(conn, id, account).await?
                && Joined::select(conn, &live, account).await?.is_some()
                && !staff
                    .roster
                    .admin(&account.identity)
                    .is_some_and(|a| a.level == Level::Owner)
            {
                candidates.push(account.clone());
            }
        }
    }
    candidates.sort_by(|a, b| a.address.cmp(&b.address));
    let offset = cursor.map_or(0, |c| c.offset);
    let index = offset as usize;
    if index > candidates.len() || !index.is_multiple_of(PAGE) {
        return Ok(None);
    }
    let more = candidates.len() - index > PAGE;
    let page = LeaveInfo {
        observed,
        offset,
        candidates: candidates.into_iter().skip(index).take(PAGE).collect(),
        more,
    };
    Ok(page
        .valid_page(&rules.head, owner, &live.places, cursor)
        .then_some(page))
}

async fn rows_agree(
    conn: &mut SqliteConnection,
    room: &str,
    id: i64,
    accounts: &HashSet<&hermod_proto::binding::Account>,
) -> anyhow::Result<bool> {
    // Capacity alone cannot grant a place. An extra capacity row
    // prevents the last-member shortcut even if it lacks a ticket.
    let extra: bool = sqlx::query_scalar(
        "SELECT EXISTS(
        SELECT 1 FROM channel_members m LEFT JOIN account_lifetimes a ON m.user_id=a.account
        LEFT JOIN remote_members r ON m.user_id=-r.id
        LEFT JOIN remote_device_lists d ON r.address=d.address
        WHERE m.room=? AND NOT EXISTS(
          SELECT 1 FROM group_admissions g WHERE g.room=m.room AND g.lifetime=coalesce(a.incarnation,d.lifetime)))",
    )
    .bind(room)
    .fetch_one(&mut *conn)
    .await?;
    if extra {
        return Ok(false);
    }
    let rows = sqlx::query(
        "SELECT address,identity,lifetime FROM account_places WHERE channel=?1
        UNION SELECT address,identity,incarnation AS lifetime FROM channel_owners WHERE channel=?1",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let mut expected = HashSet::new();
    for row in rows {
        expected.insert(hermod_proto::binding::Account {
            address: row.try_get("address")?,
            identity: row.try_get::<&[u8], _>("identity")?.try_into()?,
            incarnation: Id(row.try_get::<&[u8], _>("lifetime")?.try_into()?),
        });
    }
    Ok(expected.len() == accounts.len() && accounts.iter().all(|a| expected.contains(*a)))
}
