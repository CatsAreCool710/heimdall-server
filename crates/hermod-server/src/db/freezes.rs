//! Account restrictions and their effect on local holdings are one
//! write. A lifted channel exception lasts for exactly that event.
use super::{Db, notices};
use hermod_proto::control::settlement::MemberReason;
use sqlx::{Row, SqliteConnection};

pub(super) enum Change<'a> {
    Disable(bool),
    Suspend { until: i64, reason: &'a str },
    Resume,
}

async fn notify(
    conn: &mut SqliteConnection,
    rooms: Vec<String>,
    reason: MemberReason,
) -> anyhow::Result<()> {
    for room in rooms {
        notices::record(conn, &room, Some(reason)).await?;
    }
    Ok(())
}

impl Db {
    pub(super) async fn change_freeze(
        &self,
        name: &str,
        change: Change<'_>,
        now: i64,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let Some(account)=sqlx::query("SELECT u.id,a.incarnation,u.suspended_until,u.disabled
            FROM users u JOIN account_lifetimes a ON u.id=a.account WHERE u.name_key=? AND NOT u.pending")
            .bind(hermod_proto::user_key(name)).fetch_optional(&mut *tx).await? else{return Ok(false)};
        let id: i64 = account.try_get("id")?;
        let lifetime: &[u8] = account.try_get("incarnation")?;
        let (kind, start, until) = match change {
            Change::Disable(disabled) => {
                if account.try_get::<bool, _>("disabled")? == disabled {
                    return Ok(true);
                }
                sqlx::query(
                    "UPDATE users SET disabled=?1,auth_generation=auth_generation+?1 WHERE id=?2",
                )
                .bind(disabled)
                .bind(id)
                .execute(&mut *tx)
                .await?;
                ("disabled", disabled, None)
            }
            Change::Suspend { until, reason } => {
                anyhow::ensure!(until > now, "A suspension must end in the future.");
                sqlx::query("UPDATE users SET suspended_until=?,suspended_reason=? WHERE id=?")
                    .bind(until)
                    .bind(reason)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                ("suspended", true, Some(until))
            }
            Change::Resume => {
                if account.try_get::<i64, _>("suspended_until")? <= now {
                    return Ok(false);
                }
                sqlx::query("UPDATE users SET suspended_until=0,suspended_reason='' WHERE id=?")
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                ("suspended", false, None)
            }
        };
        let rooms=sqlx::query_scalar("SELECT c.room_id FROM channels c JOIN channel_owners o ON o.channel=c.id
            WHERE o.incarnation=?1 AND o.active AND (?2 OR EXISTS(SELECT 1 FROM channel_holds h
                JOIN account_freezes f ON h.source=f.event WHERE h.channel=c.id AND f.lifetime=?1 AND f.kind=?3))")
            .bind(lifetime).bind(start).bind(kind).fetch_all(&mut *tx).await?;
        sqlx::query("DELETE FROM account_freezes WHERE lifetime=? AND kind=?")
            .bind(lifetime)
            .bind(kind)
            .execute(&mut *tx)
            .await?;
        if start {
            sqlx::query(
                "INSERT INTO account_freezes(lifetime,kind,started,until_at) VALUES(?,?,?,?)",
            )
            .bind(lifetime)
            .bind(kind)
            .bind(now)
            .bind(until)
            .execute(&mut *tx)
            .await?;
        }
        notify(
            &mut tx,
            rooms,
            if start {
                MemberReason::Suspension
            } else {
                MemberReason::Resumed
            },
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn expire_freezes(&self, now: i64) -> anyhow::Result<()> {
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM account_freezes WHERE until_at<=?)",
        )
        .bind(now)
        .fetch_one(&self.pool)
        .await?
        {
            return Ok(());
        }
        let mut tx = self.begin_write().await?;
        let rooms = sqlx::query_scalar(
            "SELECT DISTINCT c.room_id FROM channels c JOIN channel_holds h ON c.id=h.channel
            JOIN account_freezes f ON f.event=h.source WHERE f.until_at<=?",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM account_freezes WHERE until_at<=?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        notify(&mut tx, rooms, MemberReason::Resumed).await?;
        tx.commit().await?;
        Ok(())
    }
}
