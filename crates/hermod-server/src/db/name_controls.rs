//! Public name control starts from a committed deletion. The opaque
//! deletion and release receipts have different lifetimes and purposes.
use super::{ACCOUNT_COLUMNS, Account, Db, account_from, channel_control::UNAVAILABLE};
use crate::history::now;
use hermod_proto::{AdminRequest, ServerMessage, binding::Id};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqliteConnection};

impl Db {
    pub(super) async fn index_blocked_names(&self) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        for row in sqlx::query("SELECT name_key,name FROM blocked_names JOIN name_blocks USING(name_key) WHERE skeleton IS NULL").fetch_all(&mut *tx).await?{
            sqlx::query("UPDATE name_blocks SET skeleton=? WHERE name_key=?")
                .bind(hermod_proto::channel_skeleton(row.try_get("name")?)).bind(row.try_get::<&str,_>("name_key")?).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }
    pub(super) async fn name_blocked(
        conn: &mut SqliteConnection,
        name: &str,
    ) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM name_blocks WHERE name_key=? OR skeleton=?)",
        )
        .bind(hermod_proto::channel_key(name))
        .bind(hermod_proto::channel_skeleton(name))
        .fetch_one(conn)
        .await?)
    }

    pub(crate) async fn deletion_receipt(
        &self,
        op: &str,
        actor: &str,
    ) -> anyhow::Result<Option<ServerMessage>> {
        let row = sqlx::query(
            "SELECT d.name,d.token FROM public_deletions d JOIN admin_actions a ON a.id=d.action
            WHERE a.operation=? AND a.admin=? AND a.report IS NULL AND d.consumed=0",
        )
        .bind(op)
        .bind(actor)
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(ServerMessage::PublicDeletion {
            operation: op.into(),
            name: r.try_get("name")?,
            deletion: Id(r.try_get::<&[u8], _>("token")?.try_into()?),
        }))
    }

    pub(crate) async fn name_control(
        &self,
        who: &Account,
        domain: &str,
        request: &AdminRequest,
    ) -> anyhow::Result<Result<String, String>> {
        let denied = || Ok(Err(UNAVAILABLE.to_owned()));
        let operation = match request {
            AdminRequest::BlockName { operation, .. }
            | AdminRequest::UnblockName { operation, .. } => {
                format!("name:{}", hermod_proto::to_b64(&operation.0))
            }
            _ => return denied(),
        };
        let actor = format!("{}@{}", who.username, domain);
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
        if current.auth_generation != who.auth_generation
            || current.username != who.username
            || current.disabled
            || current.suspension(now()).is_some()
            || current.role < Some(request.needs())
        {
            return denied();
        }
        let digest =
            Sha256::digest(serde_json::to_vec(&(who.id, who.auth_generation, request))?).to_vec();
        if let Some(old) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT request_digest FROM admin_actions WHERE operation=?",
        )
        .bind(&operation)
        .fetch_optional(&mut *tx)
        .await?
        {
            return if old == digest {
                Ok(Ok("Name action already applied.".into()))
            } else {
                denied()
            };
        }
        let (name, action, said) = match request {
            AdminRequest::BlockName { deletion, .. } => {
                let Some(name)=sqlx::query_scalar::<_,String>("UPDATE public_deletions SET consumed=1 WHERE token=? AND consumed=0 RETURNING name")
                    .bind(deletion.0.as_slice()).fetch_optional(&mut *tx).await? else{return denied()};
                let skeleton = hermod_proto::channel_skeleton(&name);
                let occupied: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM channels WHERE name IS NOT NULL AND skeleton=?1)
                    OR EXISTS(SELECT 1 FROM channel_listings WHERE skeleton=?1)",
                )
                .bind(&skeleton)
                .fetch_one(&mut *tx)
                .await?;
                if occupied || Self::name_blocked(&mut tx, &name).await? {
                    return denied();
                }
                let key = hermod_proto::channel_key(&name);
                sqlx::query("INSERT INTO blocked_names(name_key,name) VALUES(?,?)")
                    .bind(&key)
                    .bind(&name)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("UPDATE name_blocks SET skeleton=? WHERE name_key=?")
                    .bind(skeleton)
                    .bind(key)
                    .execute(&mut *tx)
                    .await?;
                (
                    name,
                    "blocked the former public name",
                    "That public name is blocked.",
                )
            }
            AdminRequest::UnblockName { block, .. } => {
                let Some(name)=sqlx::query_scalar::<_,String>("DELETE FROM blocked_names WHERE name_key=(SELECT name_key FROM name_blocks WHERE token=?) RETURNING name")
                    .bind(block.0.as_slice()).fetch_optional(&mut *tx).await? else{return denied()};
                (
                    name,
                    "released the blocked name",
                    "That public name can be used again.",
                )
            }
            _ => return denied(),
        };
        sqlx::query("INSERT INTO admin_actions(at,admin,action,about,operation,request_digest) VALUES(?,?,?,?,?,?)")
            .bind(now()).bind(actor).bind(action).bind(name).bind(operation).bind(digest).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Ok(said.into()))
    }
}
