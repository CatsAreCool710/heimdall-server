//! The log writer creates signing material. The last group using a
//! retained key erases it transactionally and queues the final record.
//! Never return the private key to the command line or accept a key
//! supplied by an operator.
use super::{Db, keylog::log};
use anyhow::{Context, ensure};
use hermod_mls::storage::Storage;
use hermod_proposer::Proposer as Signer;
use hermod_proto::keylog::{Entry, KeyStatus, Proposer};
use sqlx::SqliteConnection;

pub(super) async fn register(conn: &mut SqliteConnection, p: &Proposer) -> anyhow::Result<()> {
    let entry = p.entry().context("Invalid proposer")?;
    sqlx::query(
        "INSERT OR IGNORE INTO proposer_generations(generation,entry,active) VALUES(?,?,1)",
    )
    .bind(i64::try_from(p.generation)?)
    .bind(entry)
    .execute(&mut *conn)
    .await?;
    let status = installed(conn, p).await?;
    ensure!(status == *p, "Proposer history disagrees with log");
    Ok(())
}

pub(super) async fn installed(
    conn: &mut SqliteConnection,
    old: &Proposer,
) -> anyhow::Result<Proposer> {
    let data = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT entry FROM proposer_generations WHERE generation=?",
    )
    .bind(i64::try_from(old.generation)?)
    .fetch_one(conn)
    .await?;
    let Some(Entry::Proposer { proposer }) = Entry::from_bytes(&data) else {
        anyhow::bail!("Missing installed proposer")
    };
    ensure!(
        proposer.domain == old.domain
            && proposer.generation == old.generation
            && proposer.key == old.key
            && proposer.at >= old.at,
        "Conflicting installed proposer"
    );
    Ok(proposer)
}

pub(super) async fn current(conn: &mut SqliteConnection, key: &Proposer) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM proposer_generations WHERE active=1 AND request IS NULL AND entry=?)")
        .bind(key.entry().context("Invalid key")?).fetch_one(conn).await?)
}

/// Close the race between a signed log lookup and taking the write lock.
/// A request against an old generation cannot affect a successor group.
pub(super) async fn ready(conn: &mut SqliteConnection, status: &Proposer) -> anyhow::Result<bool> {
    Ok(status.status != KeyStatus::Retiring || sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM retained_proposers WHERE generation=? AND terminal IS NULL)",
    ).bind(i64::try_from(status.generation)?).fetch_one(conn).await?)
}

/// Called in the same write as a change or deletion of a public head.
/// The immutable installation binding is shared by all groups using it.
pub(super) async fn release(conn: &mut SqliteConnection, binding: &[u8]) -> anyhow::Result<()> {
    let done = sqlx::query(
        "UPDATE retained_proposers
         SET terminal=CASE WHEN terminal='revoke' THEN 'revoked' ELSE 'retired' END
         WHERE installed=?1 AND (terminal IS NULL OR terminal='revoke')
         AND NOT EXISTS(SELECT 1 FROM public_heads WHERE proposer=?1)",
    )
    .bind(binding)
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() == 1 {
        let old: Proposer = serde_json::from_slice(binding)?;
        let store = Storage::new(conn);
        Signer::load(&store, &old.key)?.retire(&store)?;
    }
    Ok(())
}

/// Publish terminal statuses under the key log lock. A failed append
/// preserves the work for the next lookup or server start.
async fn finish_retained(
    mut tx: sqlx::Transaction<'static, sqlx::Sqlite>,
    at: i64,
) -> anyhow::Result<(sqlx::Transaction<'static, sqlx::Sqlite>, Vec<Vec<u8>>)> {
    let pending = sqlx::query_as::<_, (i64, Vec<u8>, String)>(
        "SELECT generation,installed,terminal FROM retained_proposers
         WHERE terminal IS NOT NULL ORDER BY generation",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut entries = Vec::new();
    for (n, binding, terminal) in pending {
        let old: Proposer = serde_json::from_slice(&binding)?;
        let record = installed(&mut tx, &old).await?;
        ensure!(
            n == i64::try_from(old.generation)?
                && record.status == KeyStatus::Retiring
                && at >= record.at,
            "Invalid retiring generation"
        );
        if terminal == "revoke" {
            // The CLI only requested revocation. Keep the OpenMLS
            // adapter off a single-threaded startup executor.
            tx = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                {
                    let store = Storage::new(&mut tx);
                    Signer::load(&store, &old.key)?.retire(&store)?;
                }
                Ok(tx)
            })
            .await??;
        }
        let final_record = Proposer {
            at,
            status: if terminal == "retired" {
                KeyStatus::Retired
            } else {
                KeyStatus::Revoked
            },
            ..record
        };
        let entry = final_record.entry().context("Invalid terminal status")?;
        sqlx::query("UPDATE proposer_generations SET entry=? WHERE generation=? AND active=0")
            .bind(&entry)
            .bind(n)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM retained_proposers WHERE generation=?")
            .bind(n)
            .execute(&mut *tx)
            .await?;
        entries.push(entry);
    }
    Ok((tx, entries))
}

impl Db {
    /// Request replacement of the current Remove signer. Repeated
    /// requests for the same generation cannot rotate its successor.
    pub async fn request_proposer_rotation(
        &self,
        generation: u64,
        revoke: bool,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let result = sqlx::query(
            "UPDATE proposer_generations SET request=? WHERE generation=? AND active=1
            AND (request IS NULL OR request='retire' OR request=?)",
        )
        .bind(if revoke { "revoke" } else { "retire" })
        .bind(i64::try_from(generation)?)
        .bind(if revoke { "revoke" } else { "retire" })
        .execute(&mut *tx)
        .await?;
        let accepted = result.rows_affected() == 1
            || (revoke
                && sqlx::query(
                    "UPDATE retained_proposers SET terminal='revoke'
                         WHERE generation=? AND (terminal IS NULL OR terminal='revoke')",
                )
                .bind(i64::try_from(generation)?)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                    == 1);
        tx.commit().await?;
        Ok(accepted)
    }
    pub async fn proposer_generation(&self) -> anyhow::Result<Option<i64>> {
        Ok(
            sqlx::query_scalar("SELECT generation FROM proposer_generations WHERE active=1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub(crate) async fn rotate_proposer(
        &self,
        old: &Proposer,
        size: u64,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        let generation = i64::try_from(old.generation)?;
        let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM proposer_generations WHERE generation=? AND request IS NOT NULL)
            OR EXISTS(SELECT 1 FROM retained_proposers WHERE terminal IS NOT NULL)")
            .bind(generation).fetch_one(&self.pool).await?;
        if !waiting {
            return Ok(vec![]);
        }
        let tx = self.begin_write().await?;
        let at = crate::history::now();
        ensure!(at >= old.at, "Clock precedes current key");
        let (mut tx, mut entries) = finish_retained(tx, at).await?;
        let Some(request) = sqlx::query_scalar::<_, String>(
            "SELECT request FROM proposer_generations
            WHERE generation=? AND active=1 AND request IS NOT NULL AND entry=?",
        )
        .bind(generation)
        .bind(old.entry().context("Bad proposer")?)
        .fetch_optional(&mut *tx)
        .await?
        else {
            log(&mut tx, size, &entries).await?;
            tx.commit().await?;
            return Ok(entries);
        };
        let binding = serde_json::to_vec(old)?;
        let retain = request != "revoke"
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM public_heads WHERE proposer=?)",
            )
            .bind(&binding)
            .fetch_one(&mut *tx)
            .await?;
        if retain {
            sqlx::query("INSERT INTO retained_proposers(generation,installed) VALUES(?,?)")
                .bind(generation)
                .bind(binding)
                .execute(&mut *tx)
                .await?;
        }
        let previous = Proposer {
            at,
            status: if request == "revoke" {
                KeyStatus::Revoked
            } else if retain {
                KeyStatus::Retiring
            } else {
                KeyStatus::Retired
            },
            ..old.clone()
        };
        let public = old.key;
        let (mut tx, key) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let store = Storage::new(&mut tx);
            let next = Signer::generate(&store)?;
            let previous = Signer::load(&store, &public)?;
            if !retain {
                previous.retire(&store)?;
            }
            let key: [u8; 32] = next.public().try_into()?;
            Ok((tx, key))
        })
        .await??;
        let next = Proposer {
            at,
            key,
            generation: old
                .generation
                .checked_add(1)
                .context("Generation exhausted")?,
            domain: old.domain.clone(),
            status: KeyStatus::Active,
        };
        let prior = previous.entry().context("Invalid previous status")?;
        sqlx::query(
            "UPDATE proposer_generations SET request=NULL,entry=?,active=0 WHERE generation=?",
        )
        .bind(&prior)
        .bind(generation)
        .execute(&mut *tx)
        .await?;
        register(&mut tx, &next).await?;
        entries.push(prior);
        entries.push(next.entry().context("Invalid successor")?);
        log(&mut tx, size, &entries).await?;
        self.permits.pause_all();
        tx.commit().await?;
        Ok(entries)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, keylog::KeyLog};
    use std::sync::Arc;
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_log_append_cannot_lose_the_old_secret_or_issue_under_the_pending_key()
    -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let config = Arc::new(Config {
            domain: "example.org".into(),
            ..Default::default()
        });
        let log = KeyLog::open(&db, &config).await?;
        let old = log.current_proposer().await?;
        assert!(db.request_proposer_rotation(1, false).await?);
        sqlx::query("CREATE TRIGGER fail_rotation BEFORE INSERT ON key_log BEGIN SELECT RAISE(ABORT,'test rotation'); END")
            .execute(&db.pool).await?;
        let e = log.current_proposer().await.unwrap_err();
        assert!(e.to_string().contains("test rotation"));
        {
            let mut conn = db.pool.acquire().await?;
            Signer::load(&Storage::new(&mut conn), &old.key)?;
            assert!(!current(&mut conn, &old).await?);
            assert_eq!(installed(&mut conn, &old).await?, old);
        }
        sqlx::query("DROP TRIGGER fail_rotation")
            .execute(&db.pool)
            .await?;
        let new = log.current_proposer().await?;
        let mut conn = db.pool.acquire().await?;
        assert!(Signer::load(&Storage::new(&mut conn), &old.key).is_err());
        Signer::load(&Storage::new(&mut conn), &new.key)?;
        assert!(current(&mut conn, &new).await?);
        assert_eq!(installed(&mut conn, &old).await?.status, KeyStatus::Retired);
        Ok(())
    }
}
