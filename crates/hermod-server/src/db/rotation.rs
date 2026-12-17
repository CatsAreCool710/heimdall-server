//! Only the key log writer creates or retires signing material.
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

impl Db {
    /// Request replacement of the current Remove signer. Repeated
    /// requests for the same generation cannot rotate its successor.
    pub async fn request_proposer_rotation(
        &self,
        generation: u64,
        revoke: bool,
    ) -> anyhow::Result<bool> {
        let result = sqlx::query(
            "UPDATE proposer_generations SET request=? WHERE generation=? AND active=1
            AND (request IS NULL OR request='retire' OR request=?)",
        )
        .bind(if revoke { "revoke" } else { "retire" })
        .bind(i64::try_from(generation)?)
        .bind(if revoke { "revoke" } else { "retire" })
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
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
        let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM proposer_generations WHERE generation=? AND request IS NOT NULL)")
            .bind(generation).fetch_one(&self.pool).await?;
        if !waiting {
            return Ok(vec![]);
        }
        let mut tx = self.begin_write().await?;
        let Some(request) = sqlx::query_scalar::<_, String>(
            "SELECT request FROM proposer_generations
            WHERE generation=? AND active=1 AND request IS NOT NULL AND entry=?",
        )
        .bind(generation)
        .bind(old.entry().context("Bad proposer")?)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(vec![]);
        };
        let at = crate::history::now();
        ensure!(at >= old.at, "Clock precedes current key");
        let previous = Proposer {
            at,
            status: if request == "revoke" {
                KeyStatus::Revoked
            } else {
                KeyStatus::Retiring
            },
            ..old.clone()
        };
        let public = old.key;
        let (mut tx, key) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let store = Storage::new(&mut tx);
            let next = Signer::generate(&store)?;
            // Published proposals retain their exact signed bytes.
            Signer::load(&store, &public)?.retire(&store)?;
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
        let entries = vec![
            previous.entry().context("Invalid previous status")?,
            next.entry().context("Invalid successor")?,
        ];
        log(&mut tx, size, &entries).await?;
        sqlx::query(
            "UPDATE proposer_generations SET request=NULL,entry=?,active=0 WHERE generation=?",
        )
        .bind(&entries[0])
        .bind(generation)
        .execute(&mut *tx)
        .await?;
        register(&mut tx, &next).await?;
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
        assert_eq!(
            installed(&mut conn, &old).await?.status,
            KeyStatus::Retiring
        );
        Ok(())
    }
}
