//! What the key log keeps ([`crate::keylog`]): its entries, in order,
//! and the key of its VRF.

use sqlx::Row;

use super::Db;

impl Db {
    /// Keep the OpenMLS signing key and its public log entry in the
    /// same transaction. A missing key must never cause silent rotation.
    pub(crate) async fn open_proposer(
        &self,
        domain: &str,
        size: u64,
        current: Option<&hermod_proto::keylog::Proposer>,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        use hermod_mls::storage::Storage;
        use hermod_proposer::Proposer as Signer;
        use hermod_proto::keylog::{KeyStatus, Proposer};
        let mut tx = self.begin_write().await?;
        let previous = current.map(|k| k.key);
        // The synchronous OpenMLS adapter waits on SQLx. Run its work
        // off the async executor even when startup uses a single thread.
        let (mut tx, key) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let store = Storage::new(&mut tx);
            let signer = match previous {
                Some(key) => Signer::load(&store, &key)?,
                None => Signer::generate(&store)?,
            };
            let public: [u8; 32] = signer.public().try_into()?;
            Ok((tx, public))
        })
        .await??;
        if let Some(known) = current {
            anyhow::ensure!(
                known.domain == domain && known.key == key && known.status == KeyStatus::Active,
                "The active proposer does not match this server's log."
            );
            super::rotation::register(&mut tx, known).await?;
            tx.commit().await?;
            return Ok(None);
        }
        let proposer = Proposer {
            domain: domain.into(),
            generation: 1,
            key,
            status: KeyStatus::Active,
            at: crate::history::now(),
        };
        let entry = proposer
            .entry()
            .ok_or_else(|| anyhow::anyhow!("Invalid proposer entry"))?;
        log(&mut tx, size, std::slice::from_ref(&entry)).await?;
        super::rotation::register(&mut tx, &proposer).await?;
        tx.commit().await?;
        Ok(Some(entry))
    }

    /// Every entry of the key log, in order.
    pub async fn key_log_entries(&self) -> anyhow::Result<Vec<Vec<u8>>> {
        let rows = sqlx::query("SELECT seq, entry FROM key_log ORDER BY seq")
            .fetch_all(&self.pool)
            .await?;
        let mut entries = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            anyhow::ensure!(
                row.get::<i64, _>("seq") == i64::try_from(i)?,
                "the key log has a gap at entry {i}"
            );
            entries.push(row.get("entry"));
        }
        Ok(entries)
    }

    /// The VRF key, if the log was started.
    pub async fn key_log_vrf(&self) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT secret FROM key_log_vrf WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Starts the log: its VRF key and its first entry, together.
    pub async fn start_key_log(&self, secret: &[u8], start: &[u8]) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO key_log_vrf (id, secret) VALUES (1, ?)")
            .bind(secret)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO key_log (seq, entry) VALUES (0, ?)")
            .bind(start)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Adds entries to the log in `tx`, from place `from`: with the change
/// they log, so nothing is handed out that is not logged.
pub(super) async fn log(
    tx: &mut sqlx::SqliteConnection,
    from: u64,
    entries: &[Vec<u8>],
) -> anyhow::Result<()> {
    for (i, entry) in entries.iter().enumerate() {
        sqlx::query("INSERT INTO key_log (seq, entry) VALUES (?, ?)")
            .bind(i64::try_from(from)? + i64::try_from(i)?)
            .bind(entry)
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}
