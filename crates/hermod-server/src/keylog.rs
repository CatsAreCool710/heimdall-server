//! This server's key log: an append-only log of its accounts' published
//! keys and signed device lists, which every directory answer proves its
//! keys and list are in ([`hermod_proto::keylog`]).
//!
//! The entries are kept in the database, each with the change it logs
//! and in the same transaction, so nothing is handed out that is not
//! logged. The tree over them is kept in memory, built from the database
//! at start. One change at a time goes in, under [`KeyLog`]'s lock, so the
//! tree and the database keep the same order. After each change the
//! server signs a new head with its signing key.

use std::collections::HashMap;
use std::sync::Arc;

use ed25519_dalek::Signer;
use hermod_proto::keylog::{
    Entry, Frontier, LogProof, MAX_ENTRIES_PAGE, Tagger, TreeHead, device_list_hash, identity_hash,
};
use hermod_proto::{DeviceCert, IdentityInfo, SignedDeviceList};
use hermod_proto::{
    control::Issuance,
    keylog::{Latest, Lookup, Proposer, ProposerProof},
    record::Signed,
};
use tokio::sync::Mutex;

use crate::Config;
use crate::db::Db;
use crate::{federation, history};

/// How long a head is handed out before it is signed again, with the
/// same size and root: so it is always signed by a key the server still
/// publishes, in seconds.
const HEAD_MAX_AGE: i64 = federation::keys::DOCUMENT_MAX_AGE;

/// The log, shared by every connection.
pub struct KeyLog {
    db: Db,
    config: Arc<Config>,
    inner: Mutex<Inner>,
}

struct Inner {
    log: hermod_proto::keylog::Log,
    tagger: Tagger,
    /// Each tag's newest identity entry and newest device list entry.
    identities: HashMap<Vec<u8>, u64>,
    lists: HashMap<Vec<u8>, u64>,
    proposer: Option<(u64, Proposer)>,
    generations: HashMap<u64, (u64, Proposer)>,
    /// The newest head signed, for this size.
    head: Option<TreeHead>,
}

impl Inner {
    fn note(&mut self, index: u64, entry: &[u8]) {
        match Entry::from_bytes(entry) {
            Some(Entry::Identity { tag, .. }) => {
                self.identities.insert(tag, index);
            }
            Some(Entry::Devices { tag, .. }) => {
                self.lists.insert(tag, index);
            }
            Some(Entry::Proposer { proposer }) => {
                self.generations
                    .insert(proposer.generation, (index, proposer.clone()));
                // A retained generation's final status can be appended
                // long after the active successor, including on reload.
                if self
                    .proposer
                    .as_ref()
                    .is_none_or(|(_, p)| p.generation <= proposer.generation)
                {
                    self.proposer = Some((index, proposer));
                }
            }
            _ => {}
        }
    }

    fn push(&mut self, entry: Vec<u8>) {
        let index = self.log.size();
        self.note(index, &entry);
        self.log.push(entry);
        self.head = None;
    }
}

impl KeyLog {
    /// The log as the database has it, started if it is not yet: with a
    /// new VRF key and its first entry.
    pub async fn open(db: &Db, config: &Arc<Config>) -> anyhow::Result<KeyLog> {
        let tagger = match db.key_log_vrf().await? {
            Some(secret) => Tagger::from_bytes(&secret)
                .ok_or_else(|| anyhow::anyhow!("the key log's VRF key is unreadable"))?,
            None => {
                let tagger = Tagger::generate();
                let start = Entry::Start {
                    domain: config.domain.clone(),
                    vrf_key: tagger.public_key().to_vec(),
                    at: history::now(),
                };
                db.start_key_log(tagger.to_bytes().as_slice(), &start.to_bytes())
                    .await?;
                tracing::info!("started the key log");
                tagger
            }
        };
        let mut inner = Inner {
            log: hermod_proto::keylog::Log::new(),
            tagger,
            identities: HashMap::new(),
            lists: HashMap::new(),
            proposer: None,
            generations: HashMap::new(),
            head: None,
        };
        for entry in db.key_log_entries().await? {
            inner.push(entry);
        }
        if let Some(entry) = db
            .open_proposer(
                &config.domain,
                inner.log.size(),
                inner.proposer.as_ref().map(|(_, p)| p),
            )
            .await?
        {
            inner.push(entry);
        }
        let log = KeyLog {
            db: db.clone(),
            config: config.clone(),
            inner: Mutex::new(inner),
        };
        log.current_proposer().await?;
        Ok(log)
    }

    async fn apply_rotation(&self, inner: &mut Inner) -> anyhow::Result<()> {
        let Some((_, old)) = &inner.proposer else {
            anyhow::bail!("No Remove proposer")
        };
        for entry in self.db.rotate_proposer(old, inner.log.size()).await? {
            inner.push(entry);
        }
        Ok(())
    }

    pub(crate) async fn current_proposer(&self) -> anyhow::Result<Proposer> {
        let mut inner = self.inner.lock().await;
        self.apply_rotation(&mut inner).await?;
        inner
            .proposer
            .as_ref()
            .map(|(_, p)| p.clone())
            .ok_or_else(|| anyhow::anyhow!("No active Remove proposer"))
    }

    /// Sign a fresh answer and head with the same current server key.
    /// Never return just an inclusion proof for an old proposer.
    pub(crate) async fn proposer(&self, query: Lookup) -> anyhow::Result<Option<ProposerProof>> {
        if query.domain != self.config.domain {
            return Ok(None);
        }
        let mut inner = self.inner.lock().await;
        self.apply_rotation(&mut inner).await?;
        let Some(consistency) = inner.log.consistency(query.from) else {
            return Ok(None);
        };
        let Some((index, proposer)) = &inner.proposer else {
            return Ok(None);
        };
        let now = history::now();
        let (id, signer) =
            federation::keys::signing_key(&self.db, &self.config.federation, now).await?;
        let Some(verification) = federation::keys::published(&self.db, now)
            .await?
            .into_iter()
            .find(|k| k.id == id && k.valid_at(now))
        else {
            return Ok(None);
        };
        let head = inner.log.head(&query.domain, now, &id, |m| {
            signer.sign(m).to_bytes().to_vec()
        });
        let issuer = Issuance {
            domain: query.domain.clone(),
            generation: verification.generation,
            key: id,
            at: now,
        };
        let start = if query.from == 0 {
            inner.log.inclusion(0)
        } else {
            None
        };
        let Some(inclusion) = inner.log.inclusion(*index) else {
            return Ok(None);
        };
        let (inspected, path) = if let Some(n) = query.inspect {
            let Some((index, record)) = inner.generations.get(&n) else {
                return Ok(None);
            };
            (Some(record.clone()), inner.log.inclusion(*index))
        } else {
            (None, None)
        };
        let latest = Latest {
            issuer,
            query,
            head,
            proposer: proposer.clone(),
            inspected,
        };
        Ok(Signed::sign(&latest, &signer).map(|answer| ProposerProof {
            answer,
            inclusion,
            inspected: path,
            start,
            consistency,
        }))
    }

    fn address(&self, name: &str) -> String {
        hermod_proto::address_key(name, &self.config.domain)
    }

    /// Publish the initial identity and its device list together.
    pub async fn publish_identity(
        &self,
        user_id: i64,
        name: &str,
        identity: &IdentityInfo,
        cert: Option<&DeviceCert>,
        list: Option<(u64, &SignedDeviceList)>,
    ) -> anyhow::Result<bool> {
        let mut inner = self.inner.lock().await;
        let (tag, _) = inner.tagger.tag(&self.address(name));
        let at = history::now();
        let mut entries = vec![
            Entry::Identity {
                tag: tag.to_vec(),
                identity: identity_hash(identity).to_vec(),
                at,
            }
            .to_bytes(),
        ];
        if let Some((version, list)) = list {
            entries.push(
                Entry::Devices {
                    tag: tag.to_vec(),
                    version,
                    list: device_list_hash(list).to_vec(),
                    at,
                }
                .to_bytes(),
            );
        }
        let size = inner.log.size();
        let done = self
            .db
            .publish_identity(user_id, identity, cert, list, size, &entries)
            .await?;
        if done {
            for entry in entries {
                inner.push(entry);
            }
        }
        Ok(done)
    }

    pub(crate) async fn change_identity(
        &self,
        session: &crate::Session<'_>,
        change: &hermod_proto::identity::Replace,
    ) -> anyhow::Result<crate::db::identity::Published> {
        let mut inner = self.inner.lock().await;
        let (tag, _) = inner.tagger.tag(&self.address(session.name));
        let mut applied = self
            .db
            .change_identity(session, change, &self.config, &tag, inner.log.size())
            .await?;
        for entry in applied.entries.drain(..) {
            inner.push(entry);
        }
        Ok(applied)
    }

    /// Keeps an account's signed list of its devices, as
    /// [`Db::set_device_list`], and logs it.
    pub async fn set_device_list(
        &self,
        user_id: i64,
        name: &str,
        version: u64,
        list: &SignedDeviceList,
    ) -> anyhow::Result<bool> {
        let mut inner = self.inner.lock().await;
        let (tag, _) = inner.tagger.tag(&self.address(name));
        let entry = Entry::Devices {
            tag: tag.to_vec(),
            version,
            list: device_list_hash(list).to_vec(),
            at: history::now(),
        }
        .to_bytes();
        let size = inner.log.size();
        let done = self
            .db
            .set_device_list(user_id, version, list, size, std::slice::from_ref(&entry))
            .await?;
        if done {
            inner.push(entry);
        }
        Ok(done)
    }

    /// The head of the log as it is now: the one signed last, if it is of
    /// this size and not too old, or else a new one.
    async fn head(&self, inner: &mut Inner) -> anyhow::Result<TreeHead> {
        let now = history::now();
        if let Some(head) = &inner.head
            && head.size == inner.log.size()
            && now - head.at < HEAD_MAX_AGE
        {
            return Ok(head.clone());
        }
        let (id, key) =
            federation::keys::signing_key(&self.db, &self.config.federation, now).await?;
        let head = inner.log.head(&self.config.domain, now, &id, |m| {
            key.sign(m).to_bytes().to_vec()
        });
        inner.head = Some(head.clone());
        Ok(head)
    }

    /// The proof that `identity` and `list`, an account's as the
    /// directory gives them, are in the log, and that the log grew from
    /// `since` entries: `None` if they are not logged, as for an account
    /// whose keys came before the log, or another that changed them while
    /// the directory was read, which a lookup again finds. With the log's
    /// first entry for a device that kept no head, or with `start`.
    pub async fn proof(
        &self,
        name: &str,
        identity: &IdentityInfo,
        list: Option<&SignedDeviceList>,
        since: Option<u64>,
        start: bool,
    ) -> anyhow::Result<Option<LogProof>> {
        let mut inner = self.inner.lock().await;
        let (tag, vrf_proof) = inner.tagger.tag(&self.address(name));
        let tag = tag.to_vec();
        let Some(identity_at) = inner.identities.get(&tag).copied() else {
            return Ok(None);
        };
        let Some(identity_entry) = inner.log.inclusion(identity_at) else {
            return Ok(None);
        };
        if !matches!(
            Entry::from_bytes(&identity_entry.entry),
            Some(Entry::Identity { identity: hash, .. }) if hash == identity_hash(identity)
        ) {
            return Ok(None);
        }
        let devices = match list {
            None => None,
            Some(list) => {
                let Some(entry) = inner
                    .lists
                    .get(&tag)
                    .copied()
                    .and_then(|i| inner.log.inclusion(i))
                    .filter(|e| {
                        matches!(
                            Entry::from_bytes(&e.entry),
                            Some(Entry::Devices { list: hash, .. }) if hash == device_list_hash(list)
                        )
                    })
                else {
                    return Ok(None);
                };
                Some(entry)
            }
        };
        let head = self.head(&mut inner).await?;
        let consistency = match since {
            Some(size) => inner.log.consistency(size).unwrap_or_default(),
            None => Vec::new(),
        };
        let start = (start || since.is_none())
            .then(|| inner.log.inclusion(0))
            .flatten();
        Ok(Some(LogProof {
            head,
            tag,
            vrf_proof,
            identity: identity_entry,
            devices,
            consistency,
            start,
        }))
    }

    /// The log's entries from `from`, at most [`MAX_ENTRIES_PAGE`], or
    /// its frontier, with its head.
    pub async fn entries(
        &self,
        from: u64,
        frontier: bool,
    ) -> anyhow::Result<(TreeHead, Vec<Vec<u8>>, Option<Frontier>)> {
        let mut inner = self.inner.lock().await;
        let head = self.head(&mut inner).await?;
        if frontier {
            return Ok((head, Vec::new(), Some(inner.log.frontier().clone())));
        }
        Ok((head, inner.log.entries(from, MAX_ENTRIES_PAGE), None))
    }

    /// The log's head and a consistency proof from each of `sizes` to
    /// it; none for a size bigger than the log.
    pub async fn consistency(
        &self,
        sizes: &[u64],
    ) -> anyhow::Result<(TreeHead, Vec<Vec<Vec<u8>>>)> {
        let mut inner = self.inner.lock().await;
        let head = self.head(&mut inner).await?;
        let proofs = sizes
            .iter()
            .map(|&size| inner.log.consistency(size).unwrap_or_default())
            .collect();
        Ok((head, proofs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_proto::keylog::Discovery;

    #[tokio::test]
    async fn rotation_is_atomic_single_use_and_proves_every_generation() -> anyhow::Result<()> {
        use hermod_proto::keylog::KeyStatus;

        let db = Db::open_in_memory().await?;
        let host = "example.org";
        let config = Arc::new(Config {
            domain: host.into(),
            ..Default::default()
        });
        let mut log = KeyLog::open(&db, &config).await?;
        let mut old = log.current_proposer().await?;
        // No group installed generation one.
        for (n, status) in [(1, KeyStatus::Retired), (2, KeyStatus::Revoked)] {
            assert_eq!(db.proposer_generation().await?, Some(n as i64));
            assert!(
                db.request_proposer_rotation(n, status == KeyStatus::Revoked)
                    .await?
            );
            if n == 2 {
                assert!(!db.request_proposer_rotation(n, false).await?);
            }
            let new = log.current_proposer().await?;
            assert_ne!(old.key, new.key);
            assert_eq!(new.generation, n + 1);
            assert!(!db.request_proposer_rotation(n, true).await?);
            drop(log);
            log = KeyLog::open(&db, &config).await?;
            let q = Discovery::begin(host, None, None, history::now())
                .unwrap()
                .inspect(n)
                .unwrap();
            let proof = log.proposer(q.request().clone()).await?.unwrap();
            let keys = federation::keys::published(&db, history::now()).await?;
            let checked = q
                .verify(&proof, &keys[0].origin(host), history::now())
                .unwrap();
            assert_eq!(checked.active(), Some(&new));
            assert_eq!(checked.status_of(&old).unwrap().status, status);
            old = new;
        }
        Ok(())
    }

    #[tokio::test]
    async fn proposer_proof_survives_restart_but_never_a_fresh_challenge() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let host = "example.org";
        let config = Arc::new(Config {
            domain: host.into(),
            ..Default::default()
        });
        assert!(!config.federation.enabled);
        let log = KeyLog::open(&db, &config).await?;
        let now = history::now();
        let start = Discovery::begin(host, None, None, now).unwrap();
        let proof = log.proposer(start.request().clone()).await?.unwrap();
        let keys = federation::keys::published(&db, history::now()).await?;
        let origin = keys[0].origin(host);
        let first = start.verify(&proof, &origin, history::now()).unwrap();
        assert_eq!(first.log().head.size, 2);
        let public = first.active().unwrap();
        assert_eq!(public.generation, 1);
        assert_ne!(public.key.as_slice(), keys[0].key);
        drop(log);
        let log = KeyLog::open(&db, &config).await?;
        let ask =
            || Discovery::begin(host, Some(first.log()), Some(public), history::now()).unwrap();
        assert!(ask().verify(&proof, &origin, history::now()).is_err());
        let next = ask();
        let proof = log.proposer(next.request().clone()).await?.unwrap();
        let fresh = next.verify(&proof, &origin, history::now()).unwrap();
        assert_eq!(fresh.active(), Some(public));
        assert_eq!(fresh.log().head.root, first.log().head.root);
        assert!(proof.start.is_none());
        let mut invalid = ask().request().clone();
        invalid.from += 1;
        assert!(log.proposer(invalid).await?.is_none());
        let other = Discovery::begin("hermod.test", None, None, now).unwrap();
        assert!(log.proposer(other.request().clone()).await?.is_none());
        Ok(())
    }
}
