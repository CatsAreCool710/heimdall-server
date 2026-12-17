//! This server's signing keys: made the first time the server starts
//! (they sign account standing too), kept
//! in the database, replaced every `federation.key_days` days with
//! `federation.key_overlap_days` days of overlap, and revoked by the
//! operator when one leaks.
//!
//! A key that replaces another is published at once but signs only
//! [`NEW_KEY_WAIT`] seconds later, the old one signing until then. By
//! then every server that keeps the discovery document only as long as
//! it says ([`DOCUMENT_MAX_AGE`]) has the new key. A server that meets a
//! key id it does not know fetches the document again, but only once a
//! minute for each domain, which anyone can use up; a replaced key
//! should not depend on it.

use hermod_proto::federation::{REVOKED_LISTED, RevokedKey, ServerKey, key_id};
use httpsig_hyper::prelude::{AlgorithmName, PublicKey, SecretKey};

use crate::config::FederationSection;
use crate::db::{Db, StoredKey};

/// The key requests are signed with.
pub(crate) struct Signer {
    pub(crate) id: String,
    pub(crate) secret: SecretKey,
}

/// The keys as last read: the one that signs, and what the discovery
/// document lists.
pub(crate) struct Keys {
    pub(crate) signer: std::sync::Arc<Signer>,
    /// The keys other servers accept, newest first.
    pub(crate) published: Vec<ServerKey>,
    pub(crate) revoked: Vec<RevokedKey>,
    /// When the newest key that signs, or soon will, was made.
    pub(crate) newest_made: i64,
}

/// How long other servers may keep this server's discovery document, in
/// seconds: its `Cache-Control` says so.
pub const DOCUMENT_MAX_AGE: i64 = 3600;

/// How long after it is made a key that replaces another starts to sign,
/// in seconds: twice as long as the document may be kept.
pub const NEW_KEY_WAIT: i64 = 2 * DOCUMENT_MAX_AGE;

/// A day, in seconds.
const DAY: i64 = 86_400;

/// The key the server signs with at `now`, its id and its Ed25519
/// key, made first if none can sign: what signs closures of its accounts
/// and its key log's heads, with federation on or off.
pub(crate) async fn signing_key(
    db: &Db,
    section: &FederationSection,
    now: i64,
) -> anyhow::Result<(String, ed25519_dalek::SigningKey)> {
    let keys = load(db, section, now).await?;
    let stored = db.federation_keys().await?;
    let key = stored
        .iter()
        .find(|k| k.id == keys.signer.id)
        .ok_or_else(|| anyhow::anyhow!("the server's signing key went away"))?;
    let seed: [u8; 32] = key
        .secret
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("the stored signing key is unreadable"))?;
    Ok((key.id.clone(), ed25519_dalek::SigningKey::from_bytes(&seed)))
}

/// Whether a stored key signs at `now`, or will: it is neither revoked,
/// expired nor replaced.
fn in_use(key: &StoredKey, now: i64) -> bool {
    key.revoked_at.is_none() && key.expires_at > now && key.retired_at.is_none_or(|at| at > now)
}

/// The key that signs at `now`, of `stored` (newest first): the newest
/// in use that has been published long enough, or else the oldest in
/// use, which is the one that signed before the others were made.
pub fn signing(stored: &[StoredKey], now: i64) -> Option<&StoredKey> {
    let in_use: Vec<&StoredKey> = stored.iter().filter(|k| in_use(k, now)).collect();
    in_use
        .iter()
        .find(|k| k.created_at + NEW_KEY_WAIT <= now)
        .or(in_use.last())
        .copied()
}

/// Makes a new Ed25519 key that signs from `now`.
fn generate(section: &FederationSection, now: i64) -> anyhow::Result<StoredKey> {
    let seed: [u8; 32] = rand::random();
    let secret = SecretKey::from_bytes(&AlgorithmName::Ed25519, &seed)
        .map_err(|e| anyhow::anyhow!("making a signing key: {e}"))?;
    let PublicKey::Ed25519(public) = secret.public_key() else {
        anyhow::bail!("making a signing key: not an Ed25519 key");
    };
    let public = public.to_vec();
    Ok(StoredKey {
        generation: 0,
        id: key_id(&public),
        secret: seed.to_vec(),
        public,
        created_at: now,
        expires_at: now + (i64::from(section.key_days) + i64::from(section.key_overlap_days)) * DAY,
        retired_at: None,
        revoked_at: None,
    })
}

/// Reads the keys, making one if none can sign: the first time
/// federation is on, after the signing key was revoked, or after it ran
/// out while the server was off.
pub(crate) async fn load(db: &Db, section: &FederationSection, now: i64) -> anyhow::Result<Keys> {
    let mut stored = db.federation_keys().await?;
    if signing(&stored, now).is_none() {
        let mut key = generate(section, now)?;
        db.add_federation_key(&mut key).await?;
        tracing::info!(key = %key.id, "made a new signing key for federation");
        stored.insert(0, key);
    }
    let key = signing(&stored, now).expect("a key that signs was just made");
    let signer = Signer {
        id: key.id.clone(),
        secret: SecretKey::from_bytes(&AlgorithmName::Ed25519, &key.secret)
            .map_err(|e| anyhow::anyhow!("the stored signing key is unreadable: {e}"))?,
    };
    Ok(Keys {
        signer: std::sync::Arc::new(signer),
        newest_made: stored
            .iter()
            .filter(|k| in_use(k, now))
            .map(|k| k.created_at)
            .max()
            .unwrap_or(key.created_at),
        published: published_of(&stored, now),
        revoked: stored
            .iter()
            .filter_map(|k| {
                let at = k.revoked_at?;
                (at + REVOKED_LISTED > now).then(|| RevokedKey {
                    id: k.id.clone(),
                    at,
                })
            })
            .collect(),
    })
}

/// The keys of `stored` that other servers and devices accept at `now`.
fn published_of(stored: &[StoredKey], now: i64) -> Vec<ServerKey> {
    stored
        .iter()
        .filter(|k| k.revoked_at.is_none() && k.expires_at > now)
        .map(|k| ServerKey {
            id: k.id.clone(),
            key: k.public.clone(),
            generation: k.generation,
            since: k.created_at,
            expires: k.expires_at,
        })
        .collect()
}

/// The keys this server publishes at `now`, newest first: what devices
/// check its closures of accounts against.
pub(crate) async fn published(db: &Db, now: i64) -> anyhow::Result<Vec<ServerKey>> {
    Ok(published_of(&db.federation_keys().await?, now))
}

/// Replaces the signing key: a new one is published from `now` and signs
/// [`NEW_KEY_WAIT`] seconds later; the old one signs until then and stays
/// published for `federation.key_overlap_days` days, so what it signed
/// still checks out. Gives the new key and the old one's id.
pub async fn rotate(
    db: &Db,
    section: &FederationSection,
    now: i64,
) -> anyhow::Result<(StoredKey, Option<String>)> {
    let stored = db.federation_keys().await?;
    let mut key = generate(section, now)?;
    db.add_federation_key(&mut key).await?;
    // Every key in use is replaced, not only the one that signs: a key
    // made a moment ago and not yet signing never will.
    for old in stored.iter().filter(|k| in_use(k, now)) {
        db.retire_federation_key(
            &old.id,
            now + NEW_KEY_WAIT,
            now + i64::from(section.key_overlap_days) * DAY,
        )
        .await?;
    }
    Ok((key, signing(&stored, now).map(|k| k.id.clone())))
}

/// Whether the newest key, made at `made`, is due to be replaced at `now`.
pub(crate) fn due(section: &FederationSection, made: i64, now: i64) -> bool {
    now >= made + i64::from(section.key_days) * DAY
}

/// Drops keys nothing is signed with or checked against any more.
pub(crate) async fn sweep(db: &Db, now: i64) -> anyhow::Result<()> {
    // A day's grace past expiry, for clocks that disagree.
    db.sweep_federation_keys(now - DAY, now - REVOKED_LISTED)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_announcement_waits_for_the_revocation_to_be_published() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let section = FederationSection::default();
        let now = 1_000_000;
        let old = load(&db, &section, now).await?;
        let published = db.federation_generation().await?;
        // The CLI finishes between the watcher's load and its claim.
        assert!(db.revoke_federation_key(&old.signer.id, now).await?);
        db.ask_federation_announce().await?;
        assert!(
            !db.take_federation_announce(published).await?,
            "stale discovery document claimed a revocation"
        );
        let next = load(&db, &section, now).await?;
        assert!(next.revoked.iter().any(|k| k.id == old.signer.id));
        assert!(next.published.iter().all(|k| k.id != old.signer.id));
        let current = db.federation_generation().await?;
        assert_ne!(published, current);
        assert!(db.take_federation_announce(current).await?);
        assert!(!db.take_federation_announce(current).await?);
        Ok(())
    }

    #[tokio::test]
    async fn a_revoked_key_is_replaced_at_once_whatever_else_is_published() {
        let db = Db::open_in_memory().await.unwrap();
        let section = FederationSection::default();
        let now = 1_000_000;
        let first = load(&db, &section, now).await.unwrap().signer.id.clone();
        let (second, _) = rotate(&db, &section, now + 100).await.unwrap();

        // Rotated again before the second key ever signed: the second is
        // replaced too, and the first still signs for the wait.
        let (third, old) = rotate(&db, &section, now + 110).await.unwrap();
        assert_eq!(old.as_deref(), Some(first.as_str()));
        let keys = load(&db, &section, now + 120).await.unwrap();
        assert_eq!(keys.signer.id, first);
        assert_eq!(keys.published.len(), 3);
        let keys = load(&db, &section, now + 110 + NEW_KEY_WAIT).await.unwrap();
        assert_eq!(keys.signer.id, third.id);

        // The key in use leaks while replaced keys are still published:
        // none of those signs again, a new key does, at once.
        let at = now + 1000 + NEW_KEY_WAIT;
        assert!(db.revoke_federation_key(&third.id, at).await.unwrap());
        let keys = load(&db, &section, at).await.unwrap();
        assert!(![&first, &second.id, &third.id].contains(&&keys.signer.id));
        assert_eq!(keys.newest_made, at);
        let published: Vec<&str> = keys.published.iter().map(|k| k.id.as_str()).collect();
        assert_eq!(
            published,
            [keys.signer.id.as_str(), second.id.as_str(), first.as_str()]
        );
    }

    #[tokio::test]
    async fn a_key_is_made_once_then_rotated_and_revoked() {
        let db = Db::open_in_memory().await.unwrap();
        let section = FederationSection::default();
        let now = 1_000_000;
        let first = load(&db, &section, now).await.unwrap();
        assert_eq!(first.published.len(), 1);
        assert_eq!(first.published[0].generation, 1);
        assert_eq!(first.published[0].since, now);
        assert!(!first.published[0].valid_at(now - 1));
        assert_eq!(first.published[0].id, first.signer.id);
        assert_eq!(first.published[0].id, key_id(&first.published[0].key));
        assert!(first.revoked.is_empty());
        // The same key next time.
        let again = load(&db, &section, now + 5).await.unwrap();
        assert_eq!(again.signer.id, first.signer.id);
        // The first key signs at once: there is no other.
        assert_eq!(first.newest_made, now);

        // Not due for a year; then a new key is published, signs a
        // minute later, and the old one stays listed for the overlap.
        assert!(!due(&section, first.newest_made, now + 364 * DAY));
        assert!(due(&section, first.newest_made, now + 365 * DAY));
        let later = now + 365 * DAY;
        let (new, old) = rotate(&db, &section, later).await.unwrap();
        assert_eq!(old.as_deref(), Some(first.signer.id.as_str()));
        let keys = load(&db, &section, later + 1).await.unwrap();
        assert_eq!(keys.signer.id, first.signer.id);
        // The new key is the newest: nothing is due again.
        assert!(!due(&section, keys.newest_made, later + 1));
        let ids: Vec<&str> = keys.published.iter().map(|k| k.id.as_str()).collect();
        assert_eq!(ids, [new.id.as_str(), first.signer.id.as_str()]);
        assert_eq!(keys.published[1].expires, later + 7 * DAY);
        assert_eq!(keys.published[0].generation, 2);
        assert_eq!(keys.published[0].since, later);
        assert_eq!(keys.published[1].generation, 1);
        let keys = load(&db, &section, later + NEW_KEY_WAIT).await.unwrap();
        assert_eq!(keys.signer.id, new.id);
        assert_eq!(keys.published.len(), 2);
        let keys = load(&db, &section, later + 7 * DAY).await.unwrap();
        assert_eq!(keys.published.len(), 1);
        let later = later + NEW_KEY_WAIT;

        // Revoking the signing key leaves it listed as revoked, and a new
        // one is made at once.
        assert!(db.revoke_federation_key(&new.id, later + 10).await.unwrap());
        assert!(!db.revoke_federation_key(&new.id, later + 11).await.unwrap());
        assert!(!db.revoke_federation_key("nope", later + 11).await.unwrap());
        let keys = load(&db, &section, later + 12).await.unwrap();
        assert_ne!(keys.signer.id, new.id);
        assert_eq!(keys.published[0].generation, 3);
        assert!(keys.published.iter().all(|k| k.id != new.id));
        assert_eq!(keys.revoked.len(), 1);
        assert_eq!(keys.revoked[0].id, new.id);
        // Listed for thirty days, then dropped for good.
        let gone = later + 10 + REVOKED_LISTED;
        assert!(load(&db, &section, gone).await.unwrap().revoked.is_empty());
        sweep(&db, gone + 1).await.unwrap();
        assert!(
            db.federation_keys()
                .await
                .unwrap()
                .iter()
                .all(|k| k.id != new.id && k.id != first.signer.id)
        );
    }
}
