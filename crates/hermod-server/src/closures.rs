//! Closures: this server's signed word that its staff deleted one of its
//! accounts or banned it from the server ([`ServerAccountClosure`]).
//! Members' devices take a closure only for an account on the domain
//! whose key signed it, and take the account's devices out of their
//! groups on it. A suspension, which ends, makes no closure: the server
//! keeps the account out while it lasts.
//!
//! The server sends the closure, as a `closed` due, to the rooms it can
//! name: the invite-only channels the account is a member of. Members
//! anywhere else find it in the account's directory entry.

use ed25519_dalek::{Signer, SigningKey};
use hermod_proto::due::{ClosureKind, Due, ServerAccountClosure};

use crate::db::{Account, Db};
use crate::{Config, federation, history};

/// Signs a closure of `account` for `kind`, keeps it for the directory,
/// and makes a `closed` due in each invite-only channel the account is
/// a member of. Gives those rooms, for a running server to ask someone
/// in each to carry it out; one that does not ask finds them within a
/// minute ([`crate::dues`]).
pub async fn close(
    db: &Db,
    config: &Config,
    account: &Account,
    kind: ClosureKind,
) -> anyhow::Result<Vec<String>> {
    let now = history::now();
    let keys = federation::keys::load(db, &config.federation, now).await?;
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
    let address = hermod_proto::address_key(&account.username, &config.domain);
    let at = u64::try_from(now)?;
    let signature = SigningKey::from_bytes(&seed)
        .sign(&ServerAccountClosure::signed_message(&address, kind, at))
        .to_bytes()
        .to_vec();
    let closure = ServerAccountClosure {
        account: address,
        kind,
        at,
        key: key.id.clone(),
        signature,
    };
    db.set_closure(&closure, account.local).await?;
    let rooms = db.member_rooms(account.id).await?;
    for room in &rooms {
        db.add_due(
            room,
            &Due::Closed {
                closure: closure.clone(),
            },
            now,
        )
        .await?;
    }
    Ok(rooms)
}

/// The account `username` is back: its closure is forgotten, and its
/// directory entry says nothing of one.
pub async fn reopen(db: &Db, config: &Config, username: &str) -> anyhow::Result<()> {
    db.forget_closure(&hermod_proto::address_key(username, &config.domain))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A closure is signed with a key the server publishes, for its own
    /// domain, and is due in the account's invite-only channels; it is
    /// kept for the directory until the account is back.
    #[tokio::test]
    async fn a_closure_is_signed_kept_and_due_where_the_account_is() {
        let db = Db::open_in_memory().await.unwrap();
        let config = Config {
            domain: "example.org".into(),
            ..Config::default()
        };
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        db.note_member("den", sam.id).await.unwrap();
        let rooms = close(&db, &config, &sam, ClosureKind::Banned)
            .await
            .unwrap();
        assert_eq!(rooms, ["den"]);
        let closure = db.closure("Sam@Example.Org").await.unwrap().unwrap();
        assert_eq!(closure.account, "sam@example.org");
        assert_eq!(closure.kind, ClosureKind::Banned);
        let keys = federation::keys::published(&db, history::now())
            .await
            .unwrap();
        assert!(closure.holds("example.org", &keys));
        assert!(!closure.holds("example.net", &keys));
        assert_eq!(
            db.dues("den").await.unwrap(),
            [(1, Due::Closed { closure })]
        );
        reopen(&db, &config, "sam").await.unwrap();
        assert_eq!(db.closure("sam@example.org").await.unwrap(), None);
    }

    /// A suspension, which ends, closes nothing and is due nowhere.
    #[tokio::test]
    async fn a_suspension_raises_no_due() {
        let db = Db::open_in_memory().await.unwrap();
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        db.note_member("den", sam.id).await.unwrap();
        assert!(
            db.suspend("Sam", history::now() + 3600, "a while")
                .await
                .unwrap()
        );
        assert!(db.dues("den").await.unwrap().is_empty());
        assert_eq!(db.closure("sam@example.org").await.unwrap(), None);
    }
}
