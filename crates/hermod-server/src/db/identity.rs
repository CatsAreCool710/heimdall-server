//! Replace a login's cryptographic identity without replacing the login.
//! All effects below commit together with the log entries and the receipt.
use super::{Db, authority, groups, keylog, notices, ownership::renewal, standing::Issuer};
use crate::{AppState, Session, history::now};
use anyhow::{Context, ensure};
use hermod_proto::{
    ServerMessage,
    binding::Id,
    control::{AccountStanding, Standing},
    identity::{Mode, Replace, Review},
    keylog::{Entry, device_list_hash, identity_hash},
    keys::SignedDeviceList,
    record::{Digest, Signed},
};
use sqlx::{Row, SqliteConnection};

const CHANGED: &str = "Review your account keys and channels again.";

#[cfg(test)]
pub(super) mod tests;

async fn review(
    conn: &mut SqliteConnection,
    session: &Session<'_>,
    host: &str,
    mode: Mode,
    operation: Id,
    at: i64,
) -> anyhow::Result<Review> {
    let device = session.key_device.context(CHANGED)?;
    let row=sqlx::query("SELECT a.revision,u.auth_generation,u.suspended_until,u.device_list,u.device_list_version,u.name_key
        FROM users u JOIN account_lifetimes a ON u.id=a.account
        JOIN devices d ON d.user_id=u.id WHERE u.id=? AND NOT u.pending AND NOT a.fenced
        AND d.id=? AND d.token_id IS ? AND NOT EXISTS(SELECT 1 FROM deletion_plans p WHERE p.account=u.id AND p.touched>?)")
        .bind(session.user_id).bind(device).bind(session.device_token).bind(at-30*86400)
        .fetch_one(&mut *conn).await?;
    let address = hermod_proto::address_key(session.name, host);
    ensure!(
        session.first_party && address == format!("{}@{host}", row.try_get::<&str, _>("name_key")?),
        CHANGED
    );
    let account = authority::principal(conn, &address, host)
        .await?
        .context(CHANGED)?;
    let challenge = match mode {
        Mode::Linked => None,
        Mode::StartOver => Some(
            session
                .fresh
                .context(CHANGED)?
                .challenge_for(row.try_get("auth_generation")?)
                .context(CHANGED)?,
        ),
    };
    let version = u64::try_from(row.try_get::<i64, _>("device_list_version")?)?;
    let last = if let Some(json) = row.try_get::<Option<&str>, _>("device_list")? {
        let list: SignedDeviceList = serde_json::from_str(json)?;
        let opened = list.open(&account.identity).context(CHANGED)?;
        ensure!(
            opened.version == version && opened.address == address,
            CHANGED
        );
        Some(Digest(device_list_hash(&list)))
    } else {
        ensure!(version == 0, CHANGED);
        None
    };
    let suspended = row.try_get::<i64, _>("suspended_until")? > at;
    let holdings = renewal::review(conn, host, &account, mode, suspended).await?;
    Ok(Review {
        account,
        revision: row.try_get::<i64, _>("revision")?.try_into()?,
        operation,
        mode,
        last,
        version,
        challenge,
        holdings,
    })
}

pub(crate) struct Published {
    pub event: Signed<AccountStanding>,
    pub entries: Vec<Vec<u8>>,
    channels: Vec<String>,
    contacts: Vec<String>,
    messages: Vec<(i64, ServerMessage)>,
}
impl Published {
    pub fn deliver(self, state: &AppState) -> Signed<AccountStanding> {
        {
            let mut rooms = state.rooms.lock();
            for room in self.channels {
                rooms.closed(&room);
            }
            for room in self.contacts {
                rooms.detach(&room);
            }
            rooms.stop_paused();
        }
        notices::deliver(state, self.messages);
        self.event
    }
}

fn fingerprint(identity: &[u8]) -> Digest {
    Digest::of("retired identity key", &[identity])
}

impl Db {
    pub(crate) async fn identity_review(
        &self,
        session: &Session<'_>,
        host: &str,
        mode: Mode,
        operation: Id,
    ) -> anyhow::Result<Review> {
        let mut tx = self.pool.begin().await?;
        let value = review(&mut tx, session, host, mode, operation, now()).await?;
        tx.commit().await?;
        Ok(value)
    }

    pub(crate) async fn identity_receipt(
        &self,
        user: i64,
        host: &str,
        operation: Id,
        consent: Digest,
    ) -> anyhow::Result<Signed<AccountStanding>> {
        let mut tx = self.pool.begin().await?;
        let row=sqlx::query("SELECT s.signed,s.signer,a.incarnation FROM account_lifetimes a
            JOIN identity_retirements r ON r.lifetime=a.incarnation JOIN signed_standing s ON r.event=s.event
            WHERE a.account=? AND r.event=? AND r.consent=?")
            .bind(user).bind(operation.0.as_slice()).bind(consent.0.as_slice()).fetch_one(&mut *tx).await?;
        let event: Signed<AccountStanding> = serde_json::from_slice(row.try_get("signed")?)?;
        let key = groups::signing_key(&mut tx, row.try_get("signer")?)
            .await?
            .context(CHANGED)?;
        let status = event.open(&key.key).context(CHANGED)?;
        ensure!(
            status.event == operation
                && status.account.at_home(host)
                && status.account.incarnation.0 == row.try_get::<&[u8], _>("incarnation")?
                && status.retirement().is_some()
                && key.origin(host).issued(&status.issuer, now())
                && matches!(status.standing, Standing::Retired { proof } if proof.consent.digest()==consent),
            CHANGED
        );
        Ok(event)
    }

    pub(crate) async fn change_identity(
        &self,
        session: &Session<'_>,
        change: &Replace,
        config: &crate::Config,
        tag: &[u8],
        size: u64,
    ) -> anyhow::Result<Published> {
        let host = &config.domain;
        let (key, signer) =
            crate::federation::keys::signing_key(self, &config.federation, now()).await?;
        let proposed = change
            .proof
            .consent
            .open(&change.proof.next)
            .context(CHANGED)?;
        let mut tx = self.begin_write().await?;
        let at = now();
        let current = review(
            &mut tx,
            session,
            host,
            proposed.mode,
            proposed.operation,
            at,
        )
        .await?;
        let device = session.key_device.context(CHANGED)?;
        ensure!(change.confirms(&current, device), CHANGED);
        let checked = renewal::check(&mut tx, &current, change, device, at).await?;
        let old = &current.account;
        let lifetime = old.incarnation.0.as_slice();
        let spent: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM spent_identities
            WHERE lifetime=? AND (fingerprint=? OR operation=?))",
        )
        .bind(lifetime)
        .bind(fingerprint(&proposed.next).0.as_slice())
        .bind(current.operation.0.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        ensure!(!spent, CHANGED);
        let before =
            sqlx::query_scalar::<_, i64>("SELECT COALESCE(MAX(sequence),0) FROM member_notices")
                .fetch_one(&mut *tx)
                .await?;
        let issuer = Issuer {
            domain: host,
            id: &key,
            signer: &signer,
            now: at,
        };
        let event = issuer
            .sign(
                &mut tx,
                old,
                current.operation,
                Standing::Retired {
                    proof: Box::new(change.proof.clone()),
                },
            )
            .await?;
        sqlx::query("INSERT INTO spent_identities(lifetime,fingerprint,operation) VALUES(?,?,?)")
            .bind(lifetime)
            .bind(fingerprint(&old.identity).0.as_slice())
            .bind(current.operation.0.as_slice())
            .execute(&mut *tx)
            .await?;
        let historical = sqlx::query("DELETE FROM adoption_lifetimes WHERE lifetime=?")
            .bind(lifetime)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            != 0;
        sqlx::query("INSERT INTO identity_retirements(lifetime,address,identity,historical,consent,event) VALUES(?,?,?,?,?,?)")
            .bind(lifetime).bind(&old.address).bind(old.identity.as_slice()).bind(historical)
            .bind(change.proof.consent.digest().0.as_slice()).bind(current.operation.0.as_slice()).execute(&mut *tx).await?;
        let contacts =
            groups::terminal::end_identity(&mut tx, old, &event, &issuer, &self.permits).await?;
        let user = session.user_id;
        let channels = if current.mode == Mode::StartOver {
            sqlx::query("UPDATE account_lifetimes SET fenced=1 WHERE account=?")
                .bind(user)
                .execute(&mut *tx)
                .await?;
            let ended = self
                .settle_holdings(&mut tx, old.incarnation, &key, &signer, Some(&event))
                .await?;
            sqlx::query("UPDATE account_lifetimes SET fenced=0 WHERE account=?")
                .bind(user)
                .execute(&mut *tx)
                .await?;
            ended
        } else {
            Vec::new()
        };
        self.lapse_all(&mut tx, user).await?;
        // The capacity row also carries the former key's ticket and
        // lets a returning private member open without another ticket.
        sqlx::query("DELETE FROM channel_members WHERE user_id=?")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM room_retention WHERE user_id=?")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        let version = current.version.checked_add(1).context(CHANGED)?;
        sqlx::query("UPDATE users SET identity=?,device_list=?,device_list_version=?,profile=NULL WHERE id=?")
            .bind(serde_json::to_string(&change.identity)?).bind(serde_json::to_string(&change.first)?)
            .bind(i64::try_from(version)?).bind(user).execute(&mut *tx).await?;
        for holding in checked {
            holding
                .install(&mut tx, &event, issuer.id, &proposed.next, &self.permits)
                .await?;
        }
        sqlx::query("DELETE FROM recovery WHERE user_id=?")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM tokens WHERE user_id=? AND id IS NOT ?")
            .bind(user)
            .bind(session.device_token)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM devices WHERE user_id=? AND id!=?")
            .bind(user)
            .bind(device)
            .execute(&mut *tx)
            .await?;
        let saved = sqlx::query("UPDATE devices SET cert=? WHERE user_id=? AND id=?")
            .bind(serde_json::to_string(&change.certificate)?)
            .bind(user)
            .bind(device)
            .execute(&mut *tx)
            .await?;
        ensure!(saved.rows_affected() == 1, CHANGED);
        let entries = vec![
            Entry::Retirement {
                tag: tag.to_vec(),
                event: event.digest(),
                at,
            }
            .to_bytes(),
            Entry::Identity {
                tag: tag.to_vec(),
                identity: identity_hash(&change.identity).to_vec(),
                at,
            }
            .to_bytes(),
            Entry::Devices {
                tag: tag.to_vec(),
                version,
                list: device_list_hash(&change.first).to_vec(),
                at,
            }
            .to_bytes(),
        ];
        keylog::log(&mut tx, size, &entries).await?;
        let messages = notices::ready(&mut tx, before).await?;
        tx.commit().await?;
        Ok(Published {
            event,
            entries,
            channels,
            contacts,
            messages,
        })
    }
}
