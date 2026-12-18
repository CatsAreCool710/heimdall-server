//! A delivery is retried until the destination signs for the exact
//! request. The receipt and the effect of the request share a writer.
use super::{Db, groups, standing::Issuer};
use anyhow::{Context, ensure};
use hermod_proto::{
    binding::Account,
    control::{
        AccountStanding, Issuance, Standing,
        settlement::{ControlReceipt, Delivery, Purpose, Receipt},
    },
    federation::{FederationInfo, ServerKey, key_id},
    record::Signed,
    wire::Forwarded,
};
use sqlx::{Row, SqliteConnection};

pub(crate) struct Stored {
    pub(crate) receipt: Signed<ControlReceipt>,
    pub(crate) ended: Vec<String>,
    pub(crate) affected: Vec<String>,
    pub(crate) messages: Vec<(i64, hermod_proto::ServerMessage)>,
}

fn public(row: &sqlx::sqlite::SqliteRow) -> anyhow::Result<ServerKey> {
    Ok(ServerKey {
        generation: row.try_get::<i64, _>("generation")?.try_into()?,
        id: row.try_get("key_id")?,
        key: row.try_get("public_key")?,
        since: row.try_get("valid_from")?,
        expires: row.try_get("valid_to")?,
    })
}

pub(super) async fn history(
    conn: &mut SqliteConnection,
    home: &str,
    generation: i64,
) -> anyhow::Result<ServerKey> {
    let row = sqlx::query(
        "SELECT h.* FROM control_history h WHERE host=? AND generation=? AND NOT EXISTS(
        SELECT 1 FROM control_revocations r WHERE r.host=h.host AND r.key_id=h.key_id)",
    )
    .bind(home)
    .bind(generation)
    .fetch_one(conn)
    .await?;
    public(&row)
}

impl Db {
    /// Discovery is authenticated independently of the supplied event.
    /// Never let a later document reassign a generation or undo revocation.
    pub(crate) async fn control_keys(
        &self,
        peer: &str,
        info: &FederationInfo,
    ) -> anyhow::Result<Vec<ServerKey>> {
        let mut tx = self.begin_write().await?;
        for key in &info.revoked {
            sqlx::query("INSERT OR IGNORE INTO control_revocations(host,key_id) VALUES(?,?)")
                .bind(peer)
                .bind(&key.id)
                .execute(&mut *tx)
                .await?;
        }
        for key in &info.keys {
            ensure!(
                key.id == key_id(&key.key) && key.key.len() == 32 && key.valid_at(key.since),
                "Invalid signing key"
            );
            let generation = i64::try_from(key.generation)?;
            sqlx::query(
                "INSERT INTO control_history(host,generation,key_id,public_key,valid_from,valid_to)
                VALUES(?,?,?,?,?,?) ON CONFLICT(host,generation) DO NOTHING",
            )
            .bind(peer)
            .bind(generation)
            .bind(&key.id)
            .bind(&key.key)
            .bind(key.since)
            .bind(key.expires)
            .execute(&mut *tx)
            .await?;
            ensure!(
                history(&mut tx, peer, generation).await? == *key,
                "Signing generation changed"
            );
        }
        let rows = sqlx::query(
            "SELECT h.* FROM control_history h WHERE host=? AND NOT EXISTS(
                SELECT 1 FROM control_revocations r WHERE r.host=h.host AND r.key_id=h.key_id)
                ORDER BY generation DESC",
        )
        .bind(peer)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.iter().map(public).collect()
    }

    /// Schedule the next try before releasing an item. A crash, a lost
    /// link or a full send queue delays the retry but cannot consume it.
    pub(crate) async fn waiting_controls(&self) -> anyhow::Result<Vec<(i64, String)>> {
        Ok(sqlx::query_as("SELECT min(sequence),destination FROM control_outbox
            WHERE case_report IS NULL AND NOT withdrawal AND retry_at<=unixepoch() AND (expires IS NULL OR expires>unixepoch()) GROUP BY destination ORDER BY min(retry_at),min(sequence) LIMIT 32")
            .fetch_all(&self.pool).await?)
    }

    // A blocked destination has made no attempt. Leave the retry
    // count alone and let other destinations go first.
    pub(crate) async fn defer_control(&self, seq: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE control_outbox SET retry_at=unixepoch()+1 WHERE sequence=? AND retry_at<=unixepoch()")
            .bind(seq).execute(&self.pool).await?;
        Ok(())
    }

    pub(crate) async fn schedule_control(&self, seq: i64, peer: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query("UPDATE control_outbox SET retry_at=unixepoch()+(2 << min(attempts,7)),
            attempts=min(attempts+1,8) WHERE sequence=? AND destination=? AND retry_at<=unixepoch()")
            .bind(seq).bind(peer).execute(&self.pool).await?.rows_affected()==1)
    }

    pub(crate) async fn read_control(
        &self,
        seq: i64,
        peer: &str,
    ) -> anyhow::Result<Option<(Signed<Delivery>, Vec<u8>)>> {
        let Some(r) = sqlx::query(
            "SELECT header,body FROM control_outbox WHERE sequence=? AND destination=?
             AND (expires IS NULL OR expires>unixepoch())
             AND (case_report IS NULL OR EXISTS(
                 SELECT 1 FROM reports r JOIN users u ON u.id=r.reporter
                 WHERE r.id=case_report AND r.state='open' AND r.forward AND r.contents
                 AND NOT u.local_only AND r.passed_to=destination))",
        )
        .bind(seq)
        .bind(peer)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some((
            serde_json::from_slice(r.try_get("header")?)?,
            r.try_get("body")?,
        )))
    }

    pub(crate) async fn confirm_control(
        &self,
        home: &str,
        peer: &str,
        keys: &[ServerKey],
        receipt: &Signed<ControlReceipt>,
    ) -> anyhow::Result<bool> {
        let Some((receiver, answer)) = keys
            .iter()
            .find_map(|k| receipt.open(&k.key).map(|a| (k, a)))
        else {
            return Ok(false);
        };
        let mut tx = self.begin_write().await?;
        let Some(bytes) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT header FROM control_outbox
            WHERE destination=? AND delivery=? AND request=?",
        )
        .bind(peer)
        .bind(answer.id.0.as_slice())
        .bind(answer.request.0.as_slice())
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(false);
        };
        let sent: Signed<Delivery> = serde_json::from_slice(&bytes)?;
        let rows = sqlx::query(
            "SELECT * FROM signing_generations WHERE revoked_at IS NULL ORDER BY generation DESC",
        )
        .fetch_all(&mut *tx)
        .await?;
        let now = crate::history::now();
        ensure!(
            history(&mut tx, peer, receiver.generation.try_into()?).await? == *receiver,
            "Invalid receipt key"
        );
        for row in rows {
            let sender = public(&row)?;
            if sent.open(&sender.key).is_none() {
                continue;
            }
            if receipt
                .acknowledges(&receiver.origin(peer), &sender.origin(home), &sent, now)
                .is_none()
            {
                return Ok(false);
            }
            let notice = sqlx::query_scalar::<_,Option<i64>>(
                "DELETE FROM control_outbox WHERE destination=? AND request=? RETURNING notice_sequence"
            ).bind(peer).bind(sent.digest().0.as_slice()).fetch_one(&mut *tx).await?;
            if let Some(seq) = notice {
                sqlx::query("DELETE FROM member_notices WHERE sequence=? AND NOT local AND home=?")
                    .bind(seq)
                    .bind(peer)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// A delivery can arrive before any binding. Never populate a room or
/// directory from that fact alone. Fence only the matching late lookup.
/// Closing a lifetime also ends its other keys. Retirement ends one key.
pub(super) fn lookup_binding(who: &Account, closed: bool) -> hermod_proto::record::Digest {
    let identity: &[u8] = if closed { &[] } else { &who.identity };
    hermod_proto::record::Digest::of(
        "remote directory receipt",
        &[who.address.as_bytes(), &who.incarnation.0, identity],
    )
}

async fn known(conn: &mut SqliteConnection, who: &Account) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM remote_device_lists
        WHERE lifetime=? AND identity=? AND address=?)",
    )
    .bind(who.incarnation.0.as_slice())
    .bind(who.identity.as_slice())
    .bind(&who.address)
    .fetch_one(conn)
    .await?)
}

impl Db {
    pub(crate) async fn store_control(
        &self,
        config: &crate::Config,
        peer: &str,
        keys: &[ServerKey],
        header: &Signed<Delivery>,
        body: &[u8],
    ) -> anyhow::Result<Stored> {
        self.accept_delivery(config, peer, keys, header, body, None)
            .await
    }

    // Report requests use only the authenticated HTTP endpoints, where
    // origin, byte and report limits have already been applied.
    pub(crate) async fn accept_delivery(
        &self,
        config: &crate::Config,
        peer: &str,
        keys: &[ServerKey],
        header: &Signed<Delivery>,
        body: &[u8],
        endpoint: Option<Purpose>,
    ) -> anyhow::Result<Stored> {
        let now = crate::history::now();
        let host = &config.domain;
        let (origin, (d, change)) = keys
            .iter()
            .find_map(|k| {
                Forwarded::received(header, &k.origin(peer), host, body, now).map(|v| (k, v))
            })
            .context("Unverified delivery")?;
        ensure!(peer != host, "Looped delivery");
        match d.purpose {
            Purpose::Case | Purpose::Withdrawal => ensure!(
                endpoint == Some(d.purpose) && d.issuer.at > now - super::private_reports::RETRY,
                "Wrong or expired report delivery"
            ),
            _ => ensure!(endpoint.is_none(), "Wrong delivery endpoint"),
        }
        let (id, signer) =
            crate::federation::keys::signing_key(self, &config.federation, now).await?;
        let issuer = Issuer {
            domain: host,
            id: &id,
            signer: &signer,
            now,
        };
        let mut tx = self.begin_write().await?;
        ensure!(
            history(&mut tx, peer, origin.generation.try_into()?).await? == *origin,
            "Invalid delivery key"
        );
        let request = header.digest();
        let previous = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT request FROM control_receipts
            WHERE direction='received' AND peer=? AND delivery=?",
        )
        .bind(peer)
        .bind(d.id.0.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let mut ended = Vec::new();
        let mut affected = Vec::new();
        let mut messages = Vec::new();
        let mut binding = None;
        let mut version = None;
        let mut digest = None;
        if let Some(previous) = previous {
            ensure!(previous == request.0, "Reused delivery id");
        } else {
            let account = match change {
                Forwarded::Devices { account, list } => {
                    ensure!(
                        account.at_home(peer)
                            && list.list.len() <= hermod_proto::keys::MAX_DEVICE_LIST,
                        "Invalid device list origin"
                    );
                    let verified = list
                        .open(&account.identity)
                        .filter(|l| l.address == account.address && l.version > 0)
                        .context("Invalid device list")?;
                    binding = Some(lookup_binding(&account, false));
                    version = Some(i64::try_from(verified.version)?);
                    digest = Some(hermod_proto::keylog::device_list_hash(&list));
                    if known(&mut tx, &account).await? {
                        let current: i64 = sqlx::query_scalar(
                            "SELECT version FROM remote_device_lists WHERE lifetime=?",
                        )
                        .bind(account.incarnation.0.as_slice())
                        .fetch_one(&mut *tx)
                        .await?;
                        if current <= i64::try_from(verified.version)? {
                            ensure!(
                                groups::lists::remote(
                                    &mut tx,
                                    peer,
                                    &account,
                                    &list,
                                    &self.permits
                                )
                                .await?,
                                "Inconsistent device list"
                            );
                        }
                    } else {
                        ensure!(
                            inactive(&mut tx, &account).await?,
                            "Unknown account binding"
                        );
                    }
                    Some(account)
                }
                Forwarded::Standing { event } | Forwarded::Closure { event } => {
                    let value = event.open(&origin.key).context("Invalid terminal event")?;
                    let closing = d.purpose == hermod_proto::control::settlement::Purpose::Closure;
                    ensure!(
                        value.issuer == d.issuer
                            && value.account.at_home(peer)
                            && value.sequence != 0
                            && (if closing {
                                value.standing == Standing::Closed
                            } else {
                                value.retirement().is_some()
                            }),
                        "Invalid terminal authority"
                    );
                    binding = Some(lookup_binding(&value.account, closing));
                    ended = self.apply_ending(&mut tx, &issuer, &value, &event).await?;
                    Some(value.account)
                }
                Forwarded::Notice {
                    account,
                    notice,
                    expires,
                } => {
                    messages =
                        super::notices::receive(&mut tx, &account, &notice, expires, &issuer, keys)
                            .await?;
                    None
                }
                Forwarded::Case { submission } => {
                    super::private_reports::receive(&mut tx, peer, d.id, submission, now).await?;
                    None
                }
                Forwarded::Withdrawal { withdraw } => {
                    super::private_reports::cancel(&mut tx, peer, &withdraw, now).await?;
                    None
                }
                _ => anyhow::bail!("Unsupported delivery"),
            };
            if let Some(account) = account {
                affected = sqlx::query_scalar(
                    "SELECT DISTINCT room FROM group_admissions
                WHERE lifetime=? AND address=? ORDER BY room",
                )
                .bind(account.incarnation.0.as_slice())
                .bind(&account.address)
                .fetch_all(&mut *tx)
                .await?;
            }
        }
        let key = groups::signing_key(&mut tx, &id)
            .await?
            .context("Missing receipt signer")?;
        ensure!(
            key.valid_at(now) && key.key.as_slice() == signer.verifying_key().as_bytes(),
            "Invalid receipt signer"
        );
        let receipt = Signed::sign(
            &ControlReceipt {
                issuer: Issuance {
                    domain: host.clone(),
                    key: id,
                    generation: key.generation,
                    at: now,
                },
                destination: peer.into(),
                request,
                id: d.id,
                result: Receipt::Stored,
            },
            &signer,
        )
        .context("Cannot sign receipt")?;
        sqlx::query(
            "INSERT INTO control_receipts(direction,peer,delivery,request,receipt,recorded,binding,list_version,list_digest)
            VALUES('received',?,?,?,?,?,?,?,?) ON CONFLICT(direction,peer,delivery)
            DO UPDATE SET receipt=excluded.receipt,recorded=excluded.recorded",
        )
        .bind(peer)
        .bind(d.id.0.as_slice())
        .bind(request.0.as_slice())
        .bind(serde_json::to_vec(&receipt)?)
        .bind(now)
        .bind(binding.as_ref().map(|v|v.0.as_slice()))
        .bind(version)
        .bind(digest.as_ref().map(|v|v.as_slice()))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Stored {
            ended,
            receipt,
            affected,
            messages,
        })
    }

    async fn apply_ending(
        &self,
        conn: &mut SqliteConnection,
        issuer: &Issuer<'_>,
        value: &AccountStanding,
        event: &Signed<AccountStanding>,
    ) -> anyhow::Result<Vec<String>> {
        let who = &value.account;
        let lifetime = who.incarnation.0.as_slice();
        let bytes = serde_json::to_vec(event)?;
        if let Some(prior) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT signed FROM remote_endings
            WHERE lifetime=? AND identity=?",
        )
        .bind(lifetime)
        .bind(who.identity.as_slice())
        .fetch_optional(&mut *conn)
        .await?
        {
            ensure!(prior == bytes, "Conflicting terminal event");
            return Ok(Vec::new());
        }
        if !known(conn, who).await? {
            ensure!(inactive(conn, who).await?, "Unknown terminal binding");
            return Ok(Vec::new());
        }
        let list = groups::lists::for_account(conn, who)
            .await?
            .context("Missing final list")?;
        let digest = hermod_proto::record::Digest::of("closed account directory", &[&list.list]);
        sqlx::query("INSERT INTO remote_endings(lifetime,identity,address,home,generation,event,signed,closed,recorded,final_list)
            VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(lifetime).bind(who.identity.as_slice()).bind(&who.address).bind(&value.issuer.domain)
            .bind(i64::try_from(value.issuer.generation)?).bind(value.event.0.as_slice())
            .bind(bytes).bind(value.standing==Standing::Closed).bind(issuer.now).bind(digest.0.as_slice())
            .execute(&mut *conn).await?;
        let ended = groups::terminal::end_identity(conn, who, event, issuer, &self.permits).await?;
        // Release the old place together with the directory binding.
        // Reusing a name must never revive its ticket or guest status.
        sqlx::query(
            "DELETE FROM channel_members WHERE user_id=(
            SELECT -id FROM remote_members WHERE address=?)",
        )
        .bind(&who.address)
        .execute(&mut *conn)
        .await?;
        sqlx::query("DELETE FROM account_places WHERE lifetime=? AND identity=? AND address=?")
            .bind(lifetime)
            .bind(who.identity.as_slice())
            .bind(&who.address)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM remote_device_lists WHERE lifetime=? AND identity=?")
            .bind(lifetime)
            .bind(who.identity.as_slice())
            .execute(conn)
            .await?;
        Ok(ended)
    }
}

// A signed mutation may never arrive after its route was saved, or a
// terminal delivery may overtake an older list. Check for an outstanding
// place before acknowledging an already absent account.
async fn inactive(conn: &mut SqliteConnection, who: &Account) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM group_admissions WHERE lifetime=?1)
        AND NOT EXISTS(SELECT 1 FROM account_places WHERE lifetime=?1)
        AND NOT EXISTS(SELECT 1 FROM contact_rooms WHERE inviter=?1 OR recipient=?1)
        AND NOT EXISTS(SELECT 1 FROM account_lifetimes WHERE incarnation=?1)
        OR EXISTS(SELECT 1 FROM remote_endings WHERE lifetime=?1 AND identity=?2 AND address=?3)",
    )
    .bind(who.incarnation.0.as_slice())
    .bind(who.identity.as_slice())
    .bind(&who.address)
    .fetch_one(conn)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, federation::keys, history::now};
    const HOME: &str = "example.org";
    const HOST: &str = "hermod.test";

    async fn trust(db: &Db, peer: &str, other: &Db) -> anyhow::Result<Vec<ServerKey>> {
        db.control_keys(
            peer,
            &FederationInfo {
                endpoint: format!("https://{peer}/s2s/1"),
                keys: keys::published(other, now()).await?,
                revoked: vec![],
                contact: None,
                quic: None,
                max_frame: hermod_proto::MAX_FRAME,
            },
        )
        .await
    }

    #[tokio::test]
    async fn a_lost_private_receipt_does_not_resend_withdrawn_evidence() -> anyhow::Result<()> {
        use hermod_proto::{
            ReportAbout, ReportCategory, ReportedItem, ReportedKind, binding::Id,
            control::settlement::CaseRoute,
        };
        let dir = tempfile::tempdir()?;
        let a = dir.path().join("home.db");
        let b = dir.path().join("host.db");
        let home = Db::open(&a).await?;
        let host = Db::open(&b).await?;
        let c = Config {
            domain: HOST.into(),
            ..Config::default()
        };
        keys::signing_key(&home, &c.federation, now()).await?;
        keys::signing_key(&host, &c.federation, now()).await?;
        let sender = trust(&host, HOME, &home).await?;
        let receiver = trust(&home, HOST, &host).await?;
        let kim = home.create_user("Kim", "test password").await?.id;
        let room = hermod_e2ee::RoomKey::random().id();
        home.opened_hub_room(&room, HOST, now()).await?;
        let id = uuid::Uuid::now_v7().to_string();
        let route = CaseRoute {
            case: Id::fresh(),
            binding: Id::fresh(),
        };
        let row = crate::db::NewReportRow {
            id: &id,
            reporter: Some(kim),
            from: "kim@example.org",
            about: &ReportAbout::PrivateChannel { room: room.clone() },
            category: ReportCategory::Harassment,
            note: "home staff only",
            items: &[ReportedItem {
                seq: Some(42),
                from: "sam@example.org".into(),
                at: now(),
                kind: ReportedKind::Text {
                    text: "selected words".into(),
                },
            }],
            room: Some(&room),
            channel: None,
            hub: Some(HOST),
            forward: true,
            forward_with_name: false,
            forward_note: false,
            forwarded_by: None,
            origin_id: None,
            at: now(),
        };
        assert!(home.file_report(&row, Some(route)).await?);
        let report = home.report_with_audio(&id).await?.unwrap().report;
        let prepare = async |r: &hermod_proto::Report| {
            home.queue_private_report(HOME, &c.federation, r, HOST, "ana@example.org")
                .await
        };
        home.set_local_account(kim, true, false).await?;
        assert!(prepare(&report).await?.is_none());
        home.set_local_account(kim, false, false).await?;
        let mut changed = report.clone();
        changed.forward_note = true;
        assert!(prepare(&changed).await?.is_none());
        let seq = prepare(&report).await?.unwrap();
        assert!(prepare(&report).await?.is_none());
        assert!(home.waiting_controls().await?.is_empty());
        let (header, body) = home.read_control(seq, HOST).await?.unwrap();
        let text = std::str::from_utf8(&body)?;
        assert!(text.contains("selected words"));
        for absent in [
            &room[..],
            &id,
            "kim@example.org",
            "sam@example.org",
            "home staff only",
        ] {
            assert!(!text.contains(absent));
        }
        let old = host
            .accept_delivery(&c, HOME, &sender, &header, &body, Some(Purpose::Case))
            .await?;
        home.close().await;
        host.close().await;
        let home = Db::open(&a).await?;
        let host = Db::open(&b).await?;
        assert_eq!(
            home.pending_cases(HOME, &c.federation).await?,
            vec![(seq, HOST.into(), false)]
        );
        assert_eq!(
            home.read_control(seq, HOST).await?,
            Some((header.clone(), body.clone()))
        );
        host.accept_delivery(&c, HOME, &sender, &header, &body, Some(Purpose::Case))
            .await?;
        assert_eq!(host.report_jobs(3).await?.len(), 1);
        home.withdraw_report(&id, kim, now()).await?;
        assert!(home.read_control(seq, HOST).await?.is_none());
        assert!(home.withdrawals_owed(10).await?.is_empty());
        assert!(home.delete_report(&id).await?);
        home.close().await;
        let home = Db::open(&a).await?;
        let pending = home.pending_cases(HOME, &c.federation).await?;
        assert_eq!(pending.len(), 1);
        let (withdrawal, peer, withdraw) = &pending[0];
        assert!(*withdraw && peer == HOST);
        assert!(
            !home
                .confirm_control(HOME, HOST, &receiver, &old.receipt)
                .await?
        );
        let (h, bytes) = home.read_control(*withdrawal, HOST).await?.unwrap();
        let done = host
            .accept_delivery(&c, HOME, &sender, &h, &bytes, Some(Purpose::Withdrawal))
            .await?;
        assert!(host.report_jobs(3).await?.is_empty());
        assert!(
            home.confirm_control(HOME, HOST, &receiver, &done.receipt)
                .await?
        );
        assert!(home.pending_cases(HOME, &c.federation).await?.is_empty());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM case_cancellations")
                .fetch_one(&home.pool)
                .await?,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_private_case_and_its_withdrawal_are_durable_in_either_order() -> anyhow::Result<()> {
        use hermod_proto::{
            ReportState,
            binding::Id,
            control::settlement::{CaseSubmission, ReviewedCopy, WithdrawCase},
            report::CaseSubject,
        };
        let home = Db::open_in_memory().await?;
        let host = Db::open_in_memory().await?;
        let c = Config {
            domain: HOST.into(),
            ..Config::default()
        };
        let (key, signer) = keys::signing_key(&home, &c.federation, now() - 100).await?;
        let keys = trust(&host, HOME, &home).await?;
        let issuer = Issuer {
            domain: HOME,
            id: &key,
            signer: &signer,
            now: now() - 10,
        };
        let prepare = async |f: Forwarded| -> anyhow::Result<_> {
            let mut tx = home.begin_write().await?;
            let seq = crate::db::routes::enqueue(&mut tx, &issuer, HOST, &f).await?;
            tx.commit().await?;
            Ok(home.read_control(seq, HOST).await?.unwrap())
        };
        let accept = async |(h, b): &(Signed<Delivery>, Vec<u8>), p| {
            host.accept_delivery(&c, HOME, &keys, h, b, Some(p)).await
        };
        for order in 0..3 {
            let case = Id::fresh();
            let submission = CaseSubmission {
                case,
                binding: Some(Id::fresh()),
                with_name: false,
                with_note: true,
                evidence: ReviewedCopy {
                    subject: CaseSubject::PrivateChannel {},
                    from: None,
                    note: Some("Only this note".into()),
                    category: Default::default(),
                    at: now(),
                    items: vec![],
                },
            };
            let send = prepare(Forwarded::Case {
                submission: submission.clone(),
            })
            .await?;
            let delivery = send.0.open(&signer.verifying_key().to_bytes()).unwrap().id;
            let cancel = prepare(Forwarded::Withdrawal {
                withdraw: WithdrawCase { case, delivery },
            })
            .await?;
            assert!(
                host.store_control(&c, HOME, &keys, &send.0, &send.1)
                    .await
                    .is_err()
            );
            assert!(accept(&send, Purpose::Withdrawal).await.is_err());
            if order == 0 {
                accept(&cancel, Purpose::Withdrawal).await?;
            }
            accept(&send, Purpose::Case).await?;
            accept(&send, Purpose::Case).await?;
            let jobs = host.report_jobs(5).await?;
            if order == 0 {
                assert!(jobs.is_empty());
                continue;
            }
            assert_eq!(jobs.len(), 1);
            let job = jobs[0].0;
            let other = prepare(Forwarded::Withdrawal {
                withdraw: WithdrawCase {
                    case,
                    delivery: Id::fresh(),
                },
            })
            .await?;
            accept(&other, Purpose::Withdrawal).await?;
            assert_eq!(host.report_jobs(5).await?, jobs);
            if order == 1 {
                accept(&cancel, Purpose::Withdrawal).await?;
                assert!(
                    host.keep_private_case(job, HOME, submission)
                        .await?
                        .is_none()
                );
            } else {
                sqlx::query("CREATE TRIGGER interrupt_case BEFORE INSERT ON reports BEGIN SELECT RAISE(ABORT,'interrupted'); END").execute(&host.pool).await?;
                assert!(
                    host.keep_private_case(job, HOME, submission.clone())
                        .await
                        .is_err()
                );
                assert_eq!(host.report_jobs(5).await?, jobs);
                sqlx::query("DROP TRIGGER interrupt_case")
                    .execute(&host.pool)
                    .await?;
                let id = host
                    .keep_private_case(job, HOME, submission.clone())
                    .await?
                    .unwrap();
                assert!(
                    host.keep_private_case(job, HOME, submission)
                        .await?
                        .is_none()
                );
                assert_eq!(
                    host.report(&id).await?.unwrap().report.note,
                    "Only this note"
                );
                assert_eq!(
                    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM private_cases")
                        .fetch_one(&host.pool)
                        .await?,
                    0
                );
                accept(&cancel, Purpose::Withdrawal).await?;
                let kept = host.report(&id).await?.unwrap().report;
                assert_eq!(kept.state, ReportState::Withdrawn);
                assert!(kept.note.is_empty());
            }
            accept(&cancel, Purpose::Withdrawal).await?;
            accept(&send, Purpose::Case).await?;
            assert!(host.report_jobs(5).await?.is_empty());
            assert!(host.reports(false).await?.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_signed_notice_never_follows_a_name_to_another_account() -> anyhow::Result<()> {
        use hermod_proto::{
            binding::{Channel, Id},
            control::settlement::{ChannelNotice, MemberNotice},
        };
        let home = Db::open_in_memory().await?;
        let host = Db::open_in_memory().await?;
        let c = Config {
            domain: HOME.into(),
            ..Config::default()
        };
        let (key, signer) = keys::signing_key(&host, &c.federation, now() - 100).await?;
        let sender = trust(&home, HOST, &host).await?;
        let id = home.create_user("Kim", "test password").await?.id;
        home.set_identity(id, &hermod_e2ee::AccountSecret::generate().identity_info())
            .await?;
        let who = home
            .local_principal("kim@example.org", HOME)
            .await?
            .unwrap();
        let issuer = Issuer {
            domain: HOST,
            id: &key,
            signer: &signer,
            now: now() - 10,
        };
        for attempt in 0..4 {
            let mut account = who.clone();
            let mut expires = issuer.now + 86400;
            match attempt {
                0 => (), // No relationship with this host.
                1 => {
                    assert!(home.remember_host(id, HOME, &who, HOST).await?);
                    account.incarnation = Id::fresh();
                }
                2 => account.identity = [3; 32],
                _ => expires = issuer.now + 5,
            }
            let notice = MemberNotice {
                id: Id::fresh(),
                channel: Channel {
                    host: HOST.into(),
                    creation: Id::fresh(),
                    origin_hash: [3; 32],
                },
                revision: 1,
                change: ChannelNotice::ChannelEnded { generation: 1 },
            };
            let change = Forwarded::Notice {
                account,
                notice: Box::new(notice),
                expires: Some(expires),
            };
            let seq = super::super::routes::enqueue(
                &mut *host.pool.acquire().await?,
                &issuer,
                HOME,
                &change,
            )
            .await?;
            let (header, body) = host.read_control(seq, HOME).await?.unwrap();
            let result = home
                .store_control(&c, HOST, &sender, &header, &body)
                .await?;
            assert!(result.messages.is_empty());
            assert!(home.next_notice(id, None).await?.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn notices_wait_for_the_exact_receipt_and_keep_the_original_deadline()
    -> anyhow::Result<()> {
        use hermod_proto::{
            ServerMessage,
            binding::{Channel, Id},
            control::settlement::{ChannelNotice, MemberNotice, MemberReason},
            wire::AccountResult,
        };
        let home = Db::open_in_memory().await?;
        let host = Db::open_in_memory().await?;
        let c = Config {
            domain: HOME.into(),
            ..Config::default()
        };
        let remote = Config {
            domain: HOST.into(),
            ..Config::default()
        };
        keys::signing_key(&home, &c.federation, now()).await?;
        keys::signing_key(&host, &remote.federation, now()).await?;
        let sender = trust(&home, HOST, &host).await?;
        let receiver = trust(&host, HOME, &home).await?;
        let id = home.create_user("Kim", "test password").await?.id;
        home.set_identity(id, &hermod_e2ee::AccountSecret::generate().identity_info())
            .await?;
        let who = home
            .local_principal("kim@example.org", HOME)
            .await?
            .unwrap();
        assert!(home.remember_host(id, HOME, &who, HOST).await?);
        let initial = MemberNotice {
            id: Id::fresh(),
            channel: Channel {
                host: HOST.into(),
                creation: Id::fresh(),
                origin_hash: [5; 32],
            },
            revision: 1,
            change: ChannelNotice::ChannelChanged {
                listed: false,
                joins_locked: true,
                suspended: false,
                until: None,
                reason: MemberReason::JoinLimit,
            },
        };
        let last = MemberNotice {
            id: Id::fresh(),
            revision: 2,
            change: ChannelNotice::ChannelEnded { generation: 3 },
            ..initial.clone()
        };
        let until = now() + 86400;
        for notice in [&initial, &last] {
            sqlx::query("INSERT INTO member_notices(notice,creation,revision,lifetime,identity,address,home,local,body,expires)
                VALUES(?,?,?,?,?,?,?,0,?,?)")
                .bind(notice.id.0.as_slice()).bind(notice.channel.creation.0.as_slice())
                .bind(i64::try_from(notice.revision)?).bind(who.incarnation.0.as_slice()).bind(who.identity.as_slice())
                .bind(&who.address).bind(HOME).bind(serde_json::to_vec(notice)?).bind(until)
                .execute(&host.pool).await?;
        }
        host.queue_notices(&remote).await?;
        let [(seq, _)]: [(i64, String); 1] = host.waiting_controls().await?.try_into().unwrap();
        let (header, body) = host.read_control(seq, HOME).await?.unwrap();
        let result = home
            .store_control(&c, HOST, &sender, &header, &body)
            .await?;
        assert_eq!(result.messages.len(), 1);
        assert_eq!(result.messages[0].0, id);
        assert!(host.schedule_control(seq, HOME).await?);
        host.queue_notices(&remote).await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM control_outbox")
                .fetch_one(&host.pool)
                .await?,
            1
        );
        let retry = home
            .store_control(&c, HOST, &sender, &header, &body)
            .await?;
        assert!(retry.messages.is_empty());
        assert!(
            host.confirm_control(HOST, HOME, &receiver, &retry.receipt)
                .await?
        );
        host.queue_notices(&remote).await?;
        let [(seq, _)]: [(i64, String); 1] = host.waiting_controls().await?.try_into().unwrap();
        assert!(
            !host
                .confirm_control(HOST, HOME, &receiver, &result.receipt)
                .await?
        );
        let (h, b) = host.read_control(seq, HOME).await?.unwrap();
        let done = home.store_control(&c, HOST, &sender, &h, &b).await?;
        assert!(done.messages.is_empty());
        assert!(
            host.confirm_control(HOST, HOME, &receiver, &done.receipt)
                .await?
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM member_notices")
                .fetch_one(&host.pool)
                .await?,
            0
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM member_notices WHERE expires=?")
                .bind(until)
                .fetch_one(&home.pool)
                .await?,
            2
        );
        let msg = |notice| ServerMessage::AccountControl {
            answer: Box::new(AccountResult::Change { notice }),
        };
        assert_eq!(
            home.next_notice(id, None).await?,
            Some(msg(initial.clone()))
        );
        assert_eq!(
            home.next_notice(id, Some((initial.id, initial.revision)))
                .await?,
            Some(msg(last.clone()))
        );
        assert!(
            home.next_notice(id, Some((last.id, last.revision)))
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_receipt_before_the_first_login_rejects_a_delayed_directory_answer()
    -> anyhow::Result<()> {
        use hermod_proto::binding::Id;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("host.db");
        let home = Db::open_in_memory().await?;
        let host = Db::open(&path).await?;
        let origin = Config {
            domain: HOME.into(),
            ..Config::default()
        };
        let config = Config {
            domain: HOST.into(),
            ..Config::default()
        };
        keys::signing_key(&home, &origin.federation, now()).await?;
        let sender = trust(&host, HOME, &home).await?;
        let id = home.create_user("Kim", "test password").await?.id;
        let secret = hermod_e2ee::AccountSecret::generate();
        home.set_identity(id, &secret.identity_info()).await?;
        let who = home
            .local_principal("kim@example.org", HOME)
            .await?
            .unwrap();
        let list = |n| secret.sign_device_list(&who.address, n, vec![]);
        let before = list(1);
        let after = list(2);
        assert!(home.set_device_list(id, 1, &before, 0, &[]).await?);
        // A ticket has reached the host. The independent directory
        // response is already on the wire when the home updates the list.
        assert!(home.remember_host(id, HOME, &who, HOST).await?);
        assert!(home.set_device_list(id, 2, &after, 0, &[]).await?);
        let [(seq, _)]: [(i64, String); 1] = home.waiting_controls().await?.try_into().unwrap();
        let (header, body) = home.read_control(seq, HOST).await?.unwrap();
        let receipt = host
            .store_control(&config, HOME, &sender, &header, &body)
            .await?
            .receipt;
        let receiver = trust(&home, HOST, &host).await?;
        assert!(
            home.confirm_control(HOME, HOST, &receiver, &receipt)
                .await?
        );
        host.close().await;
        let host = Db::open(&path).await?;
        assert!(
            !host.observe_remote_list(HOME, &who, &before).await?,
            "accepted a list older than the signed receipt"
        );
        let fork = secret.sign_device_list(
            &who.address,
            2,
            vec![hermod_proto::keys::DeviceEntry {
                device: "kim-device".into(),
                key: vec![1; 32],
            }],
        );
        assert!(!host.observe_remote_list(HOME, &who, &fork).await?);
        assert!(host.observe_remote_list(HOME, &who, &after).await?);
        // The host has no room for this account yet. Age out the
        // unused login cache before a terminal event overtakes the next lookup.
        sqlx::query("UPDATE remote_device_lists SET checked_at=unixepoch()-2*86400")
            .execute(&host.pool)
            .await?;
        host.sweep().await?;
        assert!(!known(&mut *host.pool.acquire().await?, &who).await?);
        home.begin_settlement(id, HOME).await?;
        home.erase_settled(id, &origin).await?;
        let [(seq, _)]: [(i64, String); 1] = home.waiting_controls().await?.try_into().unwrap();
        let (header, body) = home.read_control(seq, HOST).await?.unwrap();
        let receipt = host
            .store_control(&config, HOME, &sender, &header, &body)
            .await?
            .receipt;
        assert!(
            home.confirm_control(HOME, HOST, &receiver, &receipt)
                .await?
        );
        host.close().await;
        let host = Db::open(&path).await?;
        assert!(
            !host.observe_remote_list(HOME, &who, &after).await?,
            "a closed lifetime was revived"
        );
        let replacement = Account {
            incarnation: Id::fresh(),
            ..who.clone()
        };
        assert!(host.observe_remote_list(HOME, &replacement, &after).await?);
        Ok(())
    }

    #[tokio::test]
    async fn only_the_exact_receipt_clears_a_retried_account_change() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let a = dir.path().join("home.db");
        let b = dir.path().join("host.db");
        let home = Db::open(&a).await?;
        let host = Db::open(&b).await?;
        let c = Config {
            domain: HOME.into(),
            ..Config::default()
        };
        let destination = Config {
            domain: HOST.into(),
            ..Config::default()
        };
        keys::signing_key(&home, &c.federation, now()).await?;
        keys::signing_key(&host, &destination.federation, now()).await?;
        let sender = trust(&host, HOME, &home).await?;
        let receiver = trust(&home, HOST, &host).await?;
        let id = home.create_user("Kim", "test password").await?.id;
        let secret = hermod_e2ee::AccountSecret::generate();
        home.set_identity(id, &secret.identity_info()).await?;
        let who = home
            .local_principal("kim@example.org", HOME)
            .await?
            .unwrap();
        let list = |n| secret.sign_device_list(&who.address, n, vec![]);
        assert!(home.set_device_list(id, 1, &list(1), 0, &[]).await?);
        assert!(home.remember_host(id, HOME, &who, HOST).await?);
        assert!(host.observe_remote_list(HOME, &who, &list(1)).await?);
        // No route exists for a server the account never contacted.
        assert!(home.set_device_list(id, 2, &list(2), 0, &[]).await?);
        let [(first, peer)]: [(i64, String); 1] =
            home.waiting_controls().await?.try_into().unwrap();
        assert_eq!(peer, HOST);
        assert!(home.schedule_control(first, HOST).await?);
        assert!(home.waiting_controls().await?.is_empty());
        let (one, old) = home.read_control(first, HOST).await?.unwrap();
        sqlx::query(
            "CREATE TRIGGER stop_receipt BEFORE INSERT ON control_receipts
            BEGIN SELECT RAISE(ABORT,'interrupted receipt'); END",
        )
        .execute(&host.pool)
        .await?;
        let error = host
            .store_control(&destination, HOME, &sender, &one, &old)
            .await
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("interrupted receipt"));
        assert!(host.observe_remote_list(HOME, &who, &list(1)).await?);
        sqlx::query("DROP TRIGGER stop_receipt")
            .execute(&host.pool)
            .await?;
        let late = host
            .store_control(&destination, HOME, &sender, &one, &old)
            .await?
            .receipt;
        assert!(!host.observe_remote_list(HOME, &who, &list(1)).await?);
        assert!(home.set_device_list(id, 3, &list(3), 0, &[]).await?);
        assert!(home.read_control(first, HOST).await?.is_none());
        assert!(!home.confirm_control(HOME, HOST, &receiver, &late).await?);
        let latest = home.waiting_controls().await?;
        assert_eq!(latest.len(), 1);
        let seq = latest[0].0;
        let (header, body) = home.read_control(seq, HOST).await?.unwrap();
        host.store_control(&destination, HOME, &sender, &header, &body)
            .await?;
        // Drop the receipt and restart both sides.
        home.close().await;
        host.close().await;
        let home = Db::open(&a).await?;
        let host = Db::open(&b).await?;
        assert_eq!(
            home.read_control(seq, HOST).await?,
            Some((header.clone(), body.clone()))
        );
        let got = host
            .store_control(&destination, HOME, &sender, &header, &body)
            .await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM control_receipts")
                .fetch_one(&host.pool)
                .await?,
            2
        );
        assert!(
            !home
                .confirm_control(HOME, "other.example", &receiver, &got.receipt)
                .await?
        );
        assert!(
            !home
                .confirm_control(HOME, HOST, &sender, &got.receipt)
                .await?
        );
        assert!(
            home.confirm_control(HOME, HOST, &receiver, &got.receipt)
                .await?
        );
        assert!(home.read_control(seq, HOST).await?.is_none());
        home.begin_settlement(id, HOME).await?;
        home.erase_settled(id, &c).await?;
        let closing = home.waiting_controls().await?;
        assert_eq!(closing.len(), 1);
        let (header, body) = home.read_control(closing[0].0, HOST).await?.unwrap();
        let receipt = host
            .store_control(&destination, HOME, &sender, &header, &body)
            .await?
            .receipt;
        assert!(!host.observe_remote_list(HOME, &who, &list(4)).await?);
        assert!(
            home.confirm_control(HOME, HOST, &receiver, &receipt)
                .await?
        );
        assert!(home.waiting_controls().await?.is_empty());
        Ok(())
    }
}
