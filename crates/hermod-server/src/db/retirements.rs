//! Late devices need no entry in membership, ticket or notice tables.
//! Record lookup facts under the same lock as a move or final deletion.
use super::{Db, moved_from};
use crate::{AppState, federation::keys, history::now};
use anyhow::Context;
use hermod_proto::{
    binding::{Channel, Id},
    record::{Digest, Signed},
    retirement::{Answer, End, Query},
};
use sqlx::{Row, SqliteConnection};

fn lookup(room: &str) -> Digest {
    Digest::of("channel retirement lookup", &[room.as_bytes()])
}

pub(super) async fn remember(
    conn: &mut SqliteConnection,
    room: &str,
    final_end: bool,
) -> anyhow::Result<()> {
    let Some(head)=sqlx::query("SELECT h.host,h.creation,h.origin,c.local FROM channels c
        JOIN authority_heads h ON h.channel=c.id WHERE c.room_id=? AND h.host IS NOT NULL AND h.origin IS NOT NULL")
        .bind(room).fetch_optional(&mut *conn).await? else {return Ok(())};
    let creation = head.try_get::<&[u8], _>("creation")?;
    let mut rooms = moved_from(conn, room).await?;
    rooms.push(room.into());
    for old in rooms {
        let row = sqlx::query(
            "SELECT g.generation,p.mls_group FROM room_generations g
            LEFT JOIN public_heads p USING(room,generation) WHERE g.room=? AND g.phase!='ended'",
        )
        .bind(&old)
        .fetch_optional(&mut *conn)
        .await?;
        // A never-opened room has no public group. It can only yield a
        // local question. Never infer MLS identity from a room name.
        let (generation, group) = match row {
            Some(row) => (
                row.try_get::<i64, _>("generation")?,
                row.try_get::<Option<&[u8]>, _>("mls_group")?
                    .map(End::group_id),
            ),
            None => (1, None),
        };
        sqlx::query("INSERT INTO channel_retirements(lookup,host,creation,origin,generation,group_digest,local)
            VALUES(?,?,?,?,?,?,?) ON CONFLICT(lookup,host,creation,generation) DO UPDATE SET
            group_digest=COALESCE(group_digest,excluded.group_digest) WHERE NOT ended")
            .bind(lookup(&old).0.as_slice()).bind(head.try_get::<&str,_>("host")?).bind(creation)
            .bind(head.try_get::<&[u8],_>("origin")?).bind(generation).bind(group.map(|d|d.0.to_vec()))
            .bind(head.try_get::<bool,_>("local")?).execute(&mut *conn).await?;
    }
    if final_end {
        sqlx::query("UPDATE channel_retirements SET ended=1 WHERE creation=? AND NOT ended")
            .bind(creation)
            .execute(conn)
            .await?;
    }
    Ok(())
}

impl Db {
    async fn retirement(&self, query: &Query, remote: bool) -> anyhow::Result<Option<End>> {
        let check = &query.check;
        let row = sqlx::query(
            "SELECT creation,origin,generation,group_digest FROM channel_retirements
            WHERE lookup=?1 AND host=?2 AND ended AND (NOT ?3 OR NOT local)
            AND (?4 IS NULL OR (creation=?4 AND generation=?5)) ORDER BY rowid DESC LIMIT 1",
        )
        .bind(lookup(&check.room).0.as_slice())
        .bind(&check.host)
        .bind(remote)
        .bind(check.creation.map(|id| id.0.to_vec()))
        .bind(check.generation.map(i64::try_from).transpose()?)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(End {
            channel: Channel {
                host: check.host.clone(),
                creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
                origin_hash: row.try_get::<&[u8], _>("origin")?.try_into()?,
            },
            generation: row.try_get::<i64, _>("generation")?.try_into()?,
            group: row
                .try_get::<Option<&[u8]>, _>("group_digest")?
                .map(TryInto::try_into)
                .transpose()?
                .map(Digest),
        }))
    }
}

impl AppState {
    /// A peer may ask only for a room hosted here. Never forward a
    /// forwarded query, even to a trusted server.
    pub(crate) async fn retirement(
        &self,
        query: Query,
        remote: bool,
    ) -> anyhow::Result<Signed<Answer>> {
        let host = &query.check.host;
        anyhow::ensure!(query.valid_for(host), "Invalid room proof");
        if host != &self.config.domain {
            anyhow::ensure!(!remote, "Wrong channel host");
            let federation = self.federation.as_ref().context("Federation is off")?;
            return federation
                .post(host, "/retirement", &query)
                .await
                .map_err(|_| anyhow::anyhow!("Channel host unavailable"));
        }
        let ended = self.db.retirement(&query, remote).await?;
        let (_, key) = keys::signing_key(&self.db, &self.config.federation, now()).await?;
        Signed::sign(
            &Answer {
                check: query.check,
                ended,
            },
            &key,
        )
        .context("Cannot sign channel retirement")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ChannelMove, Maker};
    use hermod_e2ee::{AccountSecret, RoomKey};
    use hermod_proto::{
        Reach,
        moderation::{Admin, ChannelState, Level, NextRoster},
        retirement::CopyState,
    };

    #[tokio::test]
    async fn retirement_of_a_moved_private_channel_outlasts_the_move_and_notice()
    -> anyhow::Result<()> {
        let host = "example.org";
        let db = Db::open_in_memory().await?;
        let owner = db.create_user("Kim", "a password").await?.id;
        let secret = AccountSecret::generate();
        db.set_identity(owner, &secret.identity_info()).await?;
        let key = RoomKey::random();
        let room = key.id();
        let to = RoomKey::random().id();
        let member = Admin {
            address: "kim@example.org".into(),
            key: secret.identity_key(),
            level: Level::Owner,
        };
        let state = ChannelState::start(
            &room,
            secret.sign_roster(&NextRoster::first(&room).roster(vec![member])),
        )
        .unwrap();
        let maker = Maker {
            user_id: owner,
            per_account: 0,
            private_per_account: 0,
            staff: false,
        };
        assert!(
            db.create_private_channel(host, &key.auth_key(), &state, maker, Reach::Local)
                .await?
                .unwrap()
        );
        assert!(
            db.create_room(&room, &key.auth_key(), b"sealed", b"tree", false, None)
                .await?
                .unwrap()
        );
        let query = key
            .retirement(&CopyState::new(None).check(host, &room))
            .unwrap();
        assert_eq!(
            db.move_channel(&ChannelMove {
                domain: host,
                open: false,
                per_account: 0,
                private_per_account: 0,
                room: &room,
                new_room: &to,
                name: None,
                state: &state,
                epoch: 0,
                data: b"note",
                version: 1,
                signature: b"signature"
            })
            .await?,
            Ok(false)
        );
        assert_eq!(db.sweep_moved_rooms(now() + 1).await?, 1);
        assert!(db.retirement(&query, false).await?.is_none());
        assert!(db.close_channel(&to).await?.is_some());
        assert!(db.next_notice(owner, None).await?.is_some());
        sqlx::query("UPDATE member_notices SET expires=unixepoch()-86400")
            .execute(&db.pool)
            .await?;
        db.sweep().await?;
        assert!(db.next_notice(owner, None).await?.is_none());
        let end = db.retirement(&query, false).await?.unwrap();
        assert_eq!(end.channel.host, host);
        assert_eq!(
            end.channel.origin_hash,
            hermod_proto::moderation::first_link(&room)
        );
        assert!(db.retirement(&query, true).await?.is_none());
        assert!(db.list_channels().await?.is_empty());
        assert_eq!(db.private_capacity().await?, (0, 0));
        assert!(!format!("{end:?} {query:?}").contains(&room));
        Ok(())
    }

    // The OpenMLS SQLx adapter uses block_in_place, as in the server runtime.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retirement_of_an_observed_group_matches_only_its_original_creation()
    -> anyhow::Result<()> {
        use hermod_e2ee::{Device, round::Base};
        use hermod_mls::{
            observer::{Current, Observer, Submission},
            storage::Provider,
        };
        use hermod_proto::{
            keylog::{KeyStatus, Proposer},
            objects::Object,
            proposed::Position,
            retirement::Decision,
        };
        let host = "example.org";
        let db = Db::open_in_memory().await?;
        let kim = db.create_user("Kim", "a password").await?.id;
        let identity = AccountSecret::generate();
        db.set_identity(kim, &identity.identity_info()).await?;
        let actor = db.local_principal("kim@example.org", host).await?.unwrap();
        let mut device = Device::open(None).await?;
        device.bind(&actor.address).await?;
        device.set_secret(identity.clone()).await?;
        let room = RoomKey::for_channel("Club", host, Reach::Federated);
        let id = room.id();
        let member = Admin {
            address: actor.address.clone(),
            key: identity.identity_key(),
            level: Level::Owner,
        };
        let state = ChannelState::start(
            &id,
            identity.sign_roster(&NextRoster::first(&id).roster(vec![member])),
        )
        .unwrap();
        let create = || db.create_channel("Club", host, Some(&state), None, Reach::Federated);
        assert!(create().await?.unwrap().is_some());
        let channel = || async {
            let creation: Vec<u8> = sqlx::query_scalar("SELECT creation FROM authority_heads")
                .fetch_one(&db.pool)
                .await?;
            anyhow::Ok(Channel {
                host: host.into(),
                creation: Id(creation.as_slice().try_into()?),
                origin_hash: hermod_proto::moderation::first_link(&id),
            })
        };
        let original = channel().await?;
        let at = Position {
            group: device.fresh_group(&room, 7)?,
            epoch: 0,
            revision: 1,
            control_revision: 1,
        };
        let enrollment = device.enroll(&actor, &at.group)?;
        let occupied = [enrollment.admission(0, Some(0))?];
        let key = Proposer {
            domain: host.into(),
            generation: 1,
            status: KeyStatus::Active,
            at: 1,
            key: ed25519_dalek::SigningKey::from_bytes(&[33; 32])
                .verifying_key()
                .to_bytes(),
        };
        let base = Base {
            channel: &original,
            at: &at,
            installed: Some(&key),
            occupied: &occupied,
            previous: None,
        };
        let draft = device.start_group(&room, &base, &enrollment)?;
        let change = Submission {
            channel: &original,
            attempt: draft.attempt(),
            actor: draft.actor(),
            head: draft.head(),
            prior: None,
            next_key: None,
            batch: None,
            wire: draft.object(Object::Commit).unwrap(),
        };
        let mut tx = db.begin_write().await?;
        Observer::start(
            &Provider::new(&mut tx, &Default::default()),
            &Current {
                at: &at,
                installed: Some(&key),
                occupied: &occupied,
            },
            draft.object(Object::InitialInfo).unwrap(),
            draft.object(Object::PublicTree).unwrap(),
            &change,
        )?;
        sqlx::query("INSERT INTO room_generations(room,generation,revision,phase,epoch) VALUES(?,7,2,'active',1)")
            .bind(&id).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO public_heads(room,generation,mls_group,position,signed_head,proposer,snapshot,sealed_info)
            VALUES(?,7,?,?,?,?,?,?)").bind(&id).bind(&at.group.group).bind(serde_json::to_vec(&at)?)
            .bind(serde_json::to_vec(draft.head())?).bind(serde_json::to_vec(&key)?)
            .bind(Id::fresh().0.as_slice()).bind(draft.object(Object::SealedInfo).unwrap()).execute(&mut *tx).await?;
        tx.commit().await?;

        let mut first = CopyState::new(End::observed(original, &at.group));
        db.follow_room(&id, "hermod.test", now()).await?;
        db.queue_delivery(&["hermod.test".to_owned()], &id, now(), b"old")
            .await?;
        assert!(db.close_channel(&id).await?.is_some());
        assert!(db.room_followers(&id).await?.is_empty());
        assert!(create().await?.unwrap().is_some());
        db.follow_room(&id, "example.net", now()).await?;
        assert_eq!(db.closure_destinations(&id).await?, ["hermod.test"]);
        let queued = db.waiting_deliveries("hermod.test", 10).await?;
        assert_eq!(queued.len(), 1);
        assert!(matches!(
            serde_json::from_slice(&queued[0].item)?,
            hermod_proto::federation::DeliveryItem::Closed
        ));
        db.delivered("hermod.test", queued[0].id).await?;
        assert!(db.closure_destinations(&id).await?.is_empty());
        assert_eq!(db.room_followers(&id).await?, ["example.net"]);
        let mut later = CopyState::new(End::observed(channel().await?, &at.group));
        let check = later.check(host, &id);
        assert!(
            db.retirement(&room.retirement(&check).unwrap(), false)
                .await?
                .is_none()
        );
        let p = first.check(host, &id);
        let ended = db.retirement(&room.retirement(&p).unwrap(), false).await?;
        let now = now();
        let (_, signer) = keys::signing_key(&db, &Default::default(), now).await?;
        let keys = keys::published(&db, now).await?;
        let reply = Signed::sign(
            &Answer {
                check: p.request().clone(),
                ended,
            },
            &signer,
        )
        .unwrap();
        assert_eq!(check.settle(&mut later, &reply, host, &keys, now), None);
        assert!(!later.closed());
        assert_eq!(
            p.settle(&mut first, &reply, host, &keys, now),
            Some(Decision::Erase)
        );
        assert!(db.channel_by_room(&id).await?.is_some());
        Ok(())
    }
}
