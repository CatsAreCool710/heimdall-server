//! Check the accepted head and the OpenMLS store together before using
//! either for the next commit or for a snapshot.
use super::*;
use crate::{AppState, federation::keys, history::now};
use hermod_proto::{control::Issuance, proposed::State};

pub(super) struct Live {
    pub at: Position,
    pub key: Proposer,
    pub status: Proposer,
    pub signed: Signed<Head>,
    pub head: Head,
    pub places: Vec<Admission>,
    pub observer: Observer,
}

impl Live {
    pub fn member(&self, session: &Session) -> Option<&Admission> {
        let b = session.binding();
        self.places.iter().find(|p| {
            p.account == b.challenge.account
                && p.device == b.membership.cert.device
                && p.device_key.as_slice() == b.membership.cert.key
                && p.membership_key == b.membership_key
        })
    }

    pub async fn load(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<Option<Self>> {
        let Some(row) = sqlx::query(
            "SELECT p.position,p.proposer,p.signed_head,p.mls_group,g.generation,g.revision,g.epoch
            FROM public_heads p JOIN room_generations g USING(room,generation)
            WHERE p.room=? AND g.phase='active'",
        )
        .bind(room)
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(None);
        };
        let at: Position = serde_json::from_slice(row.try_get("position")?)?;
        let key: Proposer = serde_json::from_slice(row.try_get("proposer")?)?;
        let (signed, signer): (Signed<Head>, [u8; 32]) =
            serde_json::from_slice(row.try_get("signed_head")?)?;
        let head = signed.open(&signer).context("Unreadable public head")?;
        ensure!(
            at.group.room == room
                && at.group.group == row.try_get::<&[u8], _>("mls_group")?
                && at.group.generation == u64::try_from(row.try_get::<i64, _>("generation")?)?
                && at.epoch == u64::try_from(row.try_get::<i64, _>("epoch")?)?
                && at.revision == u64::try_from(row.try_get::<i64, _>("revision")?)?
                && head.epoch == at.epoch
                && head.attempt.group == at.group
                && head.actor.device_key == signer
                && head.channel.host == key.domain,
            "Inconsistent public head"
        );
        let rows = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT admission FROM group_admissions WHERE room=? ORDER BY leaf",
        )
        .bind(room)
        .fetch_all(&mut *conn)
        .await?;
        let places = rows
            .iter()
            .map(|data| serde_json::from_slice(data))
            .collect::<Result<Vec<Admission>, _>>()?;
        let observer = Observer::load(
            &Storage::new(conn),
            &Current {
                at: &at,
                occupied: &places,
                installed: Some(&key),
            },
        )?;
        ensure!(places.contains(&head.actor), "Missing committing member");
        let status = super::super::rotation::installed(conn, &key).await?;
        Ok(Some(Self {
            at,
            key,
            status,
            signed,
            head,
            places,
            observer,
        }))
    }

    pub async fn held(&self, conn: &mut SqliteConnection) -> anyhow::Result<bool> {
        if self.status.status != KeyStatus::Active {
            return Ok(true);
        }
        permits::pending(conn, &self.at.group.room).await
    }
    pub async fn bump(&mut self, conn: &mut SqliteConnection) -> anyhow::Result<()> {
        self.at.revision = self
            .at
            .revision
            .checked_add(1)
            .context("Revision exhausted")?;
        sqlx::query("UPDATE room_generations SET revision=? WHERE room=?")
            .bind(i64::try_from(self.at.revision)?)
            .bind(&self.at.group.room)
            .execute(&mut *conn)
            .await?;
        sqlx::query("UPDATE public_heads SET position=?,snapshot=? WHERE room=?")
            .bind(serde_json::to_vec(&self.at)?)
            .bind(Id::fresh().0.as_slice())
            .bind(&self.at.group.room)
            .execute(conn)
            .await?;
        Ok(())
    }
}

pub(super) async fn prepare(
    conn: &mut SqliteConnection,
    ch: &hermod_proto::binding::Challenge,
) -> anyhow::Result<Option<Event>> {
    let room = &ch.room;
    let frozen = super::super::generations::awaiting(conn, room).await?;
    let (generation, revision) = if let Some(row) =
        sqlx::query("SELECT generation,revision,phase FROM room_generations WHERE room=?")
            .bind(room)
            .fetch_optional(&mut *conn)
            .await?
    {
        let current = u64::try_from(row.try_get::<i64, _>("generation")?)?;
        let generation = match row.try_get::<&str, _>("phase")? {
            "awaiting" => current,
            "retired" | "ended" => current.checked_add(1).context("Generation exhausted")?,
            _ => return Ok(None),
        };
        (
            generation,
            u64::try_from(row.try_get::<i64, _>("revision")?)?,
        )
    } else {
        (1, 1)
    };
    let (channel,control_revision)=if let Some(row)=sqlx::query("SELECT h.host,h.creation,h.origin,x.revision
        FROM channels c JOIN authority_heads h ON c.id=h.channel JOIN channel_controls x ON c.id=x.channel
        WHERE c.room_id=?").bind(room).fetch_optional(&mut *conn).await?{
        if !authority::verified(conn,room).await? || row.try_get::<Option<&str>,_>("host")?!=Some(&ch.hub){
            return Ok(None)
        }
        let channel=Channel{
            host:ch.hub.clone(),
            creation:Id(row.try_get::<&[u8],_>("creation")?.try_into()?),
            origin_hash:row.try_get::<&[u8],_>("origin")?.try_into()?,
        };
        (Some(channel),u64::try_from(row.try_get::<i64,_>("revision")?)?)
    }else{(None,0)};
    Ok(Some(Event::Preparation {
        room: room.clone(),
        channel,
        generation,
        revision,
        control_revision,
        frozen,
    }))
}

impl AppState {
    pub(crate) async fn group_state(
        &self,
        user: i64,
        session: &Session,
    ) -> anyhow::Result<Option<Event>> {
        let ch = &session.binding().challenge;
        let room = &ch.room;
        let time = now();
        let (id, signer) = keys::signing_key(&self.db, &self.config.federation, time).await?;
        let Some(key) = keys::published(&self.db, time)
            .await?
            .into_iter()
            .find(|k| k.id == id && k.valid_at(time))
        else {
            return Ok(None);
        };
        let active = self.key_log.current_proposer().await?;
        let mut tx = self.db.begin_write().await?;
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(None);
        }
        let Some(mut live) = Live::load(&mut tx, room).await? else {
            if let Some(window) = moves::window(&mut tx, session).await? {
                return Ok(Some(Event::MoveReplay {
                    window: Box::new(window),
                }));
            }
            return prepare(&mut tx, ch).await;
        };
        let mut access_check = live.head.attempt.clone();
        access_check.control_revision = live.at.control_revision;
        access_check.operation = if live.member(session).is_some() {
            Operation::Renew
        } else {
            Operation::Join
        };
        if !access(&mut tx, session, &live.head.channel, &access_check).await? {
            return Ok(None);
        }
        if !super::super::rotation::current(&mut tx, &active).await?
            || !super::super::rotation::ready(&mut tx, &live.status).await?
        {
            return Ok(None);
        }
        let held = live.held(&mut tx).await?;
        let mut prior = removals::Queue::default();
        if let Some(row) =
            sqlx::query("SELECT revision,state,backing FROM group_batches WHERE room=?")
                .bind(room)
                .fetch_optional(&mut *tx)
                .await?
        {
            let state: Signed<State> = serde_json::from_slice(row.try_get("state")?)?;
            prior = serde_json::from_slice(row.try_get("backing")?)?;
            if prior.status.as_ref() == Some(&live.status)
                && prior.active_generation == active.generation
                && state.open(&key.key).is_some_and(|s| {
                    s.position == live.at
                        && s.generation == live.key.generation
                        && s.held == held
                        && s.matches_roster(&live.places)
                        && key.origin(&ch.hub).issued(&s.issuer, time)
                })
            {
                return Ok(Some(announcement::event(&mut tx, &live, state).await?));
            }
            // Reuse same-epoch references. Source changes already
            // advanced the revision. A change of issuer or active
            // generation must also invalidate any old Owner review.
            if row.try_get::<i64, _>("revision")? == i64::try_from(live.at.revision)? {
                live.bump(&mut tx).await?;
            }
        }
        let issuer = Issuance {
            domain: ch.hub.clone(),
            generation: key.generation,
            key: id,
            at: time,
        };
        let (selection, saved) =
            removals::batch(&mut tx, &mut live, issuer, held, &active, prior).await?;
        let batch = selection.batch;
        let state = Signed::sign(&selection, &signer).context("Cannot sign removal state")?;
        let pages = announcement::capture(&mut tx, &selection, &state).await?;
        sqlx::query("INSERT INTO group_batches(room,batch,revision,state,backing,announcement) VALUES(?,?,?,?,?,?)
            ON CONFLICT(room) DO UPDATE SET batch=excluded.batch,revision=excluded.revision,state=excluded.state,
            backing=excluded.backing,announcement=excluded.announcement,nominee=NULL,deadline=NULL")
            .bind(room).bind(batch.0.as_slice()).bind(i64::try_from(live.at.revision)?)
            .bind(serde_json::to_vec(&state)?).bind(serde_json::to_vec(&saved)?).bind(pages).execute(&mut *tx).await?;
        let result = announcement::event(&mut tx, &live, state).await?;
        tx.commit().await?;
        Ok(Some(result))
    }
}
