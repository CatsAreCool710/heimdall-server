//! Quarantine untrusted parts until the device authorizes the complete
//! manifest. A device may resume on another connection with the same
//! identity, membership signer and list. Recheck the session each time.
use super::{Db, ownership::directory};
use hermod_proto::{
    binding::{Attempt, Id, Operation, Session},
    objects::{Assembly, Commit, Manifest, Object, Part, PartError, STAGING_SECONDS, Transfer},
    proposed::Reason,
    record::Digest,
    wire::Event,
};
use sqlx::{Row, SqliteConnection};

// Include manifests so many tiny recovery pages cannot evade the limit.
const STAGING_BYTES: i64 = 128 * 1024 * 1024;
const STAGING_SLOTS: i64 = 1024;

fn object_name(manifest: &Manifest) -> anyhow::Result<String> {
    let mut name = serde_json::to_string(&manifest.object)?;
    if manifest.object == Object::RestartEvidence {
        name.push_str(&hermod_proto::to_b64(&manifest.digest.0));
    }
    Ok(name)
}

fn permitted(m: &Manifest) -> bool {
    use Operation::*;
    m.transfer == Transfer::Submit
        && m.valid()
        && match m.object {
            Object::SealedInfo => m.scope.operation != Control,
            Object::Commit => !matches!(m.scope.operation, Control | Repair),
            Object::PublicTree | Object::InitialInfo => {
                matches!(m.scope.operation, Create | Adopt | StartOver)
            }
            Object::SealedJoin => m.scope.operation == Join,
            Object::RestartEvidence => m.scope.operation == StartOver,
            Object::ReplayEvidence | Object::RemovalState | Object::AdmissionProof => false,
        }
}

struct Scope<'a> {
    room: &'a str,
    actor: Digest,
    bound: Vec<u8>,
    session: Id,
}
impl<'a> Scope<'a> {
    fn new(session: &'a Session, a: &Attempt) -> anyhow::Result<Self> {
        let b = session.binding();
        let device = &b.membership.cert;
        Ok(Self {
            room: &b.challenge.room,
            actor: Digest::of(
                "upload owner",
                &[&b.challenge.account.incarnation.0, device.device.as_bytes()],
            ),
            bound: serde_json::to_vec(&(a, b.membership_key, b.list_hash, &device.key))?,
            session: b.challenge.session,
        })
    }

    async fn discard(&self, conn: &mut SqliteConnection) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM group_uploads WHERE room=? AND actor=?")
            .bind(self.room)
            .bind(self.actor.0.as_slice())
            .execute(conn)
            .await?;
        Ok(())
    }

    async fn store(
        &self,
        conn: &mut SqliteConnection,
        part: Part,
        now: i64,
    ) -> anyhow::Result<Result<(), Reason>> {
        let m = &part.manifest;
        let name = object_name(m)?;
        let manifest = serde_json::to_vec(m)?;
        let attempt = m.scope.attempt.0;
        let row = sqlx::query("SELECT scope,expires FROM group_uploads WHERE room=? AND actor=?")
            .bind(self.room)
            .bind(self.actor.0.as_slice())
            .fetch_optional(&mut *conn)
            .await?;
        let start = if let Some(row) = row {
            let expires: i64 = row.try_get("expires")?;
            if expires <= now {
                self.discard(conn).await?;
                return Ok(Err(Reason::Stale));
            }
            if row.try_get::<&[u8], _>("scope")? != self.bound {
                return Ok(Err(Reason::Conflict));
            }
            expires - STAGING_SECONDS
        } else {
            if sqlx::query_scalar::<_, i64>("SELECT count(*) FROM group_uploads")
                .fetch_one(&mut *conn)
                .await?
                >= STAGING_SLOTS
            {
                return Ok(Err(Reason::Unavailable));
            }
            sqlx::query(
                "INSERT INTO group_uploads(room,actor,attempt,scope,expires) VALUES(?,?,?,?,?)",
            )
            .bind(self.room)
            .bind(self.actor.0.as_slice())
            .bind(attempt.as_slice())
            .bind(&self.bound)
            .bind(now + STAGING_SECONDS)
            .execute(&mut *conn)
            .await?;
            now
        };
        // Revalidate duplicate bytes with the protocol assembler. The
        // deadline belongs to the attempt, never to its newest part.
        let mut assembly = Assembly::new(m.clone(), self.session, start)?;
        let rows=sqlx::query("SELECT manifest,part,bytes FROM group_parts WHERE room=? AND actor=? AND object=? ORDER BY part")
            .bind(self.room).bind(self.actor.0.as_slice()).bind(&name).fetch_all(&mut *conn).await?;
        let mut duplicate = false;
        for row in rows {
            let stored = Part {
                manifest: serde_json::from_slice(row.try_get("manifest")?)?,
                index: row.try_get("part")?,
                bytes: row.try_get("bytes")?,
            };
            duplicate |= stored.index == part.index;
            if assembly.put(self.session, stored, now).is_err() {
                self.discard(conn).await?;
                return Ok(Err(Reason::Conflict));
            }
        }
        if assembly.put(self.session, part.clone(), now).is_err()
            || !matches!(assembly.finish(now), Ok(_) | Err(PartError::Incomplete))
        {
            self.discard(conn).await?;
            return Ok(Err(Reason::Invalid));
        }
        if !duplicate {
            let used:i64=sqlx::query_scalar("SELECT coalesce(sum(length(bytes)+length(manifest)+length(object)),0) FROM group_parts")
                .fetch_one(&mut *conn).await?;
            if used + i64::try_from(part.bytes.len() + manifest.len() + name.len())? > STAGING_BYTES
            {
                self.discard(conn).await?;
                return Ok(Err(Reason::Unavailable));
            }
            sqlx::query("INSERT INTO group_parts(room,actor,object,part,manifest,bytes) VALUES(?,?,?,?,?,?)")
                .bind(self.room).bind(self.actor.0.as_slice()).bind(name).bind(part.index)
                .bind(manifest).bind(part.bytes).execute(conn).await?;
        }
        Ok(Ok(()))
    }
}
/// A late reply must never discard a newer upload for the same device.
pub(super) async fn discard_attempt(
    conn: &mut SqliteConnection,
    session: &Session,
    a: &Attempt,
) -> anyhow::Result<()> {
    let scope = Scope::new(session, a)?;
    sqlx::query("DELETE FROM group_uploads WHERE room=? AND actor=? AND scope=?")
        .bind(scope.room)
        .bind(scope.actor.0.as_slice())
        .bind(scope.bound)
        .execute(conn)
        .await?;
    Ok(())
}

/// Reassemble against the device's signed manifest inside the accepting
/// transaction. Deleting the upload rolls back with a failed MLS write.
pub(super) async fn consume(
    conn: &mut SqliteConnection,
    session: &Session,
    commit: &Commit,
    now: i64,
) -> anyhow::Result<Option<std::collections::HashMap<Object, Vec<u8>>>> {
    Ok(assemble(conn, session, commit, now)
        .await?
        .and_then(|(objects, pages)| pages.is_empty().then_some(objects)))
}

pub(super) async fn assemble(
    conn: &mut SqliteConnection,
    session: &Session,
    commit: &Commit,
    now: i64,
) -> anyhow::Result<
    Option<(
        std::collections::HashMap<Object, Vec<u8>>,
        Vec<(Digest, Vec<u8>)>,
    )>,
> {
    let mut pages = Vec::new();
    let scope = Scope::new(session, &commit.attempt)?;
    let Some(expires) = sqlx::query_scalar::<_, i64>(
        "SELECT expires FROM group_uploads WHERE room=? AND actor=? AND scope=? AND expires>?",
    )
    .bind(scope.room)
    .bind(scope.actor.0.as_slice())
    .bind(&scope.bound)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let mut objects = std::collections::HashMap::new();
    for m in &commit.objects {
        let mut a = Assembly::new(m.clone(), scope.session, expires - STAGING_SECONDS)?;
        let rows=sqlx::query("SELECT manifest,part,bytes FROM group_parts WHERE room=? AND actor=? AND object=? ORDER BY part")
            .bind(scope.room).bind(scope.actor.0.as_slice()).bind(object_name(m)?).fetch_all(&mut *conn).await?;
        for row in rows {
            let part = Part {
                manifest: serde_json::from_slice(row.try_get("manifest")?)?,
                index: row.try_get("part")?,
                bytes: row.try_get("bytes")?,
            };
            if a.put(scope.session, part, now).is_err() {
                return Ok(None);
            }
        }
        let Ok(bytes) = a.finish(now) else {
            return Ok(None);
        };
        if m.object == Object::RestartEvidence {
            pages.push((m.digest, bytes));
        } else if objects.insert(m.object, bytes).is_some() {
            return Ok(None);
        }
    }
    scope.discard(conn).await?;
    Ok(Some((objects, pages)))
}

impl Db {
    pub(crate) async fn stage_part(
        &self,
        user: i64,
        session: &Session,
        part: Part,
    ) -> anyhow::Result<Option<Event>> {
        let now = crate::history::now();
        let m = &part.manifest;
        let mut tx = self.begin_write().await?;
        if !permitted(m)
            || session.binding().challenge.room != m.scope.group.room
            || directory(&mut tx, user, session).await?.is_none()
        {
            return Ok(None);
        }
        let held:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND suspended_until>?)
            OR EXISTS(SELECT 1 FROM channel_holds h JOIN channels c ON h.channel=c.id WHERE c.room_id=?)")
            .bind(user).bind(now).bind(&m.scope.group.room).fetch_one(&mut *tx).await?;
        if held {
            return Ok(None);
        }
        let scope = Scope::new(session, &m.scope)?;
        let request = Digest::of("upload part", &[&serde_json::to_vec(&part)?]);
        let event = match scope.store(&mut tx, part, now).await? {
            Ok(()) => Event::Received { request },
            Err(reason) => Event::Refused { request, reason },
        };
        tx.commit().await?;
        Ok(Some(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_proto::{TREE_PART, binding::Group};
    use sqlx::SqliteConnection;

    async fn count(c: &mut SqliteConnection) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM group_parts")
            .fetch_one(c)
            .await?)
    }

    #[tokio::test]
    async fn assembly_is_scoped_bounded_and_expires_from_the_first_byte() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let mut tx = db.begin_write().await?;
        let room = hermod_proto::to_b64(&[7; 32]);
        let scope = Scope {
            room: &room,
            actor: Digest::of("device", &[b"test"]),
            bound: vec![1],
            session: Id::fresh(),
        };
        let group = Group {
            room: room.clone(),
            generation: 1,
            group: [room.as_bytes(), b"\0", &[1; 16]].concat(),
        };
        let attempt = Attempt {
            group,
            base: 0,
            revision: 1,
            control_revision: 1,
            operation: Operation::Create,
            attempt: Id::fresh(),
        };
        let tree = vec![7; TREE_PART + 1];
        let m = Manifest::describe(attempt, Transfer::Submit, Object::PublicTree, &tree).unwrap();
        let last = Part {
            manifest: m.clone(),
            index: 1,
            bytes: vec![7],
        };
        let first = Part {
            manifest: m,
            index: 0,
            bytes: vec![7; TREE_PART],
        };
        assert!(permitted(&first.manifest));
        assert_eq!(scope.store(&mut tx, last.clone(), 0).await?, Ok(()));
        assert_eq!(scope.store(&mut tx, last.clone(), 10).await?, Ok(()));
        assert_eq!(count(&mut tx).await?, 1);
        let other = Scope {
            bound: vec![2],
            ..scope
        };
        assert_eq!(
            other.store(&mut tx, first.clone(), 15).await?,
            Err(Reason::Conflict)
        );
        assert_eq!(scope.store(&mut tx, first.clone(), 20).await?, Ok(()));
        assert_eq!(count(&mut tx).await?, 2);
        let mut forged = last.clone();
        forged.bytes[0] ^= 1;
        assert_eq!(
            scope.store(&mut tx, forged.clone(), 30).await?,
            Err(Reason::Invalid)
        );
        assert_eq!(count(&mut tx).await?, 0);
        assert_eq!(scope.store(&mut tx, first.clone(), 40).await?, Ok(()));
        assert_eq!(
            scope.store(&mut tx, forged, 41).await?,
            Err(Reason::Invalid)
        );
        assert_eq!(count(&mut tx).await?, 0);
        assert_eq!(scope.store(&mut tx, last.clone(), 50).await?, Ok(()));
        assert_eq!(
            scope.store(&mut tx, last, 50 + STAGING_SECONDS - 1).await?,
            Ok(())
        );
        assert_eq!(
            scope.store(&mut tx, first, 50 + STAGING_SECONDS).await?,
            Err(Reason::Stale)
        );
        assert_eq!(count(&mut tx).await?, 0);
        Ok(())
    }
}
