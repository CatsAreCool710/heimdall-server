//! A self-join's authenticated evidence has the lifetime of its admission.
//! Only a member can open the note and reproduce the failed check.
use super::{live::Live, *};
use hermod_proto::{
    TREE_PART,
    objects::{Manifest, Part, Transfer},
    proposed::{Cause, Evidence, RemoveWanted},
    restart::AdmissionProof,
    wire::Request,
};

pub(super) async fn stored(
    conn: &mut SqliteConnection,
    place: &Admission,
) -> anyhow::Result<Option<AdmissionProof>> {
    let bytes = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT join_proof FROM group_admissions
         WHERE room=? AND leaf=? AND admission=? AND join_proof IS NOT NULL",
    )
    .bind(&place.group.room)
    .bind(place.leaf)
    .bind(serde_json::to_vec(place)?)
    .fetch_optional(conn)
    .await?;
    Ok(bytes.map(|b| serde_json::from_slice(&b)).transpose()?)
}

pub(super) async fn read(
    conn: &mut SqliteConnection,
    live: &Live,
    snapshot: Id,
    ask: &Request,
) -> anyhow::Result<Option<Event>> {
    let place = match ask {
        Request::AdmissionProof {
            position,
            snapshot: id,
            leaf,
        } if position == &live.at && *id == snapshot => {
            live.places.iter().find(|p| p.leaf == *leaf)
        }
        Request::Fetch { manifest: m, index }
            if m.valid()
                && *index < m.count
                && m.object == Object::AdmissionProof
                && m.scope.group == live.at.group
                && m.transfer == (Transfer::Fetch { snapshot }) =>
        {
            let Some(epoch) = m.scope.base.checked_add(1) else {
                return Ok(None);
            };
            live.places.iter().find(|p| p.admitted == Some(epoch))
        }
        _ => None,
    };
    let Some(place) = place else { return Ok(None) };
    let Some(proof) = stored(conn, place).await? else {
        return Ok(None);
    };
    let head = proof
        .scope(&live.head.channel, place)
        .context("Invalid admission record")?;
    let bytes = serde_json::to_vec(&proof)?;
    let manifest = Manifest::describe(
        head.attempt,
        Transfer::Fetch { snapshot },
        Object::AdmissionProof,
        &bytes,
    )
    .context("Admission proof too large")?;
    if let Request::Fetch {
        manifest: requested,
        index,
    } = ask
    {
        if requested != &manifest {
            return Ok(None);
        }
        return Ok(bytes
            .chunks(TREE_PART)
            .nth(usize::from(*index))
            .map(|part| Event::Part {
                part: Part {
                    manifest,
                    index: *index,
                    bytes: part.to_vec(),
                },
            }));
    }
    Ok(Some(Event::Evidence { manifest }))
}

pub(super) async fn verified(
    conn: &mut SqliteConnection,
    live: &Live,
    target: &Admission,
    witness: &Admission,
    cause: &Cause,
) -> anyhow::Result<bool> {
    if !live.places.contains(target) || !live.at.contains(witness) {
        return Ok(false);
    }
    let Some(proof) = stored(conn, target).await? else {
        return Ok(false);
    };
    Ok(cause
        .refusal_for(&live.head.channel, target, witness, &proof)
        .is_some())
}

impl Db {
    pub(crate) async fn refused_admission(
        &self,
        user: i64,
        session: &Session,
        report: &Signed<RemoveWanted>,
    ) -> anyhow::Result<Event> {
        let request = report.digest();
        let refuse = |reason| Event::Refused { request, reason };
        let b = session.binding();
        let room = &b.challenge.room;
        let Some(wanted) = report.open(&b.membership.cert.key) else {
            return Ok(refuse(Reason::Invalid));
        };
        let mut tx = self.begin_write().await?;
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(refuse(Reason::NoLongerMember));
        }
        let Some(mut live) = Live::load(&mut tx, room).await? else {
            return Ok(refuse(Reason::Stale));
        };
        let mut scope = live.head.attempt.clone();
        scope.operation = Operation::Control;
        scope.control_revision = live.at.control_revision;
        if live.member(session) != Some(&wanted.observer)
            || !access(&mut tx, session, &live.head.channel, &scope).await?
            || removals::causes(&mut tx, &live)
                .await?
                .iter()
                .any(|(a, _)| a == &wanted.observer)
        {
            return Ok(refuse(Reason::NoLongerMember));
        }
        if !verified(
            &mut tx,
            &live,
            &wanted.target,
            &wanted.observer,
            &wanted.evidence.source,
        )
        .await?
        {
            return Ok(refuse(Reason::MissingProof));
        }
        // Limit identical failures to a single cause. A retry after a
        // lost acknowledgement may refer to the earlier revision.
        let source = serde_json::to_vec(&wanted.target)?;
        let digest = Digest::of("refused admission", &[&source]);
        let existing = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT cause FROM removal_causes WHERE room=? AND digest=?",
        )
        .bind(room)
        .bind(digest.0.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(bytes) = existing {
            let saved: Evidence = serde_json::from_slice(&bytes)?;
            if saved.source == wanted.evidence.source {
                return Ok(Event::Received { request });
            }
            return Ok(refuse(Reason::Conflict));
        }
        if wanted.position != live.at {
            return Ok(refuse(Reason::Stale));
        }
        let evidence = Evidence {
            id: Id::fresh(),
            source: wanted.evidence.source,
        };
        sqlx::query(
            "INSERT INTO removal_causes(room,digest,cause,source,witness) VALUES(?,?,?,?,?)",
        )
        .bind(room)
        .bind(digest.0.as_slice())
        .bind(serde_json::to_vec(&evidence)?)
        .bind(source)
        .bind(serde_json::to_vec(&wanted.observer)?)
        .execute(&mut *tx)
        .await?;
        self.permits.pause(room);
        live.bump(&mut tx).await?;
        tx.commit().await?;
        Ok(Event::Received { request })
    }
}
