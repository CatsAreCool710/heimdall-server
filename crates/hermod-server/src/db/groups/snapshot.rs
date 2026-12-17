//! A snapshot handle names one accepted head and one sealed export.
//! Recheck access and scope on every page. Never serve a starting export.
use super::{live::Live, *};
use hermod_proto::{
    TREE_PART,
    objects::{Manifest, Part, Transfer},
    wire::{ADMISSION_PAGE, Admissions, Request},
};

struct Snapshot {
    id: Id,
    live: Live,
    info: Vec<u8>,
}
impl Snapshot {
    fn part(&self, m: &Manifest, index: u8) -> anyhow::Result<Option<Event>> {
        if m.transfer != (Transfer::Fetch { snapshot: self.id })
            || m.scope != self.live.head.attempt
            || !m.valid()
            || index >= m.count
        {
            return Ok(None);
        }
        let tree;
        let data = match m.object {
            Object::SealedInfo => self.info.as_slice(),
            Object::PublicTree => {
                tree = self.live.observer.tree()?;
                tree.as_slice()
            }
            _ => return Ok(None),
        };
        if !m.matches(data) {
            return Ok(None);
        }
        Ok(data
            .chunks(TREE_PART)
            .nth(usize::from(index))
            .map(|data| Event::Part {
                part: Part {
                    manifest: m.clone(),
                    index,
                    bytes: data.to_vec(),
                },
            }))
    }

    fn answer(&self, request: &Request) -> anyhow::Result<Option<Event>> {
        let live = &self.live;
        let snapshot = self.id;
        match request {
            Request::Snapshot { position } if position == &live.at => {
                let describe = |object, data: &[u8]| {
                    Manifest::describe(
                        live.head.attempt.clone(),
                        Transfer::Fetch { snapshot },
                        object,
                        data,
                    )
                    .map(Box::new)
                    .context("Snapshot exceeds the room limit")
                };
                Ok(Some(Event::Snapshot {
                    position: position.clone(),
                    snapshot,
                    tree: describe(Object::PublicTree, &live.observer.tree()?)?,
                    sealed_info: describe(Object::SealedInfo, &self.info)?,
                    head: live.signed.clone(),
                    signer_leaf: live.head.actor.leaf,
                }))
            }
            Request::Admissions {
                position,
                snapshot: id,
                after,
            } if position == &live.at && *id == snapshot => {
                let start = match after {
                    None => 0,
                    Some(last) => match live.places.binary_search_by_key(last, |p| p.leaf) {
                        Ok(i) => i + 1,
                        Err(_) => return Ok(None),
                    },
                };
                let end = (start + ADMISSION_PAGE).min(live.places.len());
                let page = Admissions {
                    position: position.clone(),
                    snapshot,
                    after: *after,
                    places: live.places[start..end].to_vec(),
                    more: end < live.places.len(),
                };
                Ok(page
                    .answers(position, snapshot, *after)
                    .then(|| Event::Admissions {
                        page: Box::new(page),
                    }))
            }
            Request::Fetch { manifest, index } => self.part(manifest, *index),
            _ => Ok(None),
        }
    }
}

impl Db {
    pub(crate) async fn group_snapshot(
        &self,
        user: i64,
        session: &Session,
        ask: &Request,
    ) -> anyhow::Result<Option<Event>> {
        let mut tx = self.pool.begin().await?;
        let room = &session.binding().challenge.room;
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(None);
        }
        let Some(live) = Live::load(&mut tx, room).await? else {
            let Some(window) = moves::window(&mut tx, session).await? else {
                return Ok(None);
            };
            return replay::moved(&mut tx, &window, ask).await;
        };
        let mut scope = live.head.attempt.clone();
        scope.control_revision = live.at.control_revision;
        let existing = live.member(session).is_some();
        scope.operation = if existing {
            Operation::Renew
        } else {
            Operation::Join
        };
        if !access(&mut tx, session, &live.head.channel, &scope).await?
            || (!existing && live.held(&mut tx).await?)
        {
            return Ok(None);
        }
        let row = sqlx::query("SELECT snapshot,sealed_info FROM public_heads WHERE room=?")
            .bind(room)
            .fetch_one(&mut *tx)
            .await?;
        let snap = Snapshot {
            id: Id(row.try_get::<&[u8], _>("snapshot")?.try_into()?),
            live,
            info: row.try_get("sealed_info")?,
        };
        if matches!(ask, Request::AdmissionProof { .. })
            || matches!(ask, Request::Fetch {manifest,..} if manifest.object == Object::AdmissionProof)
        {
            if !existing {
                return Ok(None);
            }
            return admissions::read(&mut tx, &snap.live, snap.id, ask).await;
        }
        if let Request::Fetch { manifest, index } = ask
            && manifest.object == Object::RemovalState
            && existing
        {
            return announcement::part(&mut tx, &snap.live, manifest, *index).await;
        }
        if matches!(ask, Request::Replay { .. })
            || matches!(ask,Request::Fetch{manifest,..} if !matches!(manifest.object,Object::SealedInfo|Object::PublicTree))
        {
            if !existing {
                return Ok(None);
            }
            return super::replay::read(&mut tx, &snap.live, snap.id, ask).await;
        }
        snap.answer(ask)
    }
}
