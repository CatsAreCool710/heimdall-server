//! One short private lease per batch. Losing a connection or declining
//! never alters a proposal. A volunteer needs no lease.
use super::{AppState, RoomConnId, Rooms, history};
use hermod_proto::{
    RoomEvent,
    binding::{Id, Session},
    proposed::{DueRefused, Nominated, Position, Reason},
    record::Signed,
    wire::Event,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

#[derive(Default)]
pub(super) struct Delivery {
    snapshot: Option<Id>,
    sent: HashMap<Id, Id>,
    offered: Option<Nominated>,
    tried: HashMap<Id, Reason>,
}

fn event(rooms: &Rooms, conn: RoomConnId, answer: Event) {
    rooms.send(
        conn,
        &RoomEvent::Group {
            hub: None,
            answer: Box::new(answer),
        },
    );
}

impl Delivery {
    fn update(&mut self, snapshot: Id, active: &HashSet<Id>, now: i64) -> bool {
        self.sent.retain(|id, _| active.contains(id));
        self.tried.retain(|id, _| active.contains(id));
        let changed = self.snapshot != Some(snapshot);
        if changed {
            self.offered = None;
            self.tried.clear();
        }
        let expired = self
            .offered
            .as_ref()
            .is_some_and(|n| now >= n.expires || !active.contains(&n.session));
        if expired
            && let Some(old) = self.offered.take()
            && active.contains(&old.session)
        {
            self.tried.insert(old.session, Reason::Unavailable);
        }
        changed || expired || active.iter().any(|id| !self.sent.contains_key(id))
    }
}

impl Rooms {
    fn wake_idle(&mut self, room: &str, snapshot: Id, now: i64) {
        let Some(live) = self.rooms.get(room) else {
            return;
        };
        for &id in live.subs.values() {
            if let Some(ask) = self
                .conns
                .get_mut(&id)
                .and_then(|c| c.binding.wake(room, snapshot, now))
            {
                event(self, id, ask);
            }
        }
    }

    fn bound(&self, room: &str, now: i64) -> Vec<(RoomConnId, i64, Arc<Session>)> {
        let Some(live) = self.rooms.get(room) else {
            return vec![];
        };
        live.subs
            .values()
            .filter_map(|&id| {
                let (user, session) = self.bound_user(id, room)?;
                let session = session?;
                if !self.conns.get(&id)?.binding.confirmed(room) {
                    return None;
                }
                let c = &session.binding().challenge;
                (c.room == room && c.expires > now).then_some((id, user, session))
            })
            .collect()
    }

    fn still_here(&self, conn: RoomConnId, s: &Arc<Session>) -> bool {
        self.is_open(conn, &s.binding().challenge.room)
            && self
                .conns
                .get(&conn)
                .is_some_and(|c| c.binding.confirmed(&s.binding().challenge.room))
            && self
                .bound_user(conn, &s.binding().challenge.room)
                .and_then(|(_, current)| current)
                .is_some_and(|it| Arc::ptr_eq(&it, s))
    }
}

/// The durable snapshot id changes with a source decision or commit.
/// A confirmed subscription can outlive a proof. Poll the public
/// snapshot id for open subscriptions even when every proof expired.
pub(crate) async fn pending(state: &AppState) {
    let names = {
        let rooms = state.rooms.lock();
        rooms
            .rooms
            .iter()
            .filter(|(room, live)| {
                live.subs.values().any(|id| {
                    rooms
                        .conns
                        .get(id)
                        .is_some_and(|c| c.binding.confirmed(room))
                })
            })
            .map(|(room, _)| room.clone())
            .collect::<Vec<_>>()
    };
    for room in names {
        let _guard = state.room_locks.lock(&room).await;
        if publish(state, &room, history::now(), false).await.is_err() {
            tracing::warn!("Could not deliver a group change.");
        }
    }
}

/// Caller holds the room lock. Publication follows the source transaction.
pub(crate) async fn publish(
    state: &AppState,
    room: &str,
    now: i64,
    force: bool,
) -> anyhow::Result<()> {
    let Some(snapshot) = state.db.published(room).await? else {
        return Ok(());
    };
    let peers = {
        let mut rooms = state.rooms.lock();
        rooms.stop_paused();
        rooms.wake_idle(room, snapshot, now);
        let peers = rooms.bound(room, now);
        let active = peers
            .iter()
            .map(|(_, _, s)| s.binding().challenge.session)
            .collect();
        let Some(live) = rooms.rooms.get_mut(room) else {
            return Ok(());
        };
        if !live.delivery.update(snapshot, &active, now) && !force {
            return Ok(());
        }
        peers
    };
    let mut prepared = false;
    for (id, user, s) in peers {
        if !prepared {
            let Some(Event::State { .. } | Event::Evidence { .. }) =
                state.group_state(user, &s).await?
            else {
                continue;
            };
            prepared = true;
        }
        let Some(p) = state.db.publication(user, &s, now).await? else {
            continue;
        };
        let session = s.binding().challenge.session;
        let mut rooms = state.rooms.lock();
        if !rooms.still_here(id, &s) {
            continue;
        }
        let Some(live) = rooms.rooms.get_mut(room) else {
            continue;
        };
        let delivery = &mut live.delivery;
        let changed = delivery.snapshot != Some(p.snapshot);
        if changed {
            delivery.snapshot = Some(p.snapshot);
            delivery.offered = None;
            delivery.tried.clear();
        }
        let old = delivery.sent.insert(session, p.snapshot);
        let ask = p
            .nomination
            .filter(|_| delivery.offered.is_none() && !delivery.tried.contains_key(&session));
        if let Some(lease) = &ask {
            delivery.offered = Some(lease.clone());
        }
        if old != Some(p.snapshot) {
            // Confirmation may precede this connection's first sweep.
            // Measure from the state it received, even on the first push.
            let prior = rooms
                .conns
                .get_mut(&id)
                .and_then(|c| c.binding.announced(room, p.snapshot, p.at.epoch));
            if prior.is_some_and(|at| at < p.at.epoch)
                && let Some(commit) = p.commit
            {
                event(&rooms, id, commit);
            }
            event(&rooms, id, p.announcement);
        }
        if let Some(nomination) = ask {
            event(&rooms, id, Event::Nominated { nomination });
        }
    }
    Ok(())
}

pub(super) async fn volunteer(
    state: &AppState,
    conn: RoomConnId,
    user: i64,
    s: Arc<Session>,
    at: &Position,
    batch: Id,
) -> anyhow::Result<Option<Event>> {
    let room = &at.group.room;
    let _guard = state.room_locks.lock(room).await;
    let Some(p) = state.db.publication(user, &s, history::now()).await? else {
        return Ok(None);
    };
    Ok((p.at == *at
        && p.nomination.is_some_and(|n| n.batch == batch)
        && state.rooms.lock().still_here(conn, &s))
    .then_some(p.announcement))
}

pub(super) async fn refused(
    state: &AppState,
    conn: RoomConnId,
    user: i64,
    s: Arc<Session>,
    signed: &Signed<DueRefused>,
) -> anyhow::Result<Option<Event>> {
    let Some(answer) = signed.open(&s.binding().membership.cert.key) else {
        return Ok(None);
    };
    let room = &s.binding().challenge.room;
    let _guard = state.room_locks.lock(room).await;
    let now = history::now();
    let ask = &answer.nomination;
    if !ask.for_device(s.binding(), &answer.by, now) {
        return Ok(None);
    }
    let Some(p) = state.db.publication(user, &s, now).await? else {
        return Ok(None);
    };
    if p.at != ask.position
        || p.member != answer.by
        || !p.nomination.is_some_and(|n| n.batch == ask.batch)
    {
        return Ok(None);
    }
    {
        let mut rooms = state.rooms.lock();
        if !rooms.still_here(conn, &s) {
            return Ok(None);
        }
        let Some(live) = rooms.rooms.get_mut(room) else {
            return Ok(None);
        };
        if live.delivery.offered.as_ref() != Some(ask) {
            return Ok(None);
        }
        live.delivery.tried.insert(ask.session, answer.reason);
        live.delivery.offered = None;
    }
    publish(state, room, now, true).await?;
    Ok(Some(Event::Received {
        request: signed.digest(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiry_and_disconnect_free_the_lease_but_never_change_the_snapshot() {
        let one = Id::fresh();
        let two = Id::fresh();
        let snapshot = Id::fresh();
        let active = HashSet::from([one, two]);
        let room = hermod_proto::to_b64(&[1; 32]);
        let group = [room.as_bytes(), b"\0", &[2; 16]].concat();
        let batch = Id::fresh();
        let lease = |session| Nominated {
            session,
            batch,
            position: Position {
                group: hermod_proto::binding::Group {
                    room: room.clone(),
                    generation: 1,
                    group: group.clone(),
                },
                revision: 4,
                control_revision: 2,
                epoch: 3,
            },
            expires: 20,
        };
        let mut d = Delivery {
            snapshot: Some(snapshot),
            sent: HashMap::from([(one, snapshot), (two, snapshot)]),
            offered: Some(lease(one)),
            ..Delivery::default()
        };
        assert!(!d.update(snapshot, &active, 19));
        assert_eq!(d.offered, Some(lease(one)));
        assert!(d.update(snapshot, &active, 20));
        assert!(d.offered.is_none());
        assert_eq!(d.tried.get(&one), Some(&Reason::Unavailable));
        assert!(!d.tried.contains_key(&two));
        d.offered = Some(Nominated {
            expires: 30,
            ..lease(two)
        });
        assert!(d.update(snapshot, &HashSet::from([one]), 21));
        assert!(d.offered.is_none());
        assert_eq!(d.snapshot, Some(snapshot));
        assert!(d.update(Id::fresh(), &active, 22));
        assert!(d.tried.is_empty());
    }
}
