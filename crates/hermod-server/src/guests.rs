//! Guest passes: the server puts a guest out of an invite-only channel
//! when the pass ends, and tells the channel's admins and owners when
//! the channel is due a move to a new key, which the guests who left
//! still hold. And what the room is told of its guests and of those
//! who joined with a listen-only ticket.

use std::collections::BTreeMap;
use std::time::Duration;

use hermod_proto::RoomEvent;
use hermod_proto::due::Due;
use hermod_proto::moderation::Level;

use crate::{AppState, history};

/// How often the passes that are over are looked for.
const CHECK_EVERY: Duration = Duration::from_secs(2);

/// Ends guest passes as they run out, for as long as the server runs.
pub(crate) async fn sweeper(state: AppState) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(e) = end_over(&state).await {
            tracing::error!("ending guest passes: {e:#}");
        }
        if let Err(e) = tell_key_moves(&state).await {
            tracing::error!("telling of key moves that are due: {e:#}");
        }
    }
}

/// Ends the passes that are over, room by room, holding each room's
/// lock as an open of the room does. Without it, a guest who opens the
/// room in the moment the pass ends is found a member, is put out here,
/// and is then written down again by that open as a member whose time
/// does not end.
async fn end_over(state: &AppState) -> anyhow::Result<()> {
    end_over_at(state, history::now(), crate::clock::may_delete_by_time()).await
}

/// [`end_over`] at `now`, with whether the clock is trusted to delete
/// by.
async fn end_over_at(state: &AppState, now: i64, by_time: bool) -> anyhow::Result<()> {
    let rooms = rooms_due(&state.db, &state.config.domain, now, by_time).await?;
    for room in rooms {
        let _writing = state.room_locks.lock(&room).await;
        if end_guests_at(state, Some(&room), now, by_time).await? {
            // A server whose only people in the channel were guests
            // has nobody left in it: nothing more of the room goes
            // there.
            crate::rooms::drop_emptied(state, &room).await?;
        }
    }
    Ok(())
}

/// The rooms with a guest pass that was over by `now`, for the sweeper
/// to end: none while the clock is not trusted to delete by
/// (`by_time`, from [`crate::clock::may_delete_by_time`]).
///
/// A membership that ends is deleted by the time on the wall clock, as
/// history is. A clock that jumped ahead would end every pass at once,
/// for good: it waits as every delete by time does.
async fn rooms_due(
    db: &crate::Db,
    domain: &str,
    now: i64,
    by_time: bool,
) -> anyhow::Result<std::collections::BTreeSet<String>> {
    if !by_time {
        return Ok(std::collections::BTreeSet::new());
    }
    let over = db.guests(None, Some(now), domain).await?;
    Ok(over.into_iter().map(|g| g.room).collect())
}

/// What the members of `room` are told of those who joined with a
/// special ticket: who is a guest until when, and who joined with a
/// listen-only ticket. The room holds its connections to the second,
/// so it is given them here too.
pub(crate) async fn passes(state: &AppState, room: &str) -> anyhow::Result<RoomEvent> {
    let domain = &state.config.domain;
    let guests = state.db.guest_infos(room, domain).await?;
    let joined = state.db.ticket_listeners(room, domain).await?;
    // The room holds every one of them to it. The members are handed
    // what each of them signed: their devices hold an account to
    // listening on its own signature, never on this server's word.
    state.rooms.lock().set_ticket_listeners(
        room,
        joined
            .iter()
            .map(|(_, address, _)| address.clone())
            .collect(),
    );
    let listeners = joined
        .into_iter()
        .filter_map(|(_, _, accept)| accept)
        .collect();
    Ok(RoomEvent::Passes {
        room: room.to_string(),
        guests,
        listeners,
    })
}

/// Forgets, for the members of `room` the channel's rules now list as
/// Listeners, that they joined with a listen-only ticket: the rules say
/// it from here on. Tells the room if that changed anything.
pub(crate) async fn settle_listeners(
    state: &AppState,
    room: &str,
    rules: &hermod_proto::moderation::Policy,
) -> anyhow::Result<()> {
    let mut changed = false;
    for (user_id, address, _) in state
        .db
        .ticket_listeners(room, &state.config.domain)
        .await?
    {
        if rules.lists_listener(&address) {
            changed |= state.db.set_listener(room, user_id, false).await?;
        }
    }
    if changed {
        let passes = passes(state, room).await?;
        state.rooms.lock().broadcast_all(room, &passes);
    }
    Ok(())
}

/// Ends the guest passes that are over, in `room` only if one is given:
/// each guest's connections are put out and told, the membership is
/// forgotten, and the room is told who left and who is still a guest.
/// Someone on the channel's staff is kept, as a member whose time does
/// not end.
///
/// The caller holds the room's lock. True if a guest was put out: the
/// caller then looks whether the guest's server still has anyone in
/// the channel ([`crate::rooms::drop_emptied`]), once it has written
/// down whoever it is letting in.
///
/// Nobody is put out while the clock is not trusted to delete by
/// ([`crate::clock::may_delete_by_time`]). That holds for the sweeper
/// and for an open of the room alike: a pass that is ended is ended
/// for good, and a clock that jumped ahead would end every one of
/// them.
pub(crate) async fn end_guests(state: &AppState, room: Option<&str>) -> anyhow::Result<bool> {
    end_guests_at(
        state,
        room,
        history::now(),
        crate::clock::may_delete_by_time(),
    )
    .await
}

/// [`end_guests`] at `now`, with whether the clock is trusted to delete
/// by.
async fn end_guests_at(
    state: &AppState,
    room: Option<&str>,
    now: i64,
    by_time: bool,
) -> anyhow::Result<bool> {
    if !by_time {
        return Ok(false);
    }
    let domain = &state.config.domain;
    let over = state.db.guests(room, Some(now), domain).await?;
    if over.is_empty() {
        return Ok(false);
    }
    let mut out = false;
    let mut ended: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // What each of them signed to join, for the members' devices.
    let mut dues = Vec::new();
    let mut unwatch = Vec::new();
    for guest in over {
        let staff = state
            .db
            .channel_by_room(&guest.room)
            .await?
            .and_then(|(_, channel)| channel)
            .and_then(|c| c.admins(None))
            .is_some_and(|a| a.roster.level_of(&guest.address).is_some());
        if staff {
            state.db.keep_guest(&guest.room, guest.user_id).await?;
            ended.entry(guest.room).or_default();
            continue;
        }
        if !state.db.end_guest(&guest.room, guest.user_id, now).await? {
            continue;
        }
        let watches = state.rooms.lock().put_out_account(
            &guest.room,
            guest.user_id,
            &guest.address,
            &RoomEvent::GuestEnded {
                room: guest.room.clone(),
            },
        );
        unwatch.extend(watches.into_iter().map(|w| (guest.room.clone(), w)));
        if let Some(accept) = guest.accept {
            dues.push((
                guest.room.clone(),
                Due::GuestEnded {
                    account: guest.address.clone(),
                    accept: Box::new(accept),
                },
            ));
        }
        ended.entry(guest.room).or_default().push(guest.address);
    }
    for (room, who) in ended {
        out |= !who.is_empty();
        let passes = passes(state, &room).await?;
        state.rooms.lock().broadcast_all(&room, &passes);
    }
    // Each guest's end is due in the encrypted group: a member's device
    // takes the guest's devices out on what the guest signed.
    for (room, due) in dues {
        crate::dues::raise(state, &room, due).await?;
    }
    for (room, watch) in unwatch {
        state.db.unwatch(&room, &watch).await?;
    }
    Ok(out)
}

/// Tells the connected admins and owners of each channel that is due a
/// move to a new key. A channel none of them has open is told of when
/// one opens it. A move to a new key is taken from either.
async fn tell_key_moves(state: &AppState) -> anyhow::Result<()> {
    let now = history::now();
    for room in state.db.key_moves_to_tell(now).await? {
        let told = state.rooms.lock().tell_staff(
            &room,
            Level::Admin,
            &RoomEvent::KeyMoveDue { room: room.clone() },
        );
        if told {
            state.db.told_key_move(&room, now).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Db;

    /// While the clock is not trusted to delete by, the sweeper ends no
    /// guest pass, however long it reads the pass as over: a clock that
    /// jumped a year ahead would otherwise put every guest out for
    /// good. Once the clock is trusted again, the passes that are over
    /// are ended.
    #[tokio::test]
    async fn no_guest_pass_is_ended_by_a_clock_that_is_not_trusted() {
        const ORG: &str = "example.org";
        let db = Db::open_in_memory().await.unwrap();
        let sam = db.create_user("Sam", "a password").await.unwrap().id;
        let ana = db.create_user("Ana", "a password").await.unwrap().id;
        for (room, user, until) in [("den", sam, 1_000), ("cave", ana, 5_000)] {
            db.note_member(room, user).await.unwrap();
            db.set_guest(room, user, until).await.unwrap();
        }
        // The clock reads a year on, and is not trusted.
        let jumped = 1_000 + 31_536_000;
        assert!(rooms_due(&db, ORG, jumped, false).await.unwrap().is_empty());
        // Both are guests still, with their passes as they were.
        let guests = db.guests(None, None, ORG).await.unwrap();
        assert_eq!(guests.len(), 2);
        for (room, user) in [("den", sam), ("cave", ana)] {
            assert!(db.is_member(room, user).await.unwrap());
        }
        // Trusted, the clock ends the pass that is over, and only that.
        let due = rooms_due(&db, ORG, 2_000, true).await.unwrap();
        assert_eq!(due.into_iter().collect::<Vec<_>>(), ["den"]);
    }

    /// The same for what the sweeper does with the rooms that are due,
    /// and for an open of the room, which ends the room's passes too:
    /// neither puts a guest out while the clock is not trusted, and
    /// both do once it is.
    #[tokio::test]
    async fn neither_the_sweeper_nor_an_open_ends_a_pass_by_a_clock_that_is_not_trusted() {
        let db = Db::open_in_memory().await.unwrap();
        let config = crate::Config {
            domain: "example.org".into(),
            ..crate::Config::default()
        };
        let state = AppState::open(std::sync::Arc::new(config), db, false)
            .await
            .unwrap();
        let db = &state.db;
        let sam = db.create_user("Sam", "a password").await.unwrap().id;
        let ana = db.create_user("Ana", "a password").await.unwrap().id;
        for (room, user, until) in [("den", sam, 1_000), ("cave", ana, 5_000)] {
            db.note_member(room, user).await.unwrap();
            db.set_guest(room, user, until).await.unwrap();
        }
        let guests = || async {
            let mut rooms: Vec<String> = db
                .guests(None, None, "example.org")
                .await
                .unwrap()
                .into_iter()
                .map(|g| g.room)
                .collect();
            rooms.sort();
            rooms
        };
        // The clock reads a year on, and is not trusted. The sweeper
        // ends nothing, and neither does an open of either room, nor
        // the look over every room.
        let jumped = 1_000 + 31_536_000;
        end_over_at(&state, jumped, false).await.unwrap();
        for room in [Some("den"), Some("cave"), None] {
            assert!(!end_guests_at(&state, room, jumped, false).await.unwrap());
        }
        assert_eq!(guests().await, ["cave", "den"]);
        assert!(db.is_member("den", sam).await.unwrap());
        assert!(db.is_member("cave", ana).await.unwrap());
        // Trusted, an open of a room ends the pass that is over there,
        // and no other.
        assert!(
            !end_guests_at(&state, Some("cave"), 2_000, true)
                .await
                .unwrap()
        );
        assert!(
            end_guests_at(&state, Some("den"), 2_000, true)
                .await
                .unwrap()
        );
        assert_eq!(guests().await, ["cave"]);
        assert!(!db.is_member("den", sam).await.unwrap());
        // And the sweeper ends the other when its time comes.
        end_over_at(&state, 4_000, true).await.unwrap();
        assert_eq!(guests().await, ["cave"]);
        end_over_at(&state, 6_000, true).await.unwrap();
        assert!(guests().await.is_empty());
        assert!(!db.is_member("cave", ana).await.unwrap());
    }
}
