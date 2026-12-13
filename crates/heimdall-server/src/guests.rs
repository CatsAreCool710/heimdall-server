//! Guest passes: the server puts a guest out of an invite-only channel
//! when the pass ends, and tells the channel's admins and owners when
//! the channel is due a move to a new key, which the guests who left
//! still hold. And what the room is told of its guests and of those
//! who joined with a listen-only ticket.

use std::collections::BTreeMap;
use std::time::Duration;

use heimdall_proto::RoomEvent;
use heimdall_proto::moderation::Level;

use crate::{AppState, history};

/// How often the passes that are over are looked for.
const CHECK_EVERY: Duration = Duration::from_secs(2);

/// Ends guest passes as they run out, for as long as the server runs.
pub(crate) async fn sweeper(state: AppState) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Err(e) = end_guests(&state, None).await {
            tracing::error!("ending guest passes: {e:#}");
        }
        if let Err(e) = tell_key_moves(&state).await {
            tracing::error!("telling of key moves that are due: {e:#}");
        }
    }
}

/// What the members of `room` are told of those who joined with a
/// special ticket: who is a guest until when, and who joined with a
/// listen-only ticket. The room holds its connections to the second,
/// so it is given them here too.
pub(crate) async fn passes(state: &AppState, room: &str) -> anyhow::Result<RoomEvent> {
    let domain = &state.config.domain;
    let guests = state.db.guest_infos(room, domain).await?;
    let listeners: Vec<String> = state
        .db
        .ticket_listeners(room, domain)
        .await?
        .into_iter()
        .map(|(_, address)| address)
        .collect();
    state
        .rooms
        .lock()
        .set_ticket_listeners(room, listeners.clone());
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
    rules: &heimdall_proto::moderation::Policy,
) -> anyhow::Result<()> {
    let mut changed = false;
    for (user_id, address) in state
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
pub(crate) async fn end_guests(state: &AppState, room: Option<&str>) -> anyhow::Result<()> {
    let now = history::now();
    let domain = &state.config.domain;
    let over = state.db.guests(room, Some(now), domain).await?;
    if over.is_empty() {
        return Ok(());
    }
    let mut ended: BTreeMap<String, Vec<String>> = BTreeMap::new();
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
        ended.entry(guest.room).or_default().push(guest.address);
    }
    for (room, who) in ended {
        let passes = passes(state, &room).await?;
        let rooms = state.rooms.lock();
        if !who.is_empty() {
            rooms.broadcast_all(
                &room,
                &RoomEvent::GuestsEnded {
                    room: room.clone(),
                    who,
                },
            );
        }
        rooms.broadcast_all(&room, &passes);
    }
    for (room, watch) in unwatch {
        state.db.unwatch(&room, &watch).await?;
    }
    Ok(())
}

/// Tells the connected admins and owners of each channel that is due a
/// move to a new key. A channel none of them has open is told of when
/// one opens it.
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
